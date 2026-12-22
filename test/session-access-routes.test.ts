import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";
import test, { type TestContext } from "node:test";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { AGENT_IDENTITY_TOOLS, SESSION_ACCESS_TOOLS, STAFF_READ_GRANT_TOOLS } from "../src/mcp/catalog.js";
import { agentIdentityAllows, staffReadGrantAllows } from "../src/mcp/routes.js";
import { EXPORT_COLUMNS, insertReadAudit, type ReadAuditRecord } from "../src/mcp/read-audit.js";
import { migrate } from "../src/migrations.js";
import { WorkspaceGroupDirectory } from "../src/group-directory/store.js";
import { ControlPlaneStore } from "../src/store.js";
import { setWorkspaceAudienceSettings } from "../src/teams/directory-sync.js";
import { close, listen, PGliteDatabase } from "./support/harness.js";

/**
 * Session access management end to end (docs/sessions-read-api.md, "Session
 * access"): the four MCP tools and the four dashboard routes, through real
 * Control HTTP admission, against a stub relaygate that serves both the
 * read-session mint and the access routes.
 */

const MCP_PATH = "/api/v1/mcp/shared-sessions";
const SESSION = "fake-session-1";
const LOST = "fake-session-lost";
const SECRET = "fake-reader-issuer-secret-".repeat(2);
const KEYRING = { active: { id: "fake-key", key: Buffer.alloc(32, 7) } };

type Upstream = {
  method: string;
  path: string;
  query: URLSearchParams;
  bearer: string | undefined;
  body: Record<string, unknown>;
};

/** relaygate stand-in: one policy per session, versioned, with history. */
function relaygateStub() {
  const mints: Array<Record<string, unknown>> = [];
  const access: Upstream[] = [];
  const issued = new Set<string>();
  const policies = new Map<string, { version: number; mode: string; acl: unknown[]; users: unknown[]; label: string | null }>();
  const history: Array<Record<string, unknown>> = [];
  /** Who relaygate records as the actor of the next change (`ctl:<userId>` for a Control person). */
  const actor = { id: "agent-7", name: null as string | null };
  /** Per-path forced answers: status, or "drop" to destroy the connection. */
  const forced = new Map<string, number | "drop">();
  /** Per-path exact answers (status and raw body), for answers other than the stub's own. */
  const replies = new Map<string, { status: number; body: string; contentType?: string }>();
  /** Per-session metadata reads, and the sessions this reader may not read (404). */
  const metadata: Upstream[] = [];
  const unreadable = new Set<string>();
  /**
   * Who relaygate takes the caller for. `narrower` is a `sessionAccessNarrowers`
   * member (a workspace owner or admin): the card, and a change that only
   * narrows and names the token's workspace and a directory version; never the
   * history or a reset (relaygate's narrowerAccessChange).
   */
  const role = { value: "admin" as "admin" | "narrower" };
  /** The `actor` relaygate's GET card names (the caller's own powers); undefined leaves it out, as an older relaygate does. */
  const cardActor = { value: undefined as string | undefined };
  const tokenWorkspace = new Map<string, string>();
  const directory = new Map<string, { version: number; body: string; groups: Map<string, { groupId: string; gid: number; state: "active" | "tombstoned" }> }>();
  const directoryTrace: string[] = [];
  const directoryWrite = { bump: false };
  let nextDirectoryGid = 1_000_000;
  let serial = 0;
  const directoryCanonical = (value: Record<string, unknown>) => {
    const groups = [...(value.groups as Array<{ groupId: string; state: "active" | "tombstoned" }>)]
      .map((group) => ({ groupId: group.groupId, state: group.state }))
      .sort((a, b) => a.groupId.localeCompare(b.groupId));
    const members = [...(value.members as Array<{ userId: string; state: "active"; groupRefs: string[] }>)]
      .map((member) => ({ userId: member.userId, state: member.state, groupRefs: [...member.groupRefs].sort() }))
      .sort((a, b) => a.userId.localeCompare(b.userId));
    return JSON.stringify({ groups, members });
  };
  const policyOf = (sessionId: string) => {
    let policy = policies.get(sessionId);
    if (!policy) {
      policy = { version: 1, mode: "640", acl: [{ gid: 12, perm: "r" }], users: [], label: null };
      policies.set(sessionId, policy);
    }
    return policy;
  };
  const answer = (sessionId: string, reset = false) => {
    const policy = policyOf(sessionId);
    return {
      runtime: !reset, ...(reset ? { reset: true } : {}),
      access: { sessionId, gid: 7, ...policy, updatedAt: "2026-01-01T00:00:00.000Z" },
    };
  };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    const raw = Buffer.concat(chunks).toString("utf8");
    const body = raw ? JSON.parse(raw) as Record<string, unknown> : {};
    res.setHeader("content-type", "application/json");
    if (url.pathname.startsWith("/internal/v1/session-read/sessions")) {
      assert.equal(req.headers.authorization, `Bearer ${SECRET}`);
      mints.push(body);
      serial++;
      const accessToken = `rth_at_read_${String(serial).padEnd(43, "a")}`;
      issued.add(accessToken);
      tokenWorkspace.set(accessToken, String(body.workspaceId));
      res.end(JSON.stringify({
        sessionId: `fake-reader-session-${serial}`, userId: body.userId, orgId: body.orgId, workspaceId: body.workspaceId,
        audience: body.audience, scopes: ["rth:read"], accessToken,
        refreshToken: `rth_rt_read_${String(serial).padEnd(43, "r")}`,
        accessTokenExpiresAt: new Date(Date.now() + 600_000).toISOString(),
        refreshTokenExpiresAt: new Date(Date.now() + 86_400_000).toISOString(), tokenType: "Bearer",
      }));
      return;
    }
    const read = /^\/v1\/sessions\/([^/]+)\/metadata$/.exec(url.pathname);
    if (read) {
      metadata.push({ method: req.method ?? "", path: url.pathname, query: url.searchParams, bearer: req.headers.authorization, body });
      const sessionId = decodeURIComponent(read[1]!);
      if (!issued.has(req.headers.authorization?.replace(/^Bearer /, "") ?? "")) res.statusCode = 401;
      else if (unreadable.has(sessionId)) res.statusCode = 404;
      else res.setHeader("x-relayhistory-workspace-id", url.searchParams.get("workspace") ?? "");
      res.end(JSON.stringify(res.statusCode === 200 ? { sessionId, source: "codex" } : { error: { code: "not_found" } }));
      return;
    }
    if (url.pathname === "/internal/v1/directory") {
      assert.equal(req.headers.authorization, `Bearer ${SECRET}`);
      directoryTrace.push(`${req.method} ${url.pathname}`);
      const force = forced.get(`${req.method} directory`);
      if (force === "drop") {
        req.socket.destroy();
        return;
      }
      if (typeof force === "number") {
        res.statusCode = force;
        res.end(JSON.stringify(force === 409
          ? { outcome: "stale", directoryVersion: 99 }
          : { error: { code: "forced" } }));
        return;
      }
      if (req.method === "GET") {
        const workspaceId = url.searchParams.get("workspace") ?? "";
        const row = directory.get(workspaceId);
        const groups = [...(row?.groups.values() ?? [])].map((group) => ({ ...group }));
        groups.sort((a, b) => a.groupId.localeCompare(b.groupId));
        res.end(JSON.stringify({ workspaceId, directoryVersion: row?.version ?? null, groups }));
        return;
      }
      if (req.method === "PUT") {
        const workspaceId = String(body.workspaceId ?? "");
        const version = Number(body.directoryVersion);
        const canonical = directoryCanonical(body);
        const current = directory.get(workspaceId);
        if (current && (version < current.version || (version === current.version && current.body !== canonical))) {
          res.statusCode = 409;
          res.end(JSON.stringify({ outcome: "stale", directoryVersion: current.version }));
          return;
        }
        if (current && version === current.version && current.body === canonical) {
          res.end(JSON.stringify({ outcome: "unchanged" }));
          return;
        }
        const groups = new Map(current?.groups ?? []);
        for (const group of body.groups as Array<{ groupId: string; state: "active" | "tombstoned" }>) {
          const existing = groups.get(group.groupId);
          if (existing) existing.state = group.state;
          else groups.set(group.groupId, { groupId: group.groupId, gid: nextDirectoryGid++, state: group.state });
        }
        for (const [groupId, group] of groups) {
          if (!(body.groups as Array<{ groupId: string }>).some((item) => item.groupId === groupId)) group.state = "tombstoned";
        }
        directory.set(workspaceId, { version, body: canonical, groups });
        res.end(JSON.stringify({ outcome: "applied" }));
        return;
      }
      res.statusCode = 405;
      res.end(JSON.stringify({ error: { code: "method" } }));
      return;
    }
    const match = /^\/v1\/sessions\/([^/]+)\/access(?:\/(reset|history))?$/.exec(url.pathname);
    assert.ok(match, `unexpected upstream path ${url.pathname}`);
    access.push({ method: req.method ?? "", path: url.pathname, query: url.searchParams, bearer: req.headers.authorization, body });
    const sessionId = decodeURIComponent(match[1]!);
    // `GET <id>/history` names one sub-route; `GET <id>` names the card and its sub-routes.
    const keyed = <T>(table: Map<string, T>) =>
      (match[2] ? table.get(`${req.method} ${sessionId}/${match[2]}`) : undefined) ?? table.get(`${req.method} ${sessionId}`);
    const force = keyed(forced);
    if (force === "drop") {
      req.socket.destroy();
      return;
    }
    const reply = keyed(replies);
    if (reply) {
      res.statusCode = reply.status;
      if (reply.contentType) res.setHeader("content-type", reply.contentType);
      res.end(reply.body);
      return;
    }
    if (typeof force === "number") {
      res.statusCode = force;
      // A forced 404 is relaygate's session-not-found answer.
      res.end(JSON.stringify(force === 404
        ? { ok: false, error: { code: "relaygate_not_found", message: "Session not found" } }
        : { error: { code: "forced", message: "forced" } }));
      return;
    }
    const bearer = req.headers.authorization?.replace(/^Bearer /, "") ?? "";
    if (!issued.has(bearer)) {
      res.statusCode = 401;
      res.end(JSON.stringify({ error: { code: "unauthorized" } }));
      return;
    }
    const policy = policyOf(sessionId);
    if (role.value === "narrower" && (req.method !== "GET" || match[2])) {
      const denied = () => {
        res.statusCode = 403;
        res.end(JSON.stringify({ ok: false, error: { code: "relaygate_denied" } }));
      };
      if (match[2]) return denied();
      const bit: Record<string, number> = { r: 4, w: 2, rw: 6 };
      const narrows = (next: unknown, previous: unknown[], key: (entry: Record<string, unknown>) => unknown) =>
        next === undefined || (Array.isArray(next) && (next as Array<Record<string, unknown>>).every((entry) => {
          const had = (previous as Array<Record<string, unknown>>).find((held) => key(held) === key(entry));
          return had !== undefined && ((bit[entry.perm as string] ?? 0) & ~(bit[had.perm as string] ?? 0)) === 0;
        }));
      const mode = body.mode as string | undefined;
      const modeNarrows = mode === undefined ||
        (mode[0] === policy.mode[0] && [0, 1, 2].every((i) => (Number(mode[i]) & ~Number(policy.mode[i])) === 0));
      const workspace = tokenWorkspace.get(bearer);
      if (body.workspaceId !== workspace || !Number.isSafeInteger(body.expectedDirectoryVersion) || !modeNarrows ||
          !narrows(body.users, policy.users, (entry) => entry.userId) || !narrows(body.acl, policy.acl, (entry) => entry.gid) ||
          (body.label !== undefined && body.label !== policy.label)) return denied();
    }
    if (match[2] === "history") {
      res.end(JSON.stringify({ rows: history.filter((row) => row.session_id === sessionId) }));
      return;
    }
    if (req.method === "GET") {
      res.end(JSON.stringify({ ...answer(sessionId), ...(cardActor.value !== undefined ? { actor: cardActor.value } : {}) }));
      return;
    }
    if (body.expectedVersion !== policy.version) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: { code: "conflict", message: "stale" }, currentVersion: policy.version }));
      return;
    }
    if (body.workspaceId !== undefined || body.expectedDirectoryVersion !== undefined) {
      const workspaceId = typeof body.workspaceId === "string" ? body.workspaceId : "";
      const expected = body.expectedDirectoryVersion;
      if (!workspaceId || !Number.isSafeInteger(expected)) {
        res.statusCode = 400;
        res.end(JSON.stringify({ ok: false, error: { code: "relaygate_bad_request" }, detail: "directory workspace and version are required together" }));
        return;
      }
      if (directoryWrite.bump) {
        const held = directory.get(workspaceId);
        if (held) held.version += 1;
        directoryWrite.bump = false;
      }
      const row = directory.get(workspaceId);
      if (!row || row.version !== expected) {
        res.statusCode = 409;
        res.end(JSON.stringify({
          ok: false,
          error: { code: "relaygate_conflict", message: "a concurrent request changed this; retry: directory_stale" },
          detail: "directory_stale",
          directoryVersion: row?.version ?? null,
        }));
        return;
      }
    }
    // relaygate records no before state for a session's first change.
    const first = !history.some((row) => row.session_id === sessionId);
    const before = first ? null : { mode: policy.mode, gid: 7, acl: policy.acl, users: policy.users, label: policy.label };
    const reset = match[2] === "reset";
    if (reset) Object.assign(policy, { mode: "640", acl: [], users: [], label: null });
    else {
      if (body.mode !== undefined) policy.mode = body.mode as string;
      if (body.acl !== undefined) policy.acl = body.acl as unknown[];
      if (body.users !== undefined) policy.users = body.users as unknown[];
      if (body.label !== undefined) policy.label = body.label as string | null;
    }
    policy.version++;
    history.push({
      seq: history.length + 1, at: "2026-01-01T00:00:00.000Z", session_id: sessionId, actor_id: actor.id,
      actor_name: actor.name, version: policy.version, reason: body.reason,
      before, after: reset ? { reset: true } : { mode: policy.mode, gid: 7, acl: policy.acl, users: policy.users, label: policy.label },
    });
    res.end(JSON.stringify(answer(sessionId, reset)));
  });
  const noteDirectory = (workspaceId: string, version: number) => {
    directory.set(workspaceId, { version, body: "{\"seed\":true}", groups: new Map() });
  };
  const directoryVersion = (workspaceId: string) => directory.get(workspaceId)?.version;
  return {
    server, mints, access, forced, replies, policies, history, actor, metadata, unreadable, directoryTrace, directoryWrite, noteDirectory,
    role, cardActor, directoryVersion,
  };
}

/**
 * configured: false turns reader-kind mints off (the public URL stays set).
 * sessionsOnly: no SELFHOST_RELAYGATE_PUBLIC_URL, mints still carry the reader kind.
 */
async function setup(t: TestContext, options: { configured?: boolean; sessionsOnly?: boolean } = {}) {
  const gate = relaygateStub();
  const gateUrl = await listen(gate.server);
  const database = new PGliteDatabase();
  await migrate(database);
  const store = new ControlPlaneStore(database, KEYRING, 0, { tenancy: "multi" });
  const org = await store.createOrganization({ name: "Fake Org", ownerEmail: "owner@example.test", ownerName: "Fake Owner" });
  const workspace = await store.createWorkspace({ organizationId: org.id, name: "Fake Workspace", relaycastApiKey: "fake-relay-key" });
  // These fixtures start with team sync off, turned off explicitly: a new
  // workspace has it on (test/team-sync-default.test.ts). Tests that need it turn it on.
  await setWorkspaceAudienceSettings(database, workspace.id, { teamSync: false });
  const teammate = await store.putMembership({
    organizationId: org.id, email: "teammate@example.test", name: "Fake Teammate", role: "member", operator: true,
  }) as { userId: string };
  const former = await store.putMembership({
    organizationId: org.id, email: "former@example.test", name: "Fake Former", role: "member", operator: true,
  }) as { userId: string };
  await store.deleteMembership(org.id, former.userId);
  await store.createOrganization({ name: "Other Org", ownerEmail: "outsider@example.test", ownerName: "Fake Outsider" });
  const pair = await database.transaction((tx) => store.issueBrowserSession(tx, {
    userId: org.owner.id, organizationId: org.id, workspaceId: workspace.id, label: "fake-session-access",
  }));
  const control = createServer();
  const controlUrl = await listen(control);
  const configured = options.configured ?? true;
  const config: SelfhostConfig = {
    databaseUrl: "unused", publicBaseUrl: controlUrl, relaycastUrl: "http://unused.test",
    relaycastPublicUrl: "https://relay.selfhosted.company", relayhistoryUrl: gateUrl, relayhistoryPublicUrl: gateUrl,
    bootstrapToken: "fake-bootstrap-token-".repeat(3), encryptionKeyring: KEYRING, internalServiceToken: null,
    oauthRedirectUrl: `${controlUrl}/unused`, dashboardUrl: controlUrl, host: "127.0.0.1", port: 3000,
    sessionReadApi: { url: gateUrl, publicUrl: gateUrl, secret: SECRET, mintReaderKind: configured },
    sessionReadMcpReads: true,
    relaygatePublicUrl: options.sessionsOnly ? null : "https://gate.selfhosted.company",
  };
  control.on("request", createApp({ config, store }));
  t.after(async () => {
    control.closeAllConnections();
    gate.server.closeAllConnections();
    await close(control);
    await close(gate.server as Server);
    await database.close();
  });
  const rpc = async (method: string, params?: Record<string, unknown>) => {
    const response = await fetch(`${controlUrl}${MCP_PATH}`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${pair.accessToken}`, "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, ...(params ? { params } : {}) }),
    });
    const text = await response.text();
    return { status: response.status, body: text ? JSON.parse(text) as any : null };
  };
  const tool = async (name: string, args: Record<string, unknown>) => {
    const answer = await rpc("tools/call", { name, arguments: args });
    assert.equal(answer.status, 200, `${name}: ${answer.status}`);
    return answer.body.result as { isError?: boolean; structuredContent: any };
  };
  const route = (suffix: string) => `/api/v1/workspaces/${workspace.id}/sessions/${encodeURIComponent(SESSION)}/access${suffix}`;
  /** A dashboard route as a device (bearer) or a browser (cookie, with an Origin). */
  const http = async (method: string, path: string, init: { body?: unknown; cookie?: boolean; origin?: string } = {}) => {
    const headers: Record<string, string> = {};
    if (init.cookie) headers.cookie = `agent_relay_session=${pair.accessToken}`;
    else headers.authorization = `Bearer ${pair.accessToken}`;
    if (init.origin) headers.origin = init.origin;
    if (init.body !== undefined) headers["content-type"] = "application/json";
    const response = await fetch(`${controlUrl}${init.cookie ? `/cloud${path}` : path}`, {
      method, headers, ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    });
    const text = await response.text();
    return { status: response.status, body: text ? JSON.parse(text) as any : null };
  };
  return {
    gate, controlUrl, pair, org, workspace, teammate, former, rpc, tool, route, http, database,
    ownerId: org.owner.id,
  };
}

const upstreamPatches = (env: Awaited<ReturnType<typeof setup>>) => env.gate.access.filter((call) => call.method !== "GET");

test("MCP: the four tools run as the person, with the person's own read token", async (t) => {
  const env = await setup(t);
  env.gate.actor.name = `ctl:${env.ownerId}`;
  const listed = await env.rpc("tools/list");
  const names = (listed.body.result.tools as Array<{ name: string }>).map((tool) => tool.name);
  for (const name of SESSION_ACCESS_TOOLS) assert.ok(names.includes(name), `${name} listed`);

  const got = await env.tool("get_session_access", { session_id: SESSION });
  assert.equal(got.isError, undefined);
  assert.equal(got.structuredContent.outcome, "ok");
  assert.equal(got.structuredContent.access.version, 1);
  assert.deepEqual(got.structuredContent.access.groups, [{ gid: 12, perm: "r" }]);

  // No expected_version: Control reads the version first, then PATCHes with it.
  const before = env.gate.access.length;
  const set = await env.tool("set_session_access", {
    session_id: SESSION, mode: "000",
    members: [{ email: "TEAMMATE@example.test", perm: "r" }], groups: [{ gid: 12, perm: "r" }],
    reason: "restrict to the review group",
  });
  assert.equal(set.structuredContent.outcome, "ok");
  assert.equal(set.structuredContent.access.version, 2);
  assert.deepEqual(set.structuredContent.access.members, [
    { user_id: env.teammate.userId, email: "teammate@example.test", name: "Fake Teammate", perm: "r", member: true },
  ]);
  const calls = env.gate.access.slice(before);
  assert.deepEqual(calls.map((call) => call.method), ["GET", "PATCH"]);
  assert.deepEqual(calls[1]!.body, {
    mode: "000", acl: [{ gid: 12, perm: "r" }], users: [{ userId: env.teammate.userId, perm: "r" }],
    expectedVersion: 1, reason: "restrict to the review group",
  });
  const sent = JSON.stringify(calls[1]!.body).toLowerCase();
  assert.ok(!sent.includes("teammate@example.test") && !sent.includes("fake teammate"), "only user ids go upstream");

  const history = await env.tool("get_session_access_history", { session_id: SESSION });
  assert.equal(history.structuredContent.outcome, "ok");
  assert.equal(history.structuredContent.rows.length, 1);
  const row = history.structuredContent.rows[0];
  assert.equal(row.reason, "restrict to the review group");
  assert.deepEqual([row.actor_id, row.actor_name], ["agent-7", `ctl:${env.ownerId}`]);
  assert.deepEqual(row.actor, { user_id: env.ownerId, email: "owner@example.test", name: "Fake Owner", member: true });
  assert.equal(row.before, null, "the first change has no before state");
  assert.deepEqual(row.after.members, [
    { user_id: env.teammate.userId, email: "teammate@example.test", name: "Fake Teammate", perm: "r", member: true },
  ]);
  assert.equal(history.structuredContent.next_after, null);

  const reset = await env.tool("reset_session_access", { session_id: SESSION, reason: "back to defaults", expected_version: 2 });
  assert.equal(reset.structuredContent.outcome, "ok");
  assert.equal(reset.structuredContent.access.reset, true);

  // Every mint named this person and reader kind mcp; every access call
  // carried a minted read token, never the caller's Control token or the
  // issuer secret.
  assert.ok(env.gate.mints.length >= 1);
  for (const mint of env.gate.mints) {
    assert.equal(mint.userId, env.ownerId);
    assert.equal(mint.workspaceId, env.workspace.id);
    assert.equal(mint.reader_kind, "mcp");
  }
  for (const call of env.gate.access) {
    assert.match(call.bearer!, /^Bearer rth_at_read_/);
    assert.notEqual(call.bearer, `Bearer ${env.pair.accessToken}`);
    assert.ok(!call.bearer!.includes(SECRET));
    assert.equal(call.query.get("workspace"), null);
  }
});

test("MCP: refusals map to typed outcomes and nothing unresolved goes upstream", async (t) => {
  const env = await setup(t);
  // Unknown email and another organization's member: refused, nothing sent.
  for (const email of ["nobody@example.test", "outsider@example.test"]) {
    const refused = await env.tool("set_session_access", {
      session_id: SESSION, members: [{ email, perm: "r" }], reason: "share", expected_version: 1,
    });
    assert.equal(refused.isError, true);
    assert.equal(refused.structuredContent.outcome, "unknown_members");
    assert.deepEqual(refused.structuredContent.emails, [email]);
  }
  // Validation refusals.
  for (const args of [
    { mode: "778", reason: "x" },
    { mode: "640", reason: "x".repeat(201) },
    { reason: "nothing to change" },
  ]) {
    const refused = await env.tool("set_session_access", { session_id: SESSION, ...args });
    assert.equal(refused.structuredContent.outcome, "invalid_request", JSON.stringify(args));
  }
  assert.equal(env.gate.access.length, 0, "no upstream call for a refused input");

  // 409: conflict with the current version, one PATCH, no retry.
  const stale = await env.tool("set_session_access", { session_id: SESSION, mode: "600", reason: "x", expected_version: 0 });
  assert.equal(stale.structuredContent.outcome, "conflict");
  assert.equal(stale.structuredContent.current_version, 1);
  assert.equal(upstreamPatches(env).length, 1);

  env.gate.forced.set(`GET ${SESSION}`, 404);
  assert.equal((await env.tool("get_session_access", { session_id: SESSION })).structuredContent.outcome, "not_found");
  env.gate.forced.set(`GET ${SESSION}`, 403);
  assert.equal((await env.tool("get_session_access", { session_id: SESSION })).structuredContent.outcome, "not_access_admin");

  // A lost PATCH: outcome_unknown after exactly one PATCH. A lost read: unavailable.
  env.gate.forced.set(`PATCH ${LOST}`, "drop");
  const lost = await env.tool("set_session_access", { session_id: LOST, mode: "600", reason: "x", expected_version: 1 });
  assert.equal(lost.structuredContent.outcome, "outcome_unknown");
  assert.equal(env.gate.access.filter((call) => call.method === "PATCH" && call.path.includes(LOST)).length, 1);
  env.gate.forced.set(`GET ${LOST}`, "drop");
  assert.equal((await env.tool("get_session_access", { session_id: LOST })).structuredContent.outcome, "unavailable");
});

test("MCP: a former member's grant is shown as member:false", async (t) => {
  const env = await setup(t);
  env.gate.policies.set(SESSION, {
    version: 3, mode: "000", acl: [],
    users: [{ userId: env.former.userId, perm: "r" }, { userId: env.teammate.userId, perm: "rw" }], label: null,
  });
  const got = await env.tool("get_session_access", { session_id: SESSION });
  assert.deepEqual(got.structuredContent.access.members, [
    { user_id: env.former.userId, perm: "r", member: false },
    { user_id: env.teammate.userId, email: "teammate@example.test", name: "Fake Teammate", perm: "rw", member: true },
  ]);
});

test("MCP: history actors for a current member, a former member and a non-Control name", async (t) => {
  const env = await setup(t);
  const row = (seq: number, actorName: string | null) => ({
    seq, at: "2026-01-01T00:00:00.000Z", session_id: SESSION, actor_id: `agent-${seq}`, actor_name: actorName,
    version: seq + 1, reason: "x", before: null,
    after: { mode: "000", gid: 7, acl: [], users: [{ userId: env.former.userId, perm: "r" }], label: null },
  });
  env.gate.history.push(row(1, `ctl:${env.teammate.userId}`), row(2, `ctl:${env.former.userId}`), row(3, "gate-operator"));
  const history = await env.tool("get_session_access_history", { session_id: SESSION });
  assert.equal(history.structuredContent.outcome, "ok");
  assert.deepEqual(history.structuredContent.rows.map((entry: any) => entry.actor), [
    { user_id: env.teammate.userId, email: "teammate@example.test", name: "Fake Teammate", member: true },
    { user_id: env.former.userId, member: false },
    null,
  ]);
  assert.deepEqual(history.structuredContent.rows[2].actor_name, "gate-operator");
  assert.deepEqual(history.structuredContent.rows[0].after.members, [{ user_id: env.former.userId, perm: "r", member: false }]);

  const dashboard = await env.http("GET", env.route("/history"));
  assert.equal(dashboard.status, 200);
  assert.deepEqual(dashboard.body.rows.map((entry: any) => entry.actor), [
    { userId: env.teammate.userId, email: "teammate@example.test", name: "Fake Teammate", member: true },
    { userId: env.former.userId, member: false },
    null,
  ]);
  assert.deepEqual(dashboard.body.rows.map((entry: any) => entry.before), [null, null, null]);
});

test("MCP: staff read grants and agent identity tokens never reach the session access tools", () => {
  for (const name of SESSION_ACCESS_TOOLS) {
    assert.ok(!(STAFF_READ_GRANT_TOOLS as readonly string[]).includes(name));
    assert.ok(!(AGENT_IDENTITY_TOOLS as readonly string[]).includes(name));
    const body = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: { session_id: SESSION } } };
    assert.equal(staffReadGrantAllows(body), false, name);
    assert.equal(agentIdentityAllows(body), false, name);
  }
});

test("dashboard: the four routes for a device, with the person's own read token", async (t) => {
  const env = await setup(t);
  env.gate.actor.name = `ctl:${env.ownerId}`;
  const got = await env.http("GET", env.route(""));
  assert.equal(got.status, 200);
  assert.equal(got.body.access.version, 1);

  const set = await env.http("PATCH", env.route(""), {
    body: { mode: "000", members: [{ email: "teammate@example.test", perm: "r" }], reason: "restrict" },
  });
  assert.equal(set.status, 200);
  assert.equal(set.body.access.version, 2);
  assert.deepEqual(set.body.access.members, [
    { userId: env.teammate.userId, email: "teammate@example.test", name: "Fake Teammate", perm: "r", member: true },
  ]);
  const patch = upstreamPatches(env)[0]!;
  // A confirmed session access administrator's change names no workspace, so it binds nothing.
  assert.deepEqual(patch.body, { mode: "000", users: [{ userId: env.teammate.userId, perm: "r" }], expectedVersion: 1, reason: "restrict" });
  assert.deepEqual(env.gate.directoryTrace, [], "an administrator's change publishes no directory");
  assert.ok(env.gate.access.some((call) => call.path.endsWith("/access/history") && call.query.get("limit") === "1"),
    "the administrator check ran before the write");
  assert.ok(!JSON.stringify(patch.body).includes("@"), "no email upstream");

  const history = await env.http("GET", `${env.route("/history")}?after=0&limit=10`);
  assert.equal(history.status, 200);
  assert.equal(history.body.rows.length, 1);
  assert.equal(history.body.nextAfter, null);
  assert.deepEqual(history.body.rows[0].actor, { userId: env.ownerId, email: "owner@example.test", name: "Fake Owner", member: true });
  assert.equal(history.body.rows[0].before, null);
  const historyCall = env.gate.access.filter((call) => call.path.endsWith("/history")).at(-1)!;
  assert.equal(historyCall.query.get("after"), "0");
  assert.equal(historyCall.query.get("limit"), "10");

  const reset = await env.http("POST", env.route("/reset"), { body: { reason: "defaults", expectedVersion: 2 } });
  assert.equal(reset.status, 200);
  assert.equal(reset.body.access.reset, true);

  for (const mint of env.gate.mints) {
    assert.equal(mint.userId, env.ownerId);
    assert.equal(mint.reader_kind, "device");
  }
  for (const call of env.gate.access) {
    assert.match(call.bearer!, /^Bearer rth_at_read_/);
    assert.notEqual(call.bearer, `Bearer ${env.pair.accessToken}`);
  }
});

test("the card says the caller's own powers as viewer, on both dashboard paths and the MCP tool", async (t) => {
  const env = await setup(t);
  // relaygate's `actor`, and what Control passes on: an older relaygate says
  // nothing, and an unknown value is not trusted as a power.
  const cases: Array<[string | undefined, string | null]> = [
    ["admin", "admin"], ["owner", "owner"], ["narrower", "narrower"], [undefined, null], ["deny", null], ["root", null],
  ];
  for (const [actor, viewer] of cases) {
    env.gate.cardActor.value = actor;
    const device = await env.http("GET", env.route(""));
    assert.equal(device.status, 200);
    assert.equal(device.body.viewer, viewer, `bearer, actor ${actor}`);
    assert.equal(device.body.access.version, 1);
    assert.ok(!("viewer" in device.body.access) && !("actor" in device.body.access), "the policy carries no viewer");
    const browser = await env.http("GET", env.route(""), { cookie: true });
    assert.equal(browser.status, 200);
    assert.equal(browser.body.viewer, viewer, `/cloud, actor ${actor}`);
    const tool = await env.tool("get_session_access", { session_id: SESSION });
    assert.equal(tool.structuredContent.outcome, "ok");
    assert.equal(tool.structuredContent.viewer, viewer, `MCP, actor ${actor}`);
    assert.equal(tool.structuredContent.access.version, 1);
  }
  // Writes answer with the policy alone: relaygate says the caller's powers only on the card.
  env.gate.cardActor.value = "admin";
  const set = await env.http("PATCH", env.route(""), { body: { mode: "600", reason: "restrict" } });
  assert.equal(set.status, 200);
  assert.equal(set.body.viewer, undefined);
});

test("dashboard: answers for each outcome", async (t) => {
  const env = await setup(t);
  const unknown = await env.http("PATCH", env.route(""), {
    body: { members: [{ email: "outsider@example.test", perm: "r" }, { email: "nobody@example.test", perm: "r" }], reason: "x" },
  });
  assert.equal(unknown.status, 400);
  assert.equal(unknown.body.error, "unknown_members");
  assert.deepEqual(unknown.body.emails, ["outsider@example.test", "nobody@example.test"]);
  for (const body of [{ mode: "999", reason: "x" }, { mode: "640", reason: "" }, { reason: "x" }, { mode: "640", reason: "x", extra: 1 }]) {
    const refused = await env.http("PATCH", env.route(""), { body });
    assert.equal(refused.status, 400, JSON.stringify(body));
    assert.equal(refused.body.error, "invalid_request");
  }
  assert.equal(env.gate.access.length, 0);

  const stale = await env.http("PATCH", env.route(""), { body: { mode: "600", reason: "x", expectedVersion: 0 } });
  assert.equal(stale.status, 409);
  assert.deepEqual([stale.body.error, stale.body.currentVersion], ["conflict", 1]);
  assert.equal(upstreamPatches(env).length, 1);

  env.gate.forced.set(`GET ${SESSION}`, 404);
  assert.equal((await env.http("GET", env.route(""))).status, 404);
  env.gate.forced.set(`GET ${SESSION}`, 403);
  const forbidden = await env.http("GET", env.route(""));
  assert.deepEqual([forbidden.status, forbidden.body.error], [403, "not_access_admin"]);
  env.gate.forced.set(`GET ${SESSION}`, 502);
  const down = await env.http("GET", env.route(""));
  assert.deepEqual([down.status, down.body.error], [503, "session_access_unavailable"]);

  const lostPath = `/api/v1/workspaces/${env.workspace.id}/sessions/${LOST}/access`;
  env.gate.forced.set(`PATCH ${LOST}`, "drop");
  const lost = await env.http("PATCH", lostPath, { body: { mode: "600", reason: "x", expectedVersion: 1 } });
  assert.deepEqual([lost.status, lost.body.error], [504, "session_access_outcome_unknown"]);
  assert.equal(env.gate.access.filter((call) => call.method === "PATCH" && call.path.includes(LOST)).length, 1);
  env.gate.forced.set(`GET ${LOST}`, "drop");
  assert.equal((await env.http("GET", lostPath)).status, 503);

  const badQuery = await env.http("GET", `${env.route("/history")}?limit=abc`);
  assert.equal(badQuery.status, 400);
});

test("dashboard: a cookie PATCH or POST needs an allowed Origin", async (t) => {
  const env = await setup(t);
  const patch = { mode: "600", reason: "x", expectedVersion: 1 };
  for (const [method, suffix, body] of [["PATCH", "", patch], ["POST", "/reset", { reason: "x", expectedVersion: 1 }]] as const) {
    const refused = await env.http(method, env.route(suffix), { cookie: true, origin: "https://elsewhere.example.test", body });
    assert.deepEqual([refused.status, refused.body.error], [403, "csrf_rejected"], method);
  }
  assert.equal(env.gate.access.length, 0);
  const allowed = await env.http("PATCH", env.route(""), { cookie: true, origin: env.controlUrl, body: patch });
  assert.equal(allowed.status, 200);
  const read = await env.http("GET", env.route(""), { cookie: true });
  assert.equal(read.status, 200);
  assert.ok(env.gate.mints.every((mint) => mint.reader_kind === "browser"));
});

test("dashboard: a staff read grant is refused", async (t) => {
  const env = await setup(t);
  const response = await fetch(`${env.controlUrl}${env.route("")}`, {
    headers: { authorization: `Bearer sh_sr_${"a".repeat(43)}` },
  });
  assert.equal(response.status, 401);
  await response.body?.cancel();
  assert.equal(env.gate.access.length, 0);
});

test("not configured: tools are not listed and the routes refuse", async (t) => {
  const env = await setup(t, { configured: false });
  const listed = await env.rpc("tools/list");
  const names = (listed.body.result.tools as Array<{ name: string }>).map((tool) => tool.name);
  for (const name of SESSION_ACCESS_TOOLS) assert.ok(!names.includes(name), `${name} not listed`);
  for (const [method, suffix, body] of [
    ["GET", "", undefined], ["PATCH", "", { mode: "600", reason: "x" }],
    ["POST", "/reset", { reason: "x" }], ["GET", "/history", undefined],
  ] as const) {
    const refused = await env.http(method, env.route(suffix), body ? { body } : {});
    assert.deepEqual([refused.status, refused.body.error], [404, "session_access_not_configured"], `${method} ${suffix}`);
  }
  assert.equal(env.gate.access.length, 0);
});

test("sessions-only install (no relaygate public URL): tools listed, MCP and dashboard reach relaygate with the person's own read token", async (t) => {
  const env = await setup(t, { sessionsOnly: true });
  const listed = await env.rpc("tools/list");
  const names = (listed.body.result.tools as Array<{ name: string }>).map((tool) => tool.name);
  for (const name of SESSION_ACCESS_TOOLS) assert.ok(names.includes(name), `${name} listed`);

  const got = await env.tool("get_session_access", { session_id: SESSION });
  assert.equal(got.structuredContent.outcome, "ok");
  const route = await env.http("GET", env.route(""));
  assert.equal(route.status, 200);
  assert.equal(route.body.access.version, 1);

  assert.equal(env.gate.access.length, 2);
  const kinds = env.gate.mints.map((mint) => mint.reader_kind);
  assert.ok(kinds.includes("mcp") && kinds.includes("device"), `reader kinds ${kinds.join(",")}`);
  for (const mint of env.gate.mints) assert.equal(mint.userId, env.ownerId);
  for (const call of env.gate.access) {
    assert.match(call.bearer!, /^Bearer rth_at_read_/);
    assert.notEqual(call.bearer, `Bearer ${env.pair.accessToken}`);
  }
});

// ---- capabilities and the read audit export --------------------------------

test("capabilities: session_access follows the session access configuration", async (t) => {
  const on = await setup(t);
  const off = await setup(t, { configured: false });
  for (const [env, expected] of [[on, true], [off, false]] as const) {
    const read = await env.http("GET", "/api/v1/capabilities");
    assert.equal(read.status, 200);
    assert.equal(read.body.capabilities.session_access, expected);
  }
  assert.equal(on.gate.access.length + off.gate.access.length, 0, "discovery asks relaygate nothing");
});

/** Three audit records: one naming two sessions with owners, one naming a single session, one naming none. */
async function seedAudit(env: Awaited<ReturnType<typeof setup>>) {
  const base: ReadAuditRecord = {
    id: "", occurredAt: null, organizationId: env.org.id, workspaceId: env.workspace.id, callerUserId: env.teammate.userId,
    identityKind: "hosted", authMode: "session", desktopProvider: null, oauthClientId: null, oauthGrantId: null,
    mcpSessionId: "fake-mcp-session", nativeSessionId: null, nativeSessionProvider: null, nativeSessionVerified: false,
    toolName: "search_shared_sessions", outcome: "ok", errorMessage: null, queryText: "deploy", agentFilter: null,
    requestedSessionId: null, requestedSource: null, filters: {}, resultCount: 0, resultSessions: [],
    resultSessionsTruncated: false, correlationId: null, durationMs: 5,
  };
  const records: ReadAuditRecord[] = [
    {
      ...base, id: randomUUID(), occurredAt: new Date("2026-01-01T00:00:01Z"), resultCount: 2,
      resultSessions: [
        { session_id: "fake-open", source: "codex", owner_user_ids: [env.ownerId] },
        { session_id: "fake-private", source: "claude", owner_user_ids: [env.former.userId] },
      ],
    },
    { ...base, id: randomUUID(), occurredAt: new Date("2026-01-01T00:00:02Z"), toolName: "get_shared_session", requestedSessionId: "fake-private" },
    { ...base, id: randomUUID(), occurredAt: new Date("2026-01-01T00:00:03Z"), toolName: "list_session_summaries" },
  ];
  for (const record of records) await insertReadAudit(env.database, record);
  const seeded = records.map((record) => [record.id, record.requestedSessionId, record.resultSessions]);
  return { path: `/api/v1/workspaces/${env.workspace.id}/shared-session-read-audit`, seeded };
}

test("read audit export: a session access administrator gets the export unchanged after one access check", async (t) => {
  const plain = await setup(t, { configured: false });
  const unflagged = await seedAudit(plain);
  const expected = await plain.http("GET", unflagged.path);
  assert.equal(expected.status, 200);
  assert.equal(JSON.stringify(expected.body).includes("restricted"), false);
  assert.deepEqual(expected.body.records.map((record: any) => [record.id, record.requested_session_id, record.result_sessions]), unflagged.seeded);
  assert.equal(plain.gate.access.length + plain.gate.metadata.length + plain.gate.mints.length, 0, "no per-session access: nothing is asked");

  const env = await setup(t);
  const { path, seeded } = await seedAudit(env);
  const answer = await env.http("GET", path);
  assert.equal(answer.status, 200);
  assert.equal(JSON.stringify(answer.body).includes("restricted"), false);
  assert.deepEqual(answer.body.records.map((record: any) => [record.id, record.requested_session_id, record.result_sessions]), seeded);
  // The administrator check is relaygate's admin-only history read, one row.
  assert.deepEqual(env.gate.access.map((call) => [call.method, call.path]), [["GET", "/v1/sessions/fake-open/access/history"]]);
  assert.deepEqual([...env.gate.access[0]!.query.entries()], [["after", "0"], ["limit", "1"]]);
  assert.match(env.gate.access[0]!.bearer!, /^Bearer rth_at_read_/);
  assert.equal(env.gate.metadata.length, 0);
});

test("read audit export: the administrator check fails closed on any answer but relaygate's own", async (t) => {
  const json = "application/json";
  const cases: Array<[string, { status: number; body: string; contentType?: string } | number, boolean]> = [
    // An administrator asking about a session that does not exist: relaygate's session-not-found 404.
    ["404 relaygate_not_found", 404, false],
    ["404 relaygate_not_found, string shape", { status: 404, body: JSON.stringify({ error: "relaygate_not_found" }), contentType: json }, false],
    ["404 relaygate_route_not_proxied", {
      status: 404, body: JSON.stringify({ ok: false, error: { code: "relaygate_route_not_proxied", message: "not proxied" } }), contentType: json,
    }, true],
    ["404 empty body", { status: 404, body: "" }, true],
    ["404 non-JSON body", { status: 404, body: "<html>Not Found</html>", contentType: "text/html" }, true],
    ["200 rows naming another session", {
      status: 200, body: JSON.stringify({ rows: [{ seq: 1, session_id: "fake-other", version: 1 }] }), contentType: json,
    }, true],
    // The access card, which relaygate also shows the session owner and a narrower.
    ["200 access card", {
      status: 200, body: JSON.stringify({ runtime: true, access: { sessionId: "fake-open", version: 1 } }), contentType: json,
    }, true],
    ["403 relaygate_denied", 403, true],
  ];
  for (const [label, answer, restricted] of cases) {
    const env = await setup(t);
    const { path, seeded } = await seedAudit(env);
    if (typeof answer === "number") env.gate.forced.set("GET fake-open", answer);
    else env.gate.replies.set("GET fake-open", answer);
    const read = await env.http("GET", path);
    assert.equal(read.status, 200, label);
    assert.deepEqual(env.gate.access.map((call) => call.path), ["/v1/sessions/fake-open/access/history"], label);
    if (restricted) {
      assert.equal(read.body.records.every((record: any) => typeof record.restricted === "boolean"), true, label);
      assert.equal(read.body.records.some((record: any) => record.restricted), false, `${label}: every session readable here`);
      assert.equal(env.gate.metadata.length, 2, label);
    } else {
      assert.equal(JSON.stringify(read.body).includes("restricted"), false, label);
      assert.deepEqual(read.body.records.map((record: any) => [record.id, record.requested_session_id, record.result_sessions]), seeded, label);
      assert.equal(env.gate.metadata.length, 0, label);
    }
  }
});

test("read audit export: a non-administrator sees only the sessions its own read token can read", async (t) => {
  const env = await setup(t);
  const { path } = await seedAudit(env);
  env.gate.forced.set("GET fake-open", 403);
  env.gate.unreadable.add("fake-private");
  const answer = await env.http("GET", path);
  assert.equal(answer.status, 200);
  const [mixed, single, none] = answer.body.records;
  assert.deepEqual(mixed.result_sessions, [
    { session_id: "fake-open", source: "codex", owner_user_ids: [env.ownerId] },
    { session_id: null, source: "claude", owner_user_ids: null },
  ]);
  assert.equal(mixed.result_count, 2);
  assert.equal(mixed.restricted, true);
  assert.equal(single.requested_session_id, null);
  assert.equal(single.restricted, true);
  assert.equal(none.restricted, false);
  assert.equal(JSON.stringify(answer.body).includes("fake-private"), false);
  assert.equal(JSON.stringify(answer.body).includes(env.former.userId), false);
  assert.equal(answer.body.next_cursor, null);

  assert.equal(env.gate.access.length, 1, "one administrator check");
  assert.deepEqual(env.gate.metadata.map((call) => call.path).sort(), ["/v1/sessions/fake-open/metadata", "/v1/sessions/fake-private/metadata"]);
  for (const call of env.gate.metadata) {
    assert.match(call.bearer!, /^Bearer rth_at_read_/);
    assert.notEqual(call.bearer, `Bearer ${env.pair.accessToken}`);
  }
  for (const mint of env.gate.mints) {
    assert.equal(mint.userId, env.ownerId);
    assert.equal(mint.reader_kind, "device");
  }

  const csv = await fetch(`${env.controlUrl}${path}?format=csv`, { headers: { authorization: `Bearer ${env.pair.accessToken}` } });
  assert.equal(csv.status, 200);
  const lines = (await csv.text()).trimEnd().split("\r\n");
  assert.equal(lines[0], [...EXPORT_COLUMNS, "restricted"].join(","));
  assert.deepEqual(lines.slice(1).map((line) => line.split(",").at(-1)), ["true", "true", "false"]);
  assert.equal(lines.join("\n").includes("fake-private"), false);
});

test("read audit export: a workspace owner or admin who may only narrow access (card 200, history 403) gets the restricted export", async (t) => {
  const env = await setup(t);
  const { path } = await seedAudit(env);
  env.gate.role.value = "narrower";
  env.gate.unreadable.add("fake-private");
  // relaygate shows a narrower the card, so the card proves nothing.
  const card = await env.http("GET", `/api/v1/workspaces/${env.workspace.id}/sessions/fake-open/access`);
  assert.equal(card.status, 200);
  const history = await env.http("GET", `/api/v1/workspaces/${env.workspace.id}/sessions/fake-open/access/history`);
  assert.deepEqual([history.status, history.body.error], [403, "not_access_admin"]);
  const before = env.gate.access.length;

  const answer = await env.http("GET", path);
  assert.equal(answer.status, 200);
  const [mixed, single, none] = answer.body.records;
  assert.deepEqual(mixed.result_sessions, [
    { session_id: "fake-open", source: "codex", owner_user_ids: [env.ownerId] },
    { session_id: null, source: "claude", owner_user_ids: null },
  ]);
  assert.deepEqual([mixed.restricted, single.restricted, none.restricted], [true, true, false]);
  assert.equal(single.requested_session_id, null);
  assert.equal(JSON.stringify(answer.body).includes("fake-private"), false, "no session id it cannot read");
  assert.equal(JSON.stringify(answer.body).includes(env.former.userId), false, "no owner of a session it cannot read");
  assert.deepEqual(env.gate.access.slice(before).map((call) => [call.method, call.path]),
    [["GET", "/v1/sessions/fake-open/access/history"]], "one administrator check, and never the card");
  assert.deepEqual(env.gate.metadata.map((call) => call.path).sort(), ["/v1/sessions/fake-open/metadata", "/v1/sessions/fake-private/metadata"]);

  const csv = await fetch(`${env.controlUrl}${path}?format=csv`, { headers: { authorization: `Bearer ${env.pair.accessToken}` } });
  assert.equal(csv.status, 200);
  const text = await csv.text();
  assert.equal(text.split("\r\n")[0], [...EXPORT_COLUMNS, "restricted"].join(","));
  assert.equal(text.includes("fake-private") || text.includes(env.former.userId), false);
});

test("dashboard: a workspace owner or admin who may only narrow removes one person's grant, or a group, through the raw change", async (t) => {
  const env = await setup(t);
  env.gate.role.value = "narrower";
  env.gate.policies.set(SESSION, {
    version: 1, mode: "640", acl: [{ gid: 12, perm: "r" }, { gid: 13, perm: "r" }],
    users: [{ userId: env.teammate.userId, perm: "r" }, { userId: env.ownerId, perm: "r" }], label: null,
  });
  const patches = () => env.gate.access.filter((call) => call.method === "PATCH");

  const removed = await env.http("PATCH", env.route(""), {
    body: { members: [{ email: "owner@example.test", perm: "r" }], reason: "remove teammate" },
  });
  assert.equal(removed.status, 200, JSON.stringify(removed.body));
  assert.deepEqual(removed.body.access.members.map((grant: { userId: string }) => grant.userId), [env.ownerId]);
  const published = env.gate.directoryVersion(env.workspace.id);
  assert.equal(typeof published, "number", "a workspace without a directory gets an empty one, published");
  assert.deepEqual(patches().at(-1)!.body, {
    users: [{ userId: env.ownerId, perm: "r" }],
    workspaceId: env.workspace.id, expectedDirectoryVersion: published, expectedVersion: 1, reason: "remove teammate",
  });
  // The token relaygate saw names the same workspace Control named.
  assert.ok(env.gate.mints.every((mint) => mint.workspaceId === env.workspace.id));

  const ungrouped = await env.http("PATCH", env.route(""), { body: { groups: [{ gid: 12, perm: "r" }], reason: "remove group" } });
  assert.equal(ungrouped.status, 200, JSON.stringify(ungrouped.body));
  assert.deepEqual(ungrouped.body.access.groups, [{ gid: 12, perm: "r" }]);
  assert.equal(patches().at(-1)!.body.workspaceId, env.workspace.id);
  assert.equal(patches().at(-1)!.body.expectedDirectoryVersion, env.gate.directoryVersion(env.workspace.id));

  // Widening, the history and a reset stay relaygate's to refuse.
  const widened = await env.http("PATCH", env.route(""), {
    body: { members: [{ email: "owner@example.test", perm: "r" }, { email: "teammate@example.test", perm: "r" }], reason: "add back" },
  });
  assert.deepEqual([widened.status, widened.body.error], [403, "not_access_admin"]);
  // The card does not say what relaygate will allow, so the directory was published before its refusal.
  assert.ok(env.gate.directoryTrace.includes("PUT /internal/v1/directory"));
  const history = await env.http("GET", env.route("/history"));
  assert.deepEqual([history.status, history.body.error], [403, "not_access_admin"]);
  const reset = await env.http("POST", env.route("/reset"), { body: { reason: "defaults" } });
  assert.deepEqual([reset.status, reset.body.error], [403, "not_access_admin"]);
});

test("dashboard: the raw change never takes its workspace or directory version from the client", async (t) => {
  const env = await setup(t);
  for (const extra of [{ workspaceId: "fake-other-workspace" }, { expectedDirectoryVersion: 7 },
    { workspaceId: env.workspace.id, expectedDirectoryVersion: 7 }]) {
    const refused = await env.http("PATCH", env.route(""), { body: { mode: "600", reason: "x", ...extra } });
    assert.deepEqual([refused.status, refused.body.error], [400, "invalid_request"], JSON.stringify(extra));
    assert.match(refused.body.message, /^Unknown field: (workspaceId|expectedDirectoryVersion)$/);
  }
  assert.equal(env.gate.access.length, 0);
  assert.equal(env.gate.directoryTrace.length, 0);
});

test("dashboard: a refused raw change publishes no directory, and a stale or unpublished directory changes nothing", async (t) => {
  const env = await setup(t);
  // Not a session access administrator, so the change names the workspace directory.
  env.gate.forced.set(`GET ${SESSION}/history`, 403);
  const patches = () => env.gate.access.filter((call) => call.method === "PATCH");
  env.gate.forced.set(`GET ${SESSION}`, 403);
  const denied = await env.http("PATCH", env.route(""), { body: { mode: "600", reason: "x", expectedVersion: 1 } });
  assert.deepEqual([denied.status, denied.body.error], [403, "not_access_admin"]);
  assert.equal(env.gate.directoryTrace.length, 0, "a denial does not publish the directory");
  assert.equal(patches().length, 0);
  env.gate.forced.delete(`GET ${SESSION}`);

  env.gate.forced.set("PUT directory", 409);
  const stale = await env.http("PATCH", env.route(""), { body: { mode: "600", reason: "x" } });
  assert.deepEqual([stale.status, stale.body.error, stale.body.directoryVersion], [409, "directory_stale", 99]);
  env.gate.forced.set("PUT directory", 500);
  const down = await env.http("PATCH", env.route(""), { body: { mode: "600", reason: "x" } });
  assert.deepEqual([down.status, down.body.error], [503, "session_access_unavailable"]);
  assert.match(down.body.message, /directory could not be published/);
  assert.equal(patches().length, 0);

  env.gate.forced.delete("PUT directory");
  env.gate.directoryWrite.bump = true;
  const raced = await env.http("PATCH", env.route(""), { body: { mode: "600", reason: "x" } });
  assert.deepEqual([raced.status, raced.body.error], [409, "directory_stale"]);
  assert.equal(patches().length, 1);
});

test("dashboard: only a confirmed session access administrator's raw change goes without the workspace directory", async (t) => {
  const json = "application/json";
  // Any answer to the administrator check but relaygate's own names the workspace (fail closed).
  for (const [label, history, named] of [
    ["admin, rows", undefined, false],
    ["admin, unknown session", { status: 404, body: JSON.stringify({ error: "relaygate_not_found" }), contentType: json }, false],
    ["403", { status: 403, body: JSON.stringify({ error: "relaygate_denied" }), contentType: json }, true],
    ["404 route not proxied", { status: 404, body: JSON.stringify({ error: { code: "relaygate_route_not_proxied" } }), contentType: json }, true],
    ["200 card", { status: 200, body: JSON.stringify({ runtime: true, access: { sessionId: SESSION, version: 1 } }), contentType: json }, true],
  ] as const) {
    const env = await setup(t);
    if (history) env.gate.replies.set(`GET ${SESSION}/history`, history);
    const changed = await env.http("PATCH", env.route(""), { body: { mode: "600", reason: "x" } });
    assert.equal(changed.status, 200, `${label}: ${JSON.stringify(changed.body)}`);
    const patch = env.gate.access.filter((call) => call.method === "PATCH").at(-1)!;
    if (named) {
      assert.equal(patch.body.workspaceId, env.workspace.id, label);
      assert.equal(patch.body.expectedDirectoryVersion, env.gate.directoryVersion(env.workspace.id), label);
    } else {
      assert.equal("workspaceId" in patch.body || "expectedDirectoryVersion" in patch.body, false, label);
      assert.deepEqual(env.gate.directoryTrace, [], label);
    }
  }
});

test("dashboard: no answer to the administrator check is unavailable, and nothing is published or written", async (t) => {
  for (const [label, answer] of [["502", 502], ["401", 401], ["lost", "drop"]] as const) {
    const env = await setup(t);
    env.gate.forced.set(`GET ${SESSION}/history`, answer);
    const changed = await env.http("PATCH", env.route(""), { body: { mode: "600", reason: "x" } });
    assert.deepEqual([changed.status, changed.body.error], [503, "session_access_unavailable"], label);
    assert.deepEqual(env.gate.directoryTrace, [], label);
    assert.equal(env.gate.access.filter((call) => call.method === "PATCH").length, 0, label);
  }
});

test("dashboard: relaygate's workspace refusals of a raw change say what happened", async (t) => {
  const env = await setup(t);
  env.gate.role.value = "narrower";
  for (const [detail, message] of [
    ["session workspace is not attested", /could not confirm this session belongs to this workspace/],
    ["directory group is not in this session workspace", /belongs to another workspace/],
    ["something else", /^relaygate refused the change as invalid$/],
  ] as const) {
    env.gate.replies.set(`PATCH ${SESSION}`, {
      status: 400, body: JSON.stringify({ error: "relaygate_bad_request", detail }), contentType: "application/json",
    });
    const refused = await env.http("PATCH", env.route(""), { body: { mode: "600", reason: "x" } });
    assert.deepEqual([refused.status, refused.body.error], [400, "invalid_request"], detail);
    assert.match(refused.body.message, message, detail);
  }
});

test("dashboard: a workspace owner or admin who may only narrow removes a workspace group but cannot add one", async (t) => {
  const env = await setup(t);
  const directory = new WorkspaceGroupDirectory(env.database, env.workspace.id);
  await directory.enable();
  const founders = (await directory.createNamedGroup("Founders")).id;
  const other = await directory.createGroup();
  await directory.setMemberGroups(env.ownerId, [founders, other]);
  const shared = await env.http("POST", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(shared.status, 200, JSON.stringify(shared.body));

  env.gate.role.value = "narrower";
  const listed = await env.http("GET", env.route("/groups"));
  assert.equal(listed.status, 200);
  const added = await env.http("POST", env.route("/groups"), { body: { groupId: other } });
  assert.deepEqual([added.status, added.body.error], [403, "not_access_admin"]);
  const removed = await env.http("DELETE", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(removed.status, 200, JSON.stringify(removed.body));
  assert.deepEqual(removed.body.groups, []);
  assert.deepEqual(removed.body.access.groups, [{ gid: 12, perm: "r" }]);
  const patch = env.gate.access.filter((call) => call.method === "PATCH").at(-1)!;
  assert.equal(patch.body.workspaceId, env.workspace.id);
  assert.equal(patch.body.expectedDirectoryVersion, env.gate.directoryVersion(env.workspace.id));
});

test("dashboard: one workspace group read is added, repeated, and removed", async (t) => {
  const env = await setup(t);
  const patches = () => env.gate.access.filter((call) => call.method === "PATCH");
  const missing = await env.http("POST", env.route("/groups"), { body: { groupId: randomUUID() } });
  assert.equal(missing.status, 404);
  assert.equal(missing.body.error, "group_directory_unavailable");
  assert.equal(env.gate.directoryTrace.length, 0);

  const directory = new WorkspaceGroupDirectory(env.database, env.workspace.id);
  await directory.enable();
  const founders = (await directory.createNamedGroup("Founders")).id;
  const other = await directory.createGroup();
  await directory.setMemberGroups(env.ownerId, [founders, other]);

  const bad = await env.http("POST", env.route("/groups"), { body: { groupId: "grp_founders" } });
  assert.equal(bad.status, 400);
  assert.equal(bad.body.error, "invalid_request");
  const csrf = await env.http("POST", env.route("/groups"), { body: { groupId: founders }, cookie: true });
  assert.equal(csrf.status, 403);
  assert.equal(csrf.body.error, "csrf_rejected");
  assert.equal(patches().length, 0);

  const shared = await env.http("POST", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(shared.status, 200, JSON.stringify(shared.body));
  assert.equal(shared.body.access.mode, "640");
  assert.equal(shared.body.groups.length, 1);
  assert.equal(shared.body.groups[0].groupId, founders);
  assert.equal(shared.body.groups[0].group_id, founders);
  assert.equal(shared.body.groups[0].display_name, "Founders");
  assert.equal(shared.body.groups[0].perm, "r");
  assert.equal(shared.body.groups[0].state, "active");
  const foundersGid = shared.body.groups[0].gid as number;
  assert.ok(foundersGid >= 1_000_000);
  assert.deepEqual(shared.body.access.groups, [{ gid: 12, perm: "r" }, { gid: foundersGid, perm: "r" }]);
  const patch = patches().at(-1)!;
  assert.equal(patch.body.mode, undefined);
  assert.equal(patch.body.users, undefined);
  assert.equal(patch.body.expectedVersion, 1);
  assert.equal(patch.body.workspaceId, env.workspace.id);
  assert.equal(typeof patch.body.expectedDirectoryVersion, "number");
  assert.equal(patch.body.reason, "share session with workspace group");
  assert.deepEqual(patch.body.acl, [{ gid: 12, perm: "r" }, { gid: foundersGid, perm: "r" }]);
  assert.deepEqual(env.gate.directoryTrace.slice(0, 2), ["PUT /internal/v1/directory", "GET /internal/v1/directory"]);
  assert.ok(env.gate.access[0]!.path.endsWith("/access"));

  const again = await env.http("POST", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(again.status, 200);
  assert.equal(patches().length, 1, "a second grant does not write");
  assert.equal(again.body.access.version, 2);

  const both = await env.http("POST", env.route("/groups"), { body: { groupId: other } });
  assert.equal(both.status, 200);
  const otherGid = (both.body.groups as Array<{ groupId: string; gid: number }>).find((group) => group.groupId === other)?.gid;
  assert.equal(typeof otherGid, "number");
  assert.notEqual(otherGid, foundersGid);
  assert.ok((otherGid as number) >= 1_000_000);
  assert.deepEqual(both.body.access.groups, [
    { gid: 12, perm: "r" },
    { gid: foundersGid, perm: "r" },
    { gid: otherGid, perm: "r" },
  ]);
  assert.equal(patches().at(-1)!.body.reason, "share session with workspace group");

  const listed = await env.http("GET", env.route("/groups"));
  assert.equal(listed.status, 200);
  assert.deepEqual(listed.body.groups.map((group: { groupId: string }) => group.groupId), [founders, other]);
  assert.deepEqual(listed.body.groups.map((group: { display_name: string }) => group.display_name), ["Founders", other]);

  const removed = await env.http("DELETE", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(removed.status, 200);
  assert.deepEqual(removed.body.groups.map((group: { groupId: string }) => group.groupId), [other]);
  assert.deepEqual(patches().at(-1)!.body.acl, [{ gid: 12, perm: "r" }, { gid: otherGid, perm: "r" }]);
  assert.equal(patches().at(-1)!.body.workspaceId, env.workspace.id);
  assert.equal(typeof patches().at(-1)!.body.expectedDirectoryVersion, "number");
  assert.equal(patches().at(-1)!.body.reason, "unshare session from workspace group");
  const repeat = await env.http("DELETE", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(repeat.status, 200);
  assert.equal(patches().length, 3);

  await directory.removeGroup(other);
  const unshared = await env.http("DELETE", env.route("/groups"), { body: { groupId: other } });
  assert.equal(unshared.status, 200);
  assert.deepEqual(unshared.body.groups, []);
  assert.deepEqual(patches().at(-1)!.body.acl, [{ gid: 12, perm: "r" }]);
  assert.equal(unshared.body.access.mode, "640");
});

test("dashboard: a newer directory revision does not change the session", async (t) => {
  const env = await setup(t);
  const directory = new WorkspaceGroupDirectory(env.database, env.workspace.id);
  await directory.enable();
  const founders = await directory.createGroup();
  env.gate.directoryWrite.bump = true;
  const raced = await env.http("POST", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(raced.status, 409, JSON.stringify(raced.body));
  assert.equal(raced.body.error, "directory_stale");
  assert.equal(typeof raced.body.directoryVersion, "number");
  const patch = env.gate.access.find((call) => call.method === "PATCH");
  assert.ok(patch);
  assert.equal(patch.body.workspaceId, env.workspace.id);
  assert.equal(typeof patch.body.expectedDirectoryVersion, "number");
  assert.ok((raced.body.directoryVersion as number) > (patch.body.expectedDirectoryVersion as number));
  const policy = env.gate.policies.get(SESSION);
  assert.ok(policy);
  assert.deepEqual(policy.acl, [{ gid: 12, perm: "r" }]);
  assert.equal(policy.version, 1);
});

test("dashboard: an expired directory grant is directory_expired and does not change the session", async (t) => {
  const env = await setup(t);
  const directory = new WorkspaceGroupDirectory(env.database, env.workspace.id);
  await directory.enable();
  const founders = await directory.createGroup();
  env.gate.replies.set(`PATCH ${SESSION}`, {
    status: 409,
    body: JSON.stringify({
      ok: false,
      error: { code: "relaygate_conflict" },
      detail: "directory_expired",
      directoryVersion: 4,
    }),
  });
  const expired = await env.http("POST", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(expired.status, 409, JSON.stringify(expired.body));
  assert.equal(expired.body.error, "directory_expired");
  assert.equal(expired.body.directoryVersion, 4);
  assert.match(expired.body.message, /Publish the directory and retry/);
  const policy = env.gate.policies.get(SESSION);
  assert.ok(policy);
  assert.equal(policy.version, 1);
  assert.deepEqual(policy.acl, [{ gid: 12, perm: "r" }]);
});

test("dashboard: a group share writes nothing when the directory or the access check fails", async (t) => {
  const env = await setup(t);
  const directory = new WorkspaceGroupDirectory(env.database, env.workspace.id);
  await directory.enable();
  const founders = await directory.createGroup();
  env.gate.noteDirectory(env.workspace.id, 1000);
  const stale = await env.http("POST", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(stale.status, 409);
  assert.equal(stale.body.error, "directory_stale");
  assert.equal(stale.body.directoryVersion, 1000);
  assert.deepEqual(env.gate.access.map((call) => call.method), ["GET"]);

  env.gate.noteDirectory(env.workspace.id, 0);
  env.gate.forced.set("PUT directory", "drop");
  const lost = await env.http("POST", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(lost.status, 503);
  assert.equal(lost.body.error, "directory_unavailable");
  assert.deepEqual(env.gate.access.map((call) => call.method), ["GET", "GET"]);
  env.gate.forced.delete("PUT directory");

  env.gate.forced.set(`GET ${SESSION}`, 403);
  const denied = await env.http("POST", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(denied.status, 403);
  assert.equal(denied.body.error, "not_access_admin");
  assert.equal(env.gate.access.filter((call) => call.method === "PATCH").length, 0);
  const published = env.gate.directoryTrace.length;
  const unknownGroup = "11111111-1111-4111-8111-111111111111";
  const missing = await env.http("POST", env.route("/groups"), { body: { groupId: unknownGroup } });
  assert.equal(missing.status, 403);
  assert.equal(missing.body.error, "not_access_admin");
  const listed = await env.http("GET", env.route("/groups"));
  assert.equal(listed.status, 403);
  assert.equal(listed.body.error, "not_access_admin");
  const removed = await env.http("DELETE", env.route("/groups"), { body: { groupId: founders } });
  assert.equal(removed.status, 403);
  assert.equal(removed.body.error, "not_access_admin");
  const malformed = await env.http("POST", env.route("/groups"), { body: { groupId: "grp_founders" } });
  assert.equal(malformed.status, 403);
  assert.equal(malformed.body.error, "not_access_admin");
  env.gate.forced.set("GET s-missing", 403);
  const absent = await env.http("POST", `/api/v1/workspaces/${env.workspace.id}/sessions/s-missing/access/groups`, {
    body: { groupId: founders },
  });
  assert.equal(absent.status, 403);
  assert.equal(absent.body.error, "not_access_admin");
  const invalid = await env.http("GET", `/api/v1/workspaces/${env.workspace.id}/sessions/bad%0Aid/access/groups`);
  assert.equal(invalid.status, 400);
  assert.equal(invalid.body.error, "invalid_request");
  assert.equal(env.gate.directoryTrace.length, published);
});

test("dashboard: a session audience is private, the caller's own teams, or the workspace, and never a team the caller is not in", async (t) => {
  const env = await setup(t);
  const patches = () => env.gate.access.filter((call) => call.method === "PATCH");
  const put = (body: unknown, cookie = false) => env.http("PUT", env.route("/audience"), { body, cookie });

  assert.equal((await put({ audience: "everyone" })).status, 400);
  assert.equal((await put({ audience: "teams" })).status, 400);
  assert.equal((await put({ audience: "private", teamIds: [randomUUID()] })).status, 400);
  assert.equal((await put({ audience: "private" }, true)).body.error, "csrf_rejected");
  const off = await put({ audience: "workspace" });
  assert.equal(off.status, 409);
  assert.equal(off.body.error, "team_sync_off");
  assert.equal(patches().length, 0);

  // Private needs no team sync: owner digit kept, every read grant dropped, workspace bound.
  // A write grant stays, without its read: `rw` becomes `w`.
  env.gate.policies.set(SESSION, {
    version: 1, mode: "640", acl: [{ gid: 12, perm: "r" }], users: [{ userId: env.teammate.userId, perm: "rw" }], label: null,
  });
  const privateOnly = await put({ audience: "private" });
  assert.equal(privateOnly.status, 200, JSON.stringify(privateOnly.body));
  assert.equal(patches().at(-1)!.body.mode, "600");
  assert.deepEqual(patches().at(-1)!.body.acl, []);
  assert.deepEqual(patches().at(-1)!.body.users, [{ userId: env.teammate.userId, perm: "w" }]);
  assert.equal(patches().at(-1)!.body.workspaceId, env.workspace.id);
  assert.equal(patches().at(-1)!.body.reason, "set session audience: private");

  const { OrganizationTeams } = await import("../src/teams/store.js");
  const { setWorkspaceAudienceSettings, syncTeamDirectory, teamGroupsFor } = await import("../src/teams/directory-sync.js");
  const teams = new OrganizationTeams(env.database);
  const actor = { kind: "bootstrap" } as const;
  const design = await teams.create({ organizationId: env.org.id, name: "Design", actor });
  const finance = await teams.create({ organizationId: env.org.id, name: "Finance", actor });
  await teams.assign({ organizationId: env.org.id, teamId: design.id, userId: env.ownerId, actor });
  await teams.assign({ organizationId: env.org.id, teamId: finance.id, userId: env.teammate.userId, actor });
  await setWorkspaceAudienceSettings(env.database, env.workspace.id, { teamSync: true });
  await syncTeamDirectory(env.database, env.workspace.id);

  const outside = await put({ audience: "teams", teamIds: [finance.id] });
  assert.equal(outside.status, 403);
  assert.equal(outside.body.error, "not_in_team");
  const unknown = await put({ audience: "teams", teamIds: [randomUUID()] });
  assert.equal(unknown.status, 404);
  assert.equal(unknown.body.error, "unknown_team");
  const before = patches().length;

  const team = await put({ audience: "teams", teamIds: [design.id], members: ["teammate@example.test"] });
  assert.equal(team.status, 200, JSON.stringify(team.body));
  assert.equal(patches().length, before + 1);
  const teamPatch = patches().at(-1)!;
  assert.equal(teamPatch.body.mode, "600");
  const acl = teamPatch.body.acl as Array<{ gid: number; perm: string }>;
  assert.equal(acl.length, 1);
  assert.equal(acl[0]!.perm, "r");
  assert.ok(acl[0]!.gid >= 1_000_000);
  // Named in the audience, the kept write grant reads again.
  assert.deepEqual(teamPatch.body.users, [{ userId: env.teammate.userId, perm: "rw" }]);
  assert.equal(typeof teamPatch.body.expectedDirectoryVersion, "number");

  const workspace = await put({ audience: "workspace" });
  assert.equal(workspace.status, 200, JSON.stringify(workspace.body));
  const workspaceAcl = patches().at(-1)!.body.acl as Array<{ gid: number; perm: string }>;
  assert.equal(workspaceAcl.length, 1);
  assert.notEqual(workspaceAcl[0]!.gid, acl[0]!.gid);
  assert.deepEqual(patches().at(-1)!.body.users, [{ userId: env.teammate.userId, perm: "w" }]);
  assert.equal((await teamGroupsFor(env.database, env.workspace.id)).size, 2);
});

test("dashboard: in a team-scoped workspace a raw change only narrows group reads, and a team's group is shared only as an audience", async (t) => {
  const env = await setup(t);
  const { OrganizationTeams } = await import("../src/teams/store.js");
  const { setWorkspaceAudienceSettings, syncTeamDirectory, teamGroupsFor } = await import("../src/teams/directory-sync.js");
  const patch = (body: Record<string, unknown>) => env.http("PATCH", env.route(""), { body: { reason: "fixture", ...body } });

  // Off: the raw change is unchanged (relaygate decides).
  assert.equal((await patch({ groups: [{ gid: 12, perm: "r" }, { gid: 99, perm: "r" }] })).status, 200);
  env.gate.policies.get(SESSION)!.acl = [{ gid: 12, perm: "r" }];

  await setWorkspaceAudienceSettings(env.database, env.workspace.id, { teamSync: true });
  const writes = () => env.gate.access.filter((call) => call.method === "PATCH").length;
  const before = writes();
  const added = await patch({ groups: [{ gid: 12, perm: "r" }, { gid: 99, perm: "r" }] });
  assert.equal(added.status, 400);
  assert.match(added.body.message, /session audience/);
  assert.equal((await patch({ groups: [{ gid: 12, perm: "rw" }] })).status, 400);
  assert.equal((await patch({ mode: "660" })).status, 400);
  assert.equal((await patch({ mode: "604" })).status, 400);
  // A reset restores the installation defaults, which may read wider: refused.
  const reset = await env.http("POST", env.route("/reset"), { body: { reason: "fixture" } });
  assert.equal(reset.status, 400);
  assert.match(reset.body.message, /audience to Private/);
  assert.equal(writes(), before, "nothing widening reaches relaygate");
  assert.equal(env.gate.access.filter((call) => call.path.endsWith("/reset")).length, 0);
  assert.equal((await patch({ mode: "600", groups: [] })).status, 200);
  assert.equal((await patch({ members: [{ email: "teammate@example.test", perm: "r" }] })).status, 200);

  const teams = new OrganizationTeams(env.database);
  const actor = { kind: "bootstrap" } as const;
  const design = await teams.create({ organizationId: env.org.id, name: "Design", actor });
  await syncTeamDirectory(env.database, env.workspace.id);
  const designGroup = (await teamGroupsFor(env.database, env.workspace.id)).get(design.id)!;
  const shared = await env.http("POST", env.route("/groups"), { body: { groupId: designGroup } });
  assert.equal(shared.status, 409);
  assert.equal(shared.body.error, "group_managed_by_team");
});
