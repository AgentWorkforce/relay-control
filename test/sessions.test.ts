import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test, { type TestContext } from "node:test";
import { parse as parseYaml } from "yaml";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { NO_FEATURES, type SelectedFeatures } from "../src/features.js";
import { ControlPlaneStore } from "../src/store.js";
import { readWorkspaceHistory } from "../src/sessions/history.js";
import { forgetPeopleCache, PEOPLE_MAX_UPSTREAM_CALLS } from "../src/usage/people.js";
import { historyReader } from "../src/mcp/context.js";
import { PGliteDatabase } from "./support/harness.js";

async function listen(server: Server): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert(address && typeof address === "object");
  return `http://127.0.0.1:${address.port}`;
}

async function close(server: Server): Promise<void> {
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) =>
    server.close((error) => error ? reject(error) : resolve()));
}

async function call(
  origin: string,
  path: string,
  options: { method?: string; token?: string; body?: Record<string, unknown> } = {},
): Promise<{ status: number; body: Record<string, any>; headers: Headers }> {
  const response = await fetch(`${origin}${path}`, {
    method: options.method ?? "GET",
    headers: {
      ...(options.token ? { authorization: `Bearer ${options.token}` } : {}),
      ...(options.body ? { "content-type": "application/json" } : {}),
    },
    ...(options.body ? { body: JSON.stringify(options.body) } : {}),
  });
  const body = response.status === 204 ? {} : await response.json() as Record<string, any>;
  return { status: response.status, body, headers: response.headers };
}

type UpstreamRequest = {
  path: string;
  query: Record<string, string>;
  workspaceParams: string[];
  token?: string;
};

function lastRequest(
  requests: UpstreamRequest[],
  predicate: (entry: UpstreamRequest) => boolean,
): UpstreamRequest | undefined {
  return [...requests].reverse().find(predicate);
}

type Session = { sessionId: string; source: string; workspaceId: string; summary: string };

const READ_API_SECRET = "session-read-secret-".repeat(2);

/**
 * A sessions pipeline read API double with the real tenancy rules: the
 * Control handoff mints one read session per {user, org, workspace}, reads
 * are org-wide when `workspace` is omitted, 403 when it does not match the
 * token, and carry `X-Relayhistory-Workspace-Id` attestation.
 */
async function startHistory(t: TestContext) {
  const requests: UpstreamRequest[] = [];
  const removals: Array<{ token: string | undefined; body: Record<string, unknown> }> = [];
  let removalReply: { status: number; attestation?: string; retryAfter?: string; body: unknown } =
    { status: 200, body: { updated: true } };
  const tokens = new Map<string, string>();
  const sessions: Session[] = [];
  const overrides = new Map<string, (request: IncomingMessage, url: URL) => {
    status?: number;
    waitFor?: Promise<void>;
    body?: unknown;
    /** A null value removes the header (for example, the workspace attestation). */
    headers?: Record<string, string | null>;
    /** Answers with this stream, kept open until it ends or the caller leaves. */
    stream?: (write: (frame: string) => void, closed: Promise<void>) => Promise<void>;
  } | undefined>();
  /** Handoff request bodies, in order. */
  const handoffs: Array<Record<string, any>> = [];
  const refreshTokens = new Map<string, string>();
  let mints = 0;
  let origin = "";
  const server = createServer(async (request, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(Buffer.from(chunk));
    const raw = Buffer.concat(chunks).toString("utf8");
    const body = raw ? JSON.parse(raw) as Record<string, any> : {};
    const url = new URL(request.url!, origin);
    const token = /^Bearer (.+)$/.exec(request.headers.authorization ?? "")?.[1];
    requests.push({
      path: url.pathname,
      query: Object.fromEntries(url.searchParams),
      workspaceParams: url.searchParams.getAll("workspace"),
      token,
    });
    response.setHeader("content-type", "application/json");
    const send = (status: number, value: unknown) => {
      response.statusCode = status;
      response.end(JSON.stringify(value));
    };
    if (url.pathname === "/v1/delivery/sessions/own-removal") {
      removals.push({ token, body });
      if (removalReply.attestation !== "missing") {
        response.setHeader("x-relayhistory-workspace-id", removalReply.attestation ?? "");
      }
      if (removalReply.retryAfter) response.setHeader("retry-after", removalReply.retryAfter);
      send(removalReply.status, removalReply.body);
      return;
    }
    if (url.pathname.startsWith("/internal/v1/session-read/sessions")) {
      const refreshing = url.pathname.endsWith("/refresh");
      if (request.method !== "POST" || token !== READ_API_SECRET) {
        send(401, { error: "unauthorized" });
        return;
      }
      handoffs.push(body);
      if (refreshing && refreshTokens.get(String(body.refreshToken)) !== body.workspaceId) {
        send(401, { error: "invalid_refresh_token" });
        return;
      }
      mints += 1;
      const serial = String(mints).padStart(43, "0");
      const accessToken = `rth_at_read_${serial}`;
      const refreshToken = `rth_rt_read_${serial}`;
      tokens.set(accessToken, String(body.workspaceId));
      refreshTokens.set(refreshToken, String(body.workspaceId));
      send(200, {
        sessionId: `read-${mints}`,
        userId: body.userId,
        orgId: body.orgId,
        workspaceId: body.workspaceId,
        audience: body.audience,
        scopes: ["rth:read"],
        accessToken,
        accessTokenExpiresAt: new Date(Date.now() + 30 * 60_000).toISOString(),
        refreshToken,
        refreshTokenExpiresAt: new Date(Date.now() + 24 * 3_600_000).toISOString(),
        tokenType: "Bearer",
      });
      return;
    }
    const tokenWorkspace = token ? tokens.get(token) : undefined;
    if (!tokenWorkspace) {
      send(401, { error: { code: "unauthorized" } });
      return;
    }
    const requested = url.searchParams.getAll("workspace");
    if (requested.length > 0 && (requested.length !== 1 || requested[0] !== tokenWorkspace)) {
      send(403, { error: { code: "forbidden" } });
      return;
    }
    const scope = requested[0];
    if (scope) response.setHeader("x-relayhistory-workspace-id", scope);
    const override = overrides.get(url.pathname)?.(request, url);
    if (override) {
      if (override.waitFor) await override.waitFor;
      const delayMs = (override as { delayMs?: number }).delayMs;
      if (delayMs) await new Promise((resolve) => setTimeout(resolve, delayMs));
      if (response.destroyed || response.writableEnded) return;
      for (const [name, value] of Object.entries(override.headers ?? {})) {
        if (value === null) response.removeHeader(name);
        else response.setHeader(name, value);
      }
      if (override.stream) {
        response.flushHeaders();
        const closed = new Promise<void>((resolve) => response.on("close", () => resolve()));
        await override.stream((frame) => void response.write(frame), closed);
        response.end();
        return;
      }
      send(override.status ?? 200, override.body ?? {});
      return;
    }
    const visible = sessions.filter((row) => !scope || row.workspaceId === scope);
    if (url.pathname === "/v1/sessions") {
      send(200, {
        sessions: visible.map(({ workspaceId: _workspace, ...row }) => ({
          ...row,
          projectId: "relay",
          lastTs: "2026-11-02T18:00:00.000Z",
          userIds: [],
        })),
        nextCursor: null,
      });
      return;
    }
    if (url.pathname === "/v1/events") {
      send(200, {
        events: visible.map((row, index) => ({
          eventId: `match-${index}`,
          sessionId: row.sessionId,
          source: row.source,
          ts: "2026-11-02T18:00:00.000Z",
          kind: "assistant",
          content: row.summary,
        })),
        nextCursor: "search-next",
      });
      return;
    }
    const detail = /^\/v1\/sessions\/([^/]+)\/(events|turns|timing|catalog)$/.exec(url.pathname);
    if (detail) {
      const sessionId = decodeURIComponent(detail[1]!);
      const own = visible.find((row) => row.sessionId === sessionId);
      if (detail[2] === "events") {
        send(200, {
          sessionId,
          events: own
            ? [
              { eventId: "e2", ts: "2026-11-02T18:00:02.000Z", kind: "assistant", content: "done" },
              { eventId: "e1", ts: "2026-11-02T18:00:01.000Z", kind: "prompt", content: own.summary },
            ]
            : [],
          nextCursor: own ? "events-next" : null,
        });
        return;
      }
      if (detail[2] === "turns") {
        send(200, {
          sessionId,
          turns: own
            ? [{ id: "t1", role: "user", content: own.summary, ts: "2026-11-02T18:00:01.000Z", metadata: {} }]
            : [],
        });
        return;
      }
      if (!own) {
        send(404, { error: { code: "not_found" } });
        return;
      }
      if (detail[2] === "timing") {
        send(200, {
          sessionId,
          source: url.searchParams.get("source"),
          startedAt: "2026-11-02T18:00:00.000Z",
          lastActionAt: "2026-11-02T18:10:00.000Z",
          workMs: 420_000,
          waitingMs: 180_000,
          coverage: { lifecycleIntervalCount: 2, unmatchedToolCallCount: 0 },
          correlationId: "c",
        });
        return;
      }
      send(200, {
        sessionId,
        source: own.source,
        workspaceId: tokenWorkspace,
        catalog: { title: own.summary, gitBranch: "main", childSessionCount: 1 },
        parents: [],
        children: [{
          parentSessionId: sessionId,
          childSessionId: `${sessionId}-child`,
          childAgentType: "subagent",
          childAgentName: "reviewer",
        }],
        commitLinks: [],
        truncated: false,
        correlationId: "c",
      });
      return;
    }
    send(404, { error: { code: "not_found" } });
  });
  origin = await listen(server);
  t.after(() => close(server));
  return {
    origin,
    requests,
    removals,
    setRemovalReply(value: { status: number; attestation?: string; retryAfter?: string; body: unknown }) { removalReply = value; },
    sessions,
    overrides,
    handoffs,
    get mints() {
      return mints;
    },
    revokeAll() {
      tokens.clear();
    },
  };
}

async function setup(
  t: TestContext,
  now = new Date("2026-11-02T20:00:00.000Z"),
  options: {
    agentTokens?: boolean; relaycastFetch?: typeof fetch; features?: SelectedFeatures;
    desktopReleasesRepo?: string; desktopReleasesFetch?: typeof fetch;
  } = {},
) {
  const historyOrigin = "https://history.selfhosted.test";
  const history = await startHistory(t);
  const database = new PGliteDatabase();
  await migrate(database);
  const bootstrapToken = "bootstrap-token-that-is-at-least-32-bytes";
  const config: SelfhostConfig = {
    databaseUrl: "unused-in-test",
    publicBaseUrl: "https://control.internal.example",
    relaycastUrl: "http://relaycast.internal",
    relaycastPublicUrl: "https://relaycast.selfhosted.test",
    relayhistoryUrl: history.origin,
    relayhistoryPublicUrl: historyOrigin,
    sessionReadApi: { url: history.origin, publicUrl: historyOrigin, secret: READ_API_SECRET },
    bootstrapToken,
    encryptionKeyring: { active: { id: "test-key", key: Buffer.alloc(32, 7) } },
    port: 3000,
    host: "127.0.0.1",
    internalServiceToken: null,
    oauthRedirectUrl: "https://control.internal.example/api/v1/integrations/oauth/callback",
    dashboardUrl: "https://control.internal.example/",
    sessionSearchAgentTokens: options.agentTokens,
    desktopReleasesRepo: options.desktopReleasesRepo ?? null,
  };
  const store = new ControlPlaneStore(database, config.encryptionKeyring, 0);
  const control = createServer(createApp({
    config, store, now: () => now, messagingFetch: options.relaycastFetch, features: options.features,
    desktopReleasesFetch: options.desktopReleasesFetch,
  }));
  const origin = await listen(control);
  t.after(async () => {
    await close(control);
    await database.close();
  });

  const org = await call(origin, "/api/v1/organizations", {
    method: "POST",
    token: bootstrapToken,
    body: { name: "Tenant", ownerEmail: "owner@example.test", ownerName: "Owner" },
  });
  assert.equal(org.status, 201);
  const workspace = async (name: string) => {
    const created = await call(origin, `/api/v1/organizations/${org.body.id}/workspaces`, {
      method: "POST",
      token: bootstrapToken,
      body: { name, relaycastApiKey: `rk_${name}` },
    });
    assert.equal(created.status, 201);
    return created.body.id as string;
  };
  const alpha = await workspace("alpha");
  const beta = await workspace("beta");
  const member = await call(origin, `/api/v1/organizations/${org.body.id}/memberships`, {
    method: "POST",
    token: bootstrapToken,
    body: { email: "member@example.test", name: "Member", role: "member" },
  });
  assert.equal(member.status, 200);
  const login = async (userId: string, workspaceId: string) => {
    const started = await call(origin, "/api/v1/auth/device/start", {
      method: "POST",
      body: { client_name: "sessions-test" },
    });
    const approved = await call(origin, "/api/v1/auth/device/approve", {
      method: "POST",
      token: bootstrapToken,
      body: {
        action: "approve",
        user_code: started.body.user_code,
        user_id: userId,
        workspace_id: workspaceId,
      },
    });
    assert.equal(approved.status, 200);
    const tokens = await call(origin, "/api/v1/auth/device/token", {
      method: "POST",
      body: { device_code: started.body.device_code },
    });
    assert.equal(tokens.status, 200);
    return tokens.body.access_token as string;
  };
  history.sessions.push(
    { sessionId: "alpha-1", source: "codex", workspaceId: alpha, summary: "Alpha work" },
    { sessionId: "beta-1", source: "claude", workspaceId: beta, summary: "Beta secret" },
  );
  return {
    origin,
    history,
    config,
    store,
    alpha,
    beta,
    ownerId: org.body.owner.id as string,
    memberId: member.body.userId as string,
    organizationId: org.body.id as string,
    bootstrapToken,
    login,
    database,
  };
}

test("own uploaded-copy removal OpenAPI operation requires a browser cookie only", () => {
  const spec = parseYaml(readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8")) as {
    security: unknown;
    paths: Record<string, { delete?: { security?: unknown; parameters?: Array<{ name: string; in?: string; required?: boolean }> } }>;
  };
  assert.deepEqual(spec.security, [{ bearerAuth: [] }]);
  const operation = spec.paths["/cloud/api/v1/workspaces/{workspaceId}/sessions/{sessionId}"]?.delete;
  assert.deepEqual(operation?.security, [{ cookieAuth: [] }]);
  const memberHeader = operation?.parameters?.find(parameter => parameter.name === "X-Confirm-Removal-User-Id");
  assert.equal(memberHeader?.in, "header");
  assert.equal(memberHeader?.required, true);
});

test("own uploaded-copy removal is disabled until the pipeline is qualified and stays member bound", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.memberId, env.alpha);
  const confirmedUserId = env.memberId;
  const path = `/cloud/api/v1/workspaces/${env.alpha}/sessions/alpha-1?source=codex`;
  const remove = async (target = path, headers: Record<string, string> = {}) => {
    const response = await fetch(`${env.origin}${target}`, {
      method: "DELETE",
      headers: {
        cookie: `agent_relay_session=${token}`,
        origin: env.config.publicBaseUrl,
        "x-confirm-removal": "remove-cloud-copy",
        "x-confirm-removal-user-id": confirmedUserId,
        ...headers,
      },
    });
    return { status: response.status, body: await response.json() as Record<string, unknown>, retryAfter: response.headers.get("retry-after") };
  };
  assert.equal((await remove()).status, 503);
  assert.equal(env.history.removals.length, 0);
  const off = await call(env.origin, "/cloud/api/v1/capabilities", { token });
  assert.equal(off.body.capabilities.session_upload_remove_own, false);

  env.config.ownUploadRemovalEnabled = true;
  env.history.setRemovalReply({ status: 200, attestation: env.alpha, body: { updated: true } });
  assert.equal((await remove()).status, 200);
  assert.deepEqual(env.history.removals[0], {
    token,
    body: {
      account_id: `relayhistory:${createHash("sha256").update(JSON.stringify([env.organizationId, env.alpha])).digest("hex")}`,
      source: "codex",
      session_id: "alpha-1",
    },
  });
  // Absent and already removed identities receive the same no-oracle ACK.
  assert.deepEqual((await remove(`/cloud/api/v1/workspaces/${env.alpha}/sessions/absent?source=codex`)).body, { updated: true });
  assert.equal((await remove(path, { origin: "https://foreign.example" })).status, 403);
  assert.equal((await remove(path, { "x-confirm-removal": "" })).status, 400);
  assert.equal((await remove(`/cloud/api/v1/workspaces/${env.beta}/sessions/alpha-1?source=codex`)).status, 404);
  const switchedToken = await env.login(env.ownerId, env.alpha);
  const switched = await remove(path, { cookie: `agent_relay_session=${switchedToken}` });
  assert.equal(switched.status, 409, "a changed browser cookie cannot act on the prior member's confirmation");
  assert.equal(switched.body.error, "confirmation_stale");
  assert.equal((await remove(path, { "x-confirm-removal-user-id": "" })).status, 409);
  assert.equal((await remove(path, { authorization: `Bearer ${token}` })).status, 403);
  const bearerOnly = await fetch(`${env.origin}${path}`, {
    method: "DELETE",
    headers: {
      authorization: `Bearer ${token}`,
      origin: env.config.publicBaseUrl,
      "x-confirm-removal": "remove-cloud-copy",
    },
  });
  assert.equal(bearerOnly.status, 403);
  assert.equal((await remove(`${path}&source=claude`)).status, 400);
  assert.equal(env.history.removals.length, 2);

  for (const reply of [
    { status: 200, attestation: env.beta, body: { updated: true } },
    { status: 200, attestation: env.alpha, body: { updated: false } },
    { status: 503, attestation: env.alpha, body: { error: "unavailable" } },
  ]) {
    env.history.setRemovalReply(reply);
    const result = await remove();
    assert.equal(result.status, 503);
    assert.equal(result.body.error, "own_upload_removal_unavailable");
  }
  env.history.setRemovalReply({ status: 503, retryAfter: "12", body: { error: "unavailable" } });
  assert.equal((await remove()).retryAfter, "12");
  env.history.setRemovalReply({ status: 503, retryAfter: "9999", body: { error: "unavailable" } });
  assert.equal((await remove()).retryAfter, null);
});

test("imported History removals require their own qualified origin and never hit the default pipeline", async (t) => {
  const env = await setup(t);
  const imported = await startHistory(t);
  const token = await env.login(env.memberId, env.alpha);
  env.config.ownUploadRemovalEnabled = true;
  env.config.relayhistoryAudiences = [env.config.relayhistoryPublicUrl, imported.origin];
  await env.database.query("UPDATE workspaces SET relayhistory_origin = $1 WHERE id = $2", [imported.origin, env.alpha]);
  imported.setRemovalReply({ status: 200, attestation: env.alpha, body: { updated: true } });
  const remove = async () => {
    const response = await fetch(`${env.origin}/cloud/api/v1/workspaces/${env.alpha}/sessions/alpha-1?source=codex`, {
      method: "DELETE",
      headers: {
        cookie: `agent_relay_session=${token}`,
        origin: env.config.publicBaseUrl,
        "x-confirm-removal": "remove-cloud-copy",
        "x-confirm-removal-user-id": env.memberId,
      },
    });
    return response.status;
  };
  assert.equal(await remove(), 503);
  assert.equal(env.history.removals.length, 0);
  assert.equal(imported.removals.length, 0);
  env.config.ownUploadRemovalOrigins = [imported.origin];
  assert.equal(await remove(), 200);
  assert.equal(env.history.removals.length, 0);
  assert.deepEqual(imported.removals[0]?.body, {
    account_id: `relayhistory:${createHash("sha256").update(JSON.stringify([env.organizationId, env.alpha])).digest("hex")}`,
    source: "codex",
    session_id: "alpha-1",
  });
  assert.equal(imported.removals[0]?.token, token);
});

test("session reads stay inside the caller's workspace", async (t) => {
  const env = await setup(t);
  const alphaToken = await env.login(env.ownerId, env.alpha);
  const betaToken = await env.login(env.memberId, env.beta);

  const alphaList = await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions`, {
    token: alphaToken,
  });
  assert.equal(alphaList.status, 200);
  assert.deepEqual(alphaList.body.items.map((row: any) => row.sessionId), ["alpha-1"]);
  const betaList = await call(env.origin, `/cloud/api/v1/workspaces/${env.beta}/sessions`, {
    token: betaToken,
  });
  assert.deepEqual(betaList.body.items.map((row: any) => row.sessionId), ["beta-1"]);

  for (const [workspaceId, sessionId, source, token] of [
    [env.alpha, "alpha-1", "codex", alphaToken],
    [env.beta, "beta-1", "claude", betaToken],
  ] as const) {
    for (const resource of ["events", "turns"]) {
      const response = await call(
        env.origin,
        `/cloud/api/v1/workspaces/${workspaceId}/sessions/${sessionId}/${resource}?source=${source}`,
        { token },
      );
      assert.equal(response.status, 200, `${sessionId} ${resource}`);
    }
  }

  // Every upstream read names exactly the authorized workspace.
  const reads = env.history.requests.filter((entry) => entry.path.startsWith("/v1/"));
  assert(reads.length > 0);
  for (const read of reads) assert.equal(read.workspaceParams.length, 1, read.path);
  // Per-session events and turns forward the path workspace as that one value.
  const detail = reads.filter((entry) => /^\/v1\/sessions\/[^/]+\/(?:events|turns)$/.test(entry.path));
  assert.deepEqual(detail.map((entry) => [entry.path, entry.workspaceParams]), [
    ["/v1/sessions/alpha-1/events", [env.alpha]],
    ["/v1/sessions/alpha-1/turns", [env.alpha]],
    ["/v1/sessions/beta-1/events", [env.beta]],
    ["/v1/sessions/beta-1/turns", [env.beta]],
  ]);

  // A workspace the token is not bound to is indistinguishable from a missing
  // one, for every session route, and never reaches RelayHistory.
  const before = env.history.requests.length;
  for (const path of [
    `/sessions`,
    `/sessions?q=secret`,
    `/sessions/members`,
    `/sessions/activity?first=2026-11-01&last=2026-11-02`,
    `/sessions/output?first=2026-11-01&last=2026-11-02`,
    `/sessions/search?q=secret`,
    `/sessions/beta-1/events?source=claude`,
    `/sessions/beta-1/turns?source=claude`,
    `/sessions/beta-1/timing?source=claude`,
    `/sessions/beta-1/catalog?source=claude`,
  ]) {
    const response = await call(env.origin, `/cloud/api/v1/workspaces/${env.beta}${path}`, {
      token: alphaToken,
    });
    assert.equal(response.status, 404, path);
    assert.equal(response.body.error, "workspace_not_found", path);
  }
  assert.equal(env.history.requests.length, before);

  // Reading another workspace's session id through one's own workspace finds
  // nothing: RelayHistory scopes the read to the token's workspace.
  const crossEvents = await call(
    env.origin,
    `/cloud/api/v1/workspaces/${env.alpha}/sessions/beta-1/events?source=claude`,
    { token: alphaToken },
  );
  assert.equal(crossEvents.status, 200);
  assert.deepEqual(crossEvents.body.events, []);
  const crossTiming = await call(
    env.origin,
    `/cloud/api/v1/workspaces/${env.alpha}/sessions/beta-1/timing?source=claude`,
    { token: alphaToken },
  );
  assert.deepEqual(crossTiming.body, { timing: null });
  const crossSearch = await call(
    env.origin,
    `/cloud/api/v1/workspaces/${env.alpha}/sessions/search?q=secret`,
    { token: alphaToken },
  );
  assert.equal(crossSearch.status, 200);
  assert(!JSON.stringify(crossSearch.body).includes("Beta secret"));

  // Callers cannot widen the upstream scope.
  for (const path of [
    `/sessions?workspace=${env.beta}`,
    `/sessions/search?q=x&workspace=${env.beta}`,
    `/sessions/alpha-1/events?source=codex&workspace=${env.beta}`,
    `/sessions/activity?first=2026-11-01&last=2026-11-02&workspace=${env.beta}`,
  ]) {
    const response = await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}${path}`, {
      token: alphaToken,
    });
    assert.equal(response.status, 400, path);
  }

  // Unauthenticated callers are rejected before any upstream read.
  const anonymous = await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions`);
  assert.equal(anonymous.status, 401);

  // Removing the member revokes access to their workspace's sessions.
  const removed = await call(
    env.origin,
    `/api/v1/organizations/${env.organizationId}/memberships/${env.memberId}`,
    { method: "DELETE", token: env.bootstrapToken },
  );
  assert.equal(removed.status, 204);
  const afterRemoval = await call(env.origin, `/cloud/api/v1/workspaces/${env.beta}/sessions`, {
    token: betaToken,
  });
  assert.equal(afterRemoval.status, 401);
});

test("an unattested or mis-attested History response is never returned", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  env.history.overrides.set("/v1/sessions", () => ({
    headers: { "x-relayhistory-workspace-id": env.beta },
    body: { sessions: [{ sessionId: "beta-1", source: "claude", summary: "Beta secret" }] },
  }));
  const misattested = await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions`, {
    token,
  });
  assert.equal(misattested.status, 502);
  assert(!JSON.stringify(misattested.body).includes("Beta secret"));

  env.history.overrides.set("/v1/events", (_request, url) => {
    void url;
    return {
      headers: { "x-relayhistory-workspace-id": "" },
      body: { events: [{ eventId: "x", ts: "2026-11-02T18:00:00.000Z", content: "Beta secret" }] },
    };
  });
  const unattested = await call(
    env.origin,
    `/cloud/api/v1/workspaces/${env.alpha}/sessions/search?q=secret`,
    { token },
  );
  assert.equal(unattested.status, 502);
  assert(!JSON.stringify(unattested.body).includes("Beta secret"));
});

const PER_SESSION_RESOURCES = ["events", "turns", "summary", "timing", "catalog"] as const;

test("per-session reads: an upstream 503 stays a retryable 503 and passes a numeric Retry-After through", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions/alpha-1`;
  for (const resource of PER_SESSION_RESOURCES) {
    const upstream = `/v1/sessions/alpha-1/${resource}`;
    for (const [retryAfter, expected] of [
      ["7", "7"],
      [undefined, null],
      // Only delta-seconds pass; a date or junk is dropped, never guessed at.
      ["Wed, 21 Oct 2026 07:28:00 GMT", null],
      ["-1", null],
      ["0", "0"],
      // Dashboard reads retain the six-digit contract. Live refusals cap at four.
      ["999999", "999999"],
      ["9999999", null],
    ] as const) {
      env.history.overrides.set(upstream, () => ({
        status: 503,
        headers: retryAfter === undefined ? {} as Record<string, string> : { "retry-after": retryAfter as string },
        body: { error: { code: "buffered_fenced" }, private: "must-not-echo" },
      }));
      const before = env.history.requests.length;
      const response = await call(env.origin, `${base}/${resource}?source=codex`, { token });
      const label = `${resource} retry-after ${JSON.stringify(retryAfter)}`;
      assert.equal(response.status, 503, label);
      assert.equal(response.headers.get("retry-after"), expected, label);
      assert.equal(response.headers.get("cache-control"), "no-store", label);
      assert.deepEqual(response.body, {
        error: "relayhistory_session_failed",
        stage: "read",
        upstreamStatus: 503,
        reason: "buffered_fenced",
      }, label);
      // The independent title lookup can race the summary. Neither read may retry.
      const expectedPaths = resource === "summary" ? [upstream, "/v1/sessions/titles"] : [upstream];
      assert.deepEqual(env.history.requests.slice(before).filter((entry) => entry.path.startsWith("/v1/"))
        .map((entry) => entry.path).sort(), expectedPaths.sort(), label);
    }
    env.history.overrides.delete(upstream);
  }
});

test("per-session reads: other upstream failures and attestation failures stay 502 without Retry-After or the body", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions/alpha-1`;
  for (const resource of PER_SESSION_RESOURCES) {
    const upstream = `/v1/sessions/alpha-1/${resource}`;
    const failures: Array<[string, { status?: number; headers: Record<string, string | null>; body: unknown }]> = [
      ["500", { status: 500, headers: { "retry-after": "7" }, body: { private: "must-not-echo" } }],
      ["502", { status: 502, headers: { "retry-after": "7" }, body: { private: "must-not-echo" } }],
      ["unattested", { headers: { "x-relayhistory-workspace-id": null, "retry-after": "7" }, body: { private: "must-not-echo" } }],
      ["mis-attested", { headers: { "x-relayhistory-workspace-id": env.beta, "retry-after": "7" }, body: { private: "must-not-echo" } }],
    ];
    for (const [name, failure] of failures) {
      env.history.overrides.set(upstream, () => failure);
      const response = await call(env.origin, `${base}/${resource}?source=codex`, { token });
      const label = `${resource} ${name}`;
      assert.equal(response.status, 502, label);
      assert.equal(response.headers.get("retry-after"), null, label);
      assert.equal(response.body.error, "relayhistory_session_failed", label);
      assert(!JSON.stringify(response.body).includes("must-not-echo"), label);
    }
    env.history.overrides.delete(upstream);
  }
});

test("dashboard reads: stalled 501, agent-filter 400 and 503 bodies time out without forwarding a retry hint", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions`;
  assert.equal((await call(env.origin, base, { token })).status, 200);
  const realFetch = globalThis.fetch;
  let status = 501;
  let failure: Error = new DOMException("Deadline elapsed", "TimeoutError");
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.origin === env.history.origin && (url.pathname === "/v1/sessions" || url.pathname === "/v1/sessions/alpha-1/events")) {
      return new Response(new ReadableStream({ start(controller) { controller.error(failure); } }), {
        status, headers: { "retry-after": "9" },
      });
    }
    return realFetch(input, init);
  }) as typeof fetch;
  t.after(() => { globalThis.fetch = realFetch; });

  for (const code of [501, 400, 503]) {
    status = code;
    const path = code === 400 ? "?agent=builder" : "/alpha-1/events?source=codex";
    const result = await call(env.origin, base + path, { token });
    assert.equal(result.status, 503, String(code));
    assert.equal(result.headers.get("retry-after"), null);
    assert.deepEqual(result.body, { error: "relayhistory_session_failed", stage: "read", upstreamStatus: null });
  }
  failure = new SyntaxError("invalid JSON");
  status = 501;
  const unsupported = await call(env.origin, base + "/alpha-1/events?source=codex", { token });
  assert.equal(unsupported.status, 501);
  assert.equal(unsupported.body.reason, "unsupported_by_backend");
  status = 400;
  const rejected = await call(env.origin, base + "?agent=builder", { token });
  assert.equal(rejected.status, 502);
  assert.equal(rejected.body.upstreamStatus, 400);
});

test("per-session reads: an upstream read timeout is a retryable 503; other transport failures stay 502", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions/alpha-1`;
  // Hold a read credential first, so only the read itself is intercepted.
  assert.equal((await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions`, { token })).status, 200);
  const realFetch = globalThis.fetch;
  let failure: Error | null = null;
  let afterHeaders = false;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (failure && url.origin === env.history.origin && url.pathname.startsWith("/v1/sessions/alpha-1/")) {
      if (!afterHeaders) throw failure;
      return new Response(new ReadableStream({ start(controller) { controller.error(failure); } }), {
        headers: { "x-relayhistory-workspace-id": env.alpha, "retry-after": "9" },
      });
    }
    return realFetch(input, init);
  }) as typeof fetch;
  t.after(() => { globalThis.fetch = realFetch; });

  for (const resource of PER_SESSION_RESOURCES) {
    failure = new DOMException("The operation was aborted due to timeout", "TimeoutError");
    const timedOut = await call(env.origin, `${base}/${resource}?source=codex`, { token });
    assert.equal(timedOut.status, 503, `${resource} timeout`);
    // No upstream Retry-After exists for a timeout, so none is invented.
    assert.equal(timedOut.headers.get("retry-after"), null, `${resource} timeout`);
    assert.deepEqual(timedOut.body, { error: "relayhistory_session_failed", stage: "read", upstreamStatus: null });

    afterHeaders = true;
    const delayedBody = await call(env.origin, `${base}/${resource}?source=codex`, { token });
    assert.equal(delayedBody.status, 503, `${resource} body timeout`);
    assert.deepEqual(delayedBody.body, timedOut.body);
    assert.equal(delayedBody.headers.get("retry-after"), null);
    failure = new DOMException("Cancelled", "AbortError");
    const cancelled = await call(env.origin, `${base}/${resource}?source=codex`, { token });
    assert.equal(cancelled.status, 502, `${resource} other abort`);
    afterHeaders = false;
    failure = new TypeError("fetch failed");
    const unreachable = await call(env.origin, `${base}/${resource}?source=codex`, { token });
    assert.equal(unreachable.status, 502, `${resource} network failure`);
    assert.equal(unreachable.headers.get("retry-after"), null, `${resource} network failure`);
    assert(!JSON.stringify(unreachable.body).includes("fetch failed"), `${resource} network failure`);
  }
  failure = null;
  assert.equal((await call(env.origin, `${base}/events?source=codex`, { token })).status, 200);
});

test("per-session reads: a cursor the read API cannot continue answers 410 cursor_expired", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions/alpha-1`;
  for (const resource of ["events", "turns"] as const) {
    env.history.overrides.set(`/v1/sessions/alpha-1/${resource}`, () => ({
      status: 410, headers: { "retry-after": "7" }, body: { error: { code: "cursor_expired" }, private: "must-not-echo" },
    }));
    const response = await call(env.origin, `${base}/${resource}?source=codex&cursor=opaque-cursor`, { token });
    assert.equal(response.status, 410, resource);
    assert.equal(response.headers.get("retry-after"), null, resource);
    assert.deepEqual(response.body, {
      error: "cursor_expired",
      message: "This session cursor has expired. Restart from the first page.",
    }, resource);
    env.history.overrides.delete(`/v1/sessions/alpha-1/${resource}`);
  }
});

test("per-session events and turns with a missing or different attestation give 502 without the upstream body", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const bodies = {
    events: { sessionId: "alpha-1", events: [{ eventId: "x", ts: "2026-11-02T18:00:00.000Z", kind: "assistant", content: "Beta secret" }], nextCursor: null },
    turns: { sessionId: "alpha-1", turns: [{ id: "t1", role: "user", content: "Beta secret", ts: "2026-11-02T18:00:00.000Z", metadata: {} }] },
  };
  for (const resource of ["events", "turns"] as const) {
    for (const attestation of [null, "", env.beta]) {
      env.history.overrides.set(`/v1/sessions/alpha-1/${resource}`, () => ({
        headers: { "x-relayhistory-workspace-id": attestation },
        body: bodies[resource],
      }));
      const before = env.history.requests.length;
      const response = await call(
        env.origin,
        `/cloud/api/v1/workspaces/${env.alpha}/sessions/alpha-1/${resource}?source=codex`,
        { token },
      );
      const label = `${resource} attested ${JSON.stringify(attestation)}`;
      assert.equal(response.status, 502, label);
      assert(!JSON.stringify(response.body).includes("Beta secret"), label);
      // One upstream read, scoped to the path workspace, and no retry elsewhere.
      const forwarded = env.history.requests.slice(before).filter((entry) => entry.path.startsWith("/v1/"));
      assert.deepEqual(forwarded.map((entry) => [entry.path, entry.workspaceParams]),
        [[`/v1/sessions/alpha-1/${resource}`, [env.alpha]]], label);
    }
    env.history.overrides.delete(`/v1/sessions/alpha-1/${resource}`);
  }
});

test("the Control dashboard list rejects the direct reader's recorded-list parameter before forwarding", async t => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const before = env.history.requests.length;
  const response = await call(env.origin,
    `/cloud/api/v1/workspaces/${env.alpha}/sessions?includeShortSummary=recorded`, { token });
  assert.equal(response.status, 400);
  assert.equal(response.body.message, "Invalid session parameter: includeShortSummary");
  assert.equal(env.history.requests.length, before);
});

test("members: names for the dashboard without a History read", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}`;

  const before = env.history.requests.length;
  const members = await call(env.origin, `${base}/sessions/members`, { token });
  assert.equal(members.status, 200);
  assert.deepEqual(members.body.members.map((member: any) => member.name).sort(), ["Member", "Owner"]);
  assert(members.body.members.every((member: any) => !("email" in member) && typeof member.id === "string"));
  assert.equal(env.history.requests.length, before);

  const extra = await call(env.origin, `${base}/sessions/members?limit=1`, { token });
  assert.equal(extra.status, 400);
  assert.equal(extra.body.error, "invalid_request");

  const anonymous = await call(env.origin, `${base}/sessions/members`);
  assert.equal(anonymous.status, 401);
});

test("relaygate group labels reach the dashboard on the list and the catalog, and nothing else of it", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}`;
  env.history.overrides.set("/v1/sessions", () => ({
    body: {
      sessions: [
        { sessionId: "alpha-1", source: "codex", relaygate: { gid: 22, label: "pit" } },
        { sessionId: "alpha-2", source: "codex" },
      ],
      nextCursor: null,
    },
  }));
  const list = await call(env.origin, `${base}/sessions?metadata=deferred`, { token });
  assert.equal(list.status, 200);
  assert.deepEqual(list.body.items[0].relaygate, { gid: 22, label: "pit" });
  assert(!("relaygate" in list.body.items[1]));

  const catalogBody = (relaygate: unknown) => ({
    body: { sessionId: "alpha-1", workspaceId: env.alpha, catalog: { title: "t" }, parents: [], children: [], relaygate },
  });
  env.history.overrides.set("/v1/sessions/alpha-1/catalog", () => catalogBody({ gid: 22, label: "pit", owner: "someone" }));
  const labeled = await call(env.origin, `${base}/sessions/alpha-1/catalog?source=codex`, { token });
  assert.equal(labeled.status, 200);
  assert.deepEqual(labeled.body.relaygate, { gid: 22, label: "pit" });
  for (const bad of [{ gid: "22", label: "pit" }, { gid: 22, label: "<b>pit</b>" }, { gid: -1, label: "pit" }, "pit"]) {
    env.history.overrides.set("/v1/sessions/alpha-1/catalog", () => catalogBody(bad));
    const refused = await call(env.origin, `${base}/sessions/alpha-1/catalog?source=codex`, { token });
    assert.equal(refused.status, 200);
    assert(!("relaygate" in refused.body), JSON.stringify(bad));
  }
});

test("dashboard Updated filters use directory bounds and keep their cursor and workspace", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions`;
  const rows = [
    { sessionId: "before", lastTs: "2026-10-01T23:59:59.999Z" },
    { sessionId: "start", lastTs: "2026-10-02T00:00:00.000Z" },
    { sessionId: "end", lastTs: "2026-10-02T23:59:59.999Z" },
    { sessionId: "after", lastTs: "2026-10-03T00:00:00.000Z" },
  ];
  env.history.overrides.set("/v1/sessions", (_request, url) => {
    // The native directory explicitly refuses the event API's date names.
    for (const name of ["since", "until"]) if (url.searchParams.has(name))
      return { status: 501, body: { error: "unsupported_by_backend", reason: `param_${name}` } };
    const after = url.searchParams.get("lastTsAfter");
    const before = url.searchParams.get("lastTsBefore");
    const selected = rows.filter(row => (!after || row.lastTs >= after) && (!before || row.lastTs < before));
    return { body: {
      sessions: selected.map(row => ({ ...row, source: "codex", firstTs: "2026-09-01T00:00:00.000Z" })),
      nextCursor: "date-page-2",
    } };
  });
  for (const cursor of [undefined, "date-page-2"]) {
    const query = new URLSearchParams({ since: "2026-10-02", until: "2026-10-02T23:59:59.999Z", source: "codex" });
    if (cursor) query.set("cursor", cursor);
    const result = await call(env.origin, `${base}?${query}`, { token });
    assert.equal(result.status, 200);
    assert.deepEqual(result.body.items.map((row: any) => row.sessionId), ["start", "end"]);
    assert.equal(result.body.nextCursor, "date-page-2");
    const read = lastRequest(env.history.requests, entry => entry.path === "/v1/sessions")!;
    assert.deepEqual(read.workspaceParams, [env.alpha]);
    assert.equal(read.query.source, "codex");
    assert.equal(read.query.cursor, cursor);
  }
});

test("dashboard project picks preserve exact IDs and continue past substring-only pages", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions`;
  env.history.overrides.set("/v1/sessions", (_request, url) => {
    if (url.searchParams.has("project")) return { status: 501, body: { reason: "param_project" } };
    assert.equal(url.searchParams.get("projectContains"), "relay");
    const continued = url.searchParams.get("cursor") === "substring-page";
    return { body: {
      sessions: [{ sessionId: continued ? "exact" : "substring", source: "claude", projectId: continued ? "relay" : "relay-web" }],
      nextCursor: continued ? null : "substring-page",
      incomplete: { reason: "session_partial" },
    } };
  });
  const first = await call(env.origin, `${base}?project=relay`, { token });
  assert.equal(first.status, 200);
  assert.deepEqual(first.body.items, []);
  assert.equal(first.body.nextCursor, "substring-page");
  assert.deepEqual(first.body.incomplete, { reason: "session_partial" });
  const next = await call(env.origin, `${base}?project=relay&cursor=substring-page`, { token });
  assert.equal(next.status, 200);
  assert.deepEqual(next.body.items.map((row: any) => row.sessionId), ["exact"]);
  assert.equal(next.body.nextCursor, null);
  const reads = env.history.requests.length;
  const tooLong = await call(env.origin, `${base}?project=${"x".repeat(201)}`, { token });
  assert.equal(tooLong.status, 501);
  assert.equal(tooLong.body.reason, "param_project");
  assert.equal(env.history.requests.length, reads);
  const otherWorkspace = await call(env.origin, `/cloud/api/v1/workspaces/${env.beta}/sessions?project=relay`, { token });
  assert.equal(otherWorkspace.status, 404);
  assert.equal(env.history.requests.length, reads);
});

test("list, search, transcript, timing, and subagent catalog for the dashboard", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}`;

  const list = await call(
    env.origin,
    `${base}/sessions?metadata=deferred&q=work&source=codex&project=relay&since=2026-10-01&until=2026-11-02T23:59:59Z&cursor=c1`,
    { token },
  );
  assert.equal(list.status, 200);
  assert.equal(list.body.now, "2026-11-02T20:00:00.000Z");
  assert.deepEqual(list.body.items[0].project, { name: "relay" });
  assert.deepEqual(
    list.body.members.map((member: any) => member.name).sort(),
    ["Member", "Owner"],
  );
  assert(list.body.members.every((member: any) => !("email" in member)));
  const listRead = lastRequest(env.history.requests, (entry) => entry.path === "/v1/sessions");
  assert.deepEqual(listRead?.query, {
    workspace: env.alpha,
    limit: "50",
    q: "work",
    source: "codex",
    projectContains: "relay",
    lastTsAfter: "2026-10-01T00:00:00.000Z",
    lastTsBefore: "2026-11-02T23:59:59.001Z",
    cursor: "c1",
  });

  const hybrid = await call(env.origin, `${base}/sessions?q=work&ranking=hybrid&limit=5`, { token });
  assert.equal(hybrid.status, 200);
  assert.equal(hybrid.body.ranking, "hybrid");
  assert.equal(hybrid.body.items[0].sessionURL, "/dashboard/sessions/alpha-1?source=codex");
  const hybridRead = lastRequest(env.history.requests, (entry) => entry.path === "/v1/sessions");
  assert.equal(hybridRead?.query.search, "hybrid");
  assert.equal(hybridRead?.query.limit, "5");

  const search = await call(env.origin, `${base}/sessions/search?q=work&source=codex&limit=10`, { token });
  assert.equal(search.status, 200);
  assert.equal(search.body.nextCursor, "search-next");
  assert.equal(search.body.matches[0].citationPath, "/dashboard/sessions/alpha-1?source=codex");
  const searchRead = lastRequest(env.history.requests, (entry) => entry.path === "/v1/events");
  assert.deepEqual(searchRead?.query, {
    workspace: env.alpha,
    q: "work",
    limit: "10",
    order: "desc",
    maxContent: "600",
    source: "codex",
  });

  const events = await call(env.origin, `${base}/sessions/alpha-1/events?source=codex&order=desc&limit=200&cursor=p2`, { token });
  assert.equal(events.status, 200);
  assert.deepEqual(events.body.events.map((event: any) => event.eventId), ["e1", "e2"]);
  assert.equal(events.body.nextCursor, "events-next");
  assert.equal(events.body.members.length, 2);
  const eventsRead = lastRequest(env.history.requests, (entry) => entry.path.endsWith("/events") && entry.path.includes("alpha-1"));
  assert.deepEqual(eventsRead?.query, {
    workspace: env.alpha,
    source: "codex",
    order: "desc",
    limit: "200",
    maxContent: "100000",
    includeMessageId: "true",
    cursor: "p2",
  });

  assert.equal("incomplete" in events.body, false);
  env.history.overrides.set("/v1/sessions/alpha-1/events", () => ({
    status: 200,
    headers: { "x-sessions-read-incomplete": "session_partial" },
    body: { events: [], nextCursor: null },
  }));
  const partial = await call(env.origin, `${base}/sessions/alpha-1/events?source=codex`, { token });
  assert.equal(partial.status, 200);
  assert.equal(partial.headers.get("x-sessions-read-incomplete"), "session_partial");
  assert.deepEqual(partial.body.incomplete, { reason: "session_partial" });
  env.history.overrides.delete("/v1/sessions/alpha-1/events");

  const turns = await call(env.origin, `${base}/sessions/alpha-1/turns?source=codex`, { token });
  assert.equal(turns.status, 200);
  assert.deepEqual(turns.body, {
    turns: [{ id: "t1", role: "user", content: "Alpha work", ts: "2026-11-02T18:00:01.000Z", metadata: {} }],
    nextCursor: null,
  });

  const timing = await call(env.origin, `${base}/sessions/alpha-1/timing?source=codex`, { token });
  assert.equal(timing.status, 200);
  assert.equal(timing.body.timing.workMs, 420_000);
  assert.equal(timing.body.timing.waitingMs, 180_000);
  assert(!("correlationId" in timing.body.timing));

  const catalog = await call(env.origin, `${base}/sessions/alpha-1/catalog?source=codex`, { token });
  assert.equal(catalog.status, 200);
  assert.equal(catalog.body.catalog.gitBranch, "main");
  assert.equal(catalog.body.children[0].childSessionId, "alpha-1-child");
  const missingCatalog = await call(env.origin, `${base}/sessions/missing/catalog?source=codex`, { token });
  assert.deepEqual(missingCatalog.body, {
    catalog: null,
    parents: [],
    children: [],
    commitLinks: [],
    truncated: false,
  });

  // One History read session serves every read above.
  assert.equal(env.history.mints, 1);

  const before = env.history.requests.length;
  for (const path of [
    `/sessions?bogus=1`,
    `/sessions?q=a&q=b`,
    `/sessions?limit=5`,
    `/sessions?ranking=hybrid&q=work&limit=26`,
    `/sessions?since=yesterday`,
    `/sessions/search`,
    `/sessions/search?q=x&limit=51`,
    `/sessions/alpha-1/events`,
    `/sessions/alpha-1/events?source=codex&order=sideways`,
    `/sessions/alpha-1/events?source=codex&limit=1001`,
    `/sessions/alpha-1/timing`,
    `/sessions/alpha-1/catalog?source=a&source=b`,
    `/sessions/activity?first=2026-11-02`,
    `/sessions/activity?first=2026-11-03&last=2026-11-03`,
    `/sessions/activity?first=2025-01-01&last=2026-11-02`,
    `/sessions/activity?first=2026-11-02&last=2026-11-01`,
  ]) {
    const response = await call(env.origin, `${base}${path}`, { token });
    assert.equal(response.status, 400, path);
  }
  assert.equal(env.history.requests.length, before, "invalid requests never reach History");
});

/**
 * Agent Relay Desktop reads a session's transcript from Cloud's
 * `reflex/sessions/:id/events` path, with no `source`. A self-hosted desktop
 * calls the same path here. It is served with the same auth, workspace scope
 * and attestation check as `sessions/:id/events`, and in the shape Cloud
 * returns (AgentWorkforce/cloud#6464). These cases mirror that PR's route tests.
 */
const reflexEvents = (workspaceId: string, rest: string) =>
  `/api/v1/workspaces/${workspaceId}/reflex/sessions/${rest}`;
const lastEventsRead = (requests: UpstreamRequest[]) =>
  lastRequest(requests, (entry) => /^\/v1\/sessions\/[^/]+\/events$/.test(entry.path));

test("reflex session events: the desktop's read, scoped to the canonical workspace", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);

  // The desktop's call: no source, newest first, a page limit.
  const page = await call(env.origin, reflexEvents(env.alpha, "alpha-1/events?order=desc&limit=50"), { token });
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("cache-control"), "no-store");
  assert.deepEqual(page.body, {
    sessionId: "alpha-1",
    // Upstream order is kept: the desktop asked for desc.
    events: [
      { eventId: "e2", ts: "2026-11-02T18:00:02.000Z", kind: "assistant", content: "done" },
      { eventId: "e1", ts: "2026-11-02T18:00:01.000Z", kind: "prompt", content: "Alpha work" },
    ],
    nextCursor: "events-next",
  });
  const read = lastEventsRead(env.history.requests);
  assert.equal(read?.path, "/v1/sessions/alpha-1/events");
  assert.deepEqual(read?.query, { workspace: env.alpha, order: "desc", limit: "50" });
  assert.deepEqual(read?.workspaceParams, [env.alpha]);

  // The overview's call carries no query; the read still names the workspace.
  const bare = await call(env.origin, reflexEvents(env.alpha, "alpha-1/events"), { token });
  assert.equal(bare.status, 200);
  assert.deepEqual(lastEventsRead(env.history.requests)?.query, { workspace: env.alpha });

  // The /cloud prefix serves the same route.
  const prefixed = await call(env.origin, `/cloud${reflexEvents(env.alpha, "alpha-1/events?limit=1")}`, { token });
  assert.equal(prefixed.status, 200);
  assert.equal(prefixed.body.sessionId, "alpha-1");
});

test("reflex session events: a caller's workspace selector is discarded, never forwarded", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);

  const spoofed = await call(
    env.origin,
    reflexEvents(env.alpha, "alpha-1/events?workspace=spoof&limit=6&order=desc&source=codex"),
    { token },
  );
  assert.equal(spoofed.status, 200);
  const read = lastEventsRead(env.history.requests);
  assert.deepEqual(read?.workspaceParams, [env.alpha]);
  assert.deepEqual(read?.query, { workspace: env.alpha, source: "codex", order: "desc", limit: "6" });

  // Repeated selectors, one naming another real workspace, are discarded too.
  const repeated = await call(
    env.origin,
    reflexEvents(env.alpha, `alpha-1/events?workspace=${env.beta}&workspace=rw_other12`),
    { token },
  );
  assert.equal(repeated.status, 200);
  assert.deepEqual(lastEventsRead(env.history.requests)?.workspaceParams, [env.alpha]);
});

test("reflex session events: cursor, limit, order and source pass through", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  env.history.overrides.set("/v1/sessions/alpha-1/events", () => ({
    body: {
      sessionId: "alpha-1",
      events: [{ eventId: "e3", ts: "2026-11-02T18:00:03.000Z", kind: "tool", toolName: "Bash" }],
      nextCursor: "b96e1:next",
    },
  }));

  const page = await call(
    env.origin,
    reflexEvents(env.alpha, `alpha-1/events?cursor=${encodeURIComponent("b96e1:abc/def")}&limit=1000&order=asc&source=codex`),
    { token },
  );
  assert.equal(page.status, 200);
  assert.deepEqual(page.body, {
    sessionId: "alpha-1",
    events: [{ eventId: "e3", ts: "2026-11-02T18:00:03.000Z", kind: "tool", toolName: "Bash" }],
    nextCursor: "b96e1:next",
  });
  assert.deepEqual(lastEventsRead(env.history.requests)?.query, {
    workspace: env.alpha,
    source: "codex",
    order: "asc",
    limit: "1000",
    cursor: "b96e1:abc/def",
  });

  // An expired cursor is the same restart signal as on sessions/:id/events.
  env.history.overrides.set("/v1/sessions/alpha-1/events", () => ({ status: 410, body: {} }));
  const expired = await call(env.origin, reflexEvents(env.alpha, "alpha-1/events?cursor=old"), { token });
  assert.equal(expired.status, 410);

  // Bad input is refused before any upstream read.
  const before = env.history.requests.length;
  for (const rest of [
    "alpha-1/events?limit=0",
    "alpha-1/events?limit=1001",
    "alpha-1/events?order=sideways",
    "alpha-1/events?source=a&source=b",
    "alpha-1/events?cursor=a&cursor=b",
    "alpha-1/events?bogus=1",
  ]) {
    const response = await call(env.origin, reflexEvents(env.alpha, rest), { token });
    assert.equal(response.status, 400, rest);
  }
  assert.equal(env.history.requests.length, before, "invalid requests never reach History");
});

test("reflex session events: other workspaces stay isolated and unattested pages are refused", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);

  // Another workspace's session id read through one's own workspace finds nothing.
  const cross = await call(env.origin, reflexEvents(env.alpha, "beta-1/events"), { token });
  assert.equal(cross.status, 200);
  assert.deepEqual(cross.body, { sessionId: "beta-1", events: [], nextCursor: null });

  // A workspace the token is not bound to is indistinguishable from a missing
  // one, and unauthenticated callers are refused, before any upstream read.
  const before = env.history.requests.length;
  const foreign = await call(env.origin, reflexEvents(env.beta, "beta-1/events"), { token });
  assert.equal(foreign.status, 404);
  assert.equal(foreign.body.error, "workspace_not_found");
  const anonymous = await call(env.origin, reflexEvents(env.alpha, "alpha-1/events"));
  assert.equal(anonymous.status, 401);
  assert.equal(env.history.requests.length, before);

  // A page attested for another workspace, or not attested, is never returned.
  for (const attestation of [env.beta, ""]) {
    env.history.overrides.set("/v1/sessions/alpha-1/events", () => ({
      headers: { "x-relayhistory-workspace-id": attestation },
      body: {
        sessionId: "alpha-1",
        events: [{ eventId: "x", ts: "2026-11-02T18:00:00.000Z", content: "Beta secret" }],
        nextCursor: null,
      },
    }));
    const refused = await call(env.origin, reflexEvents(env.alpha, "alpha-1/events"), { token });
    assert.equal(refused.status, 502, `attestation=${attestation}`);
    assert(!JSON.stringify(refused.body).includes("Beta secret"));
  }
});

test("live session stream: frames reach the caller as they are sent, for the authorized workspace only", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const sse = { "content-type": "text/event-stream; charset=utf-8" };
  for (const path of [
    `/cloud/api/v1/workspaces/${env.alpha}/sessions/alpha-1/live`,
    reflexEvents(env.alpha, "alpha-1/live"),
  ]) {
    let send = (_frame: string) => {};
    let upstreamClosed = false;
    const opened = new Promise<void>((resolve) => {
      env.history.overrides.set("/v1/sessions/alpha-1/live", () => ({
        headers: sse,
        stream: async (write, closed) => {
          send = write;
          resolve();
          await closed;
          upstreamClosed = true;
        },
      }));
    });
    const leave = new AbortController();
    const response = await fetch(`${env.origin}${path}?source=codex&cursor=b96l1%3Aabc&workspace=spoof`, {
      headers: { authorization: `Bearer ${token}` }, signal: leave.signal,
    });
    await opened;
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("content-type"), "text/event-stream; charset=utf-8");
    assert.equal(response.headers.get("x-accel-buffering"), "no");
    assert.deepEqual(lastRequest(env.history.requests, (entry) => entry.path.endsWith("/live"))?.query,
      { workspace: env.alpha, source: "codex", cursor: "b96l1:abc", maxContent: "100000" });
    const reader = response.body!.getReader();
    for (const frame of ["event: ready\ndata: {}\n\n", "event: events\ndata: {\"events\":[]}\n\n"]) {
      // Read before the next is sent: nothing may wait for the stream to end.
      send(frame);
      assert.equal(new TextDecoder().decode((await reader.read()).value), frame);
    }
    // The caller leaving ends the upstream read too.
    leave.abort();
    await reader.read().catch(() => {});
    for (let i = 0; i < 200 && !upstreamClosed; i += 1) await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(upstreamClosed, true);
  }
});

test("live session stream: refusals keep their status and code, and an unattested stream is never relayed", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const live = `/cloud/api/v1/workspaces/${env.alpha}/sessions/alpha-1/live`;
  const before = env.history.requests.length;
  assert.equal((await call(env.origin, live, { token })).status, 400);
  assert.equal((await call(env.origin, `${live}?source=codex&limit=1`, { token })).status, 400);
  assert.equal((await call(env.origin, `${live}?source=codex`)).status, 401);
  assert.equal((await call(env.origin, `/cloud/api/v1/workspaces/${env.beta}/sessions/beta-1/live?source=claude`, { token })).status, 404);
  assert.equal(env.history.requests.length, before);

  for (const [status, code, expected] of [
    [404, "not_found", "not_found"], [409, "cursor_superseded", "cursor_superseded"], [503, "live_busy", "live_busy"],
    [501, "live_not_configured", "live_not_configured"], [503, "Beta secret text", "unavailable"],
  ] as const) {
    env.history.overrides.set("/v1/sessions/alpha-1/live", () => ({
      status, headers: { "retry-after": "5" }, body: { error: { code, message: "Beta secret" } },
    }));
    const refused = await call(env.origin, `${live}?source=codex`, { token });
    assert.equal(refused.status, status);
    assert.equal(refused.body.reason, expected);
    assert.equal(refused.headers.get("retry-after"), "5");
    assert(!JSON.stringify(refused.body).includes("Beta secret"));
  }

  for (const headers of [
    { "content-type": "text/event-stream", "x-relayhistory-workspace-id": env.beta },
    { "content-type": "text/event-stream", "x-relayhistory-workspace-id": null },
    { "content-type": "text/html" },
  ] as Array<Record<string, string | null>>) {
    env.history.overrides.set("/v1/sessions/alpha-1/live", () => ({
      headers, stream: async (write) => write("event: events\ndata: Beta secret\n\n"),
    }));
    const refused = await call(env.origin, `${live}?source=codex`, { token });
    assert.equal(refused.status, 502);
    assert(!JSON.stringify(refused.body).includes("Beta secret"));
  }
});

test("team activity reads History in 92-day windows and validates totals", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  env.history.overrides.set("/v1/sessions/activity", (_request, url) => {
    const since = Date.parse(url.searchParams.get("since")!);
    const until = Date.parse(url.searchParams.get("until")!);
    const days = [];
    for (let at = since; at <= until; at += 86_400_000) {
      days.push({ date: new Date(at).toISOString().slice(0, 10), total: 3, bySource: { codex: 2, claude: 1, cursor: 0 } });
    }
    return { body: { since: url.searchParams.get("since"), until: url.searchParams.get("until"), days } };
  });
  const activity = await call(
    env.origin,
    `/cloud/api/v1/workspaces/${env.alpha}/sessions/activity?first=2026-07-01&last=2026-11-02&q=fix`,
    { token },
  );
  assert.equal(activity.status, 200);
  assert.equal(activity.body.days.length, 125);
  assert.deepEqual(activity.body.days[0], {
    date: "2026-07-01",
    conversations: 3,
    bySource: { codex: 2, claude: 1 },
  });
  const reads = env.history.requests.filter((entry) => entry.path === "/v1/sessions/activity");
  assert.deepEqual(reads.map((entry) => [entry.query.since, entry.query.until, entry.query.q]), [
    ["2026-07-01T00:00:00.000Z", "2026-09-30T23:59:59.999Z", "fix"],
    // The window ending today stops at "now".
    ["2026-10-01T00:00:00.000Z", "2026-11-02T20:00:00.000Z", "fix"],
  ]);

  env.history.overrides.set("/v1/sessions/activity", () => ({
    body: { days: [{ date: "2026-11-02", total: 5, bySource: { codex: 2 } }] },
  }));
  const inconsistent = await call(
    env.origin,
    `/cloud/api/v1/workspaces/${env.alpha}/sessions/activity?first=2026-11-02&last=2026-11-02`,
    { token },
  );
  assert.equal(inconsistent.status, 502);
});

test("output metrics degrade on older History and sum across windows", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const path = `/cloud/api/v1/workspaces/${env.alpha}/sessions/output?first=2026-10-01&last=2026-11-02`;
  const unsupported = await call(env.origin, path, { token });
  assert.equal(unsupported.status, 200);
  assert.deepEqual(unsupported.body, { output: null, unsupported: true });

  env.history.overrides.set("/v1/sessions/output", () => ({
    body: { output: { agentMessages: 4, commits: 2, linesAdded: 30, linesRemoved: 7, commitsWithoutLineCounts: 0 } },
  }));
  const supported = await call(env.origin, path, { token });
  assert.deepEqual(supported.body, {
    output: { agentMessages: 4, commits: 2, linesAdded: 30, linesRemoved: 7, commitsWithoutLineCounts: 0 },
  });
});

test("a revoked History read session is replaced once", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const path = `/cloud/api/v1/workspaces/${env.alpha}/sessions`;
  assert.equal((await call(env.origin, path, { token })).status, 200);
  assert.equal(env.history.mints, 1);
  env.history.revokeAll();
  assert.equal((await call(env.origin, path, { token })).status, 200);
  assert.equal(env.history.mints, 2);
});

test("History read tokens are cached per user, organization and workspace", async (t) => {
  const env = await setup(t);
  // One person, two sessions bound to two workspaces: each gets its own
  // History read token and sees only its own workspace (DG-001).
  const alphaToken = await env.login(env.ownerId, env.alpha);
  const betaToken = await env.login(env.ownerId, env.beta);
  const list = async (workspaceId: string, token: string) => {
    const response = await call(env.origin, `/cloud/api/v1/workspaces/${workspaceId}/sessions`, { token });
    assert.equal(response.status, 200);
    return response.body.items.map((row: any) => row.sessionId);
  };
  assert.deepEqual(await list(env.alpha, alphaToken), ["alpha-1"]);
  assert.equal(env.history.mints, 1);
  assert.deepEqual(await list(env.beta, betaToken), ["beta-1"]);
  assert.equal(env.history.mints, 2, "the alpha read token is not reused for beta");
  assert.deepEqual(await list(env.alpha, alphaToken), ["alpha-1"]);
  assert.deepEqual(await list(env.beta, betaToken), ["beta-1"]);
  assert.equal(env.history.mints, 2, "each identity's token is cached");
  assert.equal((await call(env.origin, `/cloud/api/v1/workspaces/${env.beta}/sessions`, { token: alphaToken })).status, 404);
});

/* The sessions pipeline read API: Control asks its handoff for a read session
 * for one authorized identity. See docs/sessions-read-api.md. */
const READ_API_UNSUPPORTED_MESSAGE = "The configured session backend does not serve this view";

test("read API: behind relaygate a dashboard read names browser for a cookie and device for a bearer", async (t) => {
  const env = await setup(t);
  env.config.sessionReadApi.mintReaderKind = true;
  const token = await env.login(env.ownerId, env.alpha);
  const path = `/cloud/api/v1/workspaces/${env.alpha}/sessions`;
  assert.equal((await call(env.origin, path, { token })).status, 200);
  const cookie = await fetch(`${env.origin}${path}`, { headers: { cookie: `agent_relay_session=${token}` } });
  assert.equal(cookie.status, 200);
  await cookie.body?.cancel();
  // A pair minted for one reader kind is never reused for another.
  assert.deepEqual(env.history.handoffs.map((body) => body.reader_kind), ["device", "browser"]);
});

test("read API: the handoff names one identity and reads carry the token it answers", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  assert(token.startsWith("sh_at_"));
  const list = await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions`, { token });
  assert.equal(list.status, 200);
  assert.deepEqual(list.body.items.map((row: any) => row.sessionId), ["alpha-1"]);
  assert.deepEqual(env.history.handoffs, [{
    userId: env.ownerId,
    orgId: env.organizationId,
    workspaceId: env.alpha,
    audience: "https://history.selfhosted.test",
    scopes: ["rth:read"],
    label: "relay-dashboard",
  }]);
  const read = lastRequest(env.history.requests, (entry) => entry.path === "/v1/sessions");
  // Reads use the read API's own token, never the caller's.
  assert(read?.token?.startsWith("rth_at_read_"));
  assert.notEqual(read?.token, token);
  assert.equal(read?.query.workspace, env.alpha);

  // Catalog 404 (unknown session) stays an empty catalog.
  const missing = await call(
    env.origin,
    `/cloud/api/v1/workspaces/${env.alpha}/sessions/unknown/catalog?source=codex`,
    { token },
  );
  assert.equal(missing.status, 200);
  assert.deepEqual(missing.body, { catalog: null, parents: [], children: [], commitLinks: [], truncated: false });
  assert.equal(env.history.mints, 1);
});

test("read API: an upstream 501 is answered as 501 unsupported_by_backend", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}`;

  // No workspace data comes back, so no attestation is needed for a 501.
  env.history.overrides.set("/v1/sessions/output", () => ({
    status: 501,
    headers: { "x-relayhistory-workspace-id": "" },
    body: { error: "unsupported_by_backend", reason: "output metrics are not served by this backend" },
  }));
  const output = await call(env.origin, `${base}/sessions/output?first=2026-10-01&last=2026-11-02`, { token });
  assert.equal(output.status, 501);
  assert.deepEqual(output.body, {
    error: "unsupported_by_backend",
    reason: "output metrics are not served by this backend",
    message: READ_API_UNSUPPORTED_MESSAGE,
  });
  assert.equal(output.headers.get("cache-control"), "no-store");

  // Any view, not only output: a first page the backend cannot answer exactly.
  env.history.overrides.set("/v1/sessions", () => ({
    status: 501,
    body: { error: "unsupported_by_backend", reason: "hybrid ranking is not served" },
  }));
  const list = await call(env.origin, `${base}/sessions?q=work&ranking=hybrid`, { token });
  assert.equal(list.status, 501);
  assert.equal(list.body.error, "unsupported_by_backend");
  assert.equal(list.body.reason, "hybrid ranking is not served");
  assert(!JSON.stringify(list.body).includes("Alpha work"));

  // Reason falls back to `error`, then to unsupported_by_backend.
  env.history.overrides.set("/v1/events", () => ({ status: 501, body: { error: "search_not_served" } }));
  const search = await call(env.origin, `${base}/sessions/search?q=work`, { token });
  assert.equal(search.status, 501);
  assert.equal(search.body.reason, "search_not_served");
  env.history.overrides.set("/v1/sessions/alpha-1/turns", () => ({ status: 501, body: [] }));
  const turns = await call(env.origin, `${base}/sessions/alpha-1/turns?source=codex`, { token });
  assert.equal(turns.status, 501);
  assert.equal(turns.body.reason, "unsupported_by_backend");

  // A 501 is not an auth failure: the cached read token is kept.
  assert.equal(env.history.mints, 1);
});

test("read API: nested reader refusal reasons survive without forwarding upstream messages", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions`;
  for (const [upstream, path] of [
    ["/v1/sessions", `${base}?q=needle`],
    ["/v1/sessions/activity", `${base}/activity?first=2026-11-02&last=2026-11-02&q=needle`],
  ] as const) {
    for (const [body, reason] of [
      [{ error: { code: "unsupported_by_backend", reason: "param_q", message: "private upstream detail" } }, "param_q"],
      [{ reason: "flat_reason", error: { reason: "nested_reason" } }, "flat_reason"],
      [{ error: { reason: "", message: "private upstream detail" } }, "unsupported_by_backend"],
      [{ error: { reason: { unexpected: true }, message: "private upstream detail" } }, "unsupported_by_backend"],
      [{ error: { code: "native_refusal", message: "private upstream detail" } }, "native_refusal"],
      [{ error: { code: {}, reason: [] } }, "unsupported_by_backend"],
    ] as const) {
      env.history.overrides.set(upstream, () => ({ status: 501, body }));
      const response = await call(env.origin, path, { token });
      assert.equal(response.status, 501);
      assert.deepEqual(response.body, {
        error: "unsupported_by_backend", reason, message: READ_API_UNSUPPORTED_MESSAGE,
      });
      assert.equal(response.headers.get("cache-control"), "no-store");
      assert(!JSON.stringify(response.body).includes("private upstream detail"));
    }
  }
  assert.equal(env.history.mints, 1);
});

test("session events: a session still indexing (503 session_partial) keeps its code and Retry-After, nothing else", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const path = reflexEvents(env.alpha, "alpha-1/events?source=claude");
  const upstream = "/v1/sessions/alpha-1/events";
  env.history.overrides.set(upstream, () => ({
    status: 503,
    headers: { "retry-after": "60" },
    body: { error: { code: "backend_unavailable", message: "Beta secret", reason: "session_partial" } },
  }));
  const indexing = await call(env.origin, path, { token });
  assert.equal(indexing.status, 503);
  assert.equal(indexing.headers.get("retry-after"), "60");
  assert.deepEqual(indexing.body, {
    error: "relayhistory_session_failed",
    reason: "session_partial",
    stage: "read",
    upstreamStatus: 503,
  });
  assert(!JSON.stringify(indexing.body).includes("Beta secret"));

  // A code that is not a plain token and a Retry-After that is not whole seconds are dropped.
  env.history.overrides.set(upstream, () => ({
    status: 503,
    headers: { "retry-after": "Wed, 21 Oct 2026 07:28:00 GMT" },
    body: { error: { code: "backend_unavailable", reason: "Beta secret <b>" } },
  }));
  const unsafe = await call(env.origin, path, { token });
  assert.equal(unsafe.status, 503);
  assert.equal(unsafe.headers.get("retry-after"), null);
  assert.equal(unsafe.body.reason, undefined);
  assert(!JSON.stringify(unsafe.body).includes("Beta secret"));

  // Other failures still carry only their status.
  env.history.overrides.set(upstream, () => ({
    status: 500,
    headers: { "retry-after": "5" },
    body: { error: { code: "internal_error", reason: "session_partial" } },
  }));
  const failed = await call(env.origin, path, { token });
  assert.equal(failed.status, 502);
  assert.equal(failed.headers.get("retry-after"), null);
  assert.deepEqual(failed.body, { error: "relayhistory_session_failed", stage: "read", upstreamStatus: 500 });
});

test("read API: a dormant read API (503) is a retryable upstream failure and keeps the cached token", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const path = `/cloud/api/v1/workspaces/${env.alpha}/sessions`;
  assert.equal((await call(env.origin, path, { token })).status, 200);
  assert.equal(env.history.mints, 1);

  env.history.overrides.set("/v1/sessions", () => ({ status: 503, body: { error: "not_configured" } }));
  const before = env.history.requests.length;
  const dormant = await call(env.origin, path, { token });
  assert.equal(dormant.status, 503);
  assert.deepEqual(dormant.body, {
    error: "relayhistory_session_failed",
    reason: "not_configured",
    stage: "read",
    upstreamStatus: 503,
  });
  assert.equal(dormant.headers.get("retry-after"), null);
  // Exactly one upstream read, no retry and no new handoff.
  assert.deepEqual(env.history.requests.slice(before).map((entry) => entry.path), ["/v1/sessions"]);

  env.history.overrides.delete("/v1/sessions");
  assert.equal((await call(env.origin, path, { token })).status, 200);
  assert.equal(env.history.mints, 1, "the 503 did not evict the cached token");

  // A 401 still evicts it and asks the handoff again once.
  env.history.revokeAll();
  assert.equal((await call(env.origin, path, { token })).status, 200);
  assert.equal(env.history.mints, 2);
});

test("read API: a downstream refusal is never echoed or retried", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}`;
  // Hold a read credential first so each refusal below is one upstream read.
  assert.equal((await call(env.origin, `${base}/sessions`, { token })).status, 200);
  for (const status of [403, 503]) {
    env.history.overrides.set("/v1/sessions", () => ({ status, body: { error: "buffered_fenced", private: "must-not-echo" } }));
    const before = env.history.requests.length;
    const result = await call(env.origin, `${base}/sessions`, { token });
    assert.equal(result.status, status === 503 ? 503 : 502);
    assert.equal(result.body.upstreamStatus, status);
    assert(!JSON.stringify(result.body).includes("must-not-echo"));
    assert.deepEqual(env.history.requests.slice(before).map((entry) => entry.path), ["/v1/sessions"]);
  }
  assert.equal(env.history.mints, 1, "a refusal never asks for another handoff");
});

test("recorded agent list opt-in forwards exactly once with scoped auth and preserves legacy defaults", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions`;
  const seen: URL[] = [];
  env.history.overrides.set("/v1/sessions", (_request, url) => {
    seen.push(url);
    return { body: { sessions: [{
      sessionId: "alpha-1", source: "codex", title: "Recorded title", models: ["recorded-model"],
      ...(url.searchParams.get("includeAgentName") === "recorded" ? { agentName: "example-agent" } : {}),
    }] } };
  });

  const legacy = await call(env.origin, `${base}?metadata=deferred`, { token });
  assert.equal(legacy.status, 200);
  assert.equal(seen[0]!.search, `?limit=50&workspace=${env.alpha}`);
  assert.equal(Object.hasOwn(legacy.body.items[0], "agentName"), false);
  const before = env.history.requests.length;
  const recorded = await call(env.origin, `${base}?metadata=deferred&agent=example-agent&includeAgentName=recorded`, { token });
  assert.equal(recorded.status, 200);
  assert.equal(recorded.body.items[0].agentName, "example-agent");
  assert.equal(recorded.body.items[0].title, "Recorded title");
  assert.deepEqual(recorded.body.items[0].models, ["recorded-model"]);
  assert.equal(recorded.headers.get("cache-control"), "no-store");
  assert.deepEqual(seen[1]!.searchParams.getAll("includeAgentName"), ["recorded"]);
  assert.equal(seen[1]!.searchParams.get("agent"), "example-agent");
  assert.equal(seen[1]!.searchParams.get("workspace"), env.alpha);
  const reads = env.history.requests.slice(before);
  assert.deepEqual(reads.map((entry) => entry.path), ["/v1/sessions"], "no catalog fan-out or extra handoff");
  assert.match(reads[0]!.token ?? "", /^rth_at_read_/);
  assert.notEqual(reads[0]!.token, token);
  assert.equal(env.history.mints, 1);

  const legacyAgain = await call(env.origin, `${base}?metadata=deferred`, { token });
  assert.deepEqual(legacyAgain.body, legacy.body);
  assert.equal(seen[2]!.search, seen[0]!.search);
});

test("recorded agent list opt-in rejects invalid or duplicate values before any upstream request", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/api/v1/workspaces/${env.alpha}/sessions`;
  const before = env.history.requests.length;
  for (const suffix of [
    "includeAgentName=", "includeAgentName=Recorded", "includeAgentName=false",
    "includeAgentName=must-not-echo", "includeAgentName=%20recorded%20", "includeAgentName=%0Arecorded",
    "includeAgentName=recorded&includeAgentName=recorded", "includeAgentName=recorded&includeAgentName=false",
  ]) {
    const refused = await call(env.origin, `${base}?${suffix}`, { token });
    assert.equal(refused.status, 400, suffix);
    assert.equal(refused.body.error, "invalid_request");
    assert.equal(refused.body.message, "Invalid session parameter: includeAgentName");
    assert(!JSON.stringify(refused.body).includes("must-not-echo"));
  }
  assert.equal(env.history.requests.length, before);
  assert.equal(env.history.mints, 0);
});

test("recorded agent metadata preserves member and upstream workspace attestation guards", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.memberId, env.alpha);
  const path = `/api/v1/workspaces/${env.alpha}/sessions?includeAgentName=recorded`;
  const before = env.history.requests.length;
  assert.equal((await call(env.origin, path)).status, 401);
  assert.equal((await call(env.origin, `/api/v1/workspaces/${env.beta}/sessions?includeAgentName=recorded`, { token })).status, 404);
  assert.equal((await call(env.origin, `${path}&workspace=${env.beta}`, { token })).status, 400);
  assert.equal(env.history.requests.length, before);
  env.history.overrides.set("/v1/sessions", () => ({
    headers: { "x-relayhistory-workspace-id": env.beta },
    body: { sessions: [{ sessionId: "beta-1", source: "codex", agentName: "private-foreign-name" }] },
  }));
  const refused = await call(env.origin, path, { token });
  assert.equal(refused.status, 502);
  assert(!JSON.stringify(refused.body).includes("private-foreign-name"));
});

test("recorded agent list opt-in requires the native read context and returns safe unsupported metadata", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  // Current loadConfig requires native; simulate an unsupported legacy route context.
  Reflect.deleteProperty(env.config, "sessionReadApi");
  const before = env.history.requests.length;
  const result = await call(env.origin, `/api/v1/workspaces/${env.alpha}/sessions?includeAgentName=recorded`, { token });
  assert.equal(result.status, 501);
  assert.equal(result.body.error, "unsupported_by_backend");
  assert.equal(result.body.reason, "param_includeAgentName");
  assert.equal(result.body.message, "The configured session backend does not serve this view");
  assert.equal(result.headers.get("cache-control"), "no-store");
  assert.equal(env.history.requests.length, before);
  assert.equal(env.history.mints, 0);
});

test("agent filter: passes one agent to the read API and reports what it applied", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions`;
  const seen: URL[] = [];
  let reply: { status?: number; body?: unknown; headers?: Record<string, string> } = {
    body: { sessions: [{ sessionId: "alpha-1", source: "codex" }] },
  };
  env.history.overrides.set("/v1/sessions", (_request, url) => {
    seen.push(url);
    return reply;
  });

  const exact = await call(env.origin, `${base}?agent=Example-Agent`, { token });
  assert.equal(exact.status, 200);
  assert.equal(seen[0]!.searchParams.get("agent"), "example-agent");
  assert.equal(seen[0]!.searchParams.has("q"), false);
  assert.deepEqual(
    { agent: exact.body.agent, ignoredAgents: exact.body.ignoredAgents, agentMatch: exact.body.agentMatch },
    { agent: "example-agent", ignoredAgents: [], agentMatch: null },
  );

  // Without parsing enabled, an @token is still ordinary search text.
  const plain = await call(env.origin, `${base}?q=${encodeURIComponent("@builder")}`, { token });
  assert.equal(plain.status, 200);
  assert.equal(plain.body.agent, undefined);
  assert.equal(env.history.requests.at(-1)!.query.q, "@builder");

  const count = seen.length;
  for (const [suffix, status, code] of [
    ["agent=a&agent=b", 400, "invalid_request"],
    ["agent=has%20space", 400, "invalid_request"],
    ["agent=ab*", 400, "agent_prefix_too_short"],
    [`agent=${"a".repeat(201)}`, 400, "invalid_request"],
  ] as const) {
    const refused = await call(env.origin, `${base}?${suffix}`, { token });
    assert.equal(refused.status, status, suffix);
    assert.equal(refused.body.error, code, suffix);
  }
  const combined = await call(env.origin, `${base}?agent=builder&q=deploy`, { token });
  assert.equal(combined.status, 501);
  assert.equal(combined.body.reason, "agent_with_text");
  assert.equal(seen.length, count);

  // An older backend matches `foo*` literally, so its empty page is not a result.
  reply = { body: { sessions: [] } };
  const unconfirmed = await call(env.origin, `${base}?agent=example*`, { token });
  assert.equal(unconfirmed.status, 501);
  assert.equal(unconfirmed.body.reason, "agent_prefix_not_supported");
  reply = { headers: { "x-sessions-read-agent-match": "prefix" }, body: { sessions: [] } };
  const prefix = await call(env.origin, `${base}?agent=example*`, { token });
  assert.equal(prefix.status, 200);
  assert.equal(prefix.body.agentMatch, "prefix");
  assert.equal(seen.at(-1)!.searchParams.get("agent"), "example*");

  reply = { status: 501, body: { error: "agent_filter_not_ready" } };
  const notReady = await call(env.origin, `${base}?agent=builder`, { token });
  assert.equal(notReady.status, 501);
  assert.equal(notReady.body.reason, "agent_filter_not_ready");
  reply = { status: 400, body: { error: "agent_prefix_too_broad", private: "must-not-echo" } };
  const broad = await call(env.origin, `${base}?agent=example*`, { token });
  assert.equal(broad.status, 400);
  assert.equal(broad.body.error, "agent_prefix_too_broad");
  assert(!JSON.stringify(broad.body).includes("must-not-echo"));
  reply = { status: 400, body: { error: { code: "agent_prefix_too_broad", reason: "private explanatory reason", message: "must-not-echo" } } };
  const nativeBroad = await call(env.origin, `${base}?agent=example*`, { token });
  assert.equal(nativeBroad.status, 400);
  assert.equal(nativeBroad.body.error, "agent_prefix_too_broad");
  assert(!JSON.stringify(nativeBroad.body).includes("private explanatory reason"));
  assert(!JSON.stringify(nativeBroad.body).includes("must-not-echo"));
  reply = { status: 400, body: { error: { code: "bad_request", message: "must-not-echo" } } };
  const unrelated = await call(env.origin, `${base}?agent=example*`, { token });
  assert.equal(unrelated.status, 502);
  assert(!JSON.stringify(unrelated.body).includes("must-not-echo"));
});

test("agent filter: with parsing on, @tokens select the agent and the first wins", async (t) => {
  const env = await setup(t, undefined, { agentTokens: true });
  const token = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/workspaces/${env.alpha}/sessions`;
  let last: URL | undefined;
  env.history.overrides.set("/v1/sessions", (_request, url) => {
    last = url;
    return { body: { sessions: [] } };
  });
  const listed = await call(env.origin, `${base}?q=${encodeURIComponent("@Builder @other")}`, { token });
  assert.equal(listed.status, 200);
  assert.equal(last!.searchParams.get("agent"), "builder");
  assert.equal(last!.searchParams.has("q"), false);
  assert.deepEqual(listed.body.ignoredAgents, ["other"]);

  const withText = await call(env.origin, `${base}?q=${encodeURIComponent("@builder deploy")}`, { token });
  assert.equal(withText.status, 501);
  assert.equal(withText.body.reason, "agent_with_text");

  const search = await call(env.origin, `${base}/search?q=${encodeURIComponent("@builder")}`, { token });
  assert.equal(search.status, 501);
  assert.equal(search.body.reason, "agent_filter_not_on_search");
});

test("agent names for autocomplete: members only, names only, hidden agents left out", async (t) => {
  const relaycastFetch = (async () => Response.json({ data: [
    { id: "1", name: "zeta", token: "must-not-echo", metadata: {} },
    { id: "2", name: "alpha", metadata: {} },
    { id: "3", name: "alpha", metadata: {} },
    { id: "4", name: "old-name", metadata: { renamed_to: "new-name" } },
  ] })) as typeof fetch;
  const env = await setup(t, undefined, { relaycastFetch });
  const token = await env.login(env.ownerId, env.alpha);
  const path = `/cloud/api/v1/workspaces/${env.alpha}/session-agent-names`;
  const listed = await call(env.origin, path, { token });
  assert.equal(listed.status, 200);
  assert.deepEqual(listed.body, { names: ["alpha", "zeta"] });
  assert.equal((await call(env.origin, path)).status, 401);
  assert.equal((await call(env.origin, `/cloud/api/v1/workspaces/${env.beta}/session-agent-names`, { token })).status, 404);

  // One already used above; the roster call spends a server-side key.
  for (let used = 1; used < 60; used += 1) assert.equal((await call(env.origin, path, { token })).status, 200);
  const limited = await call(env.origin, path, { token });
  assert.equal(limited.status, 429);
  assert.equal(limited.body.error, "rate_limited");
});

test("read API: redirects are refused and never followed", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  env.history.overrides.set("/v1/sessions", () => ({ status: 302, headers: { location: `${env.history.origin}/v1/events` } }));
  const result = await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions`, { token });
  assert.equal(result.status, 502);
  assert.deepEqual(env.history.requests.filter((entry) => entry.path.startsWith("/v1/")).map((entry) => entry.path), ["/v1/sessions"]);
});

test("read API: callers without an sh_at_ token read through the same handoff", async (t) => {
  const env = await setup(t);
  const read = await readWorkspaceHistory(env.config, {
    userId: env.ownerId, organizationId: env.organizationId,
    workspaceId: env.alpha, role: "owner", callerToken: "synthetic-admitted-oauth-token", readerKind: "mcp",
  }, "/v1/sessions", new URLSearchParams());
  assert.equal(read.status, "ok");
  if (read.status === "ok") assert.equal((read.body.sessions as any[])[0].sessionId, "alpha-1");
  assert.equal(env.history.handoffs.length, 1);
  assert.equal(env.history.handoffs[0]!.workspaceId, env.alpha);
});

test("read API: MCP reports an expired cursor with an explicit restart instruction", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const principal = await env.store.authenticateAccessToken(token);
  assert(principal);
  const read = historyReader(env.config, principal, {
    id: env.alpha, organizationId: env.organizationId, name: "alpha",
    relaycastWorkspaceId: "synthetic-relay", relaycastApiKey: "synthetic-key", role: principal.role,
  }, token);
  env.history.overrides.set("/v1/sessions", () => ({ status: 410, body: { error: "cursor_expired" } }));
  await assert.rejects(() => read("/v1/sessions?cursor=b96s1:opaque"), {
    name: "SharedSessionsToolError", message: "This session cursor has expired. Restart from the first page.",
  });
  const dashboard = await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions?cursor=b96s1:opaque`, { token });
  assert.equal(dashboard.status, 410);
  assert.deepEqual(dashboard.body, { error: "cursor_expired", message: "This session cursor has expired. Restart from the first page." });
});

test("recorded summaries preserve provenance and workspace isolation through the read handoff", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const upstream = "/v1/sessions/alpha-1/summary";
  const path = `/api/v1/workspaces/${env.alpha}/sessions/alpha-1/summary?source=codex&kind=short`;
  // The dashboard retains its existing projection, independent of MCP's 320-code-point bound.
  const ready = { status: "ready", kind: "short", summary: "Recorded model-written description. ".repeat(15), model: "recorded-model", builtAt: "2026-11-02T18:00:00Z", state: null };
  env.history.overrides.set(upstream, () => ({ body: { summary: ready } }));
  const response = await call(env.origin, path, { token });
  assert.equal(response.status, 200);
  // No titles route on this backend (404): the summary is unchanged, with no title.
  assert.deepEqual(response.body, { summary: ready, title: null });
  assert.ok(ready.summary.length > 320);
  assert.equal(response.headers.get("cache-control"), "no-store");
  const request = lastRequest(env.history.requests, (entry) => entry.path === upstream)!;
  assert.deepEqual(request.query, { source: "codex", kind: "short", workspace: env.alpha });
  // The read uses the internal issuer's read token, never the caller's own token.
  assert.match(request.token ?? "", /^rth_at_read_/);
  assert.notEqual(request.token, token);
  assert.equal(env.history.mints, 1);
  const count = env.history.requests.length;
  assert.equal((await call(env.origin, path)).status, 401);
  assert.equal((await call(env.origin, `/api/v1/workspaces/${env.beta}/sessions/alpha-1/summary?source=codex&kind=short`, { token })).status, 404);
  assert.equal((await call(env.origin, path + `&workspace=${env.beta}`, { token })).status, 400);
  assert.equal((await call(env.origin, path.replace("kind=short", "kind=long"), { token })).status, 400);
  assert.equal(env.history.requests.length, count);
});

test("recorded summaries fail closed on missing provenance, tenant attestation and read API errors", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const upstream = "/v1/sessions/alpha-1/summary";
  const path = `/api/v1/workspaces/${env.alpha}/sessions/alpha-1/summary?source=codex`;
  const ready = { status: "ready", kind: "short", summary: "private-recorded-description", model: "recorded-model", builtAt: "2026-11-02T18:00:00Z", state: null };
  for (const invalid of [{ ...ready, model: "" }, { ...ready, model: null }, { ...ready, builtAt: "invalid" }, { ...ready, summary: " " }, { ...ready, state: { state: "completed", classifiedAt: ready.builtAt } }]) {
    env.history.overrides.set(upstream, () => ({ body: { summary: invalid } }));
    const result = await call(env.origin, path, { token });
    assert.equal(result.status, 502);
    assert(!JSON.stringify(result.body).includes("private-recorded-description"));
  }
  for (const workspace of ["", env.beta]) {
    env.history.overrides.set(upstream, () => ({ headers: { "x-relayhistory-workspace-id": workspace }, body: { summary: ready } }));
    assert.equal((await call(env.origin, path, { token })).status, 502);
  }
  env.history.overrides.set(upstream, () => ({ body: { summary: { status: "empty", kind: "short", state: null } } }));
  assert.deepEqual((await call(env.origin, path, { token })).body, { summary: { status: "empty", kind: "short", state: null }, title: null });
  env.history.overrides.set(upstream, () => ({ status: 404, body: { error: "missing" } }));
  assert.deepEqual((await call(env.origin, path, { token })).body, { summary: { status: "empty", kind: "short", state: null }, title: null });
  const reads = () => env.history.requests.filter((entry) => entry.path === upstream).length;
  for (const status of [401, 403, 501, 503]) {
    env.history.overrides.set(upstream, () => ({ status, body: { error: { code: "unsupported_by_backend", reason: "summary_unqualified" } } }));
    const before = reads();
    const result = await call(env.origin, path, { token });
    assert.equal(result.status, status === 501 ? 501 : status === 503 ? 503 : 502);
    // A 401 evicts the cached read token and retries once with a fresh handoff.
    assert.equal(reads(), before + (status === 401 ? 2 : 1));
  }
});

// The summary's brief title, from the read API's /v1/sessions/titles.

const TITLES = "/v1/sessions/titles";
const titlePage = (title = "Fix inbox scrolling") => ({
  body: { titles: [{ source: "codex", sessionId: "alpha-1", title }], correlationId: "c" },
});
const readySummary = {
  status: "ready", kind: "short", summary: "The agent is fixing inbox scrolling.",
  model: "recorded-model", builtAt: "2026-11-02T18:00:00Z", state: null,
};
const emptySummary = { status: "empty", kind: "short", state: null };

test("summary title: read beside the summary for the caller's workspace, with one read token", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const path = `/api/v1/workspaces/${env.alpha}/sessions/alpha-1/summary?source=codex&kind=short`;
  env.history.overrides.set("/v1/sessions/alpha-1/summary", () => ({ body: { summary: readySummary } }));
  env.history.overrides.set(TITLES, () => titlePage());
  const response = await call(env.origin, path, { token });
  assert.equal(response.status, 200);
  assert.deepEqual(response.body, { summary: readySummary, title: "Fix inbox scrolling" });
  const titles = lastRequest(env.history.requests, (entry) => entry.path === TITLES)!;
  assert.deepEqual(titles.query, { key: "codex:alpha-1", workspace: env.alpha });
  assert.deepEqual(titles.workspaceParams, [env.alpha]);
  const summary = lastRequest(env.history.requests, (entry) => entry.path === "/v1/sessions/alpha-1/summary")!;
  // The two reads run together on one minted read session.
  assert.equal(env.history.mints, 1);
  assert.equal(titles.token, summary.token);
  assert.match(titles.token ?? "", /^rth_at_read_/);

  // The stored title is served while the summary is empty (a brief later
  // uploads made stale, which the summary read does not serve), or 404.
  env.history.overrides.set(TITLES, () => titlePage("Older title"));
  env.history.overrides.set("/v1/sessions/alpha-1/summary", () => ({ body: { summary: emptySummary } }));
  assert.deepEqual((await call(env.origin, path, { token })).body, { summary: emptySummary, title: "Older title" });
  env.history.overrides.set("/v1/sessions/alpha-1/summary", () => ({ status: 404, body: {} }));
  assert.deepEqual((await call(env.origin, path, { token })).body, { summary: emptySummary, title: "Older title" });
  // An in-band unsupported summary keeps its shape; the title stays beside it.
  env.history.overrides.set("/v1/sessions/alpha-1/summary", () => ({ body: { summary: { status: "unsupported" } } }));
  assert.deepEqual((await call(env.origin, path, { token })).body, { summary: { status: "unsupported" }, title: "Older title" });

  // Another workspace's path is refused before either read.
  const before = env.history.requests.length;
  const foreign = await call(env.origin, `/api/v1/workspaces/${env.beta}/sessions/beta-1/summary?source=claude`, { token });
  assert.equal(foreign.status, 404);
  assert.equal(env.history.requests.length, before);
});

test("summary title: a late 401 reuses the replacement read token", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const path = `/api/v1/workspaces/${env.alpha}/sessions/alpha-1/summary?source=codex`;
  let releaseTitle!: () => void;
  const retried = new Promise<void>(resolve => { releaseTitle = resolve; });
  let summaries = 0;
  let titles = 0;
  env.history.overrides.set("/v1/sessions/alpha-1/summary", () => {
    if (++summaries === 1) return { status: 401, body: {} };
    releaseTitle();
    return { body: { summary: readySummary } };
  });
  env.history.overrides.set(TITLES, () => ++titles === 1
    ? { status: 401, body: {}, waitFor: retried }
    : titlePage());
  const response = await call(env.origin, path, { token });
  assert.equal(response.status, 200);
  assert.deepEqual(response.body, { summary: readySummary, title: "Fix inbox scrolling" });
  assert.equal(summaries, 2);
  assert.equal(titles, 2);
  assert.equal(env.history.mints, 2);
});

test("summary title: null when titles are not served, never a worse summary", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const path = `/api/v1/workspaces/${env.alpha}/sessions/alpha-1/summary?source=codex`;
  env.history.overrides.set("/v1/sessions/alpha-1/summary", () => ({ body: { summary: readySummary } }));
  for (const upstream of [
    { status: 501, body: { error: { code: "unsupported_by_backend", reason: "brief_titles_workspace_not_enabled" } } },
    { status: 501, body: { error: { code: "unsupported_by_backend", reason: "brief_titles_not_migrated" } } },
    { status: 404, body: { error: { code: "not_found" } } },
    { body: { titles: [], correlationId: "c" } },
  ]) {
    env.history.overrides.set(TITLES, () => upstream);
    const response = await call(env.origin, path, { token });
    assert.equal(response.status, 200, JSON.stringify(upstream));
    assert.deepEqual(response.body, { summary: readySummary, title: null });
  }
  // A 501 keeps the cached read token.
  assert.equal(env.history.mints, 1);

  // A source that is no harness name has no titles key: no titles read.
  const titleReads = env.history.requests.filter((entry) => entry.path === TITLES).length;
  const odd = await call(env.origin, `/api/v1/workspaces/${env.alpha}/sessions/alpha-1/summary?source=Codex`, { token });
  assert.deepEqual(odd.body, { summary: readySummary, title: null });
  assert.equal(env.history.requests.filter((entry) => entry.path === TITLES).length, titleReads);

  // The summary's own outcome comes first: a 501 summary is a 501 whatever the title read says.
  env.history.overrides.set(TITLES, () => ({ body: { titles: "malformed" } }));
  env.history.overrides.set("/v1/sessions/alpha-1/summary", () => ({
    status: 501, body: { error: { code: "unsupported_by_backend", reason: "summary_not_configured" } },
  }));
  const unsupported = await call(env.origin, path, { token });
  assert.equal(unsupported.status, 501);
  assert.equal(unsupported.body.reason, "summary_not_configured");
});

test("summary title: a malformed, misattributed or failed titles read fails closed", async (t) => {
  const env = await setup(t);
  const token = await env.login(env.ownerId, env.alpha);
  const path = `/api/v1/workspaces/${env.alpha}/sessions/alpha-1/summary?source=codex`;
  env.history.overrides.set("/v1/sessions/alpha-1/summary", () => ({ body: { summary: readySummary } }));
  for (const titles of [
    [{ source: "codex", sessionId: "beta-1", title: "Beta secret" }],
    [{ source: "claude", sessionId: "alpha-1", title: "Beta secret" }],
    [{ source: "codex", sessionId: "alpha-1", title: "A" }, { source: "codex", sessionId: "alpha-1", title: "B" }],
    [{ source: "codex", sessionId: "alpha-1", title: " " }],
    [{ source: "codex", sessionId: "alpha-1", title: "x".repeat(91) }],
    "not-a-list",
  ]) {
    env.history.overrides.set(TITLES, () => ({ body: { titles } }));
    const result = await call(env.origin, path, { token });
    assert.equal(result.status, 502, JSON.stringify(titles));
    assert(!JSON.stringify(result.body).includes("Beta secret"));
    assert(!JSON.stringify(result.body).includes("inbox scrolling"));
  }
  for (const attestation of [env.beta, ""]) {
    env.history.overrides.set(TITLES, () => ({ ...titlePage(), headers: { "x-relayhistory-workspace-id": attestation } }));
    assert.equal((await call(env.origin, path, { token })).status, 502, `attestation=${attestation}`);
  }
  // The same read API refusing or unavailable answers as the summary would.
  env.history.overrides.set(TITLES, () => ({ status: 503, body: {} }));
  assert.equal((await call(env.origin, path, { token })).status, 503);
  env.history.overrides.set(TITLES, () => ({ status: 400, body: { error: { code: "bad_request" } } }));
  assert.equal((await call(env.origin, path, { token })).status, 502);
});

// Usage page (docs/usage.md): owner-only, counts only.

const USAGE_ON: SelectedFeatures = { ...NO_FEATURES, usage: true };

function dailyActivity(total: (date: string) => number) {
  return (_request: IncomingMessage, url: URL) => {
    const since = Date.parse(url.searchParams.get("since")!);
    const until = Date.parse(url.searchParams.get("until")!);
    const days = [];
    for (let at = since; at <= until; at += 86_400_000) {
      const date = new Date(at).toISOString().slice(0, 10);
      days.push({ date, total: total(date), bySource: { codex: total(date) } });
    }
    return { body: { days } };
  };
}

/** Counters are written off the request path; poll until `ready` holds. */
async function usageUntil(
  origin: string,
  path: string,
  token: string,
  ready: (body: Record<string, any>) => boolean,
) {
  let last: Awaited<ReturnType<typeof call>> | undefined;
  for (let attempt = 0; attempt < 50; attempt += 1) {
    last = await call(origin, path, { token });
    if (last.status !== 200 || ready(last.body)) return last;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return last!;
}

test("usage: an owner gets daily counts from the session directory and Control counters", async (t) => {
  const env = await setup(t, undefined, { features: USAGE_ON });
  env.history.overrides.set("/v1/sessions/activity", dailyActivity((date) => date === "2026-11-02" ? 4 : 1));
  env.history.overrides.set("/v1/sessions/summaries/activity", dailyActivity((date) => date === "2026-11-01" ? 2 : 0));
  const owner = await env.login(env.ownerId, env.alpha);
  const member = await env.login(env.memberId, env.alpha);
  // Two first-page searches count; a later page of the same search does not.
  assert.equal((await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions/search?q=fix`, { token: member })).status, 200);
  assert.equal((await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions?q=fix`, { token: owner })).status, 200);
  assert.equal((await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions/search?q=fix&cursor=next`, { token: member })).status, 200);
  assert.equal((await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions`, { token: owner })).status, 200);

  const path = `/cloud/api/v1/organizations/${env.organizationId}/usage?days=7`;
  const result = await usageUntil(env.origin, path, owner, (body) =>
    body.usage.totals.searches === 2 && body.usage.totals.activeUsers === 2);
  assert.equal(result.status, 200);
  assert.equal(result.headers.get("cache-control"), "no-store");
  const usage = result.body.usage;
  assert.deepEqual(usage.range, { days: 7, from: "2026-10-27", to: "2026-11-02" });
  assert.equal(usage.days.length, 7);
  // The owner reads both workspaces (alpha and beta): 1 + 1 per day, 4 + 4 today.
  assert.deepEqual(usage.days.at(-1), { date: "2026-11-02", activeUsers: 2, sessionsUploaded: 8, searches: 2, summaries: 0 });
  assert.deepEqual(usage.days[0], { date: "2026-10-27", activeUsers: 0, sessionsUploaded: 2, searches: 0, summaries: 0 });
  assert.deepEqual(usage.totals, { activeUsers: 2, sessionsUploaded: 20, searches: 2, summaries: 4 });
  assert.deepEqual(usage.unavailable, []);
  const reads = env.history.requests.filter((entry) => entry.path === "/v1/sessions/activity");
  assert.deepEqual(new Set(reads.map((entry) => entry.query.workspace)), new Set([env.alpha, env.beta]));
  assert.equal(reads.at(-1)!.query.since, "2026-10-27T00:00:00.000Z");
  assert.equal(reads.at(-1)!.query.until, "2026-11-02T20:00:00.000Z");
});

test("usage: no identities, emails, names or the install secret in the response", async (t) => {
  const env = await setup(t, undefined, { features: USAGE_ON });
  env.history.overrides.set("/v1/sessions/activity", dailyActivity(() => 1));
  const owner = await env.login(env.ownerId, env.alpha);
  const result = await usageUntil(env.origin, `/cloud/api/v1/organizations/${env.organizationId}/usage`, owner,
    (body) => body.usage.totals.activeUsers === 1);
  assert.equal(result.status, 200);
  assert.deepEqual(Object.keys(result.body.usage).sort(), ["days", "range", "totals", "unavailable"]);
  for (const day of result.body.usage.days) {
    assert.deepEqual(Object.keys(day).sort(), ["activeUsers", "date", "searches", "sessionsUploaded", "summaries"]);
  }
  const text = JSON.stringify(result.body);
  const { rows: [state] } = await env.database.query<{ salt: string }>("SELECT salt FROM usage_state");
  const { rows: hashes } = await env.database.query<{ user_hash: string }>("SELECT user_hash FROM usage_daily_users");
  assert.ok(state && hashes.length === 1);
  for (const secret of [
    "owner@example.test", "member@example.test", "Owner", "Member", env.ownerId, env.memberId,
    env.alpha, env.beta, state.salt, hashes[0]!.user_hash,
  ]) {
    assert.equal(text.includes(secret), false, `response leaks ${secret}`);
  }
  // Stored rows are keyed by an HMAC under the install secret, never the user id.
  assert.notEqual(hashes[0]!.user_hash, env.ownerId);
});

test("usage: only an owner; admin, member and the bootstrap operator get 403", async (t) => {
  const env = await setup(t, undefined, { features: USAGE_ON });
  const admin = await call(env.origin, `/api/v1/organizations/${env.organizationId}/memberships`, {
    method: "POST",
    token: env.bootstrapToken,
    body: { email: "admin@example.test", name: "Admin", role: "admin" },
  });
  assert.equal(admin.status, 200);
  const path = `/cloud/api/v1/organizations/${env.organizationId}/usage`;
  for (const token of [
    await env.login(admin.body.userId, env.alpha),
    await env.login(env.memberId, env.alpha),
    env.bootstrapToken,
  ]) {
    const refused = await call(env.origin, path, { token });
    assert.equal(refused.status, 403);
    assert.equal(refused.body.error, "forbidden");
    assert.equal(refused.body.usage, undefined);
  }
  assert.equal((await call(env.origin, path)).status, 401);
  const owner = await env.login(env.ownerId, env.alpha);
  assert.equal((await call(env.origin, `/cloud/api/v1/organizations/00000000-0000-4000-8000-000000000000/usage`, { token: owner })).status, 404);
});

test("usage: off by default, with nothing recorded", async (t) => {
  const env = await setup(t);
  const owner = await env.login(env.ownerId, env.alpha);
  assert.equal((await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions/search?q=fix`, { token: owner })).status, 200);
  const refused = await call(env.origin, `/cloud/api/v1/organizations/${env.organizationId}/usage`, { token: owner });
  assert.equal(refused.status, 403);
  assert.equal(refused.body.error, "feature_not_enabled");
  const capabilities = await call(env.origin, "/cloud/api/v1/capabilities", { token: owner });
  assert.equal(capabilities.body.capabilities.usage, false);
  await new Promise((resolve) => setTimeout(resolve, 50));
  for (const table of ["usage_daily_users", "usage_daily_counters", "usage_state"]) {
    const { rows } = await env.database.query<{ n: number }>(`SELECT count(*)::int AS n FROM ${table}`);
    assert.equal(rows[0]!.n, 0, table);
  }
});

test("usage: empty state is zeros, and an unreadable source is null, never zero", async (t) => {
  const env = await setup(t, undefined, { features: USAGE_ON });
  env.history.overrides.set("/v1/sessions/activity", dailyActivity(() => 0));
  const owner = await env.login(env.ownerId, env.alpha);
  const path = `/cloud/api/v1/organizations/${env.organizationId}/usage?days=90`;
  const empty = await usageUntil(env.origin, path, owner, (body) => body.usage.totals.activeUsers === 1);
  assert.equal(empty.status, 200);
  assert.equal(empty.body.usage.days.length, 90);
  assert.deepEqual(empty.body.usage.range, { days: 90, from: "2026-08-05", to: "2026-11-02" });
  // The fake read API does not serve summaries (404): unavailable, not zero.
  assert.deepEqual(empty.body.usage.totals, { activeUsers: 1, sessionsUploaded: 0, searches: 0, summaries: null });
  assert.deepEqual(empty.body.usage.unavailable, ["summaries"]);
  assert.equal(empty.body.usage.days[0].summaries, null);

  // A page missing a day (or with days out of order) is not a complete answer.
  env.history.overrides.set("/v1/sessions/activity", (request, url) => {
    const full = dailyActivity(() => 1)(request, url);
    return { body: { days: full.body.days.slice(1) } };
  });
  const partial = await call(env.origin, path, { token: owner });
  assert.equal(partial.status, 200);
  assert.equal(partial.body.usage.totals.sessionsUploaded, null);
  assert.equal(partial.body.usage.days[5].sessionsUploaded, null);

  env.history.overrides.set("/v1/sessions/activity", () => ({ status: 503, body: { error: { code: "not_configured" } } }));
  const degraded = await call(env.origin, path, { token: owner });
  assert.equal(degraded.status, 200);
  assert.equal(degraded.body.usage.totals.sessionsUploaded, null);
  assert.deepEqual(degraded.body.usage.unavailable, ["sessionsUploaded", "summaries"]);
});

test("usage: the range is 7, 30 or 90 days ending today", async (t) => {
  const env = await setup(t, undefined, { features: USAGE_ON });
  env.history.overrides.set("/v1/sessions/activity", dailyActivity(() => 0));
  const owner = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/organizations/${env.organizationId}/usage`;
  const defaulted = await call(env.origin, base, { token: owner });
  assert.equal(defaulted.status, 200);
  assert.deepEqual(defaulted.body.usage.range, { days: 30, from: "2026-10-04", to: "2026-11-02" });
  for (const query of ["days=0", "days=14", "days=365", "days=-7", "days=abc", "days=7&days=30", "days=7&from=2026-01-01", "from=2026-01-01"]) {
    const refused = await call(env.origin, `${base}?${query}`, { token: owner });
    assert.equal(refused.status, 400, query);
    assert.equal(refused.body.error, "invalid_request", query);
  }
});

test("usage: any route that authenticates a token counts its user (not only the API helper)", async (t) => {
  const env = await setup(t, undefined, { features: USAGE_ON });
  const owner = await env.login(env.ownerId, env.alpha);
  const member = await env.login(env.memberId, env.alpha);
  // Desktop, MCP and dashboard account routes authenticate through the store directly.
  assert.ok(await env.store.authenticateAccessToken(member));
  // So does introspection of a live token by ingest or the read API.
  assert.ok(await env.store.introspectAccessToken(member));
  const result = await usageUntil(env.origin, `/cloud/api/v1/organizations/${env.organizationId}/usage?days=7`, owner,
    (body) => body.usage.totals.activeUsers === 2);
  assert.equal(result.body.usage.totals.activeUsers, 2);
  const { rows } = await env.database.query<{ n: number }>("SELECT count(*)::int AS n FROM usage_daily_users");
  assert.equal(rows[0]!.n, 2);
});

// Usage People drill-down (docs/usage.md, "People"): owner-only, per member, audited.

const PEOPLE_ON: SelectedFeatures = { ...NO_FEATURES, usage: true, usage_people: true };

/** A read API /v1/sessions double that honours `user`, `cursor` and the lastTs bounds. */
function peopleSessions(env: Awaited<ReturnType<typeof setup>>, rows: Array<{
  sessionId: string; workspaceId: string; userIds: string[]; lastTs: string; title?: string; projectId?: string;
}>) {
  env.history.overrides.set("/v1/sessions", (_request, url) => {
    const workspace = url.searchParams.get("workspace");
    const user = url.searchParams.get("user");
    const after = Date.parse(url.searchParams.get("lastTsAfter")!);
    const before = Date.parse(url.searchParams.get("lastTsBefore")!);
    const limit = Number(url.searchParams.get("limit"));
    // The real directory list refuses more than 200 (501 `limit`).
    if (!(limit >= 1 && limit <= 200)) return { status: 501, body: { error: { code: "unsupported", reason: "limit" } } };
    const offset = Number(url.searchParams.get("cursor") ?? "0");
    const matching = rows
      .filter((row) => row.workspaceId === workspace && (!user || row.userIds.includes(user)))
      .filter((row) => Date.parse(row.lastTs) >= after && Date.parse(row.lastTs) <= before)
      .sort((a, b) => Date.parse(b.lastTs) - Date.parse(a.lastTs));
    const page = matching.slice(offset, offset + limit);
    return {
      body: {
        sessions: page.map((row) => ({
          sessionId: row.sessionId, source: "claude", userIds: row.userIds, projectId: row.projectId ?? null,
          title: row.title ?? null, firstTs: row.lastTs, lastTs: row.lastTs, agentName: "reviewer",
        })),
        nextCursor: offset + limit < matching.length ? String(offset + limit) : null,
      },
    };
  });
}

test("usage people: owner sees members with session counts, searches and last active", async (t) => {
  const env = await setup(t, undefined, { features: PEOPLE_ON });
  peopleSessions(env, [
    { sessionId: "a1", workspaceId: env.alpha, userIds: [env.memberId], lastTs: "2026-11-02T10:00:00.000Z", projectId: "relay" },
    { sessionId: "a2", workspaceId: env.alpha, userIds: [env.memberId], lastTs: "2026-11-01T10:00:00.000Z", projectId: "relay" },
    { sessionId: "b1", workspaceId: env.beta, userIds: [env.ownerId, env.memberId], lastTs: "2026-10-30T10:00:00.000Z", projectId: "docs" },
    // Outside the 7-day range.
    { sessionId: "old", workspaceId: env.alpha, userIds: [env.memberId], lastTs: "2026-09-01T10:00:00.000Z" },
  ]);
  const owner = await env.login(env.ownerId, env.alpha);
  const member = await env.login(env.memberId, env.alpha);
  assert.equal((await call(env.origin, `/cloud/api/v1/workspaces/${env.alpha}/sessions/search?q=fix`, { token: member })).status, 200);
  const path = `/cloud/api/v1/organizations/${env.organizationId}/usage/people?days=7`;
  let result = await call(env.origin, path, { token: owner });
  for (let i = 0; i < 50 && result.body.people?.members?.find((m: any) => m.userId === env.memberId)?.searches !== 1; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 20));
    result = await call(env.origin, path, { token: owner });
  }
  assert.equal(result.status, 200);
  assert.deepEqual(result.body.people.range, { days: 7, from: "2026-10-27", to: "2026-11-02" });
  assert.equal(result.body.people.truncated, false);
  const [first, second] = result.body.people.members;
  assert.deepEqual(first, {
    userId: env.memberId, name: "Member", email: "member@example.test", role: "member",
    sessionsUploaded: 3, searches: 1, lastActiveAt: "2026-11-02T20:00:00.000Z", lastSessionAt: "2026-11-02T10:00:00.000Z",
    topProjects: [{ name: "relay", sessions: 2 }, { name: "docs", sessions: 1 }],
  });
  assert.equal(second.userId, env.ownerId);
  assert.equal(second.sessionsUploaded, 1);
});

test("usage people: drill-down lists a member's sessions with recorded summaries and writes an audit row", async (t) => {
  const env = await setup(t, undefined, { features: PEOPLE_ON });
  const rows = Array.from({ length: 25 }, (_, index) => ({
    sessionId: `s${index}`, workspaceId: env.alpha, userIds: [env.memberId],
    lastTs: new Date(Date.parse("2026-11-02T19:00:00.000Z") - index * 3_600_000).toISOString(),
    title: `Task ${index}`, projectId: "relay",
  }));
  rows.push({ sessionId: "other", workspaceId: env.alpha, userIds: [env.ownerId], lastTs: "2026-11-02T18:30:00.000Z", title: "Owner work", projectId: "relay" });
  peopleSessions(env, rows);
  const recordedText = "Fixed the login flow. ".repeat(25);
  assert.ok(recordedText.length > 320, "People keeps its existing short-summary projection");
  env.history.overrides.set("/v1/sessions/s0/summary", () => ({
    body: { summary: { status: "ready", kind: "short", summary: recordedText, model: "m", builtAt: "2026-11-02T19:05:00.000Z", state: null } },
  }));
  const owner = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/organizations/${env.organizationId}/usage/people/${env.memberId}/sessions?days=7`;
  const first = await call(env.origin, base, { token: owner });
  assert.equal(first.status, 200);
  assert.deepEqual(first.body.person, { userId: env.memberId, name: "Member", email: "member@example.test", role: "member" });
  assert.equal(first.body.sessions.length, 20);
  assert.deepEqual(first.body.sessions[0], {
    sessionId: "s0", source: "claude", workspaceId: env.alpha, title: "Task 0", project: "relay", agentName: "reviewer",
    firstTs: rows[0]!.lastTs, lastTs: rows[0]!.lastTs, summary: recordedText,
  });
  assert.equal(first.body.sessions[1].summary, null);
  assert.ok(first.body.sessions.every((session: any) => session.sessionId !== "other"));
  assert.deepEqual(first.body.rollup.projects, [{ name: "relay", sessions: 20 }]);
  assert.equal(first.body.rollup.titles[0], "Task 0");
  assert.ok(first.body.nextCursor);
  const second = await call(env.origin, `${base}&cursor=${encodeURIComponent(first.body.nextCursor)}`, { token: owner });
  assert.equal(second.status, 200);
  // The 25 member sessions in alpha; beta has none.
  assert.deepEqual(second.body.sessions.map((session: any) => session.sessionId), ["s20", "s21", "s22", "s23", "s24"]);
  assert.equal(second.body.rollup, null);
  assert.equal(second.body.nextCursor, null);
  const reads = env.history.requests.filter((entry) => entry.path === "/v1/sessions");
  assert.ok(reads.every((entry) => entry.query.user === env.memberId || entry.query.user === undefined));

  // One audit row per drill-down (first page only), visible to owners.
  const audit = await call(env.origin, `/cloud/api/v1/organizations/${env.organizationId}/usage/people/audit`, { token: owner });
  assert.equal(audit.status, 200);
  // Every page is audited, newest first.
  assert.equal(audit.body.events.length, 2);
  assert.deepEqual(audit.body.events.map((event: any) => ({ ...event, createdAt: undefined })).sort((a: any, b: any) => a.page.localeCompare(b.page)), [
    { viewerUserId: env.ownerId, viewerName: "Owner", subjectUserId: env.memberId, subjectName: "Member", days: 7, page: "first", createdAt: undefined },
    { viewerUserId: env.ownerId, viewerName: "Owner", subjectUserId: env.memberId, subjectName: "Member", days: 7, page: "next", createdAt: undefined },
  ]);
  const { rows: auditRows } = await env.database.query<{ action: string; workspace_id: string | null }>(
    "SELECT action, workspace_id FROM admin_audit_events WHERE action = 'usage.people.viewed'");
  // Organization-level: not listed by a workspace admin's audit view.
  assert.deepEqual(auditRows, [
    { action: "usage.people.viewed", workspace_id: null }, { action: "usage.people.viewed", workspace_id: null },
  ]);

  // A hand-made "first page" cursor is still audited.
  const forged = Buffer.from(JSON.stringify({ s: [{ c: null, k: 0, d: false }, { c: null, k: 0, d: false }] })).toString("base64url");
  const forgedRead = await call(env.origin, `${base}&cursor=${forged}`, { token: owner });
  assert.equal(forgedRead.status, 200);
  const { rows: afterForged } = await env.database.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM admin_audit_events WHERE action = 'usage.people.viewed'");
  assert.equal(afterForged[0]!.n, 3);
});

test("usage people: owner-only, its own flag, unknown members and bad input", async (t) => {
  const env = await setup(t, undefined, { features: PEOPLE_ON });
  peopleSessions(env, []);
  const admin = await call(env.origin, `/api/v1/organizations/${env.organizationId}/memberships`, {
    method: "POST", token: env.bootstrapToken, body: { email: "admin@example.test", name: "Admin", role: "admin" },
  });
  const base = `/cloud/api/v1/organizations/${env.organizationId}/usage/people`;
  for (const token of [await env.login(admin.body.userId, env.alpha), await env.login(env.memberId, env.alpha), env.bootstrapToken]) {
    for (const path of [base, `${base}/${env.ownerId}/sessions`, `${base}/audit`]) {
      const refused = await call(env.origin, path, { token });
      assert.equal(refused.status, 403, path);
      assert.equal(refused.body.error, "forbidden");
    }
  }
  const { rows } = await env.database.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM admin_audit_events WHERE action = 'usage.people.viewed'");
  assert.equal(rows[0]!.n, 0);

  const owner = await env.login(env.ownerId, env.alpha);
  assert.equal((await call(env.origin, `${base}/00000000-0000-4000-8000-000000000001/sessions`, { token: owner })).status, 404);
  for (const query of ["days=14", "days=7&days=30", "cursor=x", "foo=1"]) {
    assert.equal((await call(env.origin, `${base}?${query}`, { token: owner })).status, 400, query);
  }
  assert.equal((await call(env.origin, `${base}/${env.memberId}/sessions?cursor=not-a-cursor`, { token: owner })).status, 400);
  const empty = await call(env.origin, `${base}/${env.memberId}/sessions`, { token: owner });
  assert.deepEqual([empty.status, empty.body.sessions, empty.body.nextCursor], [200, [], null]);

  // usage alone does not serve People, and nothing is written for it.
  const v1Only = await setup(t, undefined, { features: USAGE_ON });
  const v1Owner = await v1Only.login(v1Only.ownerId, v1Only.alpha);
  const refused = await call(v1Only.origin, `/cloud/api/v1/organizations/${v1Only.organizationId}/usage/people`, { token: v1Owner });
  assert.deepEqual([refused.status, refused.body.error], [403, "feature_not_enabled"]);
  await call(v1Only.origin, `/cloud/api/v1/workspaces/${v1Only.alpha}/sessions/search?q=x`, { token: v1Owner });
  await new Promise((resolve) => setTimeout(resolve, 50));
  const { rows: written } = await v1Only.database.query<{ n: number }>("SELECT count(*)::int AS n FROM usage_people_daily");
  assert.equal(written[0]!.n, 0);
});

test("usage people: an unreadable session backend is unavailable, never zero", async (t) => {
  const env = await setup(t, undefined, { features: PEOPLE_ON });
  env.history.overrides.set("/v1/sessions", () => ({ status: 503, body: { error: { code: "not_configured" } } }));
  const owner = await env.login(env.ownerId, env.alpha);
  const result = await call(env.origin, `/cloud/api/v1/organizations/${env.organizationId}/usage/people`, { token: owner });
  assert.equal(result.status, 200);
  assert.deepEqual(result.body.people.unavailable, ["sessionsUploaded"]);
  assert.ok(result.body.people.members.every((member: any) => member.sessionsUploaded === null));
});

test("usage people: the drill-down merges workspaces newest first", async (t) => {
  const env = await setup(t, undefined, { features: PEOPLE_ON });
  const hour = 3_600_000;
  const at = (hours: number) => new Date(Date.parse("2026-11-02T19:00:00.000Z") - hours * hour).toISOString();
  // alpha (created first) holds 25 older sessions; beta holds the newest one and one in the middle.
  const rows = Array.from({ length: 25 }, (_, index) => ({
    sessionId: `a${index}`, workspaceId: env.alpha, userIds: [env.memberId], lastTs: at(2 + index),
  }));
  rows.push({ sessionId: "b-newest", workspaceId: env.beta, userIds: [env.memberId], lastTs: at(0) });
  rows.push({ sessionId: "b-middle", workspaceId: env.beta, userIds: [env.memberId], lastTs: at(10.5) });
  peopleSessions(env, rows);
  const owner = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/organizations/${env.organizationId}/usage/people/${env.memberId}/sessions?days=7`;
  const seen: string[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < 5; page += 1) {
    const result: Awaited<ReturnType<typeof call>> = await call(env.origin, cursor ? `${base}&cursor=${encodeURIComponent(cursor)}` : base, { token: owner });
    assert.equal(result.status, 200);
    seen.push(...result.body.sessions.map((session: any) => session.sessionId));
    cursor = result.body.nextCursor;
    if (!cursor) break;
  }
  const expected = [...rows].sort((a, b) => Date.parse(b.lastTs) - Date.parse(a.lastTs)).map((row) => row.sessionId);
  assert.deepEqual(seen, expected);
  assert.equal(seen[0], "b-newest");
});

test("usage people: every read API list page stays within the directory's 200 limit", async (t) => {
  const env = await setup(t, undefined, { features: PEOPLE_ON });
  // 450 sessions in alpha: the aggregate needs three pages of at most 200.
  const rows = Array.from({ length: 450 }, (_, index) => ({
    sessionId: `m${index}`, workspaceId: env.alpha, userIds: [env.memberId],
    lastTs: new Date(Date.parse("2026-11-02T19:00:00.000Z") - index * 60_000).toISOString(),
  }));
  peopleSessions(env, rows);
  const owner = await env.login(env.ownerId, env.alpha);
  const people = await call(env.origin, `/cloud/api/v1/organizations/${env.organizationId}/usage/people?days=7`, { token: owner });
  assert.equal(people.status, 200);
  assert.deepEqual(people.body.people.unavailable, []);
  // No aggregate (404, one call) and then two list pages of 200 fill the
  // three-call budget: a lower bound, marked as such.
  assert.equal(people.body.people.members.find((member: any) => member.userId === env.memberId).sessionsUploaded, 400);
  assert.equal(people.body.people.truncated, true);
  assert.equal(people.body.people.source, "sample");
  // Page through the drill-down far enough to grow each read.
  const base = `/cloud/api/v1/organizations/${env.organizationId}/usage/people/${env.memberId}/sessions?days=7`;
  let cursor: string | null = null;
  let seen = 0;
  for (let page = 0; page < 12; page += 1) {
    const result: Awaited<ReturnType<typeof call>> = await call(env.origin, cursor ? `${base}&cursor=${encodeURIComponent(cursor)}` : base, { token: owner });
    assert.equal(result.status, 200);
    seen += result.body.sessions.length;
    cursor = result.body.nextCursor;
    if (!cursor) break;
  }
  assert.equal(seen, 240);
  const limits = env.history.requests.filter((entry) => entry.path === "/v1/sessions").map((entry) => Number(entry.query.limit));
  assert.ok(limits.length > 0 && limits.every((limit) => limit >= 1 && limit <= 200), `limits ${limits}`);
});

/** A read API /v1/sessions/users double: one GROUP BY per workspace, optionally slow. */
function peopleAggregate(env: Awaited<ReturnType<typeof setup>>, rows: Array<{
  sessionId: string; workspaceId: string; userIds: string[]; lastTs: string; projectId?: string;
}>, delayMs = 0) {
  env.history.overrides.set("/v1/sessions/users", (_request, url) => {
    const workspace = url.searchParams.get("workspace");
    const after = Date.parse(url.searchParams.get("lastTsAfter")!);
    const before = Date.parse(url.searchParams.get("lastTsBefore")!);
    const users = new Map<string, { sessions: number; lastSessionAt: string; projects: Map<string, number> }>();
    for (const row of rows) {
      if (row.workspaceId !== workspace || Date.parse(row.lastTs) < after || Date.parse(row.lastTs) > before) continue;
      for (const userId of new Set(row.userIds)) {
        const entry = users.get(userId) ?? { sessions: 0, lastSessionAt: row.lastTs, projects: new Map() };
        entry.sessions += 1;
        if (Date.parse(row.lastTs) > Date.parse(entry.lastSessionAt)) entry.lastSessionAt = row.lastTs;
        if (row.projectId) entry.projects.set(row.projectId, (entry.projects.get(row.projectId) ?? 0) + 1);
        users.set(userId, entry);
      }
    }
    const body = {
      users: [...users.entries()].map(([userId, entry]) => ({
        userId, sessions: entry.sessions, lastSessionAt: entry.lastSessionAt,
        topProjects: [...entry.projects.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([name, sessions]) => ({ name, sessions })),
      })),
      truncated: false,
    };
    return delayMs ? { body, delayMs } as any : { body };
  });
}

test("usage people: the read API aggregate gives exact counts in one call per workspace", async (t) => {
  const env = await setup(t, undefined, { features: PEOPLE_ON });
  const rows = Array.from({ length: 900 }, (_, index) => ({
    sessionId: `x${index}`, workspaceId: index % 3 === 0 ? env.beta : env.alpha,
    userIds: index % 2 === 0 ? [env.memberId] : [env.ownerId],
    lastTs: new Date(Date.parse("2026-11-02T19:00:00.000Z") - index * 60_000).toISOString(), projectId: "relay",
  }));
  peopleSessions(env, rows);
  peopleAggregate(env, rows);
  const owner = await env.login(env.ownerId, env.alpha);
  const path = `/cloud/api/v1/organizations/${env.organizationId}/usage/people?days=7`;
  const result = await call(env.origin, path, { token: owner });
  assert.equal(result.status, 200);
  assert.equal(result.body.people.source, "aggregate");
  assert.equal(result.body.people.truncated, false);
  const byId = Object.fromEntries(result.body.people.members.map((m: any) => [m.userId, m]));
  assert.equal(byId[env.memberId].sessionsUploaded, 450);
  assert.equal(byId[env.ownerId].sessionsUploaded, 450);
  assert.deepEqual(byId[env.memberId].topProjects, [{ name: "relay", sessions: 450 }]);
  const upstream = () => env.history.requests.filter((entry) => entry.path.startsWith("/v1/sessions")).length;
  // alpha + beta: two aggregate calls and no list pages.
  assert.equal(upstream(), 2);
  assert.equal(env.history.requests.filter((entry) => entry.path === "/v1/sessions").length, 0);
  // Cached for five minutes: a reload makes no read API call.
  const before = upstream();
  assert.equal((await call(env.origin, path, { token: owner })).status, 200);
  assert.equal(upstream(), before);
});

test("usage people: load: 10k sessions, 50 users, bounded calls and p95 under 500ms", async (t) => {
  const env = await setup(t, undefined, { features: PEOPLE_ON });
  const users = Array.from({ length: 50 }, (_, index) => index === 0 ? env.memberId : `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`);
  const rows = Array.from({ length: 10_000 }, (_, index) => ({
    sessionId: `l${index}`, workspaceId: index % 2 === 0 ? env.alpha : env.beta, userIds: [users[index % 50]!],
    lastTs: new Date(Date.parse("2026-11-02T19:00:00.000Z") - (index % 5000) * 100_000).toISOString(), projectId: `p${index % 7}`,
  }));
  peopleSessions(env, rows);
  const owner = await env.login(env.ownerId, env.alpha);
  const path = `/cloud/api/v1/organizations/${env.organizationId}/usage/people?days=30`;
  const upstream = () => env.history.requests.filter((entry) => entry.path.startsWith("/v1/sessions")).length;
  for (const mode of ["sample", "aggregate"] as const) {
    if (mode === "aggregate") peopleAggregate(env, rows);
    const timings: number[] = [];
    for (let run = 0; run < 20; run += 1) {
      forgetPeopleCache(env.config);
      const before = upstream();
      const started = performance.now();
      const result = await call(env.origin, path, { token: owner });
      timings.push(performance.now() - started);
      assert.equal(result.status, 200);
      assert.ok(upstream() - before <= PEOPLE_MAX_UPSTREAM_CALLS, `${mode}: ${upstream() - before} read API calls`);
      assert.equal(result.body.people.source, mode);
      assert.equal(result.body.people.truncated, mode === "sample");
    }
    timings.sort((a, b) => a - b);
    const p95 = timings[Math.ceil(timings.length * 0.95) - 1]!;
    assert.ok(p95 < 500, `${mode} p95 ${p95.toFixed(1)}ms`);
  }
  const limits = env.history.requests.filter((entry) => entry.path === "/v1/sessions").map((entry) => Number(entry.query.limit));
  assert.ok(limits.every((limit) => limit <= 200));
});

test("usage people: a slow read API stops at the time budget with partial counts", async (t) => {
  const env = await setup(t, undefined, { features: PEOPLE_ON });
  const rows = [{ sessionId: "s", workspaceId: env.alpha, userIds: [env.memberId], lastTs: "2026-11-02T10:00:00.000Z" }];
  peopleSessions(env, rows);
  peopleAggregate(env, rows, 2_500);
  const owner = await env.login(env.ownerId, env.alpha);
  const started = performance.now();
  const result = await call(env.origin, `/cloud/api/v1/organizations/${env.organizationId}/usage/people`, { token: owner });
  const elapsed = performance.now() - started;
  assert.equal(result.status, 200);
  assert.equal(result.body.people.truncated, true);
  assert.ok(elapsed < 2_400, `took ${elapsed.toFixed(0)}ms`);
});

test("usage people: a workspace that ends on a full 200-session page still pages on", async (t) => {
  const env = await setup(t, undefined, { features: PEOPLE_ON });
  const hour = 3_600_000;
  // alpha: exactly 200 newer sessions; beta: 30 older ones.
  const rows = [
    ...Array.from({ length: 200 }, (_, index) => ({
      sessionId: `a${index}`, workspaceId: env.alpha, userIds: [env.memberId],
      lastTs: new Date(Date.parse("2026-11-02T19:00:00.000Z") - index * 60_000).toISOString(),
    })),
    ...Array.from({ length: 30 }, (_, index) => ({
      sessionId: `b${index}`, workspaceId: env.beta, userIds: [env.memberId],
      lastTs: new Date(Date.parse("2026-11-01T00:00:00.000Z") - index * hour).toISOString(),
    })),
  ];
  peopleSessions(env, rows);
  const owner = await env.login(env.ownerId, env.alpha);
  const base = `/cloud/api/v1/organizations/${env.organizationId}/usage/people/${env.memberId}/sessions?days=7`;
  let cursor: string | null = null;
  const seen: string[] = [];
  for (let page = 0; page < 20; page += 1) {
    const result: Awaited<ReturnType<typeof call>> = await call(env.origin, cursor ? `${base}&cursor=${encodeURIComponent(cursor)}` : base, { token: owner });
    assert.equal(result.status, 200, `page ${page}`);
    seen.push(...result.body.sessions.map((session: any) => session.sessionId));
    cursor = result.body.nextCursor;
    if (!cursor) break;
  }
  assert.equal(seen.length, 230);
  assert.equal(new Set(seen).size, 230);
  assert.deepEqual(seen.slice(199, 201), ["a199", "b0"]);
});

test("desktop releases: 404 unless a repo is configured; any signed-in member reads it", async (t) => {
  const off = await setup(t);
  const offToken = await off.login(off.memberId, off.alpha);
  assert.equal((await call(off.origin, "/cloud/api/v1/desktop/releases", { token: offToken })).status, 404);

  const calls: string[] = [];
  const env = await setup(t, undefined, {
    desktopReleasesRepo: "AgentWorkforce/relay-desktop-kind-releases",
    desktopReleasesFetch: (async (input: string | URL) => {
      calls.push(String(input));
      return new Response("[]", { status: 200 });
    }) as typeof fetch,
  });
  assert.equal((await call(env.origin, "/cloud/api/v1/desktop/releases")).status, 401);
  const member = await env.login(env.memberId, env.alpha);
  const result = await call(env.origin, "/cloud/api/v1/desktop/releases", { token: member });
  assert.equal(result.status, 200);
  assert.equal(result.headers.get("cache-control"), "no-store");
  assert.deepEqual(result.body, {
    source: {
      kind: "github", repo: "AgentWorkforce/relay-desktop-kind-releases",
      releasesUrl: "https://github.com/AgentWorkforce/relay-desktop-kind-releases/releases",
    },
    release: null,
  });
  assert.deepEqual(calls, ["https://api.github.com/repos/AgentWorkforce/relay-desktop-kind-releases/releases?per_page=10"]);
});
