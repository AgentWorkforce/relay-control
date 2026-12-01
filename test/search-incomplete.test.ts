import assert from "node:assert/strict";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { historyReader, type McpContext } from "../src/mcp/context.js";
import { registerSharedSessionReads } from "../src/mcp/shared-session-reads.js";
import { UpstreamError } from "../src/relayhistory.js";
import { normalizeReadIncomplete, READ_INCOMPLETE_HEADER } from "../src/sessions/read-incomplete.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase } from "./support/harness.js";

const event = { eventId: "visible-event", sessionId: "visible-session", source: "claude", kind: "prompt",
  type: "user", ts: "2026-11-30T00:00:00.000Z", content: "Synthetic matching request" };
const page = (events: unknown[] = [event]) => ({ events, nextCursor: null, correlationId: "synthetic-correlation" });
const privateId = "excluded-private-session";

test("incomplete metadata accepts only controlled reasons and complete pages keep their identity", () => {
  const complete = page();
  assert.equal(normalizeReadIncomplete(complete), complete);
  for (const reason of ["session_partial", "session_partial_unbounded"]) {
    assert.deepEqual(normalizeReadIncomplete({ ...page(), incomplete: { reason, sessions: [privateId], count: 999 } }).incomplete, { reason });
    assert.deepEqual(normalizeReadIncomplete(page(), reason).incomplete, { reason });
  }
  for (const incomplete of [null, false, [], "session_partial", {}, { reason: null }, { reason: privateId }, undefined]) {
    assert.throws(() => normalizeReadIncomplete({ ...page(), incomplete }), UpstreamError);
  }
  for (const header of ["", privateId, "session_partial; count=999"]) {
    assert.throws(() => normalizeReadIncomplete(page(), header), UpstreamError);
  }
  assert.throws(() => normalizeReadIncomplete({ ...page(), incomplete: { reason: "session_partial" } }, "session_partial_unbounded"), UpstreamError);
});

/** Real Control mint + both History HTTP clients + actual SDK output-schema validation. */
async function fixture(t: TestContext) {
  const secret = "synthetic-read-secret-".repeat(3);
  const tokens = new Map<string, string>();
  const reads: Array<{ workspace: string[]; bearer: string | undefined; cursor: string | null }> = [];
  let serial = 0;
  const reply: { body: unknown; header?: string; attest?: string } = { body: page() };
  const reader = createServer((req, res) => {
    req.setTimeout(1000, () => res.destroy());
    void (async () => {
      const url = new URL(req.url ?? "/", "http://localhost");
      res.setHeader("content-type", "application/json");
      const send = (status: number, body: unknown) => { res.statusCode = status; res.end(JSON.stringify(body)); };
      if (url.pathname.startsWith("/internal/v1/session-read/sessions")) {
        if (req.headers.authorization !== `Bearer ${secret}`) {
          req.resume(); send(401, { error: { code: "unauthorized" } }); return;
        }
        const chunks: Buffer[] = []; for await (const chunk of req) chunks.push(Buffer.from(chunk));
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const suffix = String(++serial).padStart(43, "0");
        tokens.set(`rth_at_read_${suffix}`, body.workspaceId);
        send(200, { sessionId: `read-${serial}`, userId: body.userId, orgId: body.orgId, workspaceId: body.workspaceId,
          audience: body.audience, scopes: ["rth:read"], tokenType: "Bearer", accessToken: `rth_at_read_${suffix}`,
          refreshToken: `rth_rt_read_${suffix}`, accessTokenExpiresAt: new Date(Date.now() + 300_000).toISOString(),
          refreshTokenExpiresAt: new Date(Date.now() + 600_000).toISOString() });
        return;
      }
      const workspace = tokens.get((req.headers.authorization ?? "").replace(/^Bearer /, ""));
      const requested = url.searchParams.getAll("workspace");
      reads.push({ workspace: requested, bearer: req.headers.authorization, cursor: url.searchParams.get("cursor") });
      if (!workspace || requested.length !== 1 || requested[0] !== workspace) { send(403, {}); return; }
      res.setHeader("x-relayhistory-workspace-id", reply.attest ?? workspace);
      if (reply.header !== undefined) res.setHeader(READ_INCOMPLETE_HEADER, reply.header);
      res.setHeader("x-sessions-read-excluded-count", "999");
      send(200, reply.body);
    })().catch(() => {
      if (res.destroyed || res.writableEnded) return;
      if (res.headersSent) { res.destroy(); return; }
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: { code: "synthetic_reader_failure" } }));
    });
  });
  const readerUrl = await listen(reader); t.after(() => close(reader));
  const database = new PGliteDatabase(); await migrate(database);
  const keyring = { active: { id: "synthetic-key", key: Buffer.alloc(32, 7) } };
  const store = new ControlPlaneStore(database, keyring, 0, { tenancy: "multi" });
  const org = await store.createOrganization({ name: "Synthetic", ownerEmail: "synthetic@example.test", ownerName: "Synthetic" });
  const workspace = await store.createWorkspace({ organizationId: org.id, name: "Synthetic", relaycastApiKey: "synthetic" });
  const pair = await database.transaction(tx => store.issueBrowserSession(tx, { userId: org.owner.id,
    organizationId: org.id, workspaceId: workspace.id, label: "synthetic" }));
  const principal = await store.authenticateAccessToken(pair.accessToken); assert.ok(principal);
  const control = createServer(), controlUrl = await listen(control);
  const config: SelfhostConfig = { databaseUrl: "unused", publicBaseUrl: controlUrl, relaycastUrl: "http://unused.test",
    relaycastPublicUrl: "https://relay.example.test", relayhistoryUrl: readerUrl, relayhistoryPublicUrl: readerUrl,
    bootstrapToken: "synthetic-bootstrap-".repeat(3), encryptionKeyring: keyring, internalServiceToken: null,
    oauthRedirectUrl: `${controlUrl}/unused`, dashboardUrl: controlUrl, host: "127.0.0.1", port: 3000,
    sessionReadApi: { url: readerUrl, publicUrl: readerUrl, secret, mintReaderKind: true }, sessionReadMcpReads: true };
  control.on("request", createApp({ config, store }));
  const authorized = await store.workspaceForUser(workspace.id, principal.userId); assert.ok(authorized);
  const context = { workspace: { id: workspace.id, organizationId: org.id }, origin: controlUrl,
    members: async () => [], readHistory: historyReader(config, principal, authorized, pair.accessToken) } as unknown as McpContext;
  const server = new McpServer({ name: "incomplete-test", version: "1" }); registerSharedSessionReads(server, context);
  const [a, b] = InMemoryTransport.createLinkedPair(); await server.connect(b);
  const client = new Client({ name: "incomplete-test", version: "1" }); await client.connect(a);
  t.after(async () => { await client.close(); await server.close(); await close(control); await database.close(); });
  return { reply, reads, client, workspace, pair, controlUrl, readerUrl, async http(query = "q=matching", token: string | null = pair.accessToken) {
    const response = await fetch(`${controlUrl}/api/v1/workspaces/${workspace.id}/sessions/search?${query}`,
      { headers: token ? { authorization: `Bearer ${token}` } : {}, signal: AbortSignal.timeout(3000) });
    return { status: response.status, headers: response.headers, body: await response.json() as Record<string, any> };
  }, async list(query = "agent=builder") {
    const response = await fetch(`${controlUrl}/api/v1/workspaces/${workspace.id}/sessions?${query}`,
      { headers: { authorization: `Bearer ${pair.accessToken}` }, signal: AbortSignal.timeout(3000) });
    return { status: response.status, headers: response.headers, body: await response.json() as Record<string, any> };
  } };
}

test("search coverage survives HTTP and the real native MCP reader without excluded identities", async t => {
  const f = await fixture(t);
  const call = (args: Record<string, unknown> = {}) => f.client.callTool({ name: "search_shared_sessions", arguments: { query: "matching", ...args } });
  const complete = await f.http(); assert.equal(complete.status, 200);
  assert.deepEqual(Object.keys(complete.body).sort(), ["matches", "members", "nextCursor"]);
  assert.equal(complete.headers.get(READ_INCOMPLETE_HEADER), null);
  const completeTool = await call(); assert.notEqual(completeTool.isError, true);
  assert.equal(Object.hasOwn(completeTool.structuredContent!, "incomplete"), false);
  for (const reason of ["session_partial", "session_partial_unbounded"]) {
    for (const empty of [false, true]) {
      f.reply.body = { ...page(empty ? [] : [event]), nextCursor: "b96e1:synthetic",
        incomplete: { reason, sessions: [privateId], count: 999, excludedSessionIds: [privateId] } };
      f.reply.header = reason;
      const response = await f.http("q=matching&cursor=b96e1%3Asynthetic");
      assert.equal(response.status, 200); assert.deepEqual(response.body.incomplete, { reason });
      assert.equal(response.body.matches.length, empty ? 0 : 1);
      assert.equal(response.body.nextCursor, "b96e1:synthetic");
      assert.equal(response.headers.get(READ_INCOMPLETE_HEADER), reason);
      assert.equal(response.headers.get("x-sessions-read-excluded-count"), null);
      assert.ok(!JSON.stringify(response.body).includes(privateId));
      const result = await call({ cursor: "b96e1:synthetic" }); assert.notEqual(result.isError, true);
      assert.deepEqual((result.structuredContent as Record<string, unknown>).incomplete, { reason });
      assert.equal(((result.structuredContent as Record<string, unknown>).matches as unknown[]).length, empty ? 0 : 1);
      assert.equal((result.structuredContent as Record<string, unknown>).next_cursor, "b96e1:synthetic");
      assert.ok(!JSON.stringify(result).includes(privateId));
    }
  }
  // Header-only coverage is conservatively retained, not echoed as arbitrary upstream headers.
  f.reply.body = page([]); f.reply.header = "session_partial";
  assert.deepEqual((await f.http()).body.incomplete, { reason: "session_partial" });
  assert.deepEqual(((await call()).structuredContent as Record<string, unknown>).incomplete, { reason: "session_partial" });
  // Body-only is the new reason-only producer contract.
  f.reply.body = { ...page(), incomplete: { reason: "session_partial" } }; delete f.reply.header;
  assert.equal((await f.http()).headers.get(READ_INCOMPLETE_HEADER), "session_partial");
  assert.deepEqual(((await call()).structuredContent as Record<string, unknown>).incomplete, { reason: "session_partial" });
  // A focused context cannot silently convert partial evidence into a complete window.
  const context = await f.client.callTool({ name: "get_shared_session_context", arguments: { session_id: event.sessionId, query: "matching" } });
  assert.equal(context.isError, true); assert.equal(context.structuredContent, undefined);
  assert.match(JSON.stringify(context.content), /incomplete history coverage/i);
  assert.ok(!JSON.stringify(context).includes("unsupported"));
  assert.ok(!JSON.stringify(context).includes(privateId));
  assert.ok(f.reads.every(read => read.workspace.length === 1 && read.workspace[0] === f.workspace.id));
  assert.ok(f.reads.every(read => /^Bearer rth_at_read_/.test(read.bearer ?? "")));
  assert.ok(f.reads.some(read => read.cursor === "b96e1:synthetic"));
  const before = f.reads.length;
  const foreign = await call({ workspace_id: "other-workspace" }); assert.equal(foreign.isError, true);
  assert.equal((await f.http("q=matching", null)).status, 401);
  assert.equal((await f.http("q=matching&workspace=other-workspace")).status, 400);
  assert.equal(f.reads.length, before, "foreign/unauthenticated requests never reach History");
});

test("malformed, unknown, conflicting or unattested coverage cannot become successful complete search", async t => {
  const f = await fixture(t);
  const cases: Array<{ body: unknown; header?: string; attest?: string }> = [
    ...[null, false, [], "session_partial", {}, { reason: privateId }].map(incomplete => ({ body: { ...page(), incomplete } })),
    { body: page(), header: privateId },
    { body: { ...page(), incomplete: { reason: "session_partial" } }, header: "session_partial_unbounded" },
    { body: { ...page(), incomplete: { reason: "session_partial" } }, attest: "other-workspace" },
  ];
  for (const value of cases) {
    f.reply.body = value.body; f.reply.header = value.header; f.reply.attest = value.attest;
    const http = await f.http(); assert.equal(http.status, 502); assert.equal(http.headers.get(READ_INCOMPLETE_HEADER), null);
    assert.equal(http.body.matches, undefined); assert.ok(!JSON.stringify(http.body).includes(privateId));
    const result = await f.client.callTool({ name: "search_shared_sessions", arguments: { query: "matching" } });
    assert.equal(result.isError, true); assert.equal(result.structuredContent, undefined);
    assert.ok(!JSON.stringify(result).includes(privateId));
  }
});


test("dashboard agent lists preserve coverage on complete, empty and cursor pages", async t => {
  const f = await fixture(t);
  f.reply.body = { sessions: [], nextCursor: null };
  const complete = await f.list();
  assert.equal(complete.status, 200);
  assert.equal(Object.hasOwn(complete.body, "incomplete"), false);
  assert.equal(complete.headers.get(READ_INCOMPLETE_HEADER), null);
  for (const reason of ["session_partial", "session_partial_unbounded"]) {
    for (const empty of [false, true]) {
      f.reply.body = { sessions: empty ? [] : [{ sessionId: "visible-session", source: "claude" }],
        nextCursor: "b96s1:synthetic", incomplete: { reason, sessions: [privateId], count: 999 } };
      f.reply.header = reason;
      const partial = await f.list("agent=builder&cursor=b96s1%3Asynthetic");
      assert.equal(partial.status, 200);
      assert.deepEqual(partial.body.incomplete, { reason });
      assert.equal(partial.body.items.length, empty ? 0 : 1);
      assert.equal(partial.body.nextCursor, "b96s1:synthetic");
      assert.equal(partial.headers.get(READ_INCOMPLETE_HEADER), reason);
      assert.equal(partial.headers.get("x-sessions-read-excluded-count"), null);
      assert.ok(!JSON.stringify(partial.body).includes(privateId));
    }
  }
  f.reply.body = { sessions: [], nextCursor: null }; f.reply.header = "session_partial";
  assert.deepEqual((await f.list()).body.incomplete, { reason: "session_partial" });
  f.reply.body = { sessions: [], nextCursor: null, incomplete: { reason: privateId } }; delete f.reply.header;
  const refused = await f.list();
  assert.equal(refused.status, 502);
  assert.equal(refused.headers.get(READ_INCOMPLETE_HEADER), null);
  assert.ok(!JSON.stringify(refused.body).includes(privateId));
  assert.ok(f.reads.every(read => read.workspace.length === 1 && read.workspace[0] === f.workspace.id));
});


test("the synthetic reader refuses incorrect mint auth promptly and remains usable", async t => {
  const f = await fixture(t);
  const denied = await fetch(`${f.readerUrl}/internal/v1/session-read/sessions`, {
    method: "POST", headers: { authorization: "Bearer incorrect-synthetic-secret", "content-type": "application/json" },
    body: JSON.stringify({ workspaceId: "other-workspace" }), signal: AbortSignal.timeout(1000),
  });
  assert.equal(denied.status, 401);
  assert.deepEqual(await denied.json(), { error: { code: "unauthorized" } });
  assert.equal(f.reads.length, 0);
  const malformed = await fetch(`${f.readerUrl}/internal/v1/session-read/sessions`, {
    method: "POST", headers: { authorization: `Bearer ${"synthetic-read-secret-".repeat(3)}` },
    body: "{", signal: AbortSignal.timeout(1000),
  });
  assert.equal(malformed.status, 500);
  assert.deepEqual(await malformed.json(), { error: { code: "synthetic_reader_failure" } });
  assert.equal((await f.http()).status, 200, "normal scoped Control mint/read still succeeds after the refusal");
});
