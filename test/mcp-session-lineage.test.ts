import assert from "node:assert/strict";
import test, {type TestContext} from "node:test";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {McpServer} from "@modelcontextprotocol/sdk/server/mcp.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import type {McpContext} from "../src/mcp/context.js";
import {registerSharedSessionReads} from "../src/mcp/shared-session-reads.js";
import {readSessionLineage} from "../src/mcp/session-lineage.js";
import {recordedReplayToolId} from "../src/mcp/session-lineage-contracts.js";
import {readWorkspaceHistory, type HistoryIdentity} from "../src/sessions/history.js";
import {readViaSessionRead} from "../src/mcp/session-read-reader.js";
import type {SelfhostConfig} from "../src/config.js";

const event = (sessionId = "root", extra: Record<string, unknown> = {}) => ({eventId: "spawn-result", sessionId,
  source: "codex", kind: "tool_call", type: "tool_result", ts: "2026-12-28T00:00:00Z", content: "recorded", ...extra});
const edge = (parent = "root", child: string | null = "child", relationship = "delegated") => ({
  relationshipUid: `${parent}:${child}`, parentSessionId: parent, childSessionId: child, relationship,
  evidenceRef: "spawn-result", toolUseId: null,
});
const catalog = (current: string) => ({workspaceId: "workspace", source: "codex", sessionId: current, truncated: false,
  parents: current === "child" ? [edge()] : [], children: current === "root" ? [edge()] : []});
const transcript = (current: string) => ({sessionId: current, events: [event(current, {call_id: "recorded-call"})], nextCursor: null, correlationId: "fixture"});
function reader(overrides: Record<string, unknown> = {}) {
  const paths: string[] = [];
  const read = async (path: string) => {
    paths.push(path);
    const url = new URL(path, "https://reader.test");
    const current = decodeURIComponent(url.pathname.split("/")[3]!);
    const kind = url.pathname.endsWith("/catalog") ? "catalog" : "events";
    const replacement = overrides[`${current}:${kind}`];
    if (replacement instanceof Error) throw replacement;
    return replacement ?? (kind === "catalog" ? catalog(current) : transcript(current));
  };
  return {paths, read, run: () => readSessionLineage({workspaceId: "workspace", source: "codex", sessionId: "root", read})};
}
async function clientFixture(t: TestContext, readHistory: (path: string) => Promise<unknown>) {
  const context = {workspace: {id: "workspace", organizationId: "org"}, origin: "https://relay.example.test",
    agentTokens: true, members: async () => [], readHistory} as unknown as McpContext;
  const server = new McpServer({name: "lineage-test", version: "1"});
  registerSharedSessionReads(server, context);
  const [a,b] = InMemoryTransport.createLinkedPair();
  await server.connect(b);
  const client = new Client({name: "lineage-test", version: "1"});
  await client.connect(a);
  t.after(async () => {await client.close(); await server.close();});
  return client;
}

for (const name of ["get_shared_session", "get_shared_session_context"]) {
  test(`${name} returns attested catalog lineage and exact replay evidence IDs`, async t => {
    const h = reader(); const client = await clientFixture(t, h.read);
    const result = await client.callTool({name, arguments: {session_id: "root", source: "codex", include_lineage: true}});
    assert.notEqual(result.isError, true);
    const data = result.structuredContent as {events: {tool_use_id: string}[]; lineage: Awaited<ReturnType<typeof h.run>>};
    assert.equal(data.events[0]!.tool_use_id, "recorded-call");
    assert.equal(data.lineage.coverage, "complete");
    assert.equal(data.lineage.relationships[0]!.tool_use_id, "recorded-call");
    assert.equal(h.paths.length, 5);
  });
  for (const failure of [new Error("403 secret"), {sessionId: "child", events: []},
    {sessionId: "foreign-secret", events: [event("foreign-secret")]},
    {sessionId: "child", events: [event("child", {source: "other"})]},
    {...transcript("child"), incomplete: {reason: "session_partial"}}]) {
    test(`${name} withholds every identifier/evidence for an unreadable related endpoint ${JSON.stringify(failure)}`, async t => {
      const h = reader({"child:events": failure}); const client = await clientFixture(t, h.read);
      const result = await client.callTool({name, arguments: {session_id: "root", source: "codex", include_lineage: true}});
      assert.notEqual(result.isError, true);
      assert.deepEqual((result.structuredContent as {lineage: unknown}).lineage,
        {coverage: "partial", nodes: [{source: "codex", session_id: "root"}], relationships: []});
      assert.doesNotMatch(JSON.stringify(result), /child|foreign-secret|403 secret/);
      assert.ok(!h.paths.some(path => path.includes("child/catalog")));
    });
  }
  test(`${name} refuses a foreign workspace before reading`, async t => {
    const h = reader(); const client = await clientFixture(t, h.read);
    const result = await client.callTool({name, arguments: {session_id: "root", workspace_id: "other", include_lineage: true}});
    assert.equal(result.isError, true); assert.equal(h.paths.length, 0);
  });
}

for (const name of ["search_shared_sessions", "get_shared_session", "get_shared_session_context"]) {
  for (const call_id of ["x".repeat(1025), 7, {id: "not-a-string"}]) {
    test(`${name} tolerates malformed replay metadata ${typeof call_id}`, async t => {
      const client = await clientFixture(t, async () => ({...transcript("root"), events: [event("root", {call_id})]}));
      const result = await client.callTool({name, arguments: name === "search_shared_sessions" ? {query: "recorded"} : {session_id: "root"}});
      assert.notEqual(result.isError, true);
      const rows = (result.structuredContent as Record<string, unknown>)[name === "search_shared_sessions" ? "matches" : "events"] as {tool_use_id: unknown}[];
      assert.equal(rows[0]!.tool_use_id, null);
    });
  }
}
test("ordinary reads omit graph I/O and unknown-source continuation returns unavailable explicitly", async t => {
  const h = reader(); const client = await clientFixture(t, h.read);
  await client.callTool({name: "get_shared_session", arguments: {session_id: "root", source: "codex"}});
  assert.equal(h.paths.length, 1);
  const empty = await clientFixture(t, async () => ({...transcript("root"), events: []}));
  const result = await empty.callTool({name: "get_shared_session", arguments: {session_id: "root", cursor: "older", include_lineage: true}});
  assert.notEqual(result.isError, true);
  assert.deepEqual((result.structuredContent as {lineage: unknown}).lineage, {coverage: "unavailable", nodes: [], relationships: []});
});
test("both resource versions serve identical packaged bytes and advertise optional lineage", async t => {
  const client = await clientFixture(t, reader().read);
  const v3 = await client.readResource({uri: "ui://agent-relay/shared-sessions-v3.html"});
  const v2 = await client.readResource({uri: "ui://agent-relay/shared-sessions-v2.html"});
  const current = v3.contents[0]!, compatibility = v2.contents[0]!;
  assert.ok("text" in current && "text" in compatibility);
  assert.equal(current.text, compatibility.text);
  const tools = (await client.listTools()).tools;
  assert.match(tools.find(tool => tool.name === "open_shared_sessions")!.description!, /authorized catalog SDLC lineage tree/);
  for (const name of ["get_shared_session", "get_shared_session_context"]) {
    const schema = tools.find(tool => tool.name === name)!.inputSchema;
    assert.ok(schema.properties?.include_lineage);
    assert.ok(!schema.required?.includes("include_lineage"));
  }
});
for (const kind of ["delegated", "continuation", "fork", "resume", "materialized_local", "future"]) {
  test(`catalog kind ${kind} is preserved or explicitly unknown`, async () => {
    const h = reader({"root:catalog": {...catalog("root"), children: [edge("root", "child", kind)]},
      "child:catalog": {...catalog("child"), parents: []}});
    assert.equal((await h.run()).relationships[0]!.relationship, kind === "future" ? "unknown" : kind);
  });
}
for (const change of [{workspaceId: "foreign"}, {source: "other"}, {sessionId: "foreign"}]) {
  test(`catalog exact identity is mandatory: ${JSON.stringify(change)}`, async () => {
    const result = await reader({"child:catalog": {...catalog("child"), ...change}}).run();
    assert.deepEqual(result, {coverage: "partial", nodes: [{source: "codex", session_id: "root"}], relationships: []});
  });
}
test("unsupported root and truncated catalogs retain honest coverage", async () => {
  assert.deepEqual(await reader({"root:catalog": new Error("unsupported")}).run(), {coverage: "unavailable", nodes: [], relationships: []});
  assert.equal((await reader({"root:catalog": {...catalog("root"), truncated: true}}).run()).coverage, "partial");
  assert.deepEqual(await reader({"root:catalog": {...catalog("root"), children: []}}).run(),
    {coverage: "complete", nodes: [{source: "codex", session_id: "root"}], relationships: []});
});
test("cycles terminate and conflicting relationship identities are withheld permanently", async () => {
  const h = reader({"child:catalog": {...catalog("child"), parents: [{...edge(), relationship: "fork"}, edge()]}});
  assert.equal((await h.run()).relationships.length, 0);
  assert.equal(h.paths.length, 4);
});
test("session, edge and scheduling bounds cannot release unloaded IDs", async t => {
  const h = reader();
  const read = async (path: string) => {
    const url = new URL(path, "https://reader.test"); const current = decodeURIComponent(url.pathname.split("/")[3]!);
    return url.pathname.endsWith("/catalog") ? {...catalog(current), parents: [], children: [edge(current, current + "x")]} : transcript(current);
  };
  const result = await readSessionLineage({workspaceId: "workspace", source: "codex", sessionId: "root", read});
  assert.equal(result.nodes.length, 20); assert.equal(result.relationships.length, 19); assert.equal(result.coverage, "partial");
  let now = 0; t.mock.method(Date, "now", () => now);
  const stopped = await readSessionLineage({workspaceId: "workspace", source: "codex", sessionId: "root", read: async path => {
    const value = await h.read(path); if (path.includes("/catalog?")) now = 8001; return value;
  }});
  assert.equal(stopped.coverage, "partial"); assert.equal(stopped.relationships.length, 0); assert.equal(h.paths.length, 2);
});
test("unique replay decoder refuses nested ambiguity and native alias conflicts", () => {
  for (const toolCalls of [[{id: "a"}, {id: "b"}], {result: [{call_id: "a"}, {call_id: "b"}]},
    [{output: [{tool_use_id: "a"}, {tool_use_id: "b"}]}]]) assert.equal(recordedReplayToolId({toolCalls}), null);
  assert.equal(recordedReplayToolId({toolUseId: "a", call_id: "b"}), null);
  assert.equal(recordedReplayToolId({toolCalls: {id: "a", result: {ok: true}}}), "a");
});
test("dense catalogs stay within the 100-edge budget", async () => {
  const ids = ["root", ...Array.from({length: 19}, (_, i) => String(i))];
  const result = await readSessionLineage({workspaceId: "workspace", source: "codex", sessionId: "root", read: async path => {
    const url = new URL(path, "https://reader.test"); const current = decodeURIComponent(url.pathname.split("/")[3]!);
    return url.pathname.endsWith("/catalog") ? {...catalog(current), parents: [], children: ids.filter(id => id !== current).map(id => edge(current, id))} : transcript(current);
  }});
  assert.equal(result.nodes.length, 20); assert.equal(result.relationships.length, 100); assert.equal(result.coverage, "partial");
});

// Exercise both real authenticated reader implementations, including the new
// selected-backend catalog route. Every fetch must carry exactly the mint's tenant.
for (const mode of ["workspace", "selected"] as const) {
  for (const failure of ["foreign-attestation", "missing-attestation", "fenced", "403", "foreign-catalog", "oversize", "oversize-catalog"] as const) {
    test(`${mode} HTTP transport withholds related sessions for ${failure}`, async t => {
      const identity: HistoryIdentity = {userId: "user", organizationId: "org", workspaceId: "workspace", role: "owner", callerToken: "caller", readerKind: "mcp"};
      const config = {publicBaseUrl: "https://control.test", relayhistoryUrl: "https://reader.test", sessionReadMcpReads: true,
        sessionReadApi: {url: "https://reader.test", publicUrl: "https://reader.test", secret: "s".repeat(40)}} as SelfhostConfig;
      const reads: string[] = [];
      let cancelled = false;
      t.mock.method(globalThis, "fetch", async (input: string | URL | Request, init: RequestInit) => {
        const url = new URL(String(input));
        if (init.method === "POST") {
          const now = Date.now();
          return Response.json({sessionId: "read-session", userId: "user", orgId: "org", workspaceId: "workspace", baseUrl: "https://reader.test",
            audience: "https://reader.test", scopes: ["rth:read"], tokenType: "Bearer", accessToken: `rth_at_read_${"a".repeat(43)}`,
            refreshToken: `rth_rt_read_${"r".repeat(43)}`, accessTokenExpiresAt: new Date(now + 300_000).toISOString(), refreshTokenExpiresAt: new Date(now + 600_000).toISOString()});
        }
        assert.equal(url.searchParams.getAll("workspace").join(), "workspace");
        assert.equal(new Headers(init.headers).get("authorization"), `Bearer rth_at_read_${"a".repeat(43)}`);
        reads.push(url.pathname);
        const current = decodeURIComponent(url.pathname.split("/")[3]!);
        const headers: Record<string, string> = {"x-relayhistory-workspace-id": "workspace"};
        if (current === "child" && failure === "foreign-attestation") headers["x-relayhistory-workspace-id"] = "foreign";
        if (current === "child" && failure === "missing-attestation") delete headers["x-relayhistory-workspace-id"];
        if (current === "child" && failure === "fenced") headers["x-sessions-read-fenced"] = "session_fenced";
        const body = url.pathname.endsWith("/catalog") ? {...catalog(current), ...(current === "child" && failure === "foreign-catalog" ? {workspaceId: "foreign"} : {})} : transcript(current);
        if (current === "child" && (failure === "oversize" || (failure === "oversize-catalog" && url.pathname.endsWith("/catalog")))) {
          Object.assign(body, {ignored: "x".repeat(2 * 1024 * 1024)});
          return new Response(new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode(JSON.stringify(body)));
              controller.enqueue(new TextEncoder().encode("\n"));
            },
            pull(controller) { controller.close(); },
            cancel() { cancelled = true; },
          }), {headers});
        }
        return Response.json(body, {headers, status: current === "child" && failure === "403" ? 403 : 200});
      });
      const result = await readSessionLineage({workspaceId: "workspace", source: "codex", sessionId: "root", read: async path => {
        const url = new URL(path, "https://reader.test");
        const value = mode === "workspace" ? await readWorkspaceHistory(config, identity, url.pathname, url.searchParams, {timeoutMs: 8000, maxBytes: 2 * 1024 * 1024})
          : await readViaSessionRead(config, identity, url.pathname, url.searchParams, "reader-marker", {timeoutMs: 8000, maxBytes: 2 * 1024 * 1024});
        assert.ok(value, "catalog selection must never fall back to another backend");
        if (value.status !== "ok") throw new Error("unsupported");
        return value.body;
      }});
      assert.deepEqual(result, {coverage: "partial", nodes: [{source: "codex", session_id: "root"}], relationships: []});
      assert.doesNotMatch(JSON.stringify(result), /child|foreign|spawn-result|recorded-call/);
      assert.ok(reads.includes("/v1/sessions/root/catalog"));
      if (failure.startsWith("oversize")) assert.equal(cancelled, true, "oversized streams must be cancelled before JSON parsing");
    });
  }
}
