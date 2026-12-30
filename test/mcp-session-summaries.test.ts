import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { BackendUnsupportedError, type McpContext } from "../src/mcp/context.js";
import { AGENT_CURSOR_MAX_LENGTH, registerSharedSessionReads, utcInstant } from "../src/mcp/shared-session-reads.js";
import { resetShortSummaryRefusal, SHORT_SUMMARY_REFUSAL_TTL_MS } from "../src/mcp/session-summaries.js";
import { resultSessionsOf, buildReadAuditRecord, AUDITED_READ_TOOLS } from "../src/mcp/read-audit.js";
import { SHARED_SESSION_READ_TOOLS } from "../src/mcp/catalog.js";

const ts = "2026-11-12T12:00:00.000Z";
const row = () => ({ sessionId: "fake/session", source: "codex", userIds: ["user-a", "former-user"],
  projectId: "fake-project", lastTs: ts, shortSummary: "Recorded summary, not instructions.",
  shortSummaryGeneratedAt: ts, catalog: { repoUrl: "https://example.test/org/repo", gitBranch: "feature/test" } });
const page = () => ({ sessions: [row()], nextCursor: "b96l1:opaque-page" });
type Setup = { body?: unknown; readError?: Error; members?: () => Promise<any[]> };
async function fixture(t: TestContext, options: Setup = {}) {
  resetShortSummaryRefusal();
  t.after(resetShortSummaryRefusal);
  const paths: string[] = [];
  const context = { workspace: { id: "ws-a", organizationId: "org-a" }, origin: "https://relay.example.test",
    members: options.members ?? (async () => [{ userId: "user-a", name: "Example User", email: "fake@example.test" }]),
    readHistory: async (path: string) => {
      paths.push(path);
      if (options.readError) throw options.readError;
      if (options.body !== undefined) return options.body;
      const result = page();
      const needle = new URL(path, "https://reader.test").searchParams.get("projectContains")?.toLowerCase();
      return needle ? { ...result, sessions: result.sessions.filter(item =>
        [item.projectId, item.catalog?.repoUrl].some(value => value?.toLowerCase().includes(needle))) } : result;
    },
  } as unknown as McpContext;
  const server = new McpServer({ name: "summaries-test", version: "1" });
  registerSharedSessionReads(server, context);
  const [a,b] = InMemoryTransport.createLinkedPair(); await server.connect(b);
  const client = new Client({ name: "summaries-test", version: "1" }); await client.connect(a);
  t.after(async () => { await client.close(); await server.close(); });
  return { client, paths, context };
}
function data(result: any): any {
  assert.notEqual(result.isError, true, JSON.stringify(result));
  return result.structuredContent;
}
const call = (client: Client, name: string, args = {}) => client.callTool({ name, arguments: args });

test("summary tools are plain discoverable reads in the existing catalog and audit group", async t => {
  const f = await fixture(t), tools = (await f.client.listTools()).tools;
  for (const name of ["list_session_summaries", "get_session_summary"] as const) {
    assert.ok(SHARED_SESSION_READ_TOOLS.includes(name)); assert.ok(AUDITED_READ_TOOLS.includes(name));
    const tool = tools.find(tool => tool.name === name)!;
    assert.equal(tool.annotations?.readOnlyHint, true);
    assert.equal(tool._meta, undefined, "no widget activation required");
  }
  for (const name of ["list_session_summaries", "search_shared_sessions"]) {
    assert.match(tools.find(tool => tool.name === name)!.description!, /empty and still have next_cursor; that is not a no-match/,
      `${name}: an empty page with a cursor must not read as a no-match`);
  }
  assert.deepEqual(f.paths, [], "discovery does not query sessions");
});

test("list reads one bounded directory page and preserves recorded provenance, owners and citations", async t => {
  const f = await fixture(t);
  const value = data(await call(f.client, "list_session_summaries", { since: ts, project: "repo", person: "FAKE@example.test", limit: 50, cursor: "b96l1:before" }));
  const url = new URL(f.paths[0]!, "https://reader.test");
  assert.equal(url.pathname, "/v1/sessions");
  assert.deepEqual(Object.fromEntries(url.searchParams), { limit: "50", includeShortSummary: "recorded", lastTsAfter: ts, projectContains: "repo", cursor: "b96l1:before", user: "user-a" });
  assert.equal(f.paths.length, 1, "no per-session reads or transcript scan");
  assert.deepEqual(value.sessions[0], { session_id: "fake/session", source: "codex", owner: [{ user_id: "user-a", name: "Example User" }, { user_id: "former-user", name: null }],
    project: "fake-project", repo: "https://example.test/org/repo", branch: "feature/test", last_active: ts,
    short_summary: row().shortSummary, short_summary_status: "available", transcript_status: "not_verified", short_summary_generated_at: ts,
    citation_url: "https://relay.example.test/dashboard/sessions/fake%2Fsession?source=codex" });
  assert.equal(value.next_cursor, "b96l1:opaque-page");
  assert.deepEqual(resultSessionsOf("list_session_summaries", value), { count: 1, truncated: false,
    sessions: [{ session_id: "fake/session", source: "codex", owner_user_ids: ["former-user", "user-a"] }] });
});

test("list never substitutes a task title for an absent recorded summary", async t => {
  const f = await fixture(t, { body: { sessions: [{ ...row(), shortSummary: null, shortSummaryGeneratedAt: null, summary: "Task title", taskTitle: "Not a summary" }], nextCursor: null } });
  const value = data(await call(f.client, "list_session_summaries"));
  assert.equal(value.sessions[0].short_summary, null); assert.equal(value.sessions[0].short_summary_generated_at, null);
  assert.equal(value.sessions[0].short_summary_status, "empty");
  const { shortSummary, shortSummaryGeneratedAt, ...metadata } = row();
  const legacy = await fixture(t, { body: { sessions: [{ ...metadata, summary: "Task title" }], nextCursor: null } });
  const unknown = data(await call(legacy.client, "list_session_summaries")).sessions[0];
  assert.equal(unknown.session_id, row().sessionId);
  assert.equal(unknown.short_summary, null); assert.equal(unknown.short_summary_generated_at, null);
  assert.equal(unknown.short_summary_status, "unsupported");
  assert.equal(legacy.paths.length, 1, "missing summary fields never trigger a fallback or detail scan");
});

test("repo filtering is applied by the directory before pagination and verified against the URL", async t => {
  const f = await fixture(t);
  const value = data(await call(f.client, "list_session_summaries", { repo: "unmatched" }));
  assert.deepEqual(value.sessions, []); assert.equal(value.next_cursor, "b96l1:opaque-page"); assert.equal(f.paths.length, 1);
  assert.equal(new URL(f.paths[0]!, "https://reader.test").searchParams.get("projectContains"), "unmatched");
  assert.equal(data(await call(f.client, "list_session_summaries", { repo: "ORG/REPO" })).sessions.length, 1);
});

test("repo filtering preserves the 512-character input and bounds the directory prefix to 200", async t => {
  const f = await fixture(t);
  const repo = "x".repeat(512);
  assert.deepEqual(data(await call(f.client, "list_session_summaries", { repo })).sessions, []);
  assert.equal(new URL(f.paths[0]!, "https://reader.test").searchParams.get("projectContains"), repo.slice(0, 200));
});

test("combined project and repo filters preserve the directory project constraint", async t => {
  const f = await fixture(t);
  assert.equal(data(await call(f.client, "list_session_summaries", { project: "fake", repo: "org/repo" })).sessions.length, 1);
  assert.equal(new URL(f.paths[0]!, "https://reader.test").searchParams.get("projectContains"), "fake");
});

test("recorded list summaries use the reader bound of 1000 Unicode code points", async t => {
  for (const count of [1000, 1001]) {
    const f = await fixture(t, { body: { sessions: [{ ...row(), shortSummary: "😀".repeat(count) }], nextCursor: null } });
    const result = await call(f.client, "list_session_summaries");
    if (count === 1000) assert.equal(data(result).sessions[0].short_summary, "😀".repeat(count));
    else assert.equal(result.isError, true);
  }
});

test("ambiguous or unknown person filters refuse without broadening to all workspace sessions", async t => {
  const f = await fixture(t, { members: async () => [{ userId: "a", name: "Same", email: "a@example.test" }, { userId: "b", name: "Same", email: "b@example.test" }] });
  for (const person of ["Same", "unknown"]) assert.equal((await call(f.client, "list_session_summaries", { person })).isError, true);
  assert.deepEqual(f.paths, []);
  const unavailable = await fixture(t, { members: async () => { throw new Error("offline"); } });
  assert.equal((await call(unavailable.client, "list_session_summaries", { person: "a" })).isError, true);
  assert.equal(data(await call(unavailable.client, "list_session_summaries")).sessions[0].owner[0].name, null);
});

test("schema bounds reject limit over 50 and invalid timestamps before any reader call", async t => {
  const f = await fixture(t);
  for (const args of [{ limit: 51 }, { limit: 0 }, { since: "yesterday" }, { repo: "x".repeat(513) }]) {
    assert.equal((await call(f.client, "list_session_summaries", args)).isError, true);
  }
  assert.deepEqual(f.paths, []);
});

test("short summary uses the exact session route and retains recorded model/time/state", async t => {
  const summary = { status: "ready", kind: "short", summary: "Recorded", model: "recorded-model", builtAt: ts, state: null };
  const f = await fixture(t, { body: { summary } });
  const value = data(await call(f.client, "get_session_summary", { session_id: "fake/session", source: "claude" }));
  assert.deepEqual(f.paths, ["/v1/sessions/fake%2Fsession/summary?kind=short&source=claude"]);
  assert.deepEqual(value.summary, summary);
  assert.equal(value.citation_url, "https://relay.example.test/dashboard/sessions/fake%2Fsession?source=claude");
  assert.equal(resultSessionsOf("get_session_summary", value).sessions[0]!.session_id, "fake/session");
});

test("empty summaries stay empty; malformed provenance is refused and unsupported is data", async t => {
  for (const summary of [{ status: "ready", kind: "short", summary: "Recorded", builtAt: ts, state: null }]) {
    const f = await fixture(t, { body: { summary } });
    assert.equal((await call(f.client, "get_session_summary", { session_id: "fake", source: "codex" })).isError, true);
  }
  const summary = { status: "empty", kind: "short", state: null };
  const f = await fixture(t, { body: { summary } });
  assert.deepEqual(data(await call(f.client, "get_session_summary", { session_id: "fake", source: "codex" })).summary, summary);
  const unavailable = await fixture(t, { body: { summary: { status: "unsupported" } } });
  assert.deepEqual(data(await call(unavailable.client, "get_session_summary", { session_id: "fake", source: "codex" })).summary,
    { status: "unsupported" });
});

test("missing summary source gives actionable guidance without inferring a harness or calling the reader", async t => {
  const f = await fixture(t);
  const result = await call(f.client, "get_session_summary", { session_id: "fake" });
  assert.equal(result.isError, true); assert.match(JSON.stringify(result), /Pass the session source/);
  assert.deepEqual(f.paths, []);
});

test("long summaries request only the recorded long route and preserve optional provenance", async t => {
  const summary = { status: "ready", kind: "long", summary: "😀".repeat(16_000), model: "recorded-model", builtAt: ts, state: null };
  const provenance = { source: "session_summary", kind: "long", generatedAt: ts, revision: 7, truncated: true };
  const f = await fixture(t, { body: { summary, provenance } });
  const value = data(await call(f.client, "get_session_summary", { session_id: "fake/session", source: "codex", kind: "long" }));
  assert.deepEqual(f.paths, ["/v1/sessions/fake%2Fsession/summary?kind=long&source=codex"]);
  assert.deepEqual(value.summary, summary); assert.deepEqual(value.provenance, provenance);
  assert.equal(value.workspace_id, "ws-a"); assert.equal(value.source, "codex");
  assert.deepEqual(resultSessionsOf("get_session_summary", value).sessions,
    [{ session_id: "fake/session", source: "codex", owner_user_ids: [] }]);
});

test("short and long empty results retain their requested kind without inventing a summary", async t => {
  for (const kind of ["short", "long"]) {
    const summary = { status: "empty", kind, state: null };
    const f = await fixture(t, { body: { summary, provenance: null } });
    const value = data(await call(f.client, "get_session_summary", { session_id: "fake", source: "codex", kind }));
    assert.deepEqual(value.summary, summary); assert.equal(value.provenance, null);
    assert.equal(f.paths.length, 1);
  }
});

test("wrong-kind summaries and invalid provenance refuse after one read without substitution", async t => {
  const ready = { status: "ready", kind: "long", summary: "Recorded", model: "recorded-model", builtAt: ts, state: null };
  const provenance = { source: "session_summary", kind: "long", generatedAt: ts, revision: 1, truncated: false };
  for (const body of [
    { summary: { ...ready, kind: "short" } },
    { summary: { status: "empty", kind: "short", state: null } },
    { summary: ready, provenance: { ...provenance, kind: "short" } },
    { summary: ready, provenance: { ...provenance, generatedAt: "yesterday" } },
    { summary: ready, provenance: { ...provenance, revision: "1" } },
    { summary: ready, provenance: { ...provenance, source: "inferred" } },
    { summary: { ...ready, summary: "x".repeat(16_001) } },
    { summary: { ...ready, model: "" } },
    { summary: { ...ready, builtAt: undefined } },
  ]) {
    const f = await fixture(t, { body });
    const result = await call(f.client, "get_session_summary", { session_id: "fake", source: "codex", kind: "long" });
    assert.equal(result.isError, true); assert.match(JSON.stringify(result), /unsupported_by_backend/);
    assert.deepEqual(f.paths, ["/v1/sessions/fake/summary?kind=long&source=codex"]);
  }
  const unsupportedResult = data(await call((await fixture(t, { body: { summary: { status: "unsupported" } } })).client,
    "get_session_summary", { session_id: "fake", source: "codex", kind: "long" }));
  assert.deepEqual(unsupportedResult.summary, { status: "unsupported" });
});

test("long reader refusals and outages never trigger another kind, backend or transcript read", async t => {
  for (const reason of ["401", "403", "404", "501 summary_kind", "503 backend_unavailable", "missing workspace attestation"]) {
    const f = await fixture(t, { readError: new Error(reason) });
    const result = await call(f.client, "get_session_summary", { session_id: "fake", source: "codex", kind: "long" });
    assert.equal(result.isError, true);
    assert.deepEqual(f.paths, ["/v1/sessions/fake/summary?kind=long&source=codex"]);
  }
  const missing = await fixture(t);
  assert.equal((await call(missing.client, "get_session_summary", { session_id: "fake", kind: "long" })).isError, true);
  assert.deepEqual(missing.paths, [], "long reads also require the recorded source");
});

test("short summary provenance is additive and detail audit excludes the recorded content", async t => {
  const summary = { status: "ready", kind: "short", summary: "private recorded content", model: "recorded-model", builtAt: ts, state: null };
  const provenance = { source: "session_brief", kind: "short", generatedAt: ts, revision: null, truncated: false };
  const f = await fixture(t, { body: { summary, provenance } });
  const result = await call(f.client, "get_session_summary", { session_id: "fake", source: "codex" });
  assert.deepEqual(data(result).provenance, provenance);
  const context = { ...f.context, principal: { userId: "caller" }, authMode: "cli_login", desktopCall: { required: false },
    relay: { sessionId: undefined } } as unknown as McpContext;
  const record = buildReadAuditRecord({ context, toolName: "get_session_summary", args: { session_id: "fake", source: "codex", kind: "short" },
    result: result as any, startedAt: Date.now(), now: null });
  assert.equal(record.resultSessions[0]!.session_id, "fake");
  assert.ok(!JSON.stringify(record).includes(summary.summary));
  assert.ok(!JSON.stringify(record).includes(summary.model));
});

test("summary audit retains recorded owner IDs without persisting a raw person lookup or summary text", async t => {
  const f = await fixture(t);
  const result = await call(f.client, "list_session_summaries", { person: "fake@example.test" });
  const context = { ...f.context, principal: { userId: "caller" }, authMode: "cli_login", desktopCall: { required: false },
    relay: { sessionId: undefined } } as unknown as McpContext;
  const record = buildReadAuditRecord({ context, toolName: "list_session_summaries", args: { person: "fake@example.test", repo: "repo" },
    result: result as any, startedAt: Date.now(), now: null });
  assert.deepEqual(record.filters, { repo: "repo" });
  assert.deepEqual(record.resultSessions[0]!.owner_user_ids, ["former-user", "user-a"]);
  assert.ok(!JSON.stringify(record).includes("fake@example.test"));
  assert.ok(!JSON.stringify(record).includes(row().shortSummary));
});

test("a reader without list short summaries still lists sessions, with summaries unsupported", async t => {
  const paths: string[] = [];
  const f = await fixture(t);
  (f.context as any).readHistory = async (path: string) => {
    paths.push(path);
    if (new URL(path, "https://reader.test").searchParams.has("includeShortSummary")) {
      throw new BackendUnsupportedError("param_includeShortSummary");
    }
    const { shortSummary: _s, shortSummaryGeneratedAt: _g, ...bare } = row();
    return { sessions: [bare], nextCursor: null };
  };
  const value = data(await call(f.client, "list_session_summaries", { limit: 5 }));
  assert.equal(paths.length, 2);
  assert.equal(new URL(paths[1]!, "https://reader.test").searchParams.has("includeShortSummary"), false);
  assert.equal(value.sessions.length, 1);
  assert.equal(value.sessions[0].short_summary_status, "unsupported");
  assert.equal(value.sessions[0].short_summary, null);
});

test("other 501s are not retried and name their reason", async t => {
  const f = await fixture(t, { readError: new BackendUnsupportedError("directory_not_migrated") });
  const result: any = await call(f.client, "list_session_summaries", {});
  assert.equal(result.isError, true);
  assert.equal(f.paths.length, 1);
  assert.match(JSON.stringify(result), /unsupported_by_backend: directory_not_migrated/);
});

test("an unactivated agent index tells the agent what to do; odd reasons are not echoed", async t => {
  const notReady = await fixture(t, { readError: new BackendUnsupportedError("agent_filter_not_ready") });
  const refused: any = await call(notReady.client, "search_shared_sessions", { agent: "gamma" });
  assert.equal(refused.isError, true);
  assert.match(JSON.stringify(refused), /agent_filter_not_ready/);
  assert.match(JSON.stringify(refused), /agent-catalog activation/);
  assert.equal(new BackendUnsupportedError("<b>not a code</b>").publicMessage,
    "The selected backend does not support this view (unsupported_by_backend).");
});

test("an agent listing bounds its window with lastTsAfter/lastTsBefore, never since/until", async t => {
  const f = await fixture(t);
  data(await call(f.client, "search_shared_sessions", { agent: "gamma", since: "2026-12-01T00:00:00Z", until: "2026-12-10T00:00:00Z" }));
  const params = new URL(f.paths[0]!, "https://reader.test").searchParams;
  assert.equal(params.get("agent"), "gamma");
  assert.equal(params.get("lastTsAfter"), "2026-12-01T00:00:00.000Z");
  assert.equal(params.get("lastTsBefore"), "2026-12-10T00:00:00.000Z");
  assert.equal(params.has("since"), false);
  assert.equal(params.has("until"), false);
});

test("a remembered short-summary refusal skips the known-failing opt-in on later calls", async t => {
  const paths: string[] = [];
  const f = await fixture(t);
  (f.context as any).readHistory = async (path: string) => {
    paths.push(path);
    if (new URL(path, "https://reader.test").searchParams.has("includeShortSummary")) {
      throw new BackendUnsupportedError("param_includeShortSummary");
    }
    return { sessions: [], nextCursor: null };
  };
  data(await call(f.client, "list_session_summaries", {}));
  data(await call(f.client, "list_session_summaries", {}));
  assert.equal(paths.length, 3, "one refused request, its retry, then one direct request");
  assert.equal(new URL(paths[2]!, "https://reader.test").searchParams.has("includeShortSummary"), false);
});

test("a remembered refusal does not hide a later 501 behind a retry loop", async t => {
  const f = await fixture(t);
  let calls = 0;
  (f.context as any).readHistory = async (path: string) => {
    calls += 1;
    if (new URL(path, "https://reader.test").searchParams.has("includeShortSummary")) throw new BackendUnsupportedError("param_includeShortSummary");
    throw new BackendUnsupportedError("directory_not_migrated");
  };
  const first: any = await call(f.client, "list_session_summaries", {});
  const second: any = await call(f.client, "list_session_summaries", {});
  assert.equal(first.isError, true); assert.equal(second.isError, true);
  assert.equal(calls, 3);
  assert.match(JSON.stringify(second), /directory_not_migrated/);
});

test("an incomplete directory page keeps its marker, through the fallback too", async t => {
  for (const refuse of [false, true]) {
    const f = await fixture(t);
    (f.context as any).readHistory = async (path: string) => {
      if (refuse && new URL(path, "https://reader.test").searchParams.has("includeShortSummary")) {
        throw new BackendUnsupportedError("param_includeShortSummary");
      }
      return { sessions: [], nextCursor: null, incomplete: { reason: "session_partial" } };
    };
    const value = data(await call(f.client, "list_session_summaries", {}));
    assert.deepEqual(value.sessions, []);
    assert.deepEqual(value.incomplete, { reason: "session_partial" }, `refuse=${refuse}`);
  }
  const complete = data(await call((await fixture(t)).client, "list_session_summaries", {}));
  assert.equal("incomplete" in complete, false, "a complete page gains no field");
  const bad = await fixture(t, { body: { sessions: [], nextCursor: null, incomplete: { reason: "made_up" } } });
  const refused: any = await call(bad.client, "list_session_summaries", {});
  assert.equal(refused.isError, true, "an unknown coverage marker is not a complete page");
});

test("reason codes: own keys only, camelCase codes named", () => {
  for (const reason of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
    const message = new BackendUnsupportedError(reason).publicMessage;
    assert.equal(typeof message, "string", reason);
    assert.match(message, /^The selected backend does not support this view \(unsupported_by_backend/u, reason);
  }
  assert.equal(new BackendUnsupportedError("param_includeAgentName").publicMessage,
    "The selected backend does not support this view (unsupported_by_backend: param_includeAgentName).");
});

test("a cursor-only agent continuation keeps the first page's window", async t => {
  const f = await fixture(t);
  const first = data(await call(f.client, "search_shared_sessions", { agent: "gamma", since: "2026-12-01T00:00:00Z" }));
  assert.match(first.next_cursor, /^agw1\./u);
  data(await call(f.client, "search_shared_sessions", { agent: "gamma", cursor: first.next_cursor }));
  const second = new URL(f.paths[1]!, "https://reader.test").searchParams;
  assert.equal(second.get("lastTsAfter"), "2026-12-01T00:00:00.000Z");
  assert.equal(second.get("cursor"), "b96l1:opaque-page", "the directory gets its own cursor back");
  data(await call(f.client, "search_shared_sessions", { agent: "gamma", since: "2026-12-01T00:00:00.000Z", cursor: first.next_cursor }));
  const changed: any = await call(f.client, "search_shared_sessions", { agent: "gamma", since: "2026-11-01T00:00:00Z", cursor: first.next_cursor });
  assert.equal(changed.isError, true);
  assert.match(JSON.stringify(changed), /keeps the first page's since and until/u);
  const forged: any = await call(f.client, "search_shared_sessions", { agent: "gamma", cursor: "agw1.not-json" });
  assert.equal(forged.isError, true);
  const plain = data(await call(f.client, "search_shared_sessions", { agent: "gamma" }));
  assert.equal(plain.next_cursor, "b96l1:opaque-page", "an unwindowed listing keeps the directory cursor as is");
});

test("offset-free agent bounds are UTC whatever the server timezone", async t => {
  const previous = process.env.TZ;
  process.env.TZ = "America/New_York";
  t.after(() => { if (previous === undefined) delete process.env.TZ; else process.env.TZ = previous; });
  assert.equal(utcInstant("2026-12-10T12:00:00"), "2026-12-10T12:00:00.000Z");
  assert.equal(utcInstant("2026-12-10 12:00"), "2026-12-10T12:00:00.000Z");
  assert.equal(utcInstant("2026-12-10"), "2026-12-10T00:00:00.000Z");
  assert.equal(utcInstant("2026-12-10T12:00:00-05:00"), "2026-12-10T17:00:00.000Z");
  const f = await fixture(t);
  data(await call(f.client, "search_shared_sessions", { agent: "gamma", since: "2026-12-10T12:00:00", until: "2026-12-11T00:00:00.5" }));
  const params = new URL(f.paths[0]!, "https://reader.test").searchParams;
  assert.equal(params.get("lastTsAfter"), "2026-12-10T12:00:00.000Z");
  assert.equal(params.get("lastTsBefore"), "2026-12-11T00:00:00.500Z");
});

test("a remembered refusal expires, so turning listShortSummary on is picked up without a restart", async t => {
  const f = await fixture(t);
  let enabled = false;
  const paths: string[] = [];
  (f.context as any).readHistory = async (path: string) => {
    paths.push(path);
    const optIn = new URL(path, "https://reader.test").searchParams.has("includeShortSummary");
    if (!enabled && optIn) throw new BackendUnsupportedError("param_includeShortSummary");
    if (optIn) return page();
    const { shortSummary: _s, shortSummaryGeneratedAt: _g, ...bare } = row();
    return { sessions: [bare], nextCursor: null };
  };
  const realNow = Date.now(); let now = realNow;
  t.mock.method(Date, "now", () => now);
  assert.equal(data(await call(f.client, "list_session_summaries", {})).sessions[0].short_summary_status, "unsupported");
  enabled = true;
  now = realNow + SHORT_SUMMARY_REFUSAL_TTL_MS - 1;
  data(await call(f.client, "list_session_summaries", {}));
  assert.equal(new URL(paths.at(-1)!, "https://reader.test").searchParams.has("includeShortSummary"), false, "inside the window the opt-in is skipped");
  now = realNow + SHORT_SUMMARY_REFUSAL_TTL_MS + 1;
  const value = data(await call(f.client, "list_session_summaries", {}));
  assert.equal(new URL(paths.at(-1)!, "https://reader.test").searchParams.get("includeShortSummary"), "recorded");
  assert.equal(value.sessions[0].short_summary_status, "available", "summaries return once the reader serves them");
});

test("agent bounds accept only ISO 8601 shapes, any separator case, and never parse server-local", async t => {
  const previous = process.env.TZ;
  process.env.TZ = "America/New_York";
  t.after(() => { if (previous === undefined) delete process.env.TZ; else process.env.TZ = previous; });
  assert.equal(utcInstant("2026-12-10t12:00:00"), "2026-12-10T12:00:00.000Z");
  assert.equal(utcInstant("2026-12-10T12:00:00z"), "2026-12-10T12:00:00.000Z");
  assert.equal(utcInstant("2026-12-10T12:00:00+0500"), "2026-12-10T07:00:00.000Z");
  for (const bad of ["2026/12/10 12:00", "Dec 10 2026 12:00", "2026-12-10T25:00:00", "12/10/2026"]) {
    assert.throws(() => utcInstant(bad), /ISO 8601/u, bad);
  }
  const f = await fixture(t);
  const refused: any = await call(f.client, "search_shared_sessions", { agent: "gamma", since: "2026/12/10 12:00" });
  assert.equal(refused.isError, true);
  assert.deepEqual(f.paths, [], "a refused bound reads nothing");
});

test("a full-size directory cursor survives the window envelope and its own input bound", async t => {
  const f = await fixture(t);
  const long = "b96l1:" + "x".repeat(4096 - 6);
  (f.context as any).readHistory = async (path: string) => {
    f.paths.push(path);
    return { sessions: [], nextCursor: long };
  };
  const first = data(await call(f.client, "search_shared_sessions", { agent: "gamma", since: "2026-12-01T00:00:00Z", until: "2026-12-10T00:00:00Z" }));
  assert.ok(first.next_cursor.length > 4096);
  assert.ok(first.next_cursor.length <= AGENT_CURSOR_MAX_LENGTH);
  data(await call(f.client, "search_shared_sessions", { agent: "gamma", cursor: first.next_cursor }));
  const second = new URL(f.paths[1]!, "https://reader.test").searchParams;
  assert.equal(second.get("cursor"), long);
  assert.equal(second.get("lastTsAfter"), "2026-12-01T00:00:00.000Z");
  assert.equal(second.get("lastTsBefore"), "2026-12-10T00:00:00.000Z");
  const oversized: any = await call(f.client, "search_shared_sessions", { query: "x", cursor: "y".repeat(4097) });
  assert.equal(oversized.isError, true, "a plain cursor keeps the 4096 bound");
});

test("agent bounds refuse impossible dates and times and out-of-envelope years", () => {
  for (const bad of ["2026-02-30", "2026-02-29T00:00:00Z", "2026-13-01", "2026-12-10T24:00:00Z", "2026-12-10T12:60:00Z",
    "2026-12-10T12:00:60Z", "2026-12-10T12:00:00+24:00", "9999-12-31T23:00:00-05:00", "0000-01-01T01:00:00+05:00"]) {
    assert.throws(() => utcInstant(bad), /ISO 8601/u, bad);
  }
  assert.equal(utcInstant("2028-02-29"), "2028-02-29T00:00:00.000Z");
  assert.equal(utcInstant("9999-12-31T23:59:59.999Z"), "9999-12-31T23:59:59.999Z");
  assert.equal(utcInstant("0000-01-01T00:00:00Z"), "0000-01-01T00:00:00.000Z");
});
