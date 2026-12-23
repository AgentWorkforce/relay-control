import { setWorkspaceAudienceSettings } from "../src/teams/directory-sync.js";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer, type ServerResponse } from "node:http";
import test, { type TestContext } from "node:test";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { unsupportedReason } from "../src/sessions/history.js";
import { readWorkGroups } from "../src/session-intel-work-groups.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

// Pipeline src/shared/work-groups/fixtures: v1 at 60f8869f and v2 at 839cd327.
const fixture = (name: string) => JSON.parse(readFileSync(
  new URL(`./fixtures/session-intel-work-groups/${name}.json`, import.meta.url), "utf8")) as Record<string, any>;

const secret = "fake-reader-control-secret-".repeat(2);
const READ_TOKEN = `rth_at_read_${"a".repeat(43)}`;

type ReaderCall = { path: string; query: URLSearchParams; authorization: string | undefined; cookie: string | undefined; raw: string };
type ReaderReply = (call: ReaderCall, workspaceId: string, response: ServerResponse) => void;

async function setup(t: TestContext) {
  const calls: ReaderCall[] = [];
  let mintStatus = 200;
  let reply: ReaderReply = () => { throw new Error("no reply set"); };
  let workspaceId = "";
  const upstream = createServer(async (incoming, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of incoming) chunks.push(Buffer.from(chunk));
    const raw = Buffer.concat(chunks).toString("utf8");
    const url = new URL(incoming.url!, "http://upstream.test");
    const call = { path: url.pathname, query: url.searchParams, authorization: incoming.headers.authorization,
      cookie: incoming.headers.cookie, raw };
    calls.push(call);
    if (url.pathname === "/internal/v1/session-read/sessions") {
      const body = JSON.parse(raw);
      response.writeHead(mintStatus, { "content-type": "application/json" });
      response.end(JSON.stringify({
        sessionId: "reader-session", userId: body.userId, orgId: body.orgId, workspaceId: body.workspaceId,
        audience: body.audience, scopes: ["rth:read"], tokenType: "Bearer", accessToken: READ_TOKEN,
        accessTokenExpiresAt: new Date(Date.now() + 30 * 60_000).toISOString(),
        refreshToken: `rth_rt_read_${"n".repeat(43)}`,
        refreshTokenExpiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      }));
      return;
    }
    reply(call, workspaceId, response);
  });
  const upstreamUrl = await listen(upstream);
  t.after(() => close(upstream));
  const database = new PGliteDatabase();
  await migrate(database);
  const config: SelfhostConfig = {
    databaseUrl: "unused", publicBaseUrl: "https://control.selfhosted.company",
    relaycastUrl: "http://relaycast.internal", relaycastPublicUrl: "https://relay.selfhosted.company",
    relayhistoryUrl: upstreamUrl, relayhistoryPublicUrl: upstreamUrl,
    bootstrapToken: "bootstrap-secret-".repeat(3),
    encryptionKeyring: { active: { id: "test", key: Buffer.alloc(32, 5) } },
    internalServiceToken: "service-secret-".repeat(3), port: 3000, host: "127.0.0.1",
    oauthRedirectUrl: "https://control.selfhosted.company/callback", dashboardUrl: "https://app.selfhosted.company",
    // Session access is configured: the `session_access` capability's condition.
    sessionReadApi: { url: upstreamUrl, publicUrl: upstreamUrl, secret, mintReaderKind: true },
    sessionReadMcpReads: true,
  };
  const store = new ControlPlaneStore(database, config.encryptionKeyring, 0, { tenancy: "multi" });
  const org = await store.createOrganization({ name: "Tenant", ownerEmail: "owner@example.test", ownerName: "Owner" });
  const alpha = await store.createWorkspace({ organizationId: org.id, name: "Alpha", relaycastApiKey: "fake-alpha-key" });
  const beta = await store.createWorkspace({ organizationId: org.id, name: "Beta", relaycastApiKey: "fake-beta-key" });
  workspaceId = alpha.id;
  const identity = { userId: org.owner.id, organizationId: org.id, workspaceId: alpha.id };
  const pair = await database.transaction((tx) => store.issueBrowserSession(tx, { ...identity, label: "test" }));
  const pending = await store.issueDesktopHandoff({ ...identity, codeChallenge: "a".repeat(43) });
  const noRead = await store.issueLaunchCheckSession(identity);
  const server = createServer(createApp({ config, store }));
  const origin = await listen(server);
  t.after(async () => { await close(server); await database.close(); });
  const path = `/api/v1/workspaces/${alpha.id}/session-intel/work-groups`;
  const get = (query = "", token: string | null = pair.accessToken, ws = alpha.id) =>
    request(origin, `/api/v1/workspaces/${ws}/session-intel/work-groups${query}`, { token: token ?? undefined });
  const readerCalls = () => calls.filter((call) => call.path === "/v1/session-intel/work-groups");
  return {
    calls, readerCalls, config, database, store, org, alpha, beta, pair, pending, noRead, origin, path, get,
    reply: (next: ReaderReply) => { reply = next; },
    failMint: (status: number) => { mintStatus = status; },
  };
}

/** The query a Reader call carried, every parameter included (repeats would show as arrays). */
function query(call: ReaderCall): Record<string, string | string[]> {
  const result: Record<string, string | string[]> = {};
  for (const name of new Set(call.query.keys())) {
    const values = call.query.getAll(name);
    result[name] = values.length === 1 ? values[0]! : values;
  }
  return result;
}

/** The Reader's page for `workspace`, attested the way the Reader attests it. */
function page(name: string, overrides: Record<string, unknown> = {}): ReaderReply {
  return (_call, workspaceId, response) => {
    response.writeHead(200, { "content-type": "application/json", "x-relayhistory-workspace-id": workspaceId });
    response.end(JSON.stringify({ ...fixture(name), workspace: workspaceId, ...overrides }));
  };
}

function status(code: number, body: unknown = { error: { code: "x", message: "upstream detail" } }): ReaderReply {
  return (_call, workspaceId, response) => {
    response.writeHead(code, { "content-type": "application/json", "x-relayhistory-workspace-id": workspaceId });
    response.end(JSON.stringify(body));
  };
}

function assertError(answer: Awaited<ReturnType<typeof request>>, httpStatus: number, code: string, reason?: string) {
  assert.equal(answer.status, httpStatus, answer.raw);
  assert.equal(answer.headers.get("cache-control"), "private, no-store");
  assert.deepEqual(Object.keys(answer.body), ["error"]);
  assert.equal(answer.body.error.code, code);
  assert.equal(typeof answer.body.error.message, "string");
  assert.equal(answer.body.error.reason, reason);
  assert.deepEqual(Object.keys(answer.body.error).sort(), reason ? ["code", "message", "reason"] : ["code", "message"]);
}

test("passes the Reader's page through, read as the person for the resolved workspace", async (t) => {
  const env = await setup(t);
  env.reply(page("page-one"));
  const first = await env.get();
  assert.equal(first.status, 200, first.raw);
  assert.equal(first.headers.get("cache-control"), "private, no-store");
  const { contract, nextCursor } = first.body as Record<string, any>;
  assert.equal(contract, "session-intel-work-groups/1");
  assert.deepEqual(first.body, { ...fixture("page-one"), workspace: env.alpha.id });

  env.reply(page("page-two"));
  // A caller-supplied workspace is ignored: tenancy is the resolved workspace.
  const cursor = nextCursor as string;
  const second = await env.get(`?cursor=${encodeURIComponent(cursor)}&workspace=${env.beta.id}`);
  assert.equal(second.status, 200, second.raw);
  assert.deepEqual(second.body, { ...fixture("page-two"), workspace: env.alpha.id });

  const [one, two] = env.readerCalls();
  assert.deepEqual(query(one!), { workspace: env.alpha.id });
  assert.deepEqual(query(two!), { cursor, workspace: env.alpha.id });
  for (const call of env.readerCalls()) assert.equal(call.authorization, `Bearer ${READ_TOKEN}`);
  // One person-bound mint for exactly this user, organization and workspace.
  const mints = env.calls.filter((call) => call.path === "/internal/v1/session-read/sessions");
  assert.equal(mints.length, 1, "the read token is cached per caller session");
  assert.equal(mints[0]!.authorization, `Bearer ${secret}`);
  const mint = JSON.parse(mints[0]!.raw);
  assert.equal(mint.userId, env.org.owner.id);
  assert.equal(mint.orgId, env.org.id);
  assert.equal(mint.workspaceId, env.alpha.id);
  assert.deepEqual(mint.scopes, ["rth:read"]);
});

test("the caller's own bearer or cookie never reaches the Reader or the mint", async (t) => {
  const env = await setup(t);
  env.reply(page("page-one"));
  assert.equal((await env.get()).status, 200);
  const browser = await request(env.origin, `/cloud${env.path}`, {
    cookie: `agent_relay_session=${env.pair.accessToken}`, headers: { origin: env.config.dashboardUrl },
  });
  assert.equal(browser.status, 200, browser.raw);
  assert.ok(env.readerCalls().length >= 2);
  for (const call of env.calls) {
    assert.equal(call.cookie, undefined);
    assert.equal(JSON.stringify({ ...call, query: [...call.query] }).includes(env.pair.accessToken), false);
  }
  // Nor does the caller receive a Reader token.
  assert.equal(browser.raw.includes(READ_TOKEN), false);
});

test("refuses a reply whose workspace attestation or page is not the resolved workspace's", async (t) => {
  const env = await setup(t);
  const cases: ReaderReply[] = [
    (_call, _ws, response) => { // No attestation header.
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ ...fixture("page-one"), workspace: env.alpha.id }));
    },
    (_call, _ws, response) => { // Attests another workspace.
      response.writeHead(200, { "content-type": "application/json", "x-relayhistory-workspace-id": env.beta.id });
      response.end(JSON.stringify({ ...fixture("page-one"), workspace: env.alpha.id }));
    },
    page("page-one", { workspace: env.beta.id }),
    page("page-one", { contract: "session-intel-work-groups/2" }),
    page("page-one", { groups: "nope" }),
    page("page-one", { snapshotId: undefined }),
    page("page-one", { asOf: "not a time" }),
    page("page-one", { sourceCoverage: undefined }),
    page("page-one", { nextCursor: undefined }),
    page("page-one", { nextCursor: "" }),
    // Contract v1 has no `incomplete` member.
    page("page-one", { incomplete: { reason: "partial" } }),
    (_call, workspaceId, response) => {
      response.writeHead(200, { "content-type": "application/json", "x-relayhistory-workspace-id": workspaceId });
      response.end("not json");
    },
  ];
  for (const reply of cases) {
    env.reply(reply);
    const answer = await env.get();
    assertError(answer, 502, "upstream_failed");
    assert.equal(answer.raw.includes("example-a"), false, "no page content leaks");
  }
});

test("maps each Reader answer to the contract's error, with no broader fallback", async (t) => {
  const env = await setup(t);
  const cases: Array<[ReaderReply, number, string, string?]> = [
    [status(501, { error: { code: "unsupported_by_backend", message: "m", reason: "work_group_viewer_scope_unavailable" } }),
      501, "unsupported_by_backend", "work_group_viewer_scope_unavailable"],
    [status(501, { error: { code: "unsupported_by_backend", message: "m", reason: "work_group_cursor_unavailable" } }),
      501, "unsupported_by_backend", "work_group_cursor_unavailable"],
    // Top-level reason, as the Reader's error body may also carry it.
    [status(501, { reason: "work_group_cursor_unavailable" }), 501, "unsupported_by_backend", "work_group_cursor_unavailable"],
    // A 501 without a usable reason is not configured, as in Cloud.
    [status(501, { error: { code: "unsupported_by_backend", message: "m", reason: "Not <a> token" } }),
      501, "unsupported_by_backend", "work_groups_not_configured"],
    [status(501, {}), 501, "unsupported_by_backend", "work_groups_not_configured"],
    [status(404), 501, "unsupported_by_backend", "work_groups_not_configured"],
    [status(403), 403, "forbidden"],
    // The Reader refusing Control's read token is not the caller's sign-in.
    [status(401), 502, "upstream_failed"],
    [status(409), 409, "stale_cursor"],
    [status(410), 409, "stale_cursor"],
    [status(500), 502, "upstream_failed"],
    [status(503), 502, "upstream_failed"],
    [status(400), 502, "upstream_failed"],
  ];
  for (const [reply, httpStatus, code, reason] of cases) {
    const before = env.readerCalls().length;
    env.reply(reply);
    const answer = await env.get("?cursor=abc");
    assertError(answer, httpStatus, code, reason);
    assert.equal(answer.raw.includes("upstream detail"), false, "upstream text is never echoed");
    const made = env.readerCalls().slice(before);
    // Only a Reader 401 is retried (once, with a fresh read token); nothing else is re-asked or widened.
    assert.equal(made.length, reply === cases[7]![0] ? 2 : 1);
    for (const call of made) assert.deepEqual(query(call), { cursor: "abc", workspace: env.alpha.id });
  }
  // A failed read-token handoff is an upstream failure; the Reader is not called.
  const fresh = await setup(t);
  fresh.failMint(500);
  assertError(await fresh.get(), 502, "upstream_failed");
  assert.equal(fresh.readerCalls().length, 0);
});

test("refuses callers by the contract's codes before anything is read", async (t) => {
  const env = await setup(t);
  env.reply(page("page-one"));
  assertError(await env.get("", null), 401, "unauthenticated");
  assertError(await env.get("", "sh_at_not-a-token"), 401, "unauthenticated");
  assertError(await env.get("", env.pair.accessToken, env.beta.id), 403, "forbidden");
  assertError(await env.get("", env.pair.accessToken, "00000000-0000-4000-8000-000000000000"), 403, "forbidden");
  assertError(await env.get("", env.pending.accessToken), 403, "forbidden");
  assertError(await env.get("", env.noRead.accessToken), 403, "forbidden");
  // Cookie callers need an allowed Origin or same-origin fetch metadata.
  const cookie = `agent_relay_session=${env.pair.accessToken}`;
  assertError(await request(env.origin, `/cloud${env.path}`, { cookie, headers: { origin: "https://evil.example" } }),
    403, "forbidden");
  assertError(await request(env.origin, `/cloud${env.path}`, { cookie }), 403, "forbidden");
  assert.equal((await request(env.origin, `/cloud${env.path}`, { cookie, headers: { "sec-fetch-site": "same-origin" } })).status, 200);
  // A malformed or repeated cursor is stale; the Reader is not asked.
  const before = env.readerCalls().length;
  assertError(await env.get("?cursor="), 409, "stale_cursor");
  assertError(await env.get("?cursor=a&cursor=b"), 409, "stale_cursor");
  assertError(await env.get(`?cursor=${"x".repeat(2049)}`), 409, "stale_cursor");
  assertError(await env.get("?cursor=%0A"), 409, "stale_cursor");
  assert.equal(env.readerCalls().length, before);
  assert.equal(env.calls.filter((call) => call.path === "/internal/v1/session-read/sessions").length, 1,
    "refused callers mint nothing");
});

test("is rate limited per user and workspace", async (t) => {
  const env = await setup(t);
  env.reply(page("page-one"));
  for (let index = 0; index < 30; index += 1) assert.equal((await env.get()).status, 200);
  const limited = await env.get();
  assertError(limited, 429, "rate_limited");
  assert.ok(Number(limited.headers.get("retry-after")) > 0);
});

test("direct Reader opt-in keeps the caller binding without reader_kind and requires MCP reads", async (t) => {
  const env = await setup(t);
  env.config.sessionReadApi.mintReaderKind = false;
  env.config.directReaderWorkGroups = true;
  env.config.relaygatePublicUrl = "https://gate.example.test";
  assertError(await env.get(), 501, "unsupported_by_backend", "work_groups_not_configured");
  env.config.relaygatePublicUrl = null;
  env.config.sessionReadMcpReads = false;
  assertError(await env.get(), 501, "unsupported_by_backend", "work_groups_not_configured");
  assert.equal(env.calls.length, 0);
  env.config.sessionReadMcpReads = true;
  env.reply(page("page-one"));
  const answer = await env.get();
  assert.equal(answer.status, 200, answer.raw);
  const mint = JSON.parse(env.calls[0]!.raw);
  assert.equal("reader_kind" in mint, false);
  assert.equal(mint.userId, env.org.owner.id);
  assert.equal(mint.orgId, env.org.id);
  assert.equal(mint.workspaceId, env.alpha.id);
  assert.deepEqual(mint.scopes, ["rth:read"]);
  assert.equal(env.readerCalls()[0]!.authorization, `Bearer ${READ_TOKEN}`);
});

test("a team-scoped workspace never reads work groups from a direct Reader", async (t) => {
  const env = await setup(t);
  env.config.sessionReadApi.mintReaderKind = false;
  env.config.directReaderWorkGroups = true;
  env.config.relaygatePublicUrl = null;
  await setWorkspaceAudienceSettings(env.database, env.alpha.id, { teamSync: true });
  env.reply(page("page-one"));
  assertError(await env.get(), 501, "unsupported_by_backend", "team_scoped_sessions");
  assertError(await env.get("?contract=2"), 501, "unsupported_by_backend", "team_scoped_sessions");
  assertError(await env.get("?contract=2&cursor=wg2.next"), 501, "unsupported_by_backend", "team_scoped_sessions");
  assert.equal(env.calls.length, 0);
  await setWorkspaceAudienceSettings(env.database, env.alpha.id, { teamSync: false });
  assert.equal((await env.get()).status, 200);
});

test("answers 501 work_groups_not_configured when session access or the Reader is not configured", async (t) => {
  const unsetters: Record<string, (config: SelfhostConfig) => void> = {
    sessionReadApi: (config) => { (config as Record<string, unknown>).sessionReadApi = undefined; },
    relayhistoryUrl: (config) => { (config as Record<string, unknown>).relayhistoryUrl = undefined; },
    mintReaderKind: (config) => { config.sessionReadApi.mintReaderKind = false; },
    sessionReadMcpReads: (config) => { config.sessionReadMcpReads = false; },
  };
  for (const [name, unset] of Object.entries(unsetters)) {
    const env = await setup(t);
    env.reply(page("page-one"));
    unset(env.config);
    assertError(await env.get(), 501, "unsupported_by_backend", "work_groups_not_configured");
    assert.equal(env.calls.length, 0, `nothing is called without ${name}`);
  }
});

test("a database outage answers 502 upstream_failed in the contract's body, never a refusal", async (t) => {
  const env = await setup(t);
  env.reply(page("page-one"));
  await env.database.close();
  const errors: unknown[] = [];
  const original = console.error;
  console.error = (...args: unknown[]) => { errors.push(args); };
  try {
    assertError(await env.get(), 502, "upstream_failed");
  } finally {
    console.error = original;
  }
  assert.equal(env.readerCalls().length, 0);
  assert.equal(JSON.stringify(errors).includes(env.pair.accessToken), false, "the log never carries the token");
});

/** The Reader's page, sent only after `during` ran: a change made while the read is in flight. */
function pageAfter(during: () => Promise<unknown>, result: ReaderReply = page("page-one")): ReaderReply {
  return (call, workspaceId, response) => {
    void during().then(() => result(call, workspaceId, response),
      (error: unknown) => { response.writeHead(599); response.end(String(error)); });
  };
}

test("enabling team sync during a direct Reader request drops v1 and v2 pages", async t => {
  const env = await setup(t);
  env.config.sessionReadApi.mintReaderKind = false;
  env.config.directReaderWorkGroups = true;
  env.config.relaygatePublicUrl = null;
  for (const [query, fixture] of [["", "page-one"], ["?contract=2&cursor=wg2.next", "v2-d-semantic-labelled"]] as const) {
    await setWorkspaceAudienceSettings(env.database, env.alpha.id, { teamSync: false });
    env.reply(pageAfter(() => setWorkspaceAudienceSettings(env.database, env.alpha.id, { teamSync: true }), page(fixture)));
    const answer = await env.get(query);
    assertError(answer, 501, "unsupported_by_backend", "team_scoped_sessions");
    assert.equal(answer.raw, JSON.stringify({ error: answer.body.error }));
  }
  assert.equal(env.readerCalls().length, 2);
});

test("direct Reader refuses missing policy checks and a policy outage on recheck", async t => {
  const env = await setup(t);
  env.config.sessionReadApi.mintReaderKind = false;
  env.config.directReaderWorkGroups = true;
  env.config.relaygatePublicUrl = null;
  const identity = { userId: env.org.owner.id, organizationId: env.org.id, workspaceId: env.alpha.id,
    callerToken: env.pair.accessToken, role: "owner", readerKind: "device" } as const;
  const missing = await readWorkGroups(env.config, identity, undefined, 2);
  assert.equal(missing.status, 501);
  assert.equal(env.calls.length, 0);
  let probes = 0;
  env.reply(page("v2-d-semantic-labelled"));
  const failed = await readWorkGroups(env.config, identity, undefined, 2, {
    teamScoped: async () => {
      if (++probes === 2) throw new Error("policy lookup failed");
      return false;
    },
  });
  assert.equal(failed.status, 501);
  assert.equal(probes, 2);
  assert.equal(env.readerCalls().length, 1);
});

test("ordinary History 501 reasons retain their precedence outside v2 negotiation", async () => {
  for (const body of [{ reason: "param_contract" }, { error: { code: "param_contract" } }]) {
    assert.equal(await unsupportedReason(Response.json(body, { status: 501 })), "param_contract");
  }
  const mixed = { reason: "other", error: { code: "unsupported_by_backend", reason: "param_contract" } };
  assert.equal(await unsupportedReason(Response.json(mixed, { status: 501 })), "other");
});

test("a member removed while the read is in flight gets the usual 403 and none of the page", async (t) => {
  const env = await setup(t);
  env.reply(pageAfter(() => env.database.query(
    "DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [env.org.id, env.org.owner.id])));
  const answer = await env.get();
  assertError(answer, 403, "forbidden");
  assert.equal(env.readerCalls().length, 1, "the Reader did answer with a page");
  // The verdict comes before any byte of the response: the body is exactly the error envelope.
  assert.equal(answer.raw, JSON.stringify({ error: answer.body.error }));
  assert.equal(answer.raw.includes("example-"), false, "zero page data");
  assert.equal(answer.raw.includes("session-intel-work-groups/1"), false);
});

test("a cursor request is rechecked the same way, for the same person and workspace", async (t) => {
  const env = await setup(t);
  env.reply(pageAfter(() => env.database.query(
    "DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [env.org.id, env.org.owner.id])));
  const answer = await env.get("?cursor=synthetic-continuation");
  assertError(answer, 403, "forbidden");
  assert.equal(answer.raw, JSON.stringify({ error: answer.body.error }), "the body is the error envelope and nothing else");
  assert.equal(answer.raw.includes("example-"), false, "zero page data");
  const [call] = env.readerCalls();
  assert.deepEqual(query(call!), { cursor: "synthetic-continuation", workspace: env.alpha.id });
});

test("a v2 cursor request is rechecked the same way, for the same person and workspace", async (t) => {
  const env = await setup(t);
  env.reply(pageAfter(() => env.database.query(
    "DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [env.org.id, env.org.owner.id]),
    page("v2-d-semantic-labelled")));
  const answer = await env.get("?contract=2&cursor=wg2.continuation");
  assertError(answer, 403, "forbidden");
  assert.equal(answer.raw, JSON.stringify({ error: answer.body.error }), "the body is the error envelope and nothing else");
  assert.equal(answer.raw.includes("example-"), false, "zero page data");
  const [call] = env.readerCalls();
  assert.deepEqual(query(call!), { contract: "2", cursor: "wg2.continuation", workspace: env.alpha.id });
});

test("a sign-in revoked or a role changed while the read is in flight drops the page", async (t) => {
  const revoked = await setup(t);
  revoked.reply(pageAfter(() => revoked.store.revoke(revoked.pair.accessToken)));
  const first = await revoked.get();
  assertError(first, 403, "forbidden");
  assert.equal(first.raw.includes("example-a"), false);

  const demoted = await setup(t);
  demoted.reply(pageAfter(() => demoted.database.query(
    "UPDATE organization_memberships SET role = 'member' WHERE organization_id = $1 AND user_id = $2",
    [demoted.org.id, demoted.org.owner.id])));
  const second = await demoted.get();
  assertError(second, 403, "forbidden");
  assert.equal(second.raw.includes("example-a"), false);
});

test("the re-check is one snapshot: a sign-in revoked as it starts still drops the page", async (t) => {
  // Review on #414: a re-check split into a token lookup and a separate
  // membership lookup could pass a sign-in revoked between the two. The
  // re-check is one statement (token session joined to the live membership),
  // so the membership is never looked up apart from the token.
  const env = await setup(t);
  env.reply(page("page-one"));
  let authentications = 0;
  let membershipLookups = 0;
  const authenticate = env.store.authenticateAccessToken.bind(env.store);
  const membership = env.store.workspaceForUser.bind(env.store);
  env.store.authenticateAccessToken = async (token) => {
    authentications += 1;
    // The second authentication is the re-check: revoke right as it starts.
    if (authentications === 2) await env.store.revoke(env.pair.accessToken);
    return authenticate(token);
  };
  env.store.workspaceForUser = async (...args) => {
    membershipLookups += 1;
    return membership(...args);
  };
  const answer = await env.get();
  assertError(answer, 403, "forbidden");
  assert.equal(answer.raw, JSON.stringify({ error: answer.body.error }));
  assert.equal(authentications, 2);
  assert.equal(membershipLookups, 1, "only the first authorization looks membership up on its own");
});

test("a member who stays gets the page unchanged after the re-check", async (t) => {
  const env = await setup(t);
  // Something unrelated changes in flight; the membership does not.
  env.reply(pageAfter(() => env.database.query(
    "DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [env.org.id, "00000000-0000-4000-8000-000000000000"])));
  const answer = await env.get();
  assert.equal(answer.status, 200, answer.raw);
  assert.equal(answer.headers.get("cache-control"), "private, no-store");
  assert.deepEqual(answer.body, { ...fixture("page-one"), workspace: env.alpha.id });
});

test("an outage during the re-check answers 502 and drops the page", async (t) => {
  const env = await setup(t);
  env.reply(pageAfter(() => env.database.close()));
  const original = console.error;
  console.error = () => {};
  try {
    const answer = await env.get();
    // Fails closed: a recheck lookup that errors releases no page.
    assertError(answer, 502, "upstream_failed");
    assert.equal(answer.raw, JSON.stringify({ error: answer.body.error }));
    assert.equal(answer.raw.includes("example-"), false);
  } finally {
    console.error = original;
  }
  assert.equal(env.readerCalls().length, 1);
});

test("negotiates every v2 page and passes the Reader's complete authorized projection", async (t) => {
  const env = await setup(t);
  const visible = fixture("v2-d-semantic-shared");
  const reduced = fixture("v2-e-semantic-reduced-visibility");
  env.reply(page("v2-d-semantic-shared", { nextCursor: "wg2.synthetic" }));
  const first = await env.get("?contract=2");
  assert.equal(first.status, 200, first.raw);
  assert.deepEqual(first.body.groups, visible.groups);
  env.reply(page("v2-e-semantic-reduced-visibility"));
  const second = await env.get("?contract=2&cursor=" + first.body.nextCursor);
  assert.equal(second.status, 200, second.raw);
  assert.deepEqual(second.body.groups, first.body.groups.filter((g: { kind: string }) => g.kind !== "semantic"));
  assert.deepEqual(second.body, { ...reduced, workspace: env.alpha.id });
  assert.deepEqual(env.readerCalls().map(query), [
    { contract: "2", workspace: env.alpha.id },
    { contract: "2", workspace: env.alpha.id, cursor: "wg2.synthetic" },
  ]);
  assert.ok(env.readerCalls().every(call => call.authorization === `Bearer ${READ_TOKEN}`));
});

test("old Reader explicitly refuses negotiation; the caller starts v1 from its first page", async (t) => {
  const env = await setup(t);
  const negotiation = fixture("v2-b-old-server-fallback");
  env.reply(status(negotiation.response.status, negotiation.response.body));
  assertError(await env.get("?contract=2"), 501, "unsupported_by_backend", "param_contract");
  assert.equal(env.readerCalls().length, 1);
  env.reply(page("page-one"));
  assert.equal((await env.get()).body.contract, "session-intel-work-groups/1");
  assert.deepEqual(env.readerCalls().map(query), [
    { contract: "2", workspace: env.alpha.id }, { workspace: env.alpha.id },
  ]);
});

test("refuses stripped negotiation, cross-version cursors, concealment and downgrade during continuation", async (t) => {
  const env = await setup(t);
  env.reply(page("page-one")); // Reader silently ignored contract=2.
  assertError(await env.get("?contract=2"), 502, "upstream_failed");
  env.reply(page("v2-d-semantic-shared", { nextCursor: "wg1.old" }));
  assertError(await env.get("?contract=2"), 502, "upstream_failed");
  env.reply(page("v2-d-semantic-shared", { privateMetadata: "unrecognized" }));
  assertError(await env.get("?contract=2"), 502, "upstream_failed");
  assertError(await env.get("?contract=2&cursor=wg1.old"), 409, "stale_cursor");
  assertError(await env.get("?cursor=wg2.new"), 409, "stale_cursor");
  assert.equal(env.readerCalls().length, 3);
  env.reply(status(403));
  assertError(await env.get("?contract=2"), 403, "forbidden");
  env.reply(status(404));
  const ambiguous = await env.get("?contract=2");
  assertError(ambiguous, 502, "upstream_failed");
  assert.equal(ambiguous.raw.includes("upstream detail"), false);
  env.reply(status(501, { error: { code: "forbidden", reason: "param_contract" } }));
  assertError(await env.get("?contract=2"), 501, "unsupported_by_backend", "work_groups_not_configured");
  env.reply(status(501, { error: { code: "unsupported_by_backend", reason: "param_contract" } }));
  assertError(await env.get("?contract=2&cursor=wg2.new"), 409, "stale_cursor");
  assert.equal(env.readerCalls().length, 7);
  assert.ok(env.readerCalls().every(call => call.query.get("contract") === "2"));
});

test("only a fresh explicit v2 request can receive the nested negotiation signal", async (t) => {
  const env = await setup(t);
  const unsupported = "unsupported_by_backend";
  const param = "param_contract";
  const cases = [
    { reason: param },
    { error: param },
    { error: { code: param } },
    { error: { reason: param } },
    { error: { code: unsupported, message: param } },
    { error: { code: "forbidden", reason: param } },
    { error: { code: unsupported, reason: "other" } },
    { error: null, correlationId: param },
  ];
  for (const body of cases) {
    env.reply(status(501, body));
    const answer = await env.get("?contract=2");
    assert.equal(answer.status, 501);
    assert.notEqual(answer.body.error.reason, param);
  }
  const valid = { error: { code: unsupported, reason: param } };
  env.reply(status(501, { correlationId: "opaque-value", error: { ...valid.error, message: "localized" } }));
  assertError(await env.get("?contract=2"), 501, unsupported, param);
  env.reply(status(403, valid));
  assertError(await env.get("?contract=2"), 403, "forbidden");
  env.reply(status(501, valid));
  assertError(await env.get(), 501, unsupported, "work_groups_not_configured");
  assert.equal(env.readerCalls().length, cases.length + 3);
});


test("canonical D/E bytes pass the scoped proxy reader with the fixture workspace unchanged", async (t) => {
  const env = await setup(t);
  for (const name of ["v2-d-semantic-shared", "v2-d-semantic-labelled", "v2-e-semantic-reduced-visibility"]) {
    const bytes = readFileSync(new URL(`./fixtures/session-intel-work-groups/${name}.json`, import.meta.url));
    const expected = JSON.parse(bytes.toString("utf8"));
    env.reply((_call, _workspace, response) => {
      response.writeHead(200, { "content-type": "application/json", "x-relayhistory-workspace-id": expected.workspace });
      response.end(bytes);
    });
    const result = await readWorkGroups(env.config, {
      userId: env.org.owner.id, organizationId: env.org.id, workspaceId: expected.workspace,
      callerToken: env.pair.accessToken, role: "owner", readerKind: "device",
    }, undefined, 2);
    assert.deepEqual(result, { status: 200, body: expected });
  }
});
