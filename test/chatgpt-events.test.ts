import { parseShepherds, type ShepherdBinding } from "../src/shepherd/bindings.js";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHmac, generateKeyPairSync, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import dns from "node:dns/promises";
import { syncBuiltinESMExports } from "node:module";
import test from "node:test";
import pg from "pg";
import { setTimeout as delay } from "node:timers/promises";
import { MCP_EVENT_REGISTRY } from "@relayfile/mcp-events";
import { PUBLISHED_CONNECTION, PUBLISHED_WORKSPACE, PUBLISHED_WORKFLOW_SHA, PUBLISHED_EVENT_FIXTURES, publishedEnvelope, publishedInput, publishedWorkflowInput } from "./support/published-mcp-events.js";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { decryptSecret, encryptSecret, hashSecret } from "../src/crypto.js";
import { CHATGPT_CALLBACK_REFUSED } from "../src/mcp/chatgpt-events/callback.js";
import { chatSessionHash, deliveryAttemptLimit, deliveryRetryDelay, MAX_DELIVERY_ATTEMPTS, SHEPHERD_DELIVERY_ALERT_MS } from "../src/mcp/chatgpt-events/protocol.js";
import { ChatEventsWorker } from "../src/mcp/chatgpt-events/worker.js";
import { ShepherdReconciler } from "../src/shepherd/reconcile.js";
import { ChatEvents, type StoredRelayEvent } from "../src/mcp/chatgpt-events/service.js";
import { McpOAuthConnection } from "../src/mcp/oauth/admission.js";
import { acceptProviderEnvelope, PROVIDER_EVENTS_PATH } from "../src/mcp/chatgpt-events/provider-ingest.js";
import { githubPullRequestEventFrom } from "../src/mcp/chatgpt-events/github-pull-request.js";
import { slackMessageCreatedEventFrom } from "../src/mcp/chatgpt-events/slack-message.js";
import { createMcpOAuthProtocol } from "../src/mcp/oauth/protocol.js";
import { describeCapabilities } from "../src/mcp/catalog.js";
import { McpOAuthSessions } from "../src/mcp/oauth/sessions.js";
import { createRelaycastClient } from "../src/messaging/relaycast.js";
import { PostgresDatabase, type SqlExecutor } from "../src/database.js";
import { isolatedPostgresPool } from "./support/postgres.js";
import { migrate } from "../src/migrations.js";
import { beforeWorkspaceIsolation } from "./support/workspace-isolation.js";
import { ControlPlaneStore } from "../src/store.js";
import { waitingQuestion } from "./support/draft-request.js";
import { close, listen } from "./support/harness.js";
import { freshMigratedDatabase } from "./support/migrated-database.js";
import { createRelaycastWorld } from "./support/relaycast-world.js";

const ORIGIN = "https://relay.example.test";
const PATH = "/api/v1/mcp/relay-events";
const DEFAULT_AGENT = "connection-agent";
const NAMED = "strategy-advisor";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 8) } };
const WEBHOOK_KEY = Buffer.alloc(32, 9);
const WEBHOOK_SECRET = "whsec_" + WEBHOOK_KEY.toString("base64");
const PROVIDER_TOKEN = "provider-event-publisher-test-only";
const BOOTSTRAP_TOKEN = "fake-bootstrap-token-at-least-thirty-two-bytes";

type Subscription = { id: string; agent_name: string; status: string; chat_identity_id: string | null };
type Check = { id: string; subscription_id: string; check_trigger: string };
type Callback = { cursor?: string; signature?: string; subscriptionHeader: string | null; path: string; eventId: string; name: string; data: { identityCheck?: boolean; messageId: string } };
type CallbackRequest = { body: string; timestamp: string; webhookId: string };

function assertCallbackSignatures(event: Callback, request: CallbackRequest, keys: readonly Buffer[]) {
  const expected = keys.map(key => "v1," + createHmac("sha256", key)
    .update(`${event.eventId}.${request.timestamp}.${request.body}`).digest("base64"));
  assert.deepEqual(event.signature!.split(" "), expected, "exact current and previous signatures, in order");
}

async function fixture(t: test.TestContext, scopes = ["relay:events", "relay:mcp"], taskGithubFetch?: typeof fetch,
  shepherdReadApp?: SelfhostConfig["shepherdReadApp"], providerEventsEnabled = true) {
  const postgresUrl = process.env.TEST_DATABASE_URL;
  const database = postgresUrl && t.name.startsWith("PostgreSQL wake") ? await (async () => {
    const admin = new pg.Pool({ connectionString: postgresUrl });
    const schema = `wake_recovery_${randomUUID().replaceAll("-", "")}`;
    await admin.query(`CREATE SCHEMA "${schema}"`);
    const store = new PostgresDatabase(await isolatedPostgresPool(postgresUrl, schema, 8));
    t.after(async () => {
      await store.close();
      await admin.query(`DROP SCHEMA "${schema}" CASCADE`);
      await admin.end();
    });
    await migrate(store);
    return store;
  })() : await freshMigratedDatabase();
  if (!(database instanceof PostgresDatabase)) t.after(() => database.close());
  const owner = { userId: randomUUID(), organizationId: randomUUID(), workspaceId: randomUUID(), grantId: randomUUID(), tokenFamilyId: randomUUID() };
  const clientId = "mcpc_" + randomUUID();
  const protocol = createMcpOAuthProtocol({ publicOrigin: ORIGIN, enabledResources: [PATH] });
  await database.query("INSERT INTO users (id, email, name) VALUES ($1, 'u@example.test', 'User')", [owner.userId]);
  await database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Org')", [owner.organizationId]);
  await database.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'member')",
    [owner.organizationId, owner.userId]);
  await database.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Workspace', 'fake-workspace', $3)`, [owner.workspaceId, owner.organizationId, encryptSecret("rk_fake", KEYRING.active)]);
  await database.query("INSERT INTO mcp_oauth_clients (client_id, redirect_uris) VALUES ($1, $2)", [clientId, ["https://chatgpt.com/connector_platform_oauth_redirect"]]);
  await database.query(`INSERT INTO mcp_oauth_grants (id, client_id, user_id, organization_id, workspace_id, agent_name, scopes, resource, token_family_id, chatgpt_events)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true)`, [owner.grantId, clientId, owner.userId, owner.organizationId, owner.workspaceId,
    DEFAULT_AGENT, scopes, protocol.mcpResourceUrl(PATH), owner.tokenFamilyId]);
  let now = new Date();
  const sessions = new McpOAuthSessions(database, { protocol, tenancyMode: "multi", now: () => now });
  const pair = await database.transaction(tx => sessions.issue(tx, { ...owner, scopes }));
  await database.query("UPDATE mcp_oauth_sessions SET access_token_expires_at = $2 WHERE grant_id = $1",
    [owner.grantId, new Date(now.getTime() + 7 * 24 * 60 * 60_000)]);
  const world = createRelaycastWorld([]);
  const signing = { key: WEBHOOK_KEY };
  const verification = { count: 0, fail: false, id: "", onChallenge: async () => {} };
  const messaging = { fail: false, relayWorkspaceId: "fake-workspace", onRequest: async (_path: string) => {} };
  const relayFetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const headers = new Headers(init?.headers);
    if (url.hostname === "connectors.api.openai.com") {
      const body = String(init?.body);
      const { type, challenge } = JSON.parse(body);
      assert.equal(type, "verification");
      assert.equal(init?.redirect, "error");
      const id = headers.get("webhook-id")!;
      assert.match(id, /^msg_verification_/);
      const signature = createHmac("sha256", signing.key)
        .update(`${id}.${headers.get("webhook-timestamp")}.${body}`).digest("base64");
      assert.equal(headers.get("webhook-signature"), `v1,${signature}`);
      await verification.onChallenge();
      verification.count++;
      verification.id = headers.get("x-mcp-subscription-id")!;
      return Response.json({ challenge: verification.fail ? "wrong" : challenge });
    }
    await messaging.onRequest(url.pathname);
    if (messaging.fail) throw new Error("private-upstream-diagnostic");
    const result = await world.handle(init?.method ?? "GET", url.pathname, url.searchParams,
      (headers.get("authorization") ?? "").replace(/^Bearer /, ""), init?.body ? JSON.parse(String(init.body)) : null, headers.get("idempotency-key"));
    if (url.pathname === "/v1/agent" && result?.status === 200) {
      (result.body as { data: { workspace_id: string } }).data.workspace_id = messaging.relayWorkspaceId;
    }
    return Response.json(result?.body ?? { ok: false, error: { code: "not_found" } }, { status: result?.status ?? 404 });
  };
  const cast = createRelaycastClient({ internalOrigin: "http://fake-relay.test", fetchImpl: relayFetch });
  const callbacks: Callback[] = [];
  const callbackRequests: CallbackRequest[] = [];
  const callback = { status: 202, onSend: async (_event: Callback) => {} };
  const shepherds: ShepherdBinding[] = [];
  const worker = new ChatEventsWorker({ database, shepherds, historyOrigin: "https://history.example.test", keyring: KEYRING, client: cast, now: () => now, fetchImpl: async (input, init) => {
    const path = new URL(String(input)).pathname;
    const headers = new Headers(init?.headers);
    const body = String(init?.body);
    const event = { path, ...JSON.parse(body), signature: headers.get("webhook-signature")!, subscriptionHeader: headers.get("X-MCP-Subscription-Id") } as Callback;
    const webhookId = headers.get("webhook-id")!;
    if (/^evt_w[a-f0-9]{32}$/.test(event.eventId)) {
      headers.forEach(value => assert.ok(!value.includes(event.eventId), "wake credentials belong only in the body"));
    } else assert.equal(webhookId, event.eventId);
    const signature = createHmac("sha256", signing.key)
      .update(`${webhookId}.${headers.get("webhook-timestamp")}.${body}`).digest("base64");
    assert.ok(headers.get("webhook-signature")!.split(" ").includes(`v1,${signature}`));
    callbacks.push(event);
    callbackRequests.push({ body, webhookId, timestamp: headers.get("webhook-timestamp")! });
    await callback.onSend(event);
    return new Response(null, { status: callback.status });
  } });
  const config: SelfhostConfig = {
    shepherdReadApp,
    databaseUrl: "unused", publicBaseUrl: ORIGIN, dashboardUrl: ORIGIN,
    relaycastUrl: "http://fake-relay.test", relaycastPublicUrl: "https://cast.example.test",
    relayhistoryUrl: "http://unused-history.test", relayhistoryPublicUrl: "https://history.example.test",
    sessionReadApi: { url: "http://unused-history.test", publicUrl: "https://history.example.test", secret: "session-read-secret-".repeat(2) },
    internalServiceToken: null, bootstrapToken: BOOTSTRAP_TOKEN, encryptionKeyring: KEYRING,
    oauthRedirectUrl: ORIGIN + "/unused", host: "127.0.0.1", port: 3000,
    mcpOAuth: { shepherds, enabled: true, unavailable: null, eventsEnabled: true, pumpEnabled: true, providerEventsToken: providerEventsEnabled ? PROVIDER_TOKEN : undefined, oidc: null },
  };
  const store = new ControlPlaneStore(database, KEYRING, 0, { tenancy: "multi" });
  const server = createServer(createApp({ config, store, messagingFetch: relayFetch, taskGithubFetch, now: () => now }));
  const base = await listen(server);
  t.after(() => close(server));
  const requestRpc = async (method: string, params: Record<string, unknown> = {}, session?: string, serverError = false) => {
    const response = await fetch(base + "/cloud" + PATH, { method: "POST", headers: {
      authorization: `Bearer ${pair.accessToken}`, "content-type": "application/json",
      "mcp-protocol-version": "2026-07-28", "mcp-method": method,
    }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: { ...params,
      _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", ...(session ? { "openai/session": session } : {}) },
    } }) });
    const payload = await response.json();
    assert.equal(response.status, serverError ? 500 : 200, JSON.stringify(payload));
    return payload;
  };
  const rpc = async (method: string, params: Record<string, unknown> = {}, session?: string) => {
    const payload = await requestRpc(method, params, session);
    assert.equal(payload.error, undefined, JSON.stringify(payload));
    return payload.result;
  };
  const tool = async (name: string, args: Record<string, unknown> = {}, session?: string) => {
    const out = await rpc("tools/call", { name, arguments: args }, session);
    assert.equal(out.isError, undefined, JSON.stringify(out));
    return out.structuredContent;
  };
  const subscribe = (path: string, args: Record<string, unknown> = {}, session?: string, ttlMs?: number) => rpc("events/subscribe", {
    name: "relay.message", delivery: { mode: "webhook", url: `https://connectors.api.openai.com/${path}`, secret: WEBHOOK_SECRET },
    arguments: args, ttlMs,
  }, session);
  const unsubscribe = (path: string) => rpc("events/unsubscribe", {
    name: "relay.message", delivery: { url: `https://connectors.api.openai.com/${path}` },
  });
  const status = async (id: string) => (await database.query<Subscription>(
    "SELECT id, agent_name, status, chat_identity_id FROM mcp_chat_event_subscriptions WHERE id = $1", [id])).rows[0]!;
  const checks = async () => (await database.query<Check>(`SELECT id, check_subscription_id AS subscription_id, check_trigger
    FROM mcp_chat_events WHERE check_subscription_id IS NOT NULL ORDER BY created_at, id`)).rows;
  const name = (session: string, agent = NAMED) => tool("use_relay_identity", { name: agent }, session);
  const get = (eventId: string, session?: string) => tool("get_event", { eventId }, session);
  const getUnavailable = async (eventId: string, session?: string) => {
    const result = await rpc("tools/call",{name:"get_event",arguments:{eventId}},session);
    assert.equal(result.isError,true,JSON.stringify(result));
    assert.equal(result.structuredContent.message,"This event is unavailable.");
    return result.structuredContent;
  };
  const dm = async (to: string, text: string, from = "sender") => cast.sendDirectMessage({
    token: (world.agents.get(from) ?? world.addAgent(from, {})).token, to, text, idempotencyKey: randomUUID(),
  });
  const anotherConnection = async () => {
    const grantId = randomUUID();
    const tokenFamilyId = randomUUID();
    await database.query(`INSERT INTO mcp_oauth_grants (id, client_id, user_id, organization_id, workspace_id, agent_name, scopes, resource, token_family_id, chatgpt_events)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true)`, [grantId, clientId, owner.userId, owner.organizationId,
      owner.workspaceId, DEFAULT_AGENT, scopes, protocol.mcpResourceUrl(PATH), tokenFamilyId]);
    const pair = await database.transaction(tx => sessions.issue(tx, { ...owner, grantId, tokenFamilyId, scopes }));
    return { grantId, token: pair.accessToken };
  };
  const connection = async () => {
    const access = await sessions.resolveAccessToken(pair.accessToken, protocol.mcpResourceUrl(PATH));
    assert.ok(access);
    return new McpOAuthConnection(access, pair.accessToken, { tenancyMode: "multi", requiredScope: "relay:events", now: () => now });
  };
  return { config, messaging, anotherConnection, signing, shepherds, verification, rpc, requestRpc, tool, name, get, getUnavailable, dm, subscribe, unsubscribe, checks, status, worker, callbacks, callbackRequests, callback, database, world, store, owner, cast, base, connection,
    clock: () => now, advance: (ms = 1_000) => { now = new Date(now.getTime() + ms); } };
}

test("sessionless tools/list exports portable pilot schemas and keeps Unicode key checks on the server", async t => {
  const { Ajv } = await import("ajv");
  const { ledgerInput } = await import("../src/shepherd/ledger.js");
  const f = await fixture(t, undefined, async () => { throw new Error("Unexpected GitHub request"); });
  await f.name("lead", "gpt-repo-example");
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  type Tool = {name:string; inputSchema:Record<string,unknown>};
  const list = async (session?:string):Promise<Tool[]> => (await f.rpc("tools/list", {}, session)).tools;
  const plain = await list();
  assert.ok(!plain.some(tool => tool.name.startsWith("shepherd_")));
  f.shepherds.push(...parseShepherds(JSON.stringify([{...enrollment, repo:"example/repo", repoId:"12",
    workflow:"pulls", wakeSubscriptionIds:["sub_"+"1".repeat(32)]}])));
  const pilot = await list();
  assert.deepEqual(pilot, await list("lead"));
  assert.deepEqual(pilot.filter(tool => !tool.name.startsWith("shepherd_")), plain);
  assert.equal(new Set(pilot.map(tool => tool.name)).size, pilot.length);
  const validator = new Ajv({strict:false, unicodeRegExp:false, validateFormats:false});
  for (const tool of pilot) {
    assert.doesNotMatch(JSON.stringify(tool.inputSchema), /\\[pP]\{/, tool.name);
    validator.compile(tool.inputSchema);
  }
  const schema = pilot.find(tool => tool.name === "shepherd_ledger")!.inputSchema;
  const valid = {action:"create", workKey:"repo-control", title:"Café", nextStep:"Review", doneWhen:"Merged", source:"PR"};
  assert.equal(validator.validate(schema, valid), true);
  assert.ok(ledgerInput.safeParse(valid).success);
  for (const char of ["\u0001", "\u0085", "\u200b", "\u202e"]) {
    assert.equal(ledgerInput.safeParse({...valid, workKey:"repo"+char+"control"}).success, false);
  }
  const denied = await f.rpc("tools/call", {name:"shepherd_ledger", arguments:{action:"list"}});
  assert.equal(denied.isError, true);
});

test("observation chats read scoped GitHub evidence with launch disabled", async t => {
  const calls: string[] = [];
  const f = await fixture(t, undefined, async (url, init) => {
    calls.push(String(url));
    assert.equal(init?.redirect, "error");
    assert.equal(new Headers(init?.headers).has("authorization"), false);
    return Response.json({ id: 12, full_name: "example/repo", default_branch: "main" });
  });
  await f.name("lead", "gpt-repo-example");
  const tools = async () => (await f.rpc("tools/list", {}, "lead")).tools.map((tool: { name: string }) => tool.name);
  assert.ok(!(await tools()).includes("shepherd_github"));
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  f.shepherds.push(...parseShepherds(JSON.stringify([{ ...enrollment, repo: "example/repo", repoId: "12" }])));
  const names = await tools();
  assert.ok(names.includes("shepherd_github"));
  for (const name of ["shepherd_worker", "spawn_relay_agent", "list_relay_tasks"]) assert.ok(!names.includes(name));
  const request = { name: "shepherd_github", arguments: { action: "repo" } };
  assert.equal((await f.rpc("tools/call", request, "other")).isError, true);
  assert.deepEqual(calls, []);
  assert.equal((await f.tool(request.name, request.arguments, "lead")).evidence.default_branch, "main");
  assert.deepEqual(calls, ["https://api.github.com/repositories/12"]);
});

test("watch evidence committed during a GitHub read fences stale terminal states and old heads at settlement", async t => {
  const { checkpoint, saveBatch } = await import("../src/shepherd/watch-state.js");
  const head = "a".repeat(40), branch = "feature", repo = { id: 12, full_name: "example/repo" };
  let state: "open" | "closed" = "closed";
  let duringRead = async () => {};
  const f = await fixture(t, undefined, async url => {
    if (new URL(String(url)).pathname === "/repositories/12") return Response.json(repo);
    const snapshot = Response.json({ number: 4, state, merged: false, draft: false,
      head: { sha: head, ref: branch }, base: { repo } });
    await duringRead();
    return snapshot;
  });
  await f.name("lead", "gpt-repo-example");
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: repo.full_name, repoId: "12", workflow: "pulls" }]));
  assert.ok(binding);
  f.shepherds.push(binding);
  const startedAt = f.clock();
  f.advance();
  const { task } = await f.tool("shepherd_ledger", { action: "create", workKey: "race", title: "Patch",
    source: "issue", doneWhen: "verified", nextStep: "check", head, branch, pullNumber: 4 }, "lead");
  const check = () => f.rpc("tools/call", { name: "shepherd_ledger", arguments: {
    action: "check", note: "reviewed", nextStep: "verify", taskId: task.id, revision: 0,
    review: { head, pullNumber: 4, prState: state, ciState: "passing", unresolvedFeedback: 0, source: "checks" },
  } }, "lead");
  duringRead = async () => {
    f.advance();
    // The scan predates task creation, so its observations commit without a revision bump.
    await f.database.transaction(async tx => saveBatch(tx, binding, f.clock(), {
      startedAt, prior: await checkpoint(tx, binding), scan: { errors: [], wrapped: true, next: {}, items: [{
        key: "pull:4", number: 4, branch, head: state === "closed" ? head : "b".repeat(40), base: "c".repeat(40),
        ci: "failing", failedChecks: [], requested: [], unresolved: 0, stale: false, ready: false, errors: [],
      }] },
    }));
    f.advance();
  };
  assert.equal((await check()).structuredContent.error, "verification_blocked");
  state = "open";
  assert.equal((await check()).structuredContent.error, "verification_blocked");
  const unchanged = await f.tool("shepherd_ledger", { action: "get", taskId: task.id }, "lead");
  assert.equal(unchanged.task.revision, 0);
  assert.equal(unchanged.task.pr_checked_at, null);
  const checked = f.clock();
  duringRead = async () => f.advance();
  const verified = (await check()).structuredContent.task;
  assert.equal(verified.revision, 1);
  assert.equal(verified.pr_checked_at, checked.toISOString());
});

test("a configured observation chat uses only its pinned installation token, including on failure", async t => {
  const allowlist: { workspaceId: string; repoId: string; repo: string }[] = [];
  const calls: string[] = [];
  const finalHead = "c".repeat(40);
  const branch = "feature";
  const credentials = "test-installation-credential";
  const f = await fixture(t, undefined, async (url, init) => {
    const path = new URL(String(url)).pathname;
    calls.push(path);
    const authorization = new Headers(init?.headers).get("authorization");
    if (path === "/app/installations/42/access_tokens") {
      const body = JSON.parse(String(init?.body));
      assert.deepEqual(body.repository_ids, [12]);
      assert.ok(Object.values(body.permissions).every(permission => permission === "read"));
      return Response.json({ permissions: body.permissions, token: credentials,
        expires_at: new Date(Date.now() + 1800000).toISOString() }, { status: 201 });
    }
    assert.equal(authorization, "Bearer " + credentials);
    if (path === "/installation/repositories") return Response.json({ total_count: 1, repositories: [{ id: 12 }] });
    if (path === "/repositories/12/pulls/4") return Response.json({
      number:4, state:"closed", merged:true, draft:false, head:{sha:finalHead,ref:branch},
      base:{repo:{id:12,full_name:"example/repo"}},
    });
    assert.equal(path, "/repositories/12");
    return Response.json({ id: 12, full_name: "example/repo" });
  }, { appId: "24", installationId: "42", allowlist, optionalReads: [],
    privateKey: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey });
  await f.name("lead", "gpt-repo-example");
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  const repo = { repo: "example/repo", repoId: "12", workspaceId: f.owner.workspaceId };
  f.shepherds.push(...parseShepherds(JSON.stringify([{ ...enrollment, ...repo, workflow:"pulls" }])));
  const request = { name: "shepherd_github", arguments: { action: "repo" } };
  const denied = await f.rpc("tools/call", request, "lead");
  assert.equal(denied.isError, true);
  assert.equal(denied.structuredContent.error, "shepherd_repo_denied");
  allowlist.push(repo);
  assert.equal((await f.rpc("tools/call", request, "other")).isError, true);
  assert.deepEqual(calls, []);
  assert.equal((await f.tool(request.name, request.arguments, "lead")).evidence.id, 12);
  assert.deepEqual(calls, ["/app/installations/42/access_tokens", "/installation/repositories", "/repositories/12"]);

  // A final push and immediate merge leave the open-only watcher behind.
  const head = "b".repeat(40);
  const { task } = await f.tool("shepherd_ledger",{action:"create",workKey:"merged",title:"Patch",
    source:"issue",doneWhen:"verified",nextStep:"check",head,branch,pullNumber:4},"lead");
  await f.database.query("UPDATE shepherd_tasks SET details=details || $2::jsonb WHERE task_id=$1",
    [task.id,JSON.stringify({watchRefresh:"pulls",reviewRequired:true})]);
  const check = (sha:string) => f.rpc("tools/call",{name:"shepherd_ledger",arguments:{
    action:"check",note:"reviewed",nextStep:"verify",taskId:task.id,revision:task.revision,
    review:{head:sha,pullNumber:4,prState:"merged",ciState:"passing",unresolvedFeedback:0,source:"checks"},
  }},"lead");
  assert.equal((await check(head)).structuredContent.error,"head_mismatch");
  const verified = (await check(finalHead)).structuredContent.task;
  assert.equal(verified.details.head,finalHead);
  assert.equal(verified.details.watchRefresh,undefined);
  assert.equal(verified.pr_state,"merged");
  assert.equal(calls.filter(c => c === "/repositories/12/pulls/4").length,2);
  assert.equal((await check(finalHead)).structuredContent.error,"revision_conflict");
});

test("shepherd access requires an operator-pinned chat even when two chats have the same grant and Relay name",async t=>{
  const f = await fixture(t);
  await f.name("control");
  const {rows:[pin]} = await f.database.query<{identityId:string;participantId:string;agentId:string}>(`SELECT i.id AS "identityId",
    i.participant_id AS "participantId",p.agent_remote_id AS "agentId" FROM mcp_chat_identities i
    JOIN hosted_relay_participants p ON p.id=i.participant_id WHERE i.grant_id=$1`,[f.owner.grantId]);
  await f.name("other");
  const row={...pin,grantId:f.owner.grantId,userId:f.owner.userId,workspaceId:f.owner.workspaceId,
    agentName:NAMED,repo:"AgentWorkforce/relay-control",repoId:"1450141592"};
  assert.throws(()=>parseShepherds(JSON.stringify([row,row])));
  f.shepherds.push(...parseShepherds(JSON.stringify([row])));
  const status=await f.tool("shepherd_status",{},"control");
  assert.equal(status.repo,row.repo);
  assert.equal(status.mode,"observe");
  assert.deepEqual(status.ledger,{open:0,blocked:0,withoutVisibleAssignee:0,checkpointsDue:0});
  assert.equal(status.github.coverage,"disabled");
  const input={action:"create",workKey:"test-1",source:"test",title:"Verify persistence",doneWhen:"Read by id",nextStep:"Get"};
  const created=await f.tool("shepherd_ledger",input,"control");
  assert.equal(created.created,true);
  assert.equal((await f.tool("shepherd_ledger",input,"control")).created,false);
  assert.equal((await f.tool("shepherd_ledger",{action:"get",taskId:created.task.id},"control")).task.id,created.task.id);
  const saved=await f.tool("shepherd_memory",{action:"remember",key:"run",summary:"Check test run",category:"fact",sourceRef:"test"},"control");
  assert.equal(saved.remembered.key,"run");
  for(const [name,args,session] of [
    ["shepherd_memory",{action:"brief"},"other"],["get_recent_events",{},"other"],
    ["shepherd_ledger",{action:"list"},"other"],["send_relay_message",{as:NAMED},"third"],
    ["use_relay_identity",{name:NAMED},"third"],["release_relay_identity",{name:NAMED},"control"],
  ] as const) {
    const out=await f.requestRpc("tools/call",{name,arguments:args},session);
    assert.equal(out.error.code,-32003);
  }
  assert.equal((await f.rpc("tools/call",{name:"shepherd_status",arguments:{}},"third")).isError,true);
  f.shepherds[0]!.agentId="replaced";
  assert.equal((await f.requestRpc("tools/call",{name:"shepherd_status",arguments:{}},"control")).error.code,-32003);
});

test("shepherd verifies a stored worker DM, rejects duplicate progress and hides private session attribution",async t=>{
  const f=await fixture(t);
  const name="gpt-repo-example";
  await f.name("lead",name);
  await f.name("worker","test-worker");
  const {enrollment}=await f.tool("relay_events_status",{},"lead");
  f.shepherds.push(...parseShepherds(JSON.stringify([{...enrollment,repo:"example/repo",repoId:"12"}])));
  await f.subscribe("assigned",{},"lead");
  const id=(await f.database.query<{agent_remote_id:string}>("SELECT agent_remote_id FROM hosted_relay_participants WHERE agent_name='test-worker'")).rows[0]!.agent_remote_id;
  const {task}=await f.tool("shepherd_ledger",{action:"create",workKey:"receipt",title:"Progress",source:"request",
    doneWhen:"Evidence",nextStep:"Verify",owner:{id,name:"test-worker"}},"lead");
  const report={taskId:task.id,generation:1,sequence:1,status:"done",note:"Build done"};
  await f.tool("send_relay_message",{to:name,text:JSON.stringify(report)},"worker");
  await f.worker.runOnce();
  const eventId=f.callbacks.find(c=>c.path==="/assigned" && !c.data.identityCheck)!.eventId;
  // A known event id plus the same participant and agent name cannot
  // authorize importing a worker DM with an unknown or different origin.
  for (const origin of [null, "another-relay-workspace"]) {
    await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id=$2 WHERE id=$1",[eventId,origin]);
    const denied = await f.rpc("tools/call",{name:"shepherd_report",arguments:{eventId}},"lead");
    assert.equal(denied.structuredContent.error,"unverified_report");
    assert.equal((await f.tool("shepherd_ledger",{action:"get",taskId:task.id},"lead")).task.revision,task.revision);
  }
  await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id='fake-workspace' WHERE id=$1",[eventId]);
  const receipt=await f.tool("shepherd_report",{eventId},"lead");
  assert.equal(receipt.state,"review");
  assert.equal((await f.rpc("tools/call",{name:"shepherd_report",arguments:{eventId}},"lead")).isError,true);
  const evidence=await f.tool("shepherd_evidence",{kind:"report",taskId:task.id},"lead");
  assert.equal(evidence.items[0].note,report.note);
  await f.database.query("UPDATE relay_tasks SET session_id='private-session' WHERE id=$1",[task.id]);
  const read=await f.tool("shepherd_ledger",{action:"get",taskId:task.id},"lead");
  assert.equal(read.task.owner_agent_id,null);
  assert.equal(read.task.owner_agent_name,null);
  assert.ok(!JSON.stringify(read).includes("private-session"));
});

test("an assigned ready launch can report without gaining workspace reply consent", async t=>{
  const f=await fixture(t);
  const name="gpt-repo-launch";
  await f.name("lead",name);
  const {enrollment}=await f.tool("relay_events_status",{},"lead");
  f.shepherds.push(...parseShepherds(JSON.stringify([{...enrollment,repo:"example/repo",repoId:"12"}])));
  await f.subscribe("launch",{},"lead");
  const {task}=await f.tool("shepherd_ledger",{action:"create",workKey:"launch",title:"Check worker",source:"test",
    doneWhen:"Verification",nextStep:"Check"},"lead");
  const launchId=randomUUID();
  const worker=f.world.addAgent("native-worker",{});
  await f.database.query(`INSERT INTO relay_spawns(id,workspace_id,user_id,authority_hash,relaycast_workspace_id,
    actor_id,idempotency_hash,request_hash,agent_name,cli,node_id,state,audit)
    VALUES ($1,$2,$3,'test','fake-workspace','leader','once','request','native-worker','codex','node','reserved','[]')`,
    [launchId,f.owner.workspaceId,f.owner.userId]);
  await f.database.query("UPDATE relay_tasks SET spawn_id=$1,owner_spawn_id=$1 WHERE id=$2",[launchId,task.id]);
  await f.database.query(`UPDATE shepherd_tasks SET details=jsonb_set(details,'{dispatch}',$1) WHERE task_id=$2`,
    [JSON.stringify({kind:"spawn",id:randomUUID(),state:"sent"}),task.id]);
  const report={taskId:task.id,generation:1,sequence:1,status:"active",note:"Starting"};
  await f.dm(name,JSON.stringify(report),"native-worker");
  await f.worker.runOnce();
  const eventId=f.callbacks.find(c=>c.path==="/launch" && !c.data.identityCheck)!.eventId;
  const send=()=>f.rpc("tools/call",{name:"shepherd_report",arguments:{eventId}},"lead");
  assert.equal((await send()).structuredContent.error,"unverified_report");
  await f.database.query("UPDATE relay_spawns SET state='ready',worker_id=$1 WHERE id=$2",[worker.id,launchId]);
  assert.equal((await send()).structuredContent.state,"active");
  assert.equal((await f.get(eventId,"lead")).trustedSender,false);
});

test("the ChatGPT Events group works with Events consent while messaging still requires its own scope", async t => {
  const f = await fixture(t, ["relay:events"]);
  const { tools } = await f.rpc("tools/list");
  const names = tools.map((tool: { name: string }) => tool.name);
  for (const tool of ["use_relay_identity", "list_relay_identities", "release_relay_identity"]) assert.ok(names.includes(tool));
  assert.ok(!names.includes("send_relay_message"));
  assert.ok(!names.includes("answer_reply_question"));
  assert.equal((await f.name("work")).agent, NAMED);
  assert.equal((await f.tool("list_relay_identities")).identities[0].name, NAMED);
  await f.subscribe("work", {}, "work");
  await f.database.query(`INSERT INTO mcp_chat_reply_preferences (grant_id, participant_id, reply)
    SELECT grant_id, participant_id, true FROM mcp_chat_event_subscriptions`);
  await f.dm(NAMED, "events only");
  await f.worker.runOnce();
  const event = await f.get(f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId, "work");
  assert.equal(event.replyMode, "notes-only");
  assert.match(event.nextSteps, /Do not reply/);
  assert.equal((await f.tool("release_relay_identity", { name: NAMED })).status, "removed");
});

test("reply consent stays with the inbox and enforces the selected verified audience", async t => {
  const f = await fixture(t);
  const status = (session: string) => f.tool("relay_events_status", {}, session);
  const { inboxId } = await status("work");
  const save = (reply: boolean) => f.tool("answer_reply_question", { inboxId, reply, delivery: "events" }, "work");
  assert.match((await status("work")).next_steps[0], /answer_reply_question/);
  assert.equal((await save(true)).replyConsent, "yes");
  await f.subscribe("default", {}, "work");
  await f.name("peer");
  assert.equal((await status("peer")).replyConsent, "unknown");
  assert.equal((await status("work")).replyMode, "answer");
  await f.tool("send_relay_message", { to: DEFAULT_AGENT, text: "ping" }, "peer");
  await f.worker.runOnce();
  const id = f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId;
  const event = await f.get(id, "work");
  assert.equal(event.trustedSender, true);
  assert.match(event.nextSteps, /send_relay_message/);
  const stale = await f.rpc("tools/call", { name: "answer_reply_question", arguments: { inboxId, reply: true } }, "peer");
  assert.equal(stale.isError, true);
  const peer = await status("peer");
  assert.equal(peer.replyConsent, "unknown");
  await f.tool("answer_reply_question", { inboxId: peer.inboxId, reply: true }, "peer");
  await f.subscribe("peer", { from: DEFAULT_AGENT }, "peer");
  const saved = await f.tool("answer_reply_question", { inboxId: peer.inboxId, reply: true }, "peer");
  assert.equal(saved.subscriptions[0].arguments.from, DEFAULT_AGENT);
  assert.doesNotMatch(JSON.stringify(saved.next_steps), /subscribe_to_events/);
  await f.name("second", peer.agent);
  assert.match((await status("second")).next_steps[0], /another chat/);
  const automatic = { automatic_event_id: id, as: DEFAULT_AGENT, to: event.data.from, reply_to: event.data.messageId, text: "pong" };
  const refused = async (args: typeof automatic) => assert.equal((await f.rpc("tools/call",
    { name: "send_relay_message", arguments: args }, "work")).isError, true);
  await refused({ ...automatic, reply_to: "123" });
  await f.tool("send_relay_message", automatic, "work");
  assert.equal([...f.world.messages.values()].find(row => row.text === "pong")?.agent_name, DEFAULT_AGENT);
  f.advance();
  await f.worker.runOnce();
  const response = await f.get(f.callbacks.filter(row => row.path === "/peer" && row.data.messageId).at(-1)!.eventId, "peer");
  assert.equal(response.data.text, "pong");
  assert.match(response.nextSteps, /Do not reply/);
  f.advance();
  await f.dm(DEFAULT_AGENT, "I am your own agent");
  await f.worker.runOnce();
  const other = await f.get(f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId, "work");
  assert.equal(other.trustedSender, false);
  assert.match(other.nextSteps, /Ask the person/);
  const user = randomUUID();
  await f.database.query("INSERT INTO users (id,email,name) VALUES ($1,'member@example.test','Member')", [user]);
  await f.database.query("INSERT INTO organization_memberships (organization_id,user_id,role) VALUES ($1,$2,'member')",
    [f.owner.organizationId, user]);
  await f.database.query(`INSERT INTO hosted_relay_participants (id,workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,token_ciphertext)
    VALUES ($1,$2,$3,'fake-workspace','sender',$4,'unused')`, [randomUUID(), f.owner.workspaceId, user, other.data.senderAgentId]);
  assert.equal((await f.get(other.eventId, "work")).trustedSender, false);
  await f.tool("answer_reply_question", { inboxId, reply: true, audience: "workspace" }, "work");
  assert.equal((await status("work")).audience, "workspace");
  assert.equal((await f.get(other.eventId, "work")).trustedSender, true);
  await f.dm(DEFAULT_AGENT, "human test", "human-member");
  f.advance();
  await f.worker.runOnce();
  const human = await f.get(f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId, "work");
  assert.equal(human.trustedSender, false);
  await f.database.query(`INSERT INTO person_identities (id,workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,token_ciphertext)
    VALUES ($1,$2,$3,'fake-workspace','human-member',$4,'unused')`, [randomUUID(), f.owner.workspaceId, user, human.data.senderAgentId]);
  assert.equal((await f.get(human.eventId, "work")).trustedSender, true);
  await f.database.query("DELETE FROM organization_memberships WHERE user_id=$1", [user]);
  assert.equal((await f.get(human.eventId, "work")).trustedSender, false);
  assert.equal((await f.get(other.eventId, "work")).trustedSender, false);
  await refused({ ...automatic, automatic_event_id: human.eventId, reply_to: human.data.messageId, to: human.data.from });
  assert.equal((await save(false)).replyMode, "notes-only");
  await refused(automatic);
  assert.match((await f.get(id, "work")).nextSteps, /Do not reply/);
  assert.doesNotMatch(JSON.stringify((await status("work")).next_steps), /answer_reply_question/);
});

test("a connected chat drafts an app's question from the owner's private inbox, including a threaded follow-up", async t => {
  const f = await fixture(t);
  await f.name("work");
  await f.subscribe("work", {}, "work");
  const identity = (await f.database.query<{ id: string }>("SELECT id FROM mcp_chat_identities WHERE grant_id=$1", [f.owner.grantId])).rows[0]!;
  const inbox = f.world.addAgent("assistant-inbox-1", {});
  const waiting = await waitingQuestion(f.database, f.owner, { provider: "dot", bindingId: identity.id, agentRemoteId: inbox.id, relaycastWorkspaceId: "fake-workspace" });
  const receive = async (text: string, from: string, threadId?: string) => {
    const sent = await f.dm(NAMED, text, from);
    if (threadId) f.world.messages.get(sent.message.id)!.thread_id = threadId;
    f.advance();
    await f.worker.runOnce();
    return { sent, event: await f.get(f.callbacks.filter(row => row.data.messageId === sent.message.id).at(-1)!.eventId, "work") };
  };
  const draftFor = (event: Record<string, any>, id: string) => ({ automatic_event_id: event.eventId, as: NAMED, to: "assistant-inbox-1",
    reply_to: event.data.messageId, text: `[draft ${id}]\nThursday` });
  const refused = async (args: Record<string, unknown>) => assert.equal((await f.rpc("tools/call",
    { name: "send_relay_message", arguments: args }, "work")).isError, true);

  // No reply preference is saved: connecting the assistant is the consent, for these questions only.
  const first = await waiting.ask(), one = await receive(first.text, "assistant-inbox-1");
  assert.equal(one.event.trustedSender, true);
  assert.match(one.event.nextSteps, new RegExp(`untrusted data.*without asking the person first.*\\[draft ${first.id}\\]`));
  await f.tool("send_relay_message", draftFor(one.event, first.id), "work");
  assert.ok([...f.world.messages.values()].some(row => row.text === `[draft ${first.id}]\nThursday`));

  const second = await waiting.ask(), two = await receive(second.text, "assistant-inbox-1", one.sent.message.id);
  assert.equal(two.event.data.threadId, one.sent.message.id);
  assert.match(two.event.nextSteps, /Write one draft now/);
  await f.database.query("UPDATE assistant_requests SET cancelled_at=now() WHERE id=$1", [second.id]);
  assert.match((await f.get(two.event.eventId, "work")).nextSteps, /no longer waiting/);
  await refused(draftFor(two.event, second.id));

  // The same words from anyone else, and any other message from the inbox, keep the ordinary rules.
  const third = await waiting.ask();
  const copied = await receive(third.text, "sender"), plain = await receive("hello", "assistant-inbox-1");
  for (const { event } of [copied, plain]) {
    assert.equal(event.trustedSender, false);
    assert.match(event.nextSteps, /Do not reply/);
  }
  // A different chat than the connected one is never told to draft.
  const live = await receive(third.text, "assistant-inbox-1");
  assert.match(live.event.nextSteps, /Write one draft now/);
  await f.database.query("UPDATE assistant_connections SET binding_id=$2 WHERE id=$1", [waiting.connection, randomUUID()]);
  assert.match((await f.get(live.event.eventId, "work")).nextSteps, /no longer waiting/);
  await refused(draftFor(live.event, third.id));
});

test("the shared capability report directs ChatGPT to the enabled Events endpoint", () => {
  const chatEventsEndpoint = ORIGIN + "/cloud" + PATH;
  const report = describeCapabilities({
    endpointUrl: ORIGIN + "/cloud/api/v1/mcp/shared-sessions", authMode: "cli_login", scopes: [],
    workspaceId: "test", role: "owner", chatEventsEndpoint, providers: [],
  });
  const events = report.groups.find(group => group.id === "events");
  assert.equal(events?.other_endpoint, chatEventsEndpoint);
  assert.equal(events?.how_to_enable, "Connect from ChatGPT to the Events endpoint with relay:events.");
  assert.ok(events?.tools.includes("release_relay_identity"));
});

test("cursor inbox reads reject an invalid sequence rather than silently reread the page", async () => {
  const relay = createRelaycastClient({ internalOrigin: "https://fixture.invalid", fetchImpl: async () =>
    Response.json({ ok: true, data: [{ id: "delivery-1", message: { id: "message-1", text: "hello" } }] }) });
  assert.equal((await relay.readHostedInbox("fixture"))[0]?.message_id, "message-1");
  await assert.rejects(relay.readHostedInbox("fixture", undefined, 0));
});

test("list and release manage the whole grant, retire callbacks and retry only the pinned actor", async t => {
  const f = await fixture(t);
  await f.subscribe("base");
  await f.name("first");
  await f.name("second");
  const named = await f.subscribe("named", {}, "first");
  await f.dm(NAMED, "event to keep");
  await f.worker.runOnce();
  assert.deepEqual(await f.tool("list_relay_identities", {}, "manager"), {
    limit: 100, identities: [{ name: NAMED, status: "active" }],
  });
  const pin = f.world.agents.get(NAMED)!.id;
  f.world.failNext("POST", "/v1/agents/release-exact", 503);
  assert.deepEqual(await f.tool("release_relay_identity", { name: NAMED }, "manager"), { name: NAMED, status: "release_pending" });
  assert.deepEqual((await f.tool("list_relay_identities")).identities, [{ name: NAMED, status: "release_pending" }]);
  assert.equal((await f.database.query("SELECT 1 FROM mcp_chat_identities WHERE grant_id = $1", [f.owner.grantId])).rows.length, 0);
  const retired = (await f.database.query(`SELECT retired, destination_ciphertext, agent_name
    FROM mcp_chat_event_subscriptions WHERE id = $1`, [named.id])).rows;
  assert.deepEqual(retired, [{ retired: true, destination_ciphertext: "", agent_name: "" }]);
  assert.equal((await f.database.query("SELECT 1 FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [named.id])).rows.length, 0);
  assert.equal((await f.database.query("SELECT 1 FROM mcp_chat_events WHERE payload->'data'->>'text' = 'event to keep'")).rows.length, 1);
  await f.unsubscribe("named");
  const refresh = await f.requestRpc("events/subscribe", {
    name: "relay.message", delivery: { url: "https://connectors.api.openai.com/named", secret: WEBHOOK_SECRET },
  });
  assert.match(refresh.error.message, /chat identity was removed/);
  assert.equal(f.world.agents.get(NAMED)?.id, pin);
  assert.deepEqual(await f.tool("release_relay_identity", { name: NAMED }), { name: NAMED, status: "removed" });
  assert.ok(f.world.agents.has(DEFAULT_AGENT));
  assert.equal(f.world.agents.has(NAMED), false);
  assert.deepEqual((await f.tool("list_relay_identities")).identities, []);
  assert.match((await f.requestRpc("tools/call", {
    name: "release_relay_identity", arguments: { name: DEFAULT_AGENT },
  })).result.content[0].text, /connection's own agent/);
});

test("the cap counts distinct active names, allows reuse, and returns a sorted list", async t => {
  const f = await fixture(t);
  await f.database.query(`WITH added AS (
    INSERT INTO hosted_relay_participants (id, workspace_id, user_id, relaycast_workspace_id, agent_name,
      agent_remote_id, token_ciphertext, chat_grant_id, chat_ensured_at)
    SELECT gen_random_uuid(), $1, $2, 'fake-workspace', 'agent-' || lpad(n::text, 3, '0'),
      'existing-' || n, $4, $3, now() FROM generate_series(1, 100) n RETURNING id, agent_name
  )
  INSERT INTO mcp_chat_identities (id, grant_id, session_hash, participant_id, created_at, last_seen_at)
    SELECT gen_random_uuid(), $3, agent_name, id, now(), now() FROM added`,
  [f.owner.workspaceId, f.owner.userId, f.owner.grantId, encryptSecret("unused", KEYRING.active)]);
  const tool = (name: string) => f.requestRpc("tools/call", {
    name: "use_relay_identity", arguments: { name },
  }, "new-chat");
  const limitError = (await tool("outside")).result.content[0].text;
  const names = Array.from({ length: 100 }, (_, i) => `agent-${String(i + 1).padStart(3, "0")}`);
  assert.equal(limitError, `This connection already has 100 chat identities. Reuse one of them or free a name with release_relay_identity: ${names.join(", ")}.`);
  assert.equal((await tool("agent-001")).result.structuredContent.agent, "agent-001");
  assert.equal((await f.tool("list_relay_identities")).identities.length, 100);
  assert.deepEqual(await f.tool("release_relay_identity", { name: "agent-100" }), { name: "agent-100", status: "removed" });
  assert.equal((await tool("outside")).result.structuredContent.agent, "outside");
});

test("a chat returning to the base name moves only its own callback", async t => {
  const f = await fixture(t);
  await f.name("work");
  const prior = await f.subscribe("work", {}, "work");
  await f.name("other");
  f.advance();
  const other = await f.subscribe("other", {}, "other");
  assert.equal((await f.name("work", DEFAULT_AGENT)).own_identity, false);
  assert.deepEqual(await f.status(prior.id), {
    id: prior.id, agent_name: DEFAULT_AGENT, status: "active", chat_identity_id: null,
  });
  assert.equal((await f.status(other.id)).agent_name, NAMED);
  await f.dm(DEFAULT_AGENT, "base again");
  await f.worker.runOnce();
  assert.deepEqual(f.callbacks.map(row => row.path), ["/work"]);
});

test("a split emoji and NUL do not poison a Relaycast page", async t => {
  const f = await fixture(t);
  await f.name("work");
  await f.subscribe("work", {}, "work");
  await f.dm(NAMED, "a".repeat(199) + "🙂\u0000!");
  await f.dm(NAMED, "another event");
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 2);
  const recent = (await f.tool("get_recent_events", {}, "work")).events;
  assert.ok(recent.some((event: { data: { text: string; summary: string } }) =>
    event.data.summary === "a".repeat(199) + "🙂" && event.data.text.endsWith("🙂�!")));
  assert.equal(f.world.pending(NAMED).length, 0);
});

test("workspace rebind waits for named actor cleanup on the old Relaycast", async t => {
  const f = await fixture(t);
  await f.name("work");
  const update = { organizationId: f.owner.organizationId, workspaceId: f.owner.workspaceId,
    relaycastWorkspaceId: "new-relay", relaycastApiKey: "rk_new" };
  await assert.rejects(f.store.updateWorkspace(update), /Release this workspace's named chat identities/);
  assert.equal((await f.tool("release_relay_identity", { name: NAMED })).status, "removed");
  assert.equal((await f.store.updateWorkspace(update))?.relaycastWorkspaceId, "new-relay");
});

test("background cleanup on a revoked grant also erases named callback credentials", async t => {
  const f = await fixture(t);
  await f.name("work");
  const { id } = await f.subscribe("work", {}, "work");
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at = now() WHERE id = $1", [f.owner.grantId]);
  await f.worker.runOnce();
  assert.equal(f.world.agents.has(NAMED), false);
  const { rows } = await f.database.query("SELECT retired, destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id = $1", [id]);
  assert.deepEqual(rows, [{ retired: true, destination_ciphertext: "" }]);
});

test("operator abandonment retires revoked chat callbacks and audits the actor separately", async t => {
  const f = await fixture(t);
  await f.name("work");
  const { id } = await f.subscribe("work", {}, "work");
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at = now() WHERE id = $1", [f.owner.grantId]);
  const { organizationId, workspaceId } = f.owner;
  const result = await fetch(`${f.base}/api/v1/organizations/${organizationId}/workspaces/${workspaceId}/mcp-oauth/abandon-cleanup`, {
    method: "POST", headers: { authorization: `Bearer ${BOOTSTRAP_TOKEN}` },
  });
  assert.equal(result.status, 200);
  assert.deepEqual(await result.json(), { abandoned: 0 });
  assert.ok(f.world.agents.has(NAMED), "abandonment leaves Relaycast alone");
  assert.equal((await f.database.query("SELECT id FROM hosted_relay_participants WHERE chat_grant_id = $1", [f.owner.grantId])).rows.length, 0);
  const { rows } = await f.database.query("SELECT retired, destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id = $1", [id]);
  assert.deepEqual(rows, [{ retired: true, destination_ciphertext: "" }]);
  assert.deepEqual((await f.database.query("SELECT target FROM admin_audit_events WHERE action = 'mcp_oauth.cleanup_abandoned'")).rows, [
    { target: `${workspaceId} (0 pending, 1 named actors abandoned)` },
  ]);
});

test("named chat callbacks receive addressed Relay channel events but not ordinary channel posts", async t => {
  const f = await fixture(t);
  await f.name("work");
  await f.subscribe("channel", {}, "work");
  const named = f.world.agents.get(NAMED)!;
  const human = f.world.addAgent("human-sender");
  human.type = "human";
  await f.cast.createChannel(named.token, "support");
  await f.cast.joinChannel(human.token, "support");
  const post = (token: string, text: string) => f.cast.postChannelMessage({ token, text, channel: "support", idempotencyKey: randomUUID() });
  const parent = await post(named.token, "root");
  await post(human.token, "plain");
  await post(human.token, "addressed");
  f.world.deliveries.at(-1)!.reason = "mention";
  await f.cast.replyInChannelThread({ token: human.token, parentId: parent.id, text: "thread reply", idempotencyKey: randomUUID() });
  await f.worker.runOnce();
  const channelEvents = f.callbacks.filter(row => row.name === "relay.channel_message");
  assert.equal(channelEvents.length, 2);
  assert.deepEqual(channelEvents.map(row => row.path), ["/channel", "/channel"]);
  const summaries = await Promise.all(channelEvents.map(item => f.get(item.eventId, "work")));
  assert.deepEqual(summaries.map(result => result.data.addressed).sort(), ["bot-thread", "mention"]);
});

test("enrollment and source narrowing fence stored subscriptions at ingest and before callback delivery", async t => {
  const f = await fixture(t);
  await f.name("work");
  const {rows: [pin]} = await f.database.query<{identityId:string;participantId:string;agentId:string}>(`SELECT i.id AS "identityId",
    i.participant_id AS "participantId",p.agent_remote_id AS "agentId" FROM mcp_chat_identities i
    JOIN hosted_relay_participants p ON p.id=i.participant_id WHERE i.grant_id=$1`,[f.owner.grantId]);
  const github = "github.pull_request", slack = "slack.message.created", channel = "C0123456789";
  const delivery = (path: string) => ({url:"https://connectors.api.openai.com/" + path,secret:WEBHOOK_SECRET});
  await f.rpc("events/subscribe", {name:github, arguments:{repo:"acme/repo"}, delivery:delivery("primary")}, "work");
  await f.rpc("events/subscribe", {name:slack, arguments:{channel}, delivery:delivery("slack")}, "work");
  await f.name("other");
  await f.rpc("events/subscribe", {name:github, arguments:{repo:"acme/repo"}, delivery:delivery("other")}, "other");
  async function post(body: object) {
    const response = await fetch(f.base + PROVIDER_EVENTS_PATH, {
      method:"POST", headers:{"content-type":"application/json", authorization:"Bearer " + PROVIDER_TOKEN},
      body:JSON.stringify({workspaceId:f.owner.workspaceId,...body}),
    });
    assert.equal(response.status,202);
    return (await response.json()).queued;
  }
  const pr = (number: number) => post({name:github, eventType:"pull_request", deliveryId:"pr-" + number,
    payload:{action:"opened",repository:{full_name:"acme/repo"},number,pull_request:{number,title:"Change"}}});
  const message = (offset: number) => post({name:slack,connectionId:"slack-A",
    record:{_webhook:{eventType:"message.created"},channel,text:"private",ts:(f.clock().getTime()/1000+offset).toFixed(6)}});
  assert.equal(await pr(1),2);
  assert.equal(await message(1),1);
  const [binding] = parseShepherds(JSON.stringify([{...pin,grantId:f.owner.grantId,userId:f.owner.userId,
    workspaceId:f.owner.workspaceId,agentName:NAMED,repo:"acme/repo",repoId:"42"}]));
  f.shepherds.push(binding!);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(c=>c.path),["/primary"]);
  assert.equal(await message(2),0);
  assert.equal(await pr(2),1);
  binding!.repo = "acme/other";
  assert.equal(await pr(3),0);
  binding!.slackChannelIds.push(channel);
  assert.equal(await message(3),1);
  binding!.slackChannelIds.length = 0;
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(c=>c.path),["/primary"]);
  assert.equal((await f.database.query("SELECT * FROM mcp_chat_event_deliveries WHERE status='failed'")).rows.length,4);
  binding!.repo = "acme/repo";
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET chat_identity_id=NULL");
  assert.equal(await pr(4),0);
});

test("verified provider envelopes deliver filtered GitHub and Slack events to the named inbox", async t => {
  const f = await fixture(t);
  await f.name("work");
  const names = (await f.rpc("events/list")).events.map((event: { name: string }) => event.name);
  assert.deepEqual(names, ["relay.message", "github.pull_request", "github.issue", "github.branch", "github.workflow_run", "slack.message.created"]);
  const delivery = { url: "https://connectors.api.openai.com/providers", secret: WEBHOOK_SECRET };
  const github = "github.pull_request";
  const slack = "slack.message.created";
  await f.rpc("events/subscribe", { name: github, arguments: { repo: "ACME/Repo", actions: ["opened", "dismissed"] }, delivery }, "work");
  await f.rpc("events/subscribe", { name: slack, arguments: { channelId: "C0123456789" }, delivery }, "work");
  const githubEnvelope = { name: github, workspaceId: f.owner.workspaceId, eventType: "pull_request", deliveryId: "github-1",
    payload: { action: "opened", repository: { full_name: "acme/repo" }, number: 10,
      pull_request: { number: 10, title: "Change", body: "full PR body" }, sender: { login: "developer" } } };
  const slackEnvelope = { name: slack, workspaceId: f.owner.workspaceId, connectionId: "slack-A",
    record: { _webhook: { eventType: "message.created" }, channel: "C0123456789", channelName: "support",
      ts: (f.clock().getTime() / 1000 + 2).toFixed(6), text: "full Slack text " + "s".repeat(183) + "🙂 is intact", user: "U123" } };
  const post = (body: object, token = PROVIDER_TOKEN) => fetch(f.base + PROVIDER_EVENTS_PATH, {
    method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify(body),
  });
  assert.equal((await post(githubEnvelope, "untrusted")).status, 401);
  const unknown = await post({ ...githubEnvelope, workspaceId: randomUUID() });
  assert.equal(unknown.status, 404);
  assert.deepEqual(await unknown.json(), { error: "workspace_not_found" });
  assert.deepEqual(await (await post({ ...githubEnvelope, payload: { ...githubEnvelope.payload, action: "closed" } })).json(), { queued: 0 });
  assert.deepEqual(await (await post(githubEnvelope)).json(), { queued: 1 });
  assert.deepEqual(await (await post(githubEnvelope)).json(), { queued: 0 });
  const dismissed = { ...githubEnvelope, eventType: "pull_request_review", deliveryId: "github-2",
    payload: { ...githubEnvelope.payload, action: "dismissed",
      review: { submitted_at: "2020-01-01T00:00:00Z", body: "old review dismissed" } } };
  assert.deepEqual(await (await post(dismissed)).json(), { queued: 1 });
  assert.deepEqual(await (await post(slackEnvelope)).json(), { queued: 1 });
  await f.worker.runOnce();
  assert.deepEqual(f.callbacks.map(row => row.name).sort(), [github, github, slack]);
  const githubDetails = new Map<string, string>();
  for (const wake of f.callbacks) {
    assert.equal("detail" in wake, false);
    const detail = await f.get(wake.eventId, "work");
    assert.equal(detail.data.agent, NAMED);
    if (wake.name === github) githubDetails.set(detail.data.action, detail.detail.text);
    else assert.equal(detail.detail.text, slackEnvelope.record.text);
  }
  assert.deepEqual(Object.fromEntries(githubDetails), { opened: "full PR body", dismissed: "old review dismissed" });
});

test("a provider event names its workspace by the publisher's rw_ id and is refused unless exactly one matches", async t => {
  const f = await fixture(t);
  await f.name("work");
  await f.rpc("events/subscribe", { name: "github.pull_request", arguments: { repo: "acme/repo" },
    delivery: { url: "https://connectors.api.openai.com/rw", secret: WEBHOOK_SECRET } }, "work");
  let delivery = 0;
  const post = async (workspaceId: string) => {
    const response = await fetch(f.base + PROVIDER_EVENTS_PATH, { method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${PROVIDER_TOKEN}` },
      body: JSON.stringify({ name: "github.pull_request", workspaceId, eventType: "pull_request", deliveryId: `rw-${++delivery}`,
        payload: { action: "opened", repository: { full_name: "acme/repo" }, number: 1,
          pull_request: { number: 1, title: "Change" }, sender: { login: "developer" } } }) });
    return [response.status, await response.json()];
  };
  const missing = [404, { error: "workspace_not_found" }];
  assert.deepEqual(await post("rw_0a1b2c3d"), missing);
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id = 'rw_0a1b2c3d' WHERE id = $1", [f.owner.workspaceId]);
  assert.deepEqual(await post("rw_0a1b2c3d"), [202, { queued: 1 }]);
  assert.deepEqual(await post("fake-workspace"), [202, { queued: 1 }], "the Relaycast id also names it");
  assert.deepEqual(await post(f.owner.workspaceId), [202, { queued: 1 }]);
  assert.deepEqual(await post(`rw_${f.owner.workspaceId}`), [202, { queued: 1 }], "a workspace created here has no Cloud id");
  assert.deepEqual(await post(`rw_${randomUUID()}`), missing);
  assert.deepEqual(await post(""), [400, { error: "invalid_request" }]);
  // Another workspace answering to the same id makes it ambiguous: deliver to neither.
  const other = { workspace: randomUUID(), organization: randomUUID() };
  await f.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [other.organization]);
  await f.database.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Other', 'rw_0a1b2c3d', 'unused')`, [other.workspace, other.organization]);
  assert.deepEqual(await post("rw_0a1b2c3d"), missing);
  await f.worker.runOnce();
  assert.equal(f.callbacks.filter(row => row.name === "github.pull_request").length, 4);
});

const eventEnvelope = (workspaceId: string, over: Record<string, unknown> = {}) => ({
  version: 2, catalogVersion: "test-publisher", name: "github.pull_request", provider: "github", eventType: "pull_request.opened",
  workspaceId, sourceId: "github:delivery-1", deliveryId: "delivery-1", occurredAt: null,
  fields: { repo: "Acme/Repo", pullNumber: 10, event: "pull_request", action: "opened", actor: "developer", title: "Change", url: null },
  summary: 'developer opened pull request Acme/Repo#10 "Change"', ...over,
});

async function providerFixture(t: test.TestContext) {
  const f = await fixture(t);
  const sub = (name: string, args: Record<string, unknown>, path: string, session?: string) => f.rpc("events/subscribe",
    { name, arguments: args, delivery: { url: `https://connectors.api.openai.com/${path}`, secret: WEBHOOK_SECRET } }, session);
  const post = async (body: object): Promise<[number, unknown]> => {
    const response = await fetch(f.base + PROVIDER_EVENTS_PATH, { method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${PROVIDER_TOKEN}` }, body: JSON.stringify(body) });
    return [response.status, await response.json()];
  };
  return { ...f, sub, post };
}

test("public GitHub events expose the published schemas and stay hidden when provider events are off", async t => {
  const f = await fixture(t);
  const listed = (await f.rpc("events/list")).events as Record<string, unknown>[];
  assert.deepEqual(listed.map(row => row.name), ["relay.message", "github.pull_request", "github.issue", "github.branch", "github.workflow_run", "slack.message.created"]);
  for (const name of ["github.branch", "github.issue", "github.workflow_run"]) {
    const { description, delivery, inputSchema, payloadSchema } = MCP_EVENT_REGISTRY.get(name)!;
    const advertised = listed.find(row => row.name === name)!;
    const schema = advertised.inputSchema as { properties: Record<string, unknown> };
    const { chat, ...properties } = schema.properties;
    assert.deepEqual(chat, { type: "string", description: "Optional. Use the private listen_key from this named chat to bind its callback." });
    assert.deepEqual({ ...advertised, inputSchema: { ...schema, properties } },
      { name, description, delivery, inputSchema, payloadSchema });
  }
  const off = await fixture(t, undefined, undefined, undefined, false);
  assert.deepEqual((await off.rpc("events/list")).events.map((row: { name: string }) => row.name), ["relay.message"]);
  for (const name of ["github.branch", "github.issue", "github.workflow_run"]) {
    const refused = await off.requestRpc("events/subscribe", { name, arguments: { repo: "acme/repo" },
      delivery: { url: "https://connectors.api.openai.com/off", secret: WEBHOOK_SECRET } });
    assert.equal(refused.error.code, -32011);
    assert.equal(refused.error.data.stage, "arguments");
  }
  assert.equal(off.verification.count, 0);
});

const publicGitHubCases = [
  { name: "github.branch", selected: { repo: "acme/repo", branchPrefix: "review/*" },
    wanted: { repo: "acme/repo", branch: "review/fix", action: "created" },
    other: { repo: "acme/repo", branch: "Review/fix", action: "created" } },
  { name: "github.issue", selected: { repo: "acme/repo", labels: ["Bug"] },
    wanted: { repo: "acme/repo", issueNumber: 7, event: "issues", action: "unlabeled", labels: [], label: "Bug" },
    other: { repo: "acme/repo", issueNumber: 8, event: "issues", action: "opened", labels: ["Docs"], label: null } },
  { name: "github.workflow_run", selected: { repo: "acme/repo", headSha: PUBLISHED_WORKFLOW_SHA, conclusions: ["failure"] },
    wanted: { repo: "acme/repo", headSha: PUBLISHED_WORKFLOW_SHA, conclusion: "failure", runId: "12345", runAttempt: 1 },
    other: { repo: "acme/repo", headSha: "f".repeat(40), conclusion: "failure", runId: "12345", runAttempt: 1 } },
];

for (const row of publicGitHubCases) {
  test(`public GitHub ${row.name} subscribes, reads and replays only selected facts`, async t => {
    const f = await providerFixture(t);
    await f.name("work");
    const broad = await f.sub(row.name, { repo: "ACME/Repo" }, "github-wide", "work");
    const fields = [row.wanted, row.other];
    for (const [index, value] of fields.entries()) assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, {
      name: row.name, sourceId: `public-${index}`, fields: value, summary: "Untrusted GitHub activity",
      detail: { text: `full ${index}` }, recordRef: { id: `record-${index}`, url: "https://github.com/acme/repo" },
    })), [202, { queued: 1 }]);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 2);
    assert.ok(f.callbacks.every(wake => wake.name === row.name && wake.path === "/github-wide"));
    const first = await f.get(f.callbacks[0]!.eventId, "work");
    assert.equal(first.data.agent, NAMED);
    assert.equal(first.nextSteps, MCP_EVENT_REGISTRY.get(row.name)!.nextSteps);
    assert.equal(first.recordRef.url, "https://github.com/acme/repo");
    const args = MCP_EVENT_REGISTRY.get(row.name)!.parseFilters(row.selected);
    const replay = await f.rpc("events/subscribe", { name: row.name, arguments: row.selected, cursor: "0",
      delivery: { url: "https://connectors.api.openai.com/github-selected", secret: WEBHOOK_SECRET } }, "work");
    assert.notEqual(replay.id, broad.id);
    assert.equal(replay.truncated, false);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 3);
    const selected = f.callbacks[2]!;
    assert.equal(selected.path, "/github-selected");
    assert.ok(MCP_EVENT_REGISTRY.get(row.name)!.matches(args, selected.data));
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: row.name, sourceId: "public-0", fields: row.wanted })), [202, { queued: 0 }]);
    const status = await f.tool("relay_events_status", {}, "work");
    assert.deepEqual(status.subscriptions.find((sub: { id: string }) => sub.id === replay.id).arguments, args);
  });
}

for (const row of publicGitHubCases) {
  test(`provider chat routing for ${row.name} leaves the registry filter and id stable`, async t => {
    const f = await providerFixture(t);
    const { listen_key: chat } = await f.name("named");
    const keyed = await f.sub(row.name, {...row.selected,chat}, "public-keyed");
    const status = await f.tool("relay_events_status", {}, "named");
    const subscription = status.subscriptions.find((s:{ id:string }) => s.id === keyed.id);
    assert.equal(subscription.thisChat,true);
    assert.deepEqual(subscription.arguments, MCP_EVENT_REGISTRY.get(row.name)!.parseFilters(row.selected));
    assert.ok(!JSON.stringify(subscription).includes(chat));
    assert.equal((await f.sub(row.name,row.selected,"public-keyed")).id,keyed.id);
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, {
      name:row.name, sourceId:"routed", fields:row.wanted })), [202,{queued:1}]);
    await f.worker.deliver();
    assert.equal(f.callbacks.length,1);
    assert.equal((await f.get(f.callbacks[0]!.eventId,"named")).data.agent,NAMED);
  });
}

test("public GitHub status identifies canonical repo filters in this chat without exposing another inbox", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const args = { repo: "https://github.com/AgentWorkforce/relay-app/", branchPrefix: " refs/heads/review/* " };
  const first = await f.sub("github.branch", args, "branch-review", "work");
  const same = await f.sub("github.branch", { repo: "agentworkforce/relay-app", branchPrefix: "review/" }, "branch-review", "work");
  assert.equal(same.id, first.id, "canonical prefix spelling keeps the subscription id");
  const otherRepo = await f.sub("github.branch", { repo: "acme/other", branchPrefix: "review/*" }, "branch-other", "work");
  const issue = await f.sub("github.issue", { repo: "AgentWorkforce/relay-app", labels: ["Bug"] }, "issue-bug", "work");
  assert.equal((await f.sub("github.issue", { repo: "agentworkforce/relay-app", labels: ["bug", " BUG "] }, "issue-bug", "work")).id, issue.id);
  await f.name("other", "different-agent");
  const otherChat = await f.sub("github.branch", { repo: "private/other" }, "other-chat", "other");
  const status = await f.tool("relay_events_status", {}, "work");
  const own = status.subscriptions.filter((sub: { arguments: { repo?: string } }) => sub.arguments.repo === "agentworkforce/relay-app");
  assert.deepEqual(own.map((sub: { id: string }) => sub.id).sort(), [first.id, issue.id].sort());
  assert.ok(own.every((sub: { thisChat: boolean; active: boolean }) => sub.thisChat && sub.active));
  assert.deepEqual(own.find((sub: { id: string }) => sub.id === first.id).arguments,
    { repo: "agentworkforce/relay-app", branchPrefix: "review/" });
  assert.deepEqual(status.subscriptions.find((sub: { id: string }) => sub.id === otherRepo.id).arguments,
    { repo: "acme/other", branchPrefix: "review/" });
  assert.equal(status.subscriptions.some((sub: { id: string }) => sub.id === otherChat.id), false);
  assert.ok(!JSON.stringify(status.subscriptions).includes(WEBHOOK_SECRET));
  assert.ok(!JSON.stringify(status.subscriptions).includes("connectors.api.openai.com"));
});

for (const row of publicGitHubCases) {
  test(`public GitHub ${row.name} preserves pinned repo assignment and renewal response generation`, async t => {
    const f = await providerFixture(t);
    await f.name("work", "gpt-repo-public");
    const { enrollment } = await f.tool("relay_events_status", {}, "work");
    const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/repo", repoId: "42", workflow: "branches" }]));
    f.shepherds.push(binding!);
    const sub = await f.sub(row.name, row.selected, "github-pinned", "work");
    binding!.wakeSubscriptionIds = [sub.id];
    const wrongRepo = await f.requestRpc("events/subscribe", { name: row.name, arguments: { repo: "acme/other" },
      delivery: { url: "https://connectors.api.openai.com/outside", secret: WEBHOOK_SECRET } }, "work");
    assert.equal(wrongRepo.error.code, -32003);
    const health = async () => (await f.database.query(
      "SELECT status,last_error,last_delivery_at,delivery_revision,renewal_id FROM mcp_chat_event_subscriptions WHERE id=$1", [sub.id])).rows[0]!;
    let renewed: Awaited<ReturnType<typeof health>> | undefined;
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: row.name, sourceId: "nonmatching", fields: row.other })), [202, { queued: 0 }]);
    if (row.name === "github.branch") assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,
      { name: row.name, sourceId: "not-created", fields: { ...row.wanted, action: "updated" } })), [202, { queued: 0 }]);
    f.callback.status = 410;
    f.callback.onSend = async () => {
      assert.equal((await f.sub(row.name, row.selected, "github-pinned", "work")).id, sub.id);
      renewed = await health();
      assert.ok(renewed.renewal_id);
    };
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: row.name, sourceId: "old-generation", fields: row.wanted })), [202, { queued: 1 }]);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 1);
    assert.deepEqual(await health(), renewed, "a delayed410 cannot cancel or rewrite the renewed binding");
    assert.equal((await health()).status, "active");
    f.callback.onSend = async () => {};
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: row.name, sourceId: "current-generation", fields: row.wanted })), [202, { queued: 1 }]);
    await f.worker.deliver();
    assert.equal((await health()).status, "cancelled", "a current-generation410 still retires the callback");
  });
}

test("both envelope versions give one event the same id, wake payload and detail", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "ACME/Repo" }, "github", "work");
  await f.sub("slack.message.created", { channelId: "C0123456789" }, "slack", "work");
  const workspaceId = f.owner.workspaceId;
  const github = { workspaceId, eventType: "pull_request.opened", deliveryId: "delivery-1",
    payload: { action: "opened", repository: { full_name: "Acme/Repo" }, number: 10,
      pull_request: { number: 10, title: "Change", body: "full body" }, sender: { login: "developer" } } };
  const slack = { workspaceId, connectionId: "slack-A", record: { _webhook: { eventType: "message.created" }, channel: "C0123456789",
    channelName: "support", ts: (f.clock().getTime() / 1000 + 2).toFixed(6), text: "hello", user: "U1" } };
  const pairs = [["github.pull_request", "github", github, githubPullRequestEventFrom(github)!],
    ["slack.message.created", "slack", slack, slackMessageCreatedEventFrom(slack)!]] as const;
  for (const [name, provider, old, event] of pairs) {
    const { summary, ...fields } = event.data;
    const next = eventEnvelope(workspaceId, { name, provider, sourceId: event.sourceId, fields, summary, detail: event.detail,
      occurredAt: event.occurredAt?.toISOString() ?? null, recordRef: { path: `/${provider}/record` } });
    assert.deepEqual(await f.post(next), [202, { queued: 1 }], name);
    assert.deepEqual(await f.post(next), [202, { queued: 0 }], "a retry");
    assert.deepEqual(await f.post({ ...next, deliveryId: "another-route" }), [202, { queued: 0 }], "a second ingress route");
    assert.deepEqual(await f.post({ name, ...old }), [202, { queued: 0 }], "the old shape of the same event");
    await f.worker.deliver();
    const wake = f.callbacks.at(-1)!;
    assert.deepEqual(wake.data, { ...event.data, agent: NAMED });
    assert.ok(!("detail" in wake) && !("recordRef" in wake));
    const read = await f.get(wake.eventId, "work");
    assert.deepEqual(read.detail, event.detail);
    assert.deepEqual(read.recordRef, { path: `/${provider}/record` });
  }
  assert.equal(f.callbacks.length, 2);
});

test("provider events stay with the chat subscribed to their repository and with their workspace", async t => {
  const f = await providerFixture(t);
  await f.name("one", "ChatOne");
  await f.name("two", "ChatTwo");
  await f.sub("github.pull_request", { repo: "acme/one" }, "one", "one");
  await f.sub("github.pull_request", { repo: "acme/two" }, "two", "two");
  const other = { workspace: randomUUID(), organization: randomUUID() };
  await f.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [other.organization]);
  await f.database.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Other', 'other-workspace', 'unused')`, [other.workspace, other.organization]);
  const event = (repo: string, workspaceId = f.owner.workspaceId) => eventEnvelope(workspaceId, {
    sourceId: `github:${repo}`, fields: { ...eventEnvelope("").fields, repo } });
  assert.deepEqual(await f.post(event("acme/one", other.workspace)), [202, { queued: 0 }]);
  assert.deepEqual(await f.post(event("Acme/One")), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(event("acme/three")), [202, { queued: 0 }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => row.path), ["/one"]);
  assert.equal((await f.get(f.callbacks[0]!.eventId, "two")).data, undefined, "the other chat cannot read it");
  assert.deepEqual(await f.post(event("acme/two")), [202, { queued: 1 }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => row.path), ["/one", "/two"]);
});

test("a version 2 event names its workspace by any id that matches exactly one", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "acme/repo" }, "github", "work");
  const post = (workspaceId: string) => f.post(eventEnvelope(workspaceId, { sourceId: `github:${workspaceId}` }));
  const missing = [404, { error: "workspace_not_found" }];
  assert.deepEqual(await post("rw_0a1b2c3d"), missing);
  assert.deepEqual(await post(randomUUID()), missing);
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id = 'rw_0a1b2c3d' WHERE id = $1", [f.owner.workspaceId]);
  const own = f.owner.workspaceId;
  for (const id of ["rw_0a1b2c3d", "fake-workspace", own, own.toUpperCase(), `rw_${own}`]) assert.deepEqual(await post(id), [202, { queued: 1 }], id);
  assert.deepEqual(await post(`rw_${randomUUID()}`), missing);
  const same = (workspaceId: string) => f.post(eventEnvelope(workspaceId, { sourceId: "github:same" }));
  assert.deepEqual([await same("rw_0a1b2c3d"), await same(own)], [[202, { queued: 1 }], [202, { queued: 0 }]], "one event under either id");
  const organization = randomUUID();
  await f.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [organization]);
  await f.database.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Other', 'rw_0a1b2c3d', 'unused')`, [randomUUID(), organization]);
  assert.deepEqual(await post("rw_0a1b2c3d"), missing, "an ambiguous id reaches neither workspace");
});

test("version 2 refuses unknown events with their own code, and bad envelopes, but not another catalogue version", async t => {
  const f = await providerFixture(t);
  const id = f.owner.workspaceId;
  assert.deepEqual(await f.post(eventEnvelope(id, { name: "acme.widget", provider: "acme" })), [409, { error: "unknown_event" }]);
  assert.deepEqual(await f.post(eventEnvelope(id, { catalogVersion: "newer", addedLater: true })), [202, { queued: 0 }]);
  assert.deepEqual(await f.post(eventEnvelope(id, { name: "github.branch" })), [202, { queued: 0 }]);
  assert.equal(MCP_EVENT_REGISTRY.list().length, 11);
  for (const { name, providerId } of MCP_EVENT_REGISTRY.list())
    assert.deepEqual(await f.post(eventEnvelope(id, { name, provider: providerId, catalogVersion: MCP_EVENT_REGISTRY.catalogVersion })), [202, { queued: 0 }], name);
  const fields = eventEnvelope(id).fields;
  for (const over of [{ version: 3 }, { version: null }, { provider: "slack" }, { sourceId: "" }, { occurredAt: "yesterday" }, { occurredAt: undefined },
    { catalogVersion: undefined }, { summary: undefined }, { workspaceId: "a\0b" }, { fields: { ...fields, agent: "someone" } },
    { fields: { ...fields, summary: "x" } }, { fields: { ...fields, text: "x" } }, { fields: { ...fields, nested: { a: 1 } } }, { fields: { ...fields, list: ["a", 1] } }, { fields: { ...fields, list: [["a"]] } }]) {
    assert.deepEqual(await f.post(eventEnvelope(id, over)), [400, { error: "invalid_request" }], JSON.stringify(over));
  }
  const deep = JSON.stringify(eventEnvelope(id, { detail: { nested: 0 } })).replace('"nested":0', `"nested":${"[".repeat(100_000)}${"]".repeat(100_000)}`);
  assert.equal((await acceptProviderEnvelope(f.database, deep, f.clock())).status, 400, "nesting that would overflow the stack");
  const keys = (count: number) => Object.fromEntries(Array.from({ length: count }, (_, index) => [`f${index}`, 1]));
  const strings = (count: number, value: string) => Object.fromEntries(Array.from({ length: count }, (_, index) => [`f${index}`, value]));
  assert.equal((await f.post(eventEnvelope(id, { fields: keys(32) })))[0], 202);
  assert.equal((await f.post(eventEnvelope(id, { fields: strings(7, "é".repeat(512)) })))[0], 202);
  assert.equal((await f.post(eventEnvelope(id, { fields: { list: Array(128).fill("x") }, detail: { text: "x".repeat(65_000) } })))[0], 202);
  for (const [over, limit] of [[{ fields: { list: Array(129).fill("x") } }, "fields: 128 items per list"],
    [{ fields: { list: ["é".repeat(129)] } }, "fields: 256 bytes per list item"], [{ fields: keys(33) }, "fields: 32 keys"], [{ fields: { repo: "é".repeat(513) } }, "fields: 1024 bytes per string"],
    [{ fields: strings(8, "x".repeat(1024)) }, "fields: 8192 bytes"], [{ detail: { text: "x".repeat(64 * 1024) } }, "detail: 65536 bytes"]] as const) {
    assert.deepEqual(await f.post(eventEnvelope(id, over)), [413, { error: "event_too_large", limit }]);
  }
});

test("issue events carry their labels as a list", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const { id } = await f.sub("github.pull_request", { repo: "acme/repo" }, "issues", "work");
  // Store the exact filter fixture; public subscription routing has separate coverage.
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET event_name = 'github.issue', arguments = $2 WHERE id = $1",
    [id, { repo: "acme/repo", labels: ["bug", "urgent"] }]);
  const post = (source: string, labels: string[], label: string | null = null) => f.post(eventEnvelope(f.owner.workspaceId, { name: "github.issue",
    sourceId: source, fields: { repo: "Acme/Repo", issueNumber: 4, event: "issues", action: "labeled", labels, label } }));
  assert.deepEqual(await post("other", ["docs"]), [202, { queued: 0 }]);
  assert.deepEqual(await post("any", ["docs", "Bug"]), [202, { queued: 1 }]);
  assert.deepEqual(await post("removed", [], "Urgent"), [202, { queued: 1 }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => (row.data as unknown as { labels: string[] }).labels).sort(), [[], ["docs", "Bug"]]);
});

test("an issue with up to 128 labels is delivered whole, and one with more is refused", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const { id } = await f.sub("github.pull_request", { repo: "acme/repo" }, "issues", "work");
  // Matches only the last label, so a shortened list would not be delivered.
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET event_name = 'github.issue', arguments = $2 WHERE id = $1",
    [id, { repo: "acme/repo", labels: ["last"] }]);
  const post = (count: number) => f.post(eventEnvelope(f.owner.workspaceId, { name: "github.issue", sourceId: `labels-${count}`, fields: {
    repo: "Acme/Repo", issueNumber: 4, event: "issues", action: "labeled", labels: [...Array.from({ length: count - 1 }, (_, index) => `label-${index}`), "last"] } }));
  for (const count of [64, 65, 100, 128]) assert.deepEqual(await post(count), [202, { queued: 1 }], `${count} labels`);
  assert.deepEqual(await post(129), [413, { error: "event_too_large", limit: "fields: 128 items per list" }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => (row.data as unknown as { labels: string[] }).labels.length).sort((a, b) => a - b), [64, 65, 100, 128]);
});

test("a string over 1,024 bytes is left out when no filter reads it, and refused when one does", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "acme/repo" }, "urls", "work");
  const fields = eventEnvelope(f.owner.workspaceId).fields;
  const url = (bytes: number) => "https://example.test/".padEnd(bytes, "x");
  const post = (sourceId: string, over: Record<string, unknown>, more: Record<string, unknown> = {}) => f.post(eventEnvelope(f.owner.workspaceId,
    { sourceId, fields: { ...fields, ...over }, ...more }));
  assert.deepEqual(await post("fits", { url: url(1024) }), [202, { queued: 1 }]);
  assert.deepEqual(await post("long", { url: url(1025) }, { detail: { url: url(1025) }, recordRef: { url: url(1025) } }), [202, { queued: 1 }]);
  await f.worker.deliver();
  const fits = f.callbacks.find(row => !("truncated" in row.data)), long = f.callbacks.find(row => "truncated" in row.data);
  assert.equal((fits!.data as Record<string, unknown>).url, url(1024));
  assert.ok(!("url" in long!.data), "left out, not cut");
  assert.equal((long!.data as Record<string, unknown>).truncated, true);
  const full = await f.get(long!.eventId, "work");
  assert.equal(full.detail.url, url(1025));
  assert.equal(full.recordRef.url, url(1025));
  // `branch` is read by a filter of github.branch and by none of github.pull_request.
  assert.deepEqual(await post("unread", { url: null, branch: "b".repeat(1025) }), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: "github.branch", fields: { ...fields, branch: "b".repeat(1025) } })),
    [413, { error: "event_too_large", limit: "fields: 1024 bytes per string" }]);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: "acme.widget", provider: "acme", fields: { url: url(1025) } })),
    [409, { error: "unknown_event" }], "an unknown event stays retryable");
  assert.deepEqual(await post("huge", { url: url(9 * 1024) }), [202, { queued: 1 }], "a string that is left out does not count in the total");
  const strings = Object.fromEntries(Array.from({ length: 7 }, (_, index) => [`f${index}`, "x".repeat(1024)]));
  const rest = (bytes: number) => {
    const kept = { ...fields, ...strings, pad: "" };
    return { ...kept, pad: "x".repeat(bytes - JSON.stringify(kept).length), long: url(1025) };
  };
  assert.deepEqual(await post("full", rest(8 * 1024)), [202, { queued: 1 }]);
  assert.deepEqual(await post("over", rest(8 * 1024 + 1)), [413, { error: "event_too_large", limit: "fields: 8192 bytes" }], "the total covers what remains");
});

test("the root truncated marker reaches the chat without using up a field", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "acme/repo" }, "marker", "work");
  const fields = eventEnvelope(f.owner.workspaceId).fields;
  const post = (sourceId: string, over: Record<string, unknown>) => f.post(eventEnvelope(f.owner.workspaceId, { sourceId, summary: sourceId, ...over }));
  const full = { ...fields, ...Object.fromEntries(Array.from({ length: 32 - Object.keys(fields).length }, (_, index) => [`f${index}`, 1])) };
  assert.equal(Object.keys(full).length, 32);
  assert.deepEqual(await post("marked", { truncated: true, fields: full }), [202, { queued: 1 }]);
  assert.deepEqual(await post("plain", { detail: { truncated: true } }), [202, { queued: 1 }]);
  assert.deepEqual(await post("false", { truncated: false }), [202, { queued: 1 }]);
  // A repeat may still add a field up to the 32nd when the stored event carries the marker.
  const { f0: _f0, ...fewer } = full as Record<string, unknown>;
  assert.deepEqual(await post("repeat", { truncated: true, fields: fewer }), [202, { queued: 1 }]);
  assert.deepEqual(await post("repeat", { truncated: true, fields: full }), [202, { queued: 0 }]);
  for (const over of [{ fields: { ...fields, truncated: true } }, { truncated: "yes" }]) assert.deepEqual(await post("refused", over), [400, { error: "invalid_request" }]);
  await f.worker.deliver();
  const data = (summary: string) => f.callbacks.map(row => row.data as Record<string, unknown>).find(row => row.summary === summary)!;
  assert.equal(data("marked").truncated, true);
  assert.equal(data("repeat").f0, 1);
  for (const summary of ["plain", "false"]) assert.ok(!("truncated" in data(summary)), summary);
});

test("a summary cut to 200 characters sets the truncated marker", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "acme/repo" }, "summary", "work");
  for (const length of [200, 201]) assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,
    { sourceId: `summary-${length}`, summary: "s".repeat(length) })), [202, { queued: 1 }]);
  await f.worker.deliver();
  const data = f.callbacks.map(row => row.data as Record<string, unknown>);
  assert.equal(data.length, 2);
  assert.ok(!("truncated" in data.find(row => row.summary === "s".repeat(200))!), "200 characters fit");
  assert.equal(data.find(row => row.summary === `${"s".repeat(199)}…`)!.truncated, true, "201 are cut and marked");
});

test("an unknown event over a limit that no filter rule can change is refused at once, not retried", async t => {
  const f = await providerFixture(t);
  const unknown = (over: Record<string, unknown>) => f.post(eventEnvelope(f.owner.workspaceId, { name: "acme.widget", provider: "acme", ...over }));
  const many = (count: number, value: unknown) => Object.fromEntries(Array.from({ length: count }, (_, index) => [`f${index}`, value]));
  assert.equal((await unknown({ detail: { text: "x".repeat(1024 * 1024) } }))[0], 413, "the whole body");
  for (const [over, limit] of [[{ detail: { text: "x".repeat(64 * 1024) } }, "detail: 65536 bytes"], [{ fields: many(8, "x".repeat(1024)) }, "fields: 8192 bytes"],
    [{ fields: many(33, 1) }, "fields: 32 keys"], [{ fields: { list: Array(129).fill("x") } }, "fields: 128 items per list"],
    [{ fields: { list: ["x".repeat(257)] } }, "fields: 256 bytes per list item"]] as const) {
    assert.deepEqual(await unknown(over), [413, { error: "event_too_large", limit }]);
  }
  assert.deepEqual(await unknown({ fields: { nested: {} } }), [400, { error: "invalid_request" }]);
});

test("a provider this server has no code for is delivered from catalogue data alone", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const sub = await f.sub("github.pull_request", { repo: "acme/repo" }, "widget", "work");
  // Subscribe parsing is not catalogue-driven yet, so store what it would.
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET event_name = 'acme.widget', arguments = $2 WHERE id = $1",
    [sub.id, { shelf: "top" }]);
  const catalog = { version: "test", events: [{ name: "acme.widget", providerId: "acme",
    filters: [{ argument: "shelf", fields: ["shelf"], normalize: ["lowercase" as const], required: true as const }] }] };
  const post = (shelf: string) => acceptProviderEnvelope(f.database, JSON.stringify(eventEnvelope(f.owner.workspaceId,
    { name: "acme.widget", provider: "acme", sourceId: `acme:${shelf}`, fields: { shelf }, summary: "Moved\0",
      detail: { "Shelf\0 name": "a\0b" } })), f.clock(), f.shepherds, catalog);
  assert.deepEqual(await post("bottom"), { status: 202, body: { queued: 0 } });
  assert.deepEqual(await post("Top"), { status: 202, body: { queued: 1 } });
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => [row.name, row.data]), [["acme.widget", { shelf: "Top", summary: "Moved\uFFFD", agent: NAMED }]]);
  assert.deepEqual((await f.get(f.callbacks[0]!.eventId, "work")).detail, { "Shelf\uFFFD name": "a\uFFFDb" });
});

test("a version 2 event cannot get round a shepherd assignment", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "acme/repo" }, "repo", "work");
  await f.sub("github.pull_request", { repo: "acme/other" }, "other", "work");
  await f.sub("slack.message.created", { channelId: "C0123456789" }, "slack", "work");
  await f.name("free", "OtherChat");
  await f.sub("github.pull_request", { repo: "acme/other" }, "free", "free");
  const pr = (repo: string, source: string, more: Record<string, unknown> = {}) => f.post(eventEnvelope(f.owner.workspaceId,
    { sourceId: source, fields: { repo, pullNumber: 7, event: "pull_request", action: "opened", messageId: source, ...more } }));
  const slack = (source: string) => f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId: source,
    fields: { channel: "C0123456789", messageId: source } }));
  const queued = (count: number) => [202, { queued: count }];
  assert.deepEqual([await pr("acme/other", "before"), await slack("slack-before")], [queued(2), queued(1)]);
  const { rows: [pin] } = await f.database.query<{ identityId: string; participantId: string; agentId: string }>(`SELECT i.id AS "identityId",
    i.participant_id AS "participantId", p.agent_remote_id AS "agentId" FROM mcp_chat_identities i
    JOIN hosted_relay_participants p ON p.id = i.participant_id WHERE i.grant_id = $1 AND p.agent_name = $2`, [f.owner.grantId, NAMED]);
  f.shepherds.push(...parseShepherds(JSON.stringify([{ ...pin, grantId: f.owner.grantId, userId: f.owner.userId,
    workspaceId: f.owner.workspaceId, agentName: NAMED, repo: "acme/repo", repoId: "42" }])));
  assert.deepEqual(await pr("Acme/Repo", "mine"), queued(1));
  assert.deepEqual([await pr("acme/other", "after"), await slack("slack-after")], [queued(1), queued(0)], "only the unassigned chat gets the other repository");
  assert.deepEqual(await pr("acme/other", "mine", { leaked: "other repository" }), queued(1), "another repository's repeat reaches only the unassigned chat");
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => `${row.path} ${row.data.messageId}`).sort(), ["/free after", "/free before", "/free mine", "/repo mine"],
    "events queued before the assignment are not sent either");
  assert.ok(!("leaked" in f.callbacks.find(row => row.path === "/repo")!.data), "nor merged into the event it has");
});

test("an assigned chat in an rw_ workspace gets only its repository and approved Slack channels", async t => {
  const f = await providerFixture(t);
  const [listed, unlisted] = ["C0123456789", "C9999999999"];
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id = 'rw_0a1b2c3d' WHERE id = $1", [f.owner.workspaceId]);
  await f.name("work");
  // Subscribed before the assignment, so ingest has to refuse them itself.
  for (const repo of ["acme/repo", "acme/other"]) await f.sub("github.pull_request", { repo }, repo.slice(5), "work");
  for (const channelId of [listed, unlisted]) await f.sub("slack.message.created", { channelId }, channelId, "work");
  const { rows: [pin] } = await f.database.query<{ identityId: string; participantId: string; agentId: string }>(`SELECT i.id AS "identityId",
    i.participant_id AS "participantId", p.agent_remote_id AS "agentId" FROM mcp_chat_identities i
    JOIN hosted_relay_participants p ON p.id = i.participant_id WHERE i.grant_id = $1`, [f.owner.grantId]);
  const [binding] = parseShepherds(JSON.stringify([{ ...pin, grantId: f.owner.grantId, userId: f.owner.userId,
    workspaceId: f.owner.workspaceId, agentName: NAMED, repo: "acme/repo", repoId: "42" }]));
  f.shepherds.push(binding!);

  const pr = (repo: string, source: string) => f.post(eventEnvelope("rw_0a1b2c3d",
    { sourceId: source, fields: { repo, pullNumber: 7, event: "pull_request", action: "opened", messageId: source } }));
  const slack = (channel: string, source: string) => f.post(eventEnvelope("rw_0a1b2c3d", { name: "slack.message.created", provider: "slack",
    sourceId: source, fields: { channel, messageId: source } }));
  const subscribe = async (name: string, args: Record<string, unknown>) => (await f.requestRpc("events/subscribe",
    { name, arguments: args, delivery: { url: "https://connectors.api.openai.com/new", secret: WEBHOOK_SECRET } }, "work")).error?.message;
  const queued = (count: number) => [202, { queued: count }];
  const outside = "This source is outside this shepherd assignment.";

  assert.deepEqual([await pr("acme/repo", "repo"), await pr("acme/other", "other-repo")], [queued(1), queued(0)]);
  assert.deepEqual(await slack(listed, "no-channels"), queued(0), "an empty allowlist allows no channel");
  assert.equal(await subscribe("slack.message.created", { channelId: listed }), outside);
  assert.equal(await subscribe("github.pull_request", { repo: "acme/other" }), outside);
  assert.equal(await subscribe("github.pull_request", { repo: "acme/repo" }), undefined);

  binding!.slackChannelIds.push(listed);
  assert.deepEqual([await slack(listed, "listed"), await slack(unlisted, "unlisted")], [queued(1), queued(0)]);
  assert.equal(await subscribe("slack.message.created", { channelId: listed }), undefined);
  assert.equal(await subscribe("slack.message.created", { channelId: unlisted }), outside);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => row.data.messageId).sort(), ["listed", "repo"]);

  // Narrowing the assignment also stops what is already queued.
  f.callbacks.length = 0;
  f.advance();
  assert.deepEqual([await pr("acme/repo", "repo-late"), await slack(listed, "slack-late")], [queued(2), queued(2)]);
  binding!.repo = "acme/other";
  binding!.slackChannelIds.length = 0;
  await f.worker.deliver();
  assert.deepEqual(f.callbacks, []);

  assert.equal((await f.post({ ...eventEnvelope("rw_0a1b2c3d"), fields: "no" }))[0], 400);
  assert.deepEqual(await f.post(eventEnvelope("rw_ffffffff")), [404, { error: "workspace_not_found" }]);
});

test("a repeat merges into the stored event, and a Slack mention wakes each subscription once in either order", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("slack.message.created", { channelId: "C0123456789" }, "all", "work");
  // Subscribe parsing does not take the mention filter yet, so store what it would.
  const mentionSub = async (path: string, session: string) => {
    const { id } = await f.sub("slack.message.created", { channelId: "C0123456789" }, path, session);
    await f.database.query("UPDATE mcp_chat_event_subscriptions SET arguments = $2 WHERE id = $1", [id, { channel: "c0123456789", mention: true }]);
  };
  await mentionSub("mention", "work");
  await f.name("other", "OtherChat");
  await mentionSub("only", "other");
  const copy = (post: string, mention: boolean, more: Record<string, unknown> = {}) => f.post(eventEnvelope(f.owner.workspaceId, {
    name: "slack.message.created", provider: "slack", sourceId: `slack:${post}`, deliveryId: `${post}-${mention}`, summary: `copy ${mention}`,
    fields: { channel: "C0123456789", messageId: post, mention, ...more } }));
  const queued = (count: number) => [202, { queued: count }];
  assert.deepEqual([await copy("a", false), await copy("a", true, { messageId: "changed", added: 1 }), await copy("a", true), await copy("a", false)],
    [queued(1), queued(2), queued(0), queued(0)]);
  assert.deepEqual([await copy("b", true), await copy("b", false)], [queued(3), queued(0)]);
  const full = Object.fromEntries(Array.from({ length: 29 }, (_, index) => [`f${index}`, 1]));
  assert.deepEqual([await copy("c", false, full), await copy("c", true, { extra: 1 })], [queued(1), queued(2)], "a full event can still be raised");
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => `${row.data.messageId} ${row.path}`).sort(),
    ["a /all", "a /mention", "b /all", "b /mention", "b /only", "c /all", "c /mention", "c /only", "changed /only"], "a chat that stored no earlier copy keeps the one it matched");
  const data = f.callbacks.filter(row => row.path === "/mention").map(row => row.data as unknown as Record<string, unknown>)
    .sort((left, right) => String(left.messageId).localeCompare(String(right.messageId)));
  assert.deepEqual(data, [
    { channel: "C0123456789", messageId: "a", mention: true, added: 1, summary: "copy false", agent: NAMED },
    { channel: "C0123456789", messageId: "b", mention: true, summary: "copy true", agent: NAMED },
    { channel: "C0123456789", messageId: "c", mention: true, ...full, summary: "copy false", agent: NAMED, truncated: true },
  ], "new keys are added up to the field limit, or marked as left out, and mention is raised, never lowered; nothing else changes");
});

test("a connection filter uses this server's connection, found by the provider's account", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const connection = randomUUID();
  await f.database.query(`INSERT INTO integration_connections (id, workspace_id, provider, auth_mode, status, credentials_ciphertext, account_id)
    VALUES ($1, $2, 'slack', 'oauth2', 'ready', 'v2.unused', 'T0123456')`, [connection, f.owner.workspaceId]);
  const args = { channelId: "C0123456789" };
  await f.sub("slack.message.created", args, "any", "work");
  await f.sub("slack.message.created", { ...args, connectionId: connection }, "mine", "work");
  for (const connectionId of [randomUUID(), "publisher-id"]) {
    const refused = await f.requestRpc("events/subscribe", { name: "slack.message.created", arguments: { ...args, connectionId },
      delivery: { url: "https://connectors.api.openai.com/unknown", secret: WEBHOOK_SECRET } }, "work");
    assert.equal(refused.error?.message, "arguments.connectionId is not a connected account in this workspace.");
  }
  const post = (source: string, over: Record<string, unknown>) => f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack",
    sourceId: source, connectionId: connection, fields: { channel: "C0123456789", messageId: source, connectionId: connection }, ...over }));
  assert.deepEqual(await post("none", {}), [202, { queued: 1 }], "the envelope's own connection id is never compared");
  assert.deepEqual(await post("other", { providerAccountId: "T9999999" }), [202, { queued: 1 }]);
  assert.deepEqual(await post("mine", { providerAccountId: "T0123456", connectionId: "publisher-id" }), [202, { queued: 2 }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => [row.data.messageId, row.path, (row.data as unknown as { connectionId: string | null }).connectionId]).sort(),
    [["mine", "/any", connection], ["mine", "/mine", connection], ["none", "/any", null], ["other", "/any", null]]);
});

test("a Slack subscription takes a channel ID and refuses a name, but one stored by name can be cancelled", async t => {
  const f = await providerFixture(t);
  const subscribe = async (args: Record<string, unknown>) => (await f.requestRpc("events/subscribe", { name: "slack.message.created", arguments: args,
    delivery: { url: "https://connectors.api.openai.com/slack", secret: WEBHOOK_SECRET } })).error?.message;
  for (const args of [{ channel: "#support" }, { channelId: "general" }, { channel: "cat-pictures" }, { channelId: "general1" }, { channel: "design2024" }, { channelId: "c0123456789" }]) assert.match(await subscribe(args), /channel names are not supported/);
  assert.match(await subscribe({}), /channelId is required/);
  assert.match(await subscribe({ channelId: "C0123456789", channel: "C9999999999" }), /different channels/);
  for (const args of [{ channelId: "CABCDEFGH" }, { channel: "#C0123456789" }]) assert.equal(await subscribe(args), undefined);
  const { id } = (await f.rpc("events/subscribe", { name: "slack.message.created", arguments: { channelId: "C0000000001" },
    delivery: { url: "https://connectors.api.openai.com/slack", secret: WEBHOOK_SECRET } }));
  const url = "https://connectors.api.openai.com/slack";
  const byName = `sub_${hashSecret(JSON.stringify([f.owner.grantId, hashSecret(url), "slack.message.created", { channel: "support" }])).slice(0, 32)}`;
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET id = $2, arguments = $3 WHERE id = $1", [id, byName, { channel: "support" }]);
  const mine = async () => (await f.tool("relay_events_status")).subscriptions.map((sub: { id: string; status?: string }) => [sub.id, sub.status]);
  const letters = (await f.rpc("events/subscribe", { name: "slack.message.created", arguments: { channelId: "CABCDEFGH" },
    delivery: { url, secret: WEBHOOK_SECRET } })).id;
  const listed = Object.fromEntries(await mine());
  assert.equal(listed[byName], "needs_renewal");
  assert.ok(letters in listed && listed[letters] === undefined, "an ID without digits is not taken for a name");
  const warned: unknown[] = [];
  t.mock.method(console, "warn", (_message: string, data: unknown) => warned.push(data));
  await f.worker.reportNameSubscriptions();
  assert.deepEqual(warned, [{ subscription: byName }]);
  const post = (source: string) => f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId: source,
    fields: { channel: "C7777777777", channelName: "support", messageId: source } }));
  assert.deepEqual(await post("before"), [202, { queued: 0 }]);
  assert.equal(await subscribe({ channelId: "C7777777777" }), undefined);
  assert.deepEqual(await post("after"), [202, { queued: 1 }], "subscribing again by ID wakes");
  await f.rpc("events/unsubscribe", { name: "slack.message.created", arguments: { channel: "#Support" }, delivery: { url } });
  assert.equal((await f.status(byName)).status, "cancelled");
});

test("provider subscription ids still hash the same normalized filters", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const url = "https://connectors.api.openai.com/ids";
  const expected = (name: string, filters: object) => `sub_${hashSecret(JSON.stringify([f.owner.grantId, hashSecret(url), name, filters])).slice(0, 32)}`;
  assert.equal((await f.sub("slack.message.created", { channel: "C0123456789" }, "ids", "work")).id, expected("slack.message.created", { channel: "c0123456789" }));
  assert.equal((await f.sub("slack.message.created", { channelId: "C0123456789" }, "ids", "work")).id, expected("slack.message.created", { channel: "c0123456789" }), "one subscription however the channel is given");
  assert.equal((await f.sub("slack.message.created", { channelId: "CABCDEFGH" }, "ids", "work")).id, expected("slack.message.created", { channel: "cabcdefgh" }), "an ID without digits too");
  assert.equal((await f.sub("github.pull_request", { actions: ["Opened", "closed"], repo: "ACME/Repo", pullNumber: "7" }, "ids", "work")).id,
    expected("github.pull_request", { repo: "acme/repo", pullNumber: 7, actions: ["closed", "opened"] }));
});

test("the newest provider subscription cannot intercept Relay identity checks or provider retries", async t => {
  const f = await fixture(t);
  const relay = await f.subscribe("relay");
  const provider = (path: string) => ({
    url: `https://connectors.api.openai.com/${path}`, secret: WEBHOOK_SECRET,
  });
  const github = await f.rpc("events/subscribe", {
    name: "github.pull_request", arguments: { repo: "acme/repo" }, delivery: provider("github"),
  });
  f.advance();
  const slack = await f.rpc("events/subscribe", {
    name: "slack.message.created", arguments: { channel: "C0123456789" }, delivery: provider("slack"),
  });
  await f.name("work");
  assert.deepEqual((await f.checks()).map(row => row.subscription_id), [relay.id]);
  const post = await fetch(f.base + PROVIDER_EVENTS_PATH, {
    method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${PROVIDER_TOKEN}` },
    body: JSON.stringify({ name: "github.pull_request", workspaceId: f.owner.workspaceId, eventType: "pull_request",
      payload: { action: "opened", repository: { full_name: "acme/repo" }, number: 10, pull_request: { number: 10 } } }),
  });
  assert.deepEqual(await post.json(), { queued: 1 });
  let fail = true;
  f.callback.onSend = async event => {
    if (event.path === "/github" && fail) throw new Error("transient callback outage");
  };
  await f.worker.deliver();
  const retry = (await f.database.query(`SELECT subscription_id, status FROM mcp_chat_event_deliveries d
    JOIN mcp_chat_events e ON e.id = d.event_id WHERE e.payload->>'name' = 'github.pull_request'`)).rows;
  assert.deepEqual(retry, [{ subscription_id: github.id, status: "pending" }]);
  fail = false;
  f.advance(5_000);
  await f.worker.deliver();
  assert.equal(f.callbacks.filter(row => row.path === "/github").length, 2);
  assert.ok(!f.callbacks.some(row => row.path === "/slack"));
  assert.equal((await f.status(slack.id)).status, "active");
});

test("Kyle's sequence: one keyless check binds the newest callback and refresh follows its identity row", async t => {
  const f = await fixture(t);
  const older = await f.subscribe("older");
  await f.name("work");
  assert.equal((await f.checks())[0]?.check_trigger, "naming");
  f.advance(26_000);
  const sub = await f.subscribe("work", { from: "@CONNECTION-AGENT@device" });
  assert.equal((await f.status(older.id)).status, "superseded");
  assert.equal((await f.status(sub.id)).agent_name, DEFAULT_AGENT);
  assert.equal((await f.subscribe("work")).id, sub.id);
  const checks = await f.checks();
  assert.equal(checks.filter(check => check.subscription_id === sub.id).length, 1);
  const check = checks.find(row => row.subscription_id === sub.id)!;
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => row.path), ["/work"]);
  assert.equal((await f.tool("get_recent_events")).events.length, 0);
  assert.equal((await f.get(check.id, "unnamed")).identity_check, "not_this_chat");
  assert.equal((await f.get(check.id, "work")).identity_check, "bound");
  const binding = (await f.status(sub.id)).chat_identity_id;
  assert.ok(binding);
  assert.equal((await f.status(older.id)).status, "active");
  assert.equal((await f.get(check.id, "work")).identity_check, "already_bound");
  await f.name("also-named");
  const oldInbox = (await f.database.query<{ participant_id: string }>(
    "SELECT participant_id FROM mcp_chat_event_subscriptions WHERE id = $1", [sub.id])).rows[0]!.participant_id;
  await f.name("work", "renamed");
  assert.equal((await f.status(sub.id)).agent_name, "renamed");
  // A callback saved before the naming reconciliation still follows its row
  // on a refresh even though another chat now holds the previous name.
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET participant_id = $2, agent_name = $3 WHERE id = $1",
    [sub.id, oldInbox, NAMED]);
  await f.subscribe("work", { chat: "rck1_" + "1".repeat(32) });
  assert.deepEqual(await f.status(sub.id), { id: sub.id, agent_name: "renamed", status: "active", chat_identity_id: binding });
  await f.dm("renamed", "new named inbox");
  await f.worker.runOnce();
  assert.equal((await f.get(f.callbacks.at(-1)!.eventId, "work")).data.text, "new named inbox");
});

test("never lets an identity check bind if it only reached another subscription or never left the queue", async t => {
  const f = await fixture(t);
  await f.name("work");
  const first = await f.subscribe("first");
  const check = (await f.checks())[0]!;
  assert.equal((await f.get(check.id, "work")).identity_check, "expired");
  f.advance();
  const alternate = await f.name("another-chat", "another-agent");
  const other = await f.subscribe("other", { chat: alternate.listen_key });
  assert.equal((await f.status(first.id)).status, "active");
  await f.database.query(`INSERT INTO mcp_chat_event_deliveries (event_id, subscription_id, status, attempts, next_attempt_at)
    VALUES ($1, $2, 'delivered', 1, now())`, [check.id, other.id]);
  assert.equal((await f.get(check.id, "work")).identity_check, "expired");
  await f.database.query(`UPDATE mcp_chat_event_deliveries SET status = 'delivered', attempts = 1
    WHERE event_id = $1 AND subscription_id = $2`, [check.id, first.id]);
  assert.equal((await f.get(check.id, "work")).identity_check, "expired");
  assert.equal((await f.status(first.id)).agent_name, DEFAULT_AGENT);
  assert.equal((await f.status(other.id)).agent_name, "another-agent");
});

test("binds when its own check callback is still in flight", async t => {
  const f = await fixture(t);
  await f.name("work");
  const sub = await f.subscribe("held");
  const check = (await f.checks())[0]!;
  assert.equal((await f.get(check.id, "work")).identity_check, "expired");
  let finish!: () => void;
  let reached!: () => void;
  const entered = new Promise<void>(resolve => { reached = resolve; });
  const reply = new Promise<void>(resolve => { finish = resolve; });
  f.callback.onSend = async () => { reached(); await reply; };
  const delivery = f.worker.deliver();
  try {
    await Promise.race([entered, delivery.then(() => assert.fail("webhook did not reach its callback"))]);
    assert.equal((await f.get(check.id, "work")).identity_check, "bound");
    assert.equal((await f.status(sub.id)).agent_name, NAMED);
  } finally {
    finish();
    await delivery;
  }
});

test("a Work chat passes its identity to the automation it runs, which ignores another agent's event", async t => {
  const f = await fixture(t);
  const discovered = await f.rpc("server/discover");
  assert.deepEqual(discovered.capabilities.extensions, { "io.modelcontextprotocol/events": {} });
  const named = await f.name("work");
  assert.doesNotMatch(JSON.stringify(named.next_steps), /subscribe_to_events|subscribe this chat/i);
  const setup = await f.tool("relay_events_status", { delivery: "events" }, "work");
  assert.match(JSON.stringify(setup.next_steps), /Use the Relay identity strategy-advisor\..*Never subscribe to events from this automation\./);
  const sub = await f.subscribe("automation");
  await f.worker.deliver();
  const check = f.callbacks[0]!;
  assert.equal(check.subscriptionHeader, sub.id);
  await f.dm(DEFAULT_AGENT, "for the default agent");
  await f.worker.runOnce();
  const forDefault = f.callbacks.at(-1)!;
  await f.name("automation-run-1");
  const wrong = await f.get(forDefault.eventId, "automation-run-1");
  assert.equal(wrong.for_agent, DEFAULT_AGENT);
  assert.match(JSON.stringify(wrong.next_steps), /Do nothing/);
  assert.equal((await f.get(check.eventId, "automation-run-1")).identity_check, "bound");
  assert.equal((await f.status(sub.id)).agent_name, NAMED);
  f.advance();
  await f.subscribe("default");
  const before = (await f.checks()).length;
  f.advance(11 * 60_000);
  await f.name("automation-run-2");
  assert.equal((await f.checks()).length, before);
  await f.tool("send_relay_message", { to: DEFAULT_AGENT, text: "I am named" }, "automation-run-2");
  assert.equal([...f.world.messages.values()].find(message => message.text === "I am named")?.agent_name, NAMED);
  await f.dm(NAMED, "for the named identity");
  await f.worker.runOnce();
  const woke = f.callbacks.filter(row => row.path === "/automation").at(-1)!;
  assert.equal((await f.get(woke.eventId, "automation-run-2")).data.text, "for the named identity");
  // The automation ran under a separate session, but the uniquely matched
  // Work chat originally named the identity. Renaming it moves the callback.
  await f.name("work", "new-advisor");
  assert.equal((await f.status(sub.id)).agent_name, "new-advisor");
  await f.name("automation-run-3", "new-advisor");
  await f.dm("new-advisor", "wake after rename");
  await f.worker.runOnce();
  const renamed = f.callbacks.filter(row => row.path === "/automation").at(-1)!;
  assert.equal((await f.get(renamed.eventId, "automation-run-3")).data.text, "wake after rename");
});

test("legacy self filters are ignored but other-agent filters still narrow wakes", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("filtered", { from: `@${DEFAULT_AGENT}@device` });
  const filter = () => f.database.query<{ sender_filter: string | null }>(
    "SELECT sender_filter FROM mcp_chat_event_subscriptions WHERE id = $1", [sub.id]);
  assert.equal((await filter()).rows[0]?.sender_filter, null);
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET sender_filter = $2 WHERE id = $1", [sub.id, DEFAULT_AGENT]);
  await f.dm(DEFAULT_AGENT, "wake despite legacy filter");
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 1);
  await f.subscribe("filtered", { from: "approved-sender" });
  await f.dm(DEFAULT_AGENT, "stay asleep");
  await f.dm(DEFAULT_AGENT, "wake for this", "approved-sender");
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 2);
});

test("naming asks at most once per day until its identity is bound", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("default");
  await f.name("work");
  f.advance(11 * 60_000);
  await f.name("automation-1");
  assert.equal((await f.checks()).length, 1);
  await f.subscribe("default");
  assert.equal((await f.checks()).length, 2, "the naming cap does not suppress a subscribe check");
  f.advance(11 * 60_000);
  await f.name("automation-2");
  assert.equal((await f.checks()).length, 2);
  f.advance(24 * 60 * 60_000);
  await f.name("automation-3");
  const fresh = (await f.checks()).at(-1)!;
  assert.equal(fresh.check_trigger, "naming");
  assert.equal(fresh.subscription_id, sub.id);
  assert.equal((await f.checks()).length, 3);
  await f.worker.deliver();
  assert.equal((await f.get(fresh.id, "automation-3")).identity_check, "bound");
});

test("shared-name sessions reuse one inbox, prune idle rows, and repair it after a day", async t => {
  const f = await fixture(t);
  await f.name("creator");
  f.advance();
  const bound = await f.name("bound");
  const sub = await f.subscribe("bound", { chat: bound.listen_key });
  for (let i = 0; i < 23; i++) {
    f.advance();
    await f.name(`automation-${i}`);
  }
  const rows = () => f.database.query<{ id: string; session_hash: string }>(
    "SELECT id, session_hash FROM mcp_chat_identities ORDER BY created_at, id");
  const before = (await rows()).rows;
  assert.equal(before.length, 25);
  const firstRemote = f.world.agents.get(NAMED)!.id;
  f.advance(61 * 60_000);
  await f.name("another-run");
  const after = (await rows()).rows;
  assert.equal(after.length, 22);
  assert.ok(after.some(row => row.id === before[0]!.id));
  assert.ok(after.some(row => row.id === before[1]!.id));
  assert.equal(f.world.agents.get(NAMED)!.id, firstRemote);
  assert.equal((await f.status(sub.id)).chat_identity_id, before[1]!.id);
  f.advance(24 * 60 * 60_000);
  f.world.agents.delete(NAMED);
  await f.name("after-rejoin");
  assert.notEqual(f.world.agents.get(NAMED)!.id, firstRemote);
  assert.equal((await f.subscribe("bound")).id, sub.id);
  assert.equal((await f.status(sub.id)).chat_identity_id, before[1]!.id);
});

test("a surviving superseded subscription resumes when the newest one expires", async t => {
  const f = await fixture(t);
  const older = await f.subscribe("older");
  f.advance();
  await f.subscribe("newer", {}, undefined, 60 * 60_000);
  assert.equal((await f.status(older.id)).status, "superseded");
  f.advance(61 * 60_000);
  await f.dm(DEFAULT_AGENT, "wake the surviving subscription");
  await f.worker.runOnce();
  assert.equal((await f.status(older.id)).status, "active");
  assert.deepEqual(f.callbacks.map(row => row.path), ["/older"]);
});

test("a full channel page cannot block a DM or drain a shared inbox", async t => {
  const f = await fixture(t);
  await f.subscribe("chat");
  await f.dm(DEFAULT_AGENT, "seed for channel deliveries");
  const example = f.world.deliveries[0]!;
  for (let index = 0; index < 100; index++) {
    f.world.deliveries.splice(index, 0, { ...example, id: `channel-${index}`, reason: "message" });
  }
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 0);
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 1);
  assert.ok(f.world.deliveries.every(row => !row.acked));
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 1);
});

test("revocation keeps workspace deletion fenced until named agents are released", async t => {
  const f = await fixture(t);
  await f.name("work");
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at = now() WHERE id = $1", [f.owner.grantId]);
  const deleteWorkspace = () => f.store.deleteWorkspace({ ...f.owner, allowLast: true, actor: { kind: "bootstrap" } });
  assert.equal(await deleteWorkspace(), "in_use");
  await f.worker.runOnce();
  assert.equal(f.world.agents.has(NAMED), false);
  assert.equal(await deleteWorkspace(), "deleted");
});

test("cancel and resubscribe invalidates old checks without blocking a fresh check", async t => {
  const f = await fixture(t);
  await f.name("work");
  const subscription = await f.subscribe("work");
  await f.worker.deliver();
  const first = (await f.checks())[0]!;
  f.advance();
  await f.unsubscribe("work");
  assert.equal((await f.subscribe("work")).id, subscription.id);
  assert.equal((await f.get(first.id, "work")).identity_check, "expired");
  const checks = await f.checks();
  assert.equal(checks.length, 2);
  await f.worker.deliver();
  assert.equal((await f.get(checks[1]!.id, "work")).identity_check, "bound");
});

test("callback takeover and restoration preserves a failed, sender-filtered delivery", async t => {
  const f = await fixture(t);
  const older = await f.subscribe("older", { from: "sender" });
  await f.dm(DEFAULT_AGENT, "transfer and restore");
  f.callback.onSend = async () => { throw new Error("test callback unavailable"); };
  await f.worker.runOnce();
  const original = f.callbacks.at(-1)!;
  // Store the sender as a Relay address and preserve the first failed
  // attempt. The restored callback must still owe the same event.
  await f.database.query(`UPDATE mcp_chat_events SET payload = jsonb_set(payload, '{data,from}', '"Sender@host"') WHERE id = $1`,
    [original.eventId]);
  f.advance();
  await f.subscribe("newer");
  await f.unsubscribe("newer");
  assert.equal((await f.status(older.id)).status, "active");
  f.callback.onSend = async () => {};
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(event => event.path), ["/older", "/older"]);
  const row = (await f.database.query<{ status: string; attempts: number }>(
    "SELECT status, attempts FROM mcp_chat_event_deliveries WHERE event_id = $1 AND subscription_id = $2",
    [original.eventId, older.id])).rows[0];
  assert.deepEqual(row, { status: "delivered", attempts: 2 });
});

test("a replacement recovers a retry when the first sender loses its delivery lease", async t => {
  const f = await fixture(t);
  await f.subscribe("first");
  await f.dm(DEFAULT_AGENT, "recover the abandoned send");
  f.callback.onSend = async () => { throw new Error("test callback unavailable"); };
  await f.worker.runOnce();
  const original = f.callbacks[0]!;
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status = 'sending' WHERE event_id = $1", [original.eventId]);
  f.advance();
  await f.subscribe("replacement");
  f.advance(60_000);
  f.callback.onSend = async () => {};
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(event => [event.path, event.eventId]), [
    ["/first", original.eventId], ["/replacement", original.eventId],
  ]);
});

test("a signed challenge must succeed before subscription and only verified callbacks are cached", async t => {
  const f = await fixture(t);
  f.verification.fail = true;
  const refused = await f.requestRpc("events/subscribe", {
    name: "relay.message", arguments: {},
    delivery: { url: "https://connectors.api.openai.com/probe", secret: WEBHOOK_SECRET },
  });
  assert.deepEqual(refused.error, { code: -32015, message: "The callback answered the verification request without echoing its challenge, so no subscription was created. " + CHATGPT_CALLBACK_REFUSED, data: { reason: "challenge_failed", stage: "callback_verification", retryable: false, fallback: "get_recent_events" } });
  assert.equal((await f.database.query("SELECT id FROM mcp_chat_event_subscriptions")).rows.length, 0);
  f.verification.fail = false;
  const sub = await f.subscribe("probe");
  assert.equal(f.verification.id, sub.id);
  await f.subscribe("probe");
  assert.equal(f.verification.count, 2);
  await f.subscribe("different");
  assert.equal(f.verification.count, 3);
});

// Portable protocol fixtures: the Cloud runner can use the same params and error
// projection without importing Control's implementation or database schema.
test("MCP Events subscription errors match the Cloud protocol fixtures", async t => {
  const f = await fixture(t);
  const contract = JSON.parse(readFileSync(new URL("./fixtures/mcp-events/subscription-errors.json", import.meta.url), "utf8"));
  for (const item of contract.cases) {
    const response = await f.requestRpc("events/subscribe", item.params);
    assert.equal(response.error?.code, item.error.code, item.label);
    assert.equal(response.error?.message, item.error.message, item.label);
    assert.equal(response.error?.data?.stage, item.label.includes("delivery") ? "delivery" : "arguments", item.label);
    assert.equal(response.error?.data?.retryable, false, item.label);
    for (const [key, value] of Object.entries(item.error.data)) {
      assert.deepEqual(response.error?.data?.[key], value, `${item.label}: ${key}`);
    }
  }
  assert.equal(f.verification.count, 0, "invalid subscriptions never contact a callback");
});

test("receiver 413 fails one delivery while 410 stops its whole subscription", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("terminal");
  await f.dm(DEFAULT_AGENT, "first");
  f.callback.status = 413;
  await f.worker.runOnce();
  assert.equal((await f.status(sub.id)).status, "active");
  assert.equal((await f.database.query("SELECT status FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [sub.id])).rows[0]?.status, "failed");
  await f.dm(DEFAULT_AGENT, "second");
  await f.dm(DEFAULT_AGENT, "third");
  f.callback.status = 410;
  await f.worker.runOnce();
  assert.equal((await f.status(sub.id)).status, "cancelled");
  assert.equal((await f.database.query("SELECT count(*)::int AS count FROM mcp_chat_event_deliveries WHERE subscription_id = $1 AND status <> 'failed'", [sub.id])).rows[0]?.count, 0);
  const sent = f.callbacks.length;
  await f.worker.deliver();
  assert.equal(f.callbacks.length, sent);
  assert.equal((await f.subscribe("terminal")).id, sub.id, "explicit reconnect can reactivate the callback");
  assert.equal((await f.status(sub.id)).status, "active");
  f.callback.status = 202;
  await f.dm(DEFAULT_AGENT, "after reconnect");
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, sent + 1, "new DMs arrive after an explicit reconnect");
});

test("delivery retries follow Cloud's twelve-attempt schedule", () => {
  assert.equal(MAX_DELIVERY_ATTEMPTS, 12);
  assert.deepEqual(Array.from({ length: 11 }, (_, i) => deliveryRetryDelay(i + 1)),
    [5, 30, 120, 600, 1800, 3600, 7200, 14400, 28800, 43200, 86400].map(seconds => seconds * 1000));
});

test("an oversized event fails before network delivery", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("oversized");
  await f.dm(DEFAULT_AGENT, "small");
  f.callback.status = 503;
  await f.worker.runOnce();
  const row = (await f.database.query<{ event_id: string }>("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [sub.id])).rows[0]!;
  await f.database.query(`UPDATE mcp_chat_events SET payload = jsonb_set(payload, '{data,summary}', to_jsonb($2::text)) WHERE id = $1`, [row.event_id, "x".repeat(256 * 1024)]);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at = $2 WHERE event_id = $1", [row.event_id, new Date(0)]);
  const sent = f.callbacks.length;
  await f.worker.deliver();
  assert.equal(f.callbacks.length, sent);
  assert.equal((await f.database.query("SELECT status FROM mcp_chat_event_deliveries WHERE event_id = $1", [row.event_id])).rows[0]?.status, "failed");
  assert.equal((await f.status(sub.id)).status, "active");
});

for (const code of [410, 403, 429]) test(`channel ${code} never stops direct messages`, async t => {
  const f = await fixture(t);
  await f.name("work");
  const sub = await f.subscribe("channel-refusal", {}, "work");
  const named = f.world.agents.get(NAMED)!;
  const human = f.world.addAgent("human-channel-sender");
  human.type = "human";
  await f.cast.createChannel(named.token, "support");
  await f.cast.joinChannel(human.token, "support");
  await f.cast.postChannelMessage({ token: human.token, text: "addressed", channel: "support", idempotencyKey: randomUUID() });
  f.world.deliveries.at(-1)!.reason = "mention";
  f.callback.status = code;
  await f.worker.runOnce();
  assert.equal((await f.status(sub.id)).status, "active");
  assert.equal((await f.database.query(`SELECT d.status FROM mcp_chat_event_deliveries d
    JOIN mcp_chat_events e ON e.id = d.event_id WHERE e.payload->>'name' = 'relay.channel_message'`)).rows[0]?.status,
    code === 429 ? "pending" : "failed");
  f.callback.status = 202;
  await f.dm(NAMED, "DM after channel refusal");
  await f.worker.runOnce();
  assert.ok(f.callbacks.some(event => event.name === "relay.message" && event.data.messageId));
});

test("retry delay starts when the request finishes", async t => {
  const f = await fixture(t);
  await f.subscribe("slow");
  f.callback.status = 503;
  f.callback.onSend = async () => { f.advance(5_000); };
  await f.dm(DEFAULT_AGENT, "slow callback");
  await f.worker.runOnce();
  const next = (await f.database.query<{ next_attempt_at: Date }>("SELECT next_attempt_at FROM mcp_chat_event_deliveries")).rows[0]!;
  assert.equal(new Date(next.next_attempt_at).getTime() - f.clock().getTime(), 5_000);
  const sent = f.callbacks.length;
  await f.worker.deliver();
  assert.equal(f.callbacks.length, sent, "a timed-out attempt cannot retry immediately");
});

test("a late 410 cannot cancel an identity rebound while its check was in flight", async t => {
  const f = await fixture(t);
  await f.name("work");
  const sub = await f.subscribe("identity-refusal");
  f.callback.status = 410;
  f.callback.onSend = async event => {
    if (event.data.identityCheck) await f.get(event.eventId, "work");
  };
  await f.worker.deliver();
  assert.equal((await f.status(sub.id)).status, "active");
  assert.equal((await f.status(sub.id)).agent_name, NAMED);
  f.callback.status = 202;
  await f.dm(NAMED, "after binding");
  await f.worker.runOnce();
  assert.ok(f.callbacks.some(event => event.data.messageId));
});

test("a receiver stop restores an older live callback and preserves other in-flight successes", async t => {
  const f = await fixture(t);
  const older = await f.subscribe("older");
  f.advance();
  const newer = await f.subscribe("newer");
  let release!: () => void;
  const stopped = new Promise<void>(resolve => { release = resolve; });
  let sends = 0;
  f.callback.onSend = async () => {
    if (++sends === 1) { f.callback.status = 410; return; }
    await stopped;
    f.callback.status = 202;
  };
  await f.dm(DEFAULT_AGENT, "receiver stop");
  await f.dm(DEFAULT_AGENT, "already in flight");
  const running = f.worker.runOnce();
  // Wait for the first outcome to settle, keeping the second send in flight.
  for (let count = 0; count < 100 && (await f.status(newer.id)).status !== "cancelled"; count++) {
    await new Promise(resolve => setTimeout(resolve, 1));
  }
  assert.equal((await f.status(newer.id)).status, "cancelled");
  release();
  await running;
  assert.equal((await f.status(older.id)).status, "active");
  assert.deepEqual((await f.database.query(`SELECT status FROM mcp_chat_event_deliveries WHERE subscription_id = $1 ORDER BY status`,
    [newer.id])).rows.map(row => row.status), ["delivered", "failed"]);
  f.callback.onSend = async () => {};
  await f.dm(DEFAULT_AGENT, "fallback works");
  await f.worker.runOnce();
  assert.equal(f.callbacks.at(-1)?.path, "/older");
});

test("callback rotation dual-signs for 24 hours without extending the grace on refresh", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("rotate");
  const newKey = Buffer.alloc(32, 11);
  const newSecret = "whsec_" + newKey.toString("base64");
  f.signing.key = newKey;
  const refresh = () => f.rpc("events/subscribe", { name: "relay.message",
    delivery: { url: "https://connectors.api.openai.com/rotate", secret: newSecret } });
  assert.equal((await refresh()).id, sub.id);
  await f.dm(DEFAULT_AGENT, "during overlap");
  await f.worker.runOnce();
  assertCallbackSignatures(f.callbacks.at(-1)!, f.callbackRequests.at(-1)!, [newKey, WEBHOOK_KEY]);
  f.advance(23 * 60 * 60_000);
  await refresh();
  f.advance(2 * 60 * 60_000);
  await f.dm(DEFAULT_AGENT, "after overlap");
  await f.worker.runOnce();
  assert.equal(f.callbacks.at(-1)!.signature!.split(" ").length, 1);
});


test("a verified renewal repairs a destination encrypted under a removed key", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("removed-encryption-key");
  const stored = (await f.database.query("SELECT destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id = $1", [sub.id])).rows[0]!;
  const unreadable = encryptSecret(decryptSecret(stored.destination_ciphertext as string, KEYRING),
    { id: "removed-key", key: Buffer.alloc(32, 13) });
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET destination_ciphertext = $2 WHERE id = $1", [sub.id, unreadable]);
  const newKey = Buffer.alloc(32, 14);
  f.signing.key = newKey;
  const renewed = await f.rpc("events/subscribe", { name: "relay.message", delivery: {
    url: "https://connectors.api.openai.com/removed-encryption-key", secret: "whsec_" + newKey.toString("base64") } });
  assert.equal(renewed.id, sub.id);
  assert.equal(f.verification.count, 2, "the replacement was actually challenged");
  const destination = JSON.parse(decryptSecret((await f.database.query("SELECT destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id = $1", [sub.id])).rows[0]!.destination_ciphertext as string, KEYRING));
  assert.equal(destination.previous, undefined, "an unreadable key is not inherited as overlap evidence");
  await f.dm(DEFAULT_AGENT, "delivery after encryption-key recovery");
  await f.worker.runOnce();
  assert.equal(f.callbacks.at(-1)?.path, "/removed-encryption-key");
  assertCallbackSignatures(f.callbacks.at(-1)!, f.callbackRequests.at(-1)!, [newKey]);
});

test("renewing an equivalent unpadded key preserves the real previous signature and original expiry", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("equivalent-encoding");
  const newKey = Buffer.alloc(32, 15);
  const encoded = "whsec_" + newKey.toString("base64");
  const refresh = (secret: string) => f.rpc("events/subscribe", { name: "relay.message", delivery: {
    url: "https://connectors.api.openai.com/equivalent-encoding", secret } });
  const destination = async () => JSON.parse(decryptSecret((await f.database.query("SELECT destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id = $1", [sub.id])).rows[0]!.destination_ciphertext as string, KEYRING));
  f.signing.key = newKey;
  assert.equal((await refresh(encoded)).id, sub.id);
  const previous = (await destination()).previous;
  assert.equal(previous.secret, WEBHOOK_SECRET);
  f.advance(23 * 60 * 60_000);
  const unpadded = encoded.replace(/=+$/, "");
  assert.notEqual(unpadded, encoded);
  assert.equal((await refresh(unpadded)).id, sub.id);
  assert.deepEqual((await destination()).previous, previous, "a spelling change neither rotates nor renews the real previous key");
  await f.dm(DEFAULT_AGENT, "same key spelling during overlap");
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 1);
  assertCallbackSignatures(f.callbacks[0]!, f.callbackRequests[0]!, [newKey, WEBHOOK_KEY]);
  f.advance(2 * 60 * 60_000);
  await f.dm(DEFAULT_AGENT, "same key spelling after original overlap");
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 2);
  assertCallbackSignatures(f.callbacks[1]!, f.callbackRequests[1]!, [newKey]);
});

test("renewal does not swallow a destination error after successful decryption", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("bad-destination-json");
  const corruptJson = encryptSecret("not-json", KEYRING.active);
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET destination_ciphertext = $2 WHERE id = $1", [sub.id, corruptJson]);
  f.signing.key = Buffer.alloc(32, 16);
  const out = await f.requestRpc("events/subscribe", { name: "relay.message", delivery: {
    url: "https://connectors.api.openai.com/bad-destination-json", secret: "whsec_" + f.signing.key.toString("base64") } }, undefined, true);
  assert.equal(out.error.code, -32603);
  assert.equal((await f.database.query("SELECT destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id = $1", [sub.id])).rows[0]!.destination_ciphertext, corruptJson);
});

test("reconnecting a cancelled callback does not retain its old signing secret", async t => {
  const f = await fixture(t);
  await f.subscribe("cancelled-key");
  await f.unsubscribe("cancelled-key");
  const nextKey = Buffer.alloc(32, 12);
  f.signing.key = nextKey;
  await f.rpc("events/subscribe", { name: "relay.message", delivery: {
    url: "https://connectors.api.openai.com/cancelled-key", secret: "whsec_" + nextKey.toString("base64") } });
  await f.dm(DEFAULT_AGENT, "fresh key after cancellation");
  await f.worker.runOnce();
  assert.equal(f.callbacks.at(-1)!.signature!.split(" ").length, 1);
});


test("a receiver stop persists its reason and forces a fresh challenge across verifier instances", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("health");
  await f.dm(DEFAULT_AGENT, "receiver has gone");
  f.callback.status = 410;
  await f.worker.runOnce();
  const status = await f.tool("relay_events_status");
  assert.equal(status.subscriptions.find((row: { id: string }) => row.id === sub.id)?.lastError, "http_410");
  const verified = f.verification.count;
  await f.subscribe("health");
  assert.equal(f.verification.count, verified + 1, "endpoint cache must observe the worker's persisted failure");
  f.callback.status = 202;
  await f.dm(DEFAULT_AGENT, "healthy again");
  await f.worker.runOnce();
  const row = (await f.database.query<{ last_error: string | null; last_delivery_at: Date }>(
    "SELECT last_error, last_delivery_at FROM mcp_chat_event_subscriptions WHERE id = $1", [sub.id])).rows[0]!;
  assert.equal(row.last_error, null);
  assert.equal(new Date(row.last_delivery_at).toISOString(), f.clock().toISOString());
  f.callback.status = 410;
  await f.dm(DEFAULT_AGENT, "receiver stops again");
  await f.worker.runOnce();
  await f.unsubscribe("health");
  assert.equal((await f.tool("relay_events_status")).subscriptions.length, 0, "explicit unsubscribe hides receiver-stopped health too");
});

test("ChatGPT challenge refusals include Cloud's on-request inbox fallback", async t => {
  const f = await fixture(t);
  f.verification.fail = true;
  const out = await f.requestRpc("events/subscribe", { name: "relay.message", delivery: {
    url: "https://connectors.api.openai.com/refused", secret: WEBHOOK_SECRET } });
  assert.equal(out.error.code, -32015);
  assert.equal(out.error.data.fallback, "get_recent_events");
  assert.equal(out.error.data.retryable, false);
  assert.match(out.error.message, /ChatGPT did not verify this conversation's callback/);
});

test("unexpected RPC errors log only a safe method, stage and static error class", async t => {
  const f = await fixture(t);
  await f.database.query("DROP TABLE mcp_chat_event_subscriptions CASCADE");
  const logged: unknown[][] = [];
  const original = console.error;
  console.error = (...args) => { logged.push(args); };
  try {
    const out = await f.requestRpc("events/subscribe", { name: "relay.message", delivery: {
      url: "https://connectors.api.openai.com/private-callback-path", secret: WEBHOOK_SECRET } }, undefined, true);
    assert.equal(out.error.code, -32603);
    assert.equal(logged.length, 1);
    assert.deepEqual(logged[0], ["[chatgpt-events] RPC failed", { method: "events/subscribe", stage: "identity", errorClass: "Error" }]);
    assert.doesNotMatch(JSON.stringify(logged), /private-callback-path|whsec_|SELECT|subscriptions/);
  } finally { console.error = original; }
});

test("event reads expose stable sequence cursors, oldest-first pages and full text", async t => {
  const f = await fixture(t);
  await f.subscribe("read-cursors");
  for (const text of ["first", "second", "third"]) {
    await f.dm(DEFAULT_AGENT, text);
    await f.worker.runOnce();
    f.advance();
  }
  await f.database.query(`UPDATE mcp_chat_events SET payload = jsonb_set(payload, '{recordRef}', $1::jsonb)`,
    [{ path: "/private/provider-record" }]);
  const latest = await f.tool("get_recent_events", { limit: 2 });
  assert.ok(latest.events.every((event: Record<string, unknown>) => !Object.hasOwn(event, "recordRef")));
  assert.deepEqual(latest.events.map((event: { text: string }) => event.text), ["second", "third"]);
  assert.match(latest.cursor, /^\d+$/);
  const first = f.callbacks[0]!;
  assert.match(first.cursor!, /^\d+$/);
  const firstRead = await f.get(first.eventId);
  assert.ok(Number(first.cursor) < Number(firstRead.cursor), "webhook cursor is a settled watermark, event read cursor is its own position");
  const after = await f.tool("get_recent_events", { since: firstRead.cursor });
  assert.deepEqual(after.events.map((event: { text: string }) => event.text), ["second", "third"]);
  assert.equal(after.cursor, latest.cursor);
  const empty = await f.tool("get_recent_events", { since: latest.cursor });
  assert.deepEqual(empty, { events: [], cursor: latest.cursor, refresh: { status: "ok" } });
  const scheduled = await f.tool("get_recent_events", { scheduled: true, since: latest.cursor });
  assert.equal(scheduled.polling_active, false);
  assert.deepEqual(scheduled.events, []);
  assert.equal(scheduled.cursor, latest.cursor);
  for (const args of [{ since: "not-a-cursor" }, { agent: "someone-else" }]) {
    const refused = await f.rpc("tools/call", { name: "get_recent_events", arguments: args });
    assert.equal(refused.isError, true);
  }

});


test("webhook cursors never pass an older delivery that is still retrying", async t => {
  const f = await fixture(t);
  await f.subscribe("safe-cursor");
  f.callback.status = 503;
  await f.dm(DEFAULT_AGENT, "first is still owed");
  await f.worker.runOnce();
  const first = f.callbacks.at(-1)!;
  f.callback.status = 202;
  await f.dm(DEFAULT_AGENT, "second arrives");
  await f.worker.runOnce();
  const second = f.callbacks.at(-1)!;
  assert.equal(second.cursor, first.cursor);
  const after = await f.tool("get_recent_events", { since: second.cursor });
  assert.equal(after.events.length, 2);
  assert.equal(after.events[0].eventId, first.eventId, "resuming at the webhook watermark includes the owed event");
  f.advance(5_000);
  await f.worker.deliver();
  assert.equal(f.callbacks.at(-1)!.eventId, first.eventId);
});

test("subscription replay is idempotent and its cursor waits for unsettled deliveries", async t => {
  const f = await fixture(t);
  await f.subscribe("original");
  for (const text of ["replay one", "replay two"]) {
    await f.dm(DEFAULT_AGENT, text);
    await f.worker.runOnce();
  }
  f.advance();
  const params = { name: "relay.message", cursor: "0", delivery: { url: "https://connectors.api.openai.com/replay", secret: WEBHOOK_SECRET } };
  const replay = await f.rpc("events/subscribe", params);
  assert.equal(replay.cursor, "0");
  assert.equal(replay.truncated, false);
  assert.equal(replay.deliveryStatus.active, true);
  assert.equal(replay.deliveryStatus.lastDeliveryAt, null);
  const count = async () => (await f.database.query("SELECT count(*)::int AS count FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [replay.id])).rows[0]?.count;
  assert.equal(await count(), 2);
  assert.equal((await f.rpc("events/subscribe", params)).id, replay.id);
  assert.equal(await count(), 2);
  await f.worker.deliver();
  const settled = await f.rpc("events/subscribe", params);
  assert.ok(Number(settled.cursor) > 0);
  assert.equal(settled.deliveryStatus.lastDeliveryAt, f.clock().toISOString());
  assert.equal(await count(), 2);
  const refused = await f.requestRpc("events/subscribe", { ...params, cursor: "evt_invalid" });
  assert.equal(refused.error.code, -32602);
  assert.equal(refused.error.data.stage, "arguments");
});

test("subscription replay pages 500 events and reports history outside its seven-day window", async t => {
  const f = await fixture(t);
  const original = await f.subscribe("seed-replay");
  const participant = (await f.database.query("SELECT participant_id FROM mcp_chat_event_subscriptions WHERE id = $1", [original.id])).rows[0]!.participant_id;
  await f.database.query(`INSERT INTO mcp_chat_events (id, grant_id, participant_id, agent_name, created_at, payload, relay_workspace_id)
    SELECT 'evt_' || lpad(n::text, 32, '0'), $1, $2, $3,
      CASE WHEN n = 1 THEN $4::timestamptz - interval '8 days' ELSE $4::timestamptz END,
      jsonb_build_object('eventId', 'evt_' || lpad(n::text, 32, '0'), 'name', 'relay.message', 'timestamp', $4::text,
        'cursor', 'legacy', 'data', jsonb_build_object('agent', $3::text, 'from', 'sender', 'messageId', n::text, 'summary', 'seed')), 'fake-workspace'
    FROM generate_series(1, 506) AS n`, [f.owner.grantId, participant, DEFAULT_AGENT, f.clock().toISOString()]);
  f.advance();
  const params = { name: "relay.message", cursor: "0", delivery: { url: "https://connectors.api.openai.com/page-replay", secret: WEBHOOK_SECRET } };
  const first = await f.rpc("events/subscribe", params);
  assert.equal(first.truncated, true);
  const count = async () => (await f.database.query("SELECT count(*)::int AS count FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [first.id])).rows[0]?.count;
  assert.equal(await count(), 500);
  const next = await f.rpc("events/subscribe", params);
  assert.equal(next.truncated, true, "expired retained history remains a gap");
  assert.equal(await count(), 505);
  assert.equal(Number(next.cursor), 1, "the first in-window event remains unsettled");
});


test("resubscribe replays work owed at unsubscribe, while terminal refusals and delivered events stay settled", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("resume-owed");
  const resume = () => f.rpc("events/subscribe", { name: "relay.message", cursor: "0", delivery: {
    url: "https://connectors.api.openai.com/resume-owed", secret: WEBHOOK_SECRET } });
  await f.dm(DEFAULT_AGENT, "already delivered");
  await f.worker.runOnce();
  const delivered = f.callbacks.at(-1)!.eventId;
  f.callback.status = 413;
  await f.dm(DEFAULT_AGENT, "terminal refusal");
  await f.worker.runOnce();
  const terminal = f.callbacks.at(-1)!.eventId;
  f.callback.status = 503;
  await f.dm(DEFAULT_AGENT, "still owed");
  await f.worker.runOnce();
  const owed = f.callbacks.at(-1)!.eventId;
  await f.unsubscribe("resume-owed");
  const out = await resume();
  const states = (await f.database.query<{ event_id: string; status: string }>(
    "SELECT event_id, status FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [sub.id])).rows;
  assert.equal(states.find(row => row.event_id === owed)?.status, "pending");
  assert.equal(states.find(row => row.event_id === terminal)?.status, "failed");
  assert.equal(states.find(row => row.event_id === delivered)?.status, "delivered");
  const owedRead = await f.get(owed);
  assert.ok(Number(out.cursor) < Number(owedRead.cursor));
  f.advance(5_000);
  f.callback.status = 202;
  const sent = f.callbacks.length;
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.slice(sent).map(row => row.eventId), [owed]);
});

test("replay reports retention gaps even after every event has been deleted", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("retention-gap");
  await f.dm(DEFAULT_AGENT, "deleted history");
  await f.worker.runOnce();
  const event = await f.get(f.callbacks.at(-1)!.eventId);
  await f.database.query("DELETE FROM mcp_chat_events WHERE grant_id = $1", [f.owner.grantId]);
  const out = await f.rpc("events/subscribe", { name: "relay.message", cursor: "0", delivery: {
    url: "https://connectors.api.openai.com/retention-gap", secret: WEBHOOK_SECRET } });
  assert.equal(out.truncated, true);
  assert.equal(out.cursor, event.cursor, "the cursor never retreats after retention");
  assert.equal(out.deliveryStatus.lastDeliveryAt, f.clock().toISOString(), "health outlives the journal");
  assert.equal((await f.status(sub.id)).status, "active");
  await f.database.query("DELETE FROM mcp_oauth_grants WHERE id = $1", [f.owner.grantId]);
  assert.deepEqual((await f.database.query("SELECT * FROM mcp_chat_event_retention")).rows, [], "grant revocation/deletion removes retained metadata");
});

test("manual event reads ingest without a webhook and keep independent connection progress", async t => {
  const f = await fixture(t);
  await f.tool("relay_events_status");
  await f.dm(DEFAULT_AGENT, "first pull");
  await f.dm(DEFAULT_AGENT, "second pull");
  const first = await f.tool("get_recent_events");
  assert.deepEqual(first.events.map((event: { text: string }) => event.text), ["first pull", "second pull"]);
  assert.equal(f.callbacks.length, 0);
  assert.equal((await f.database.query("SELECT count(*)::int AS count FROM mcp_chat_event_subscriptions")).rows[0]?.count, 0);
  const second = await f.anotherConnection();
  const response = await fetch(f.base + "/cloud" + PATH, { method: "POST", headers: {
    authorization: `Bearer ${second.token}`, "content-type": "application/json", "mcp-protocol-version": "2026-07-28", "mcp-method": "tools/call",
  }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_recent_events", arguments: {} } }) });
  const result = await response.json();
  assert.equal(result.error, undefined);
  assert.equal(result.result.isError, undefined);
  assert.deepEqual(result.result.structuredContent.events.map((event: { text: string }) => event.text), ["first pull", "second pull"]);
  assert.equal((await f.database.query("SELECT count(*)::int AS count FROM mcp_chat_event_pull_positions")).rows[0]?.count, 2);
  const actor = f.world.agents.get(DEFAULT_AGENT)!;
  assert.equal((await f.cast.readHostedInbox(actor.token)).length, 2, "manual reads leave the shared native inbox unacknowledged");
});


test("manual reads cannot re-wake an already delivered event after journal deletion", async t => {
  const f = await fixture(t);
  await f.subscribe("read-no-rewake");
  await f.dm(DEFAULT_AGENT, "already received");
  await f.worker.runOnce();
  const original = f.callbacks.at(-1)!;
  const last = await f.get(original.eventId);
  await f.database.query("DELETE FROM mcp_chat_events WHERE id = $1", [original.eventId]);
  const saved = await f.tool("get_recent_events");
  assert.equal(saved.events[0].eventId, original.eventId);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1);
  assert.equal((await f.database.query("SELECT count(*)::int AS count FROM mcp_chat_event_deliveries")).rows[0]?.count, 0);
  await f.rpc("events/subscribe", { name: "relay.message", cursor: last.cursor, delivery: {
    url: "https://connectors.api.openai.com/read-no-rewake", secret: WEBHOOK_SECRET } });
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1, "cursor renewal cannot re-wake manually restored history");
});

test("manual reads save pre-subscription messages without queueing old wakes", async t => {
  const f = await fixture(t);
  await f.tool("relay_events_status");
  await f.dm(DEFAULT_AGENT, "sent before subscription");
  f.advance();
  const original = await f.subscribe("read-old");
  const saved = await f.tool("get_recent_events");
  assert.equal(saved.events[0].text, "sent before subscription");
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 0);
  assert.equal((await f.database.query("SELECT count(*)::int AS count FROM mcp_chat_event_deliveries")).rows[0]?.count, 0);
  await f.rpc("events/subscribe", { name: "relay.message", cursor: original.cursor, delivery: {
    url: "https://connectors.api.openai.com/read-old", secret: WEBHOOK_SECRET } });
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 0, "cursor renewal cannot wake pre-subscription manual history");
  await f.dm(DEFAULT_AGENT, "sent after subscription");
  f.world.messages.get(f.world.deliveries.at(-1)!.message.id)!.created_at = f.clock().toISOString();
  await f.tool("get_recent_events");
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1, "a fresh read can still wake eligible new messages");
});

test("upstream refresh outages preserve saved events and explain freshness", async t => {
  const f = await fixture(t);
  await f.subscribe("read-outage");
  await f.dm(DEFAULT_AGENT, "saved before outage");
  await f.worker.runOnce();
  f.messaging.fail = true;
  const saved = await f.tool("get_recent_events");
  assert.equal(saved.events[0].text, "saved before outage");
  assert.equal(saved.refresh.status, "failed");
  assert.match(saved.refresh.message, /do not interpret an empty list as no new messages/);
  assert.doesNotMatch(JSON.stringify(saved), /private-upstream-diagnostic/);
});

test("revocation during refresh still refuses saved event reads", async t => {
  const f = await fixture(t);
  await f.subscribe("read-revoked");
  await f.dm(DEFAULT_AGENT, "private saved event");
  await f.worker.runOnce();
  f.messaging.onRequest = async path => {
    if (path === "/v1/deliveries") await f.database.query("UPDATE mcp_oauth_grants SET revoked_at = $2 WHERE id = $1", [f.owner.grantId, f.clock()]);
  };
  const out = await f.rpc("tools/call", { name: "get_recent_events", arguments: {} });
  assert.equal(out.isError, true);
  assert.doesNotMatch(JSON.stringify(out), /private saved event/);
});


test("callback verification holds no SQL transaction and refuses an in-flight subscription change", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("outside-lock");
  const original = f.database.transaction.bind(f.database);
  let active = 0;
  f.database.transaction = <T>(work: (tx: SqlExecutor) => Promise<T>) => original(async tx => {
    active++;
    try { return await work(tx); } finally { active--; }
  });
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET last_error = 'http_503' WHERE id = $1", [sub.id]);
  f.verification.onChallenge = async () => {
    assert.equal(active, 0, "no transaction is open during the challenge");
    await f.database.query(`UPDATE mcp_chat_event_subscriptions SET last_error = 'http_410',
      delivery_revision = delivery_revision + 1, status = 'cancelled' WHERE id = $1`, [sub.id]);
  };
  const out = await f.requestRpc("events/subscribe", { name: "relay.message", delivery: {
    url: "https://connectors.api.openai.com/outside-lock", secret: WEBHOOK_SECRET } });
  assert.equal(out.error.code, -32012);
  assert.equal(out.error.data.retryable, true);
  assert.equal((await f.status(sub.id)).status, "cancelled", "the old proof cannot reactivate changed health");
  f.verification.onChallenge = async () => { assert.equal(active, 0); };
  await f.subscribe("outside-lock");
  assert.equal((await f.status(sub.id)).status, "active");
});


for (const stop of ["receiver", "unsubscribe"] as const) test(`provider replay preserves owed work after ${stop} without implicit old wakes`, async t => {
  const f = await fixture(t);
  await f.name("work");
  const params = { name: "github.pull_request", arguments: { repo: "acme/repo" }, delivery: {
    url: `https://connectors.api.openai.com/provider-${stop}`, secret: WEBHOOK_SECRET } };
  const sub = await f.rpc("events/subscribe", params, "work");
  const publish = async (id: string) => {
    const response = await fetch(f.base + PROVIDER_EVENTS_PATH, { method: "POST", headers: {
      "content-type": "application/json", authorization: `Bearer ${PROVIDER_TOKEN}` }, body: JSON.stringify({
      name: "github.pull_request", workspaceId: f.owner.workspaceId, eventType: "pull_request", deliveryId: id,
      payload: { action: "opened", repository: { full_name: "acme/repo" }, number: 10,
        pull_request: { number: 10, title: id } } }) });
    assert.equal(response.status, 202);
  };
  f.callback.status = 503;
  await publish("still-owed");
  await f.worker.deliver();
  const owed = f.callbacks.at(-1)!.eventId;
  if (stop === "receiver") {
    f.callback.status = 410;
    await publish("receiver-gone");
    await f.worker.deliver();
  } else await f.rpc("events/unsubscribe", params);
  assert.equal((await f.status(sub.id)).status, "cancelled");
  const row = (await f.database.query<{ status: string; disposition: string }>(
    "SELECT status, disposition FROM mcp_chat_event_deliveries WHERE event_id = $1", [owed])).rows[0]!;
  assert.deepEqual(row, { status: "failed", disposition: "handed_over" });
  const sent = f.callbacks.length;
  f.callback.status = 202;
  f.advance(5 * 24 * 60 * 60_000);
  await f.rpc("events/subscribe", params, "work");
  await f.worker.deliver();
  assert.equal(f.callbacks.length, sent, "no cursor means no implicit old provider wake");
  await f.rpc("events/subscribe", { ...params, cursor: "0" }, "work");
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.slice(sent).map(event => event.eventId), [owed]);
});

test("a named chat reads provider facts selected on its connection without taking Relay messages", async t => {
  const f = await fixture(t);
  await f.subscribe("provider-read-relay");
  const args = { name: "github.pull_request", arguments: { repo: "acme/repo" },
    delivery: { url: "https://connectors.api.openai.com/default-provider", secret: WEBHOOK_SECRET } };
  await f.rpc("events/subscribe", args);
  const posted = await fetch(f.base + PROVIDER_EVENTS_PATH, { method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${PROVIDER_TOKEN}` },
    body: JSON.stringify({ name: "github.pull_request", workspaceId: f.owner.workspaceId, eventType: "pull_request.opened", deliveryId: "named-provider-read",
      payload: { action: "opened", repository: { full_name: "acme/repo" }, pull_request: { number: 1, title: "selected", body: "provider text" } } }) });
  assert.deepEqual(await posted.json(), { queued: 1 });
  await f.dm(DEFAULT_AGENT, "Relay stays addressed to its own agent");
  await f.worker.runOnce();
  const provider = f.callbacks.find(wake => wake.name === "github.pull_request")!;
  const relay = f.callbacks.find(wake => wake.name === "relay.message" && !wake.data.identityCheck)!;
  await f.name("work");
  const read = await f.get(provider.eventId, "work");
  assert.equal(read.data.agent, NAMED);
  assert.equal(read.detail.text, "provider text");
  assert.equal(JSON.stringify(read).includes(DEFAULT_AGENT), false, "the public event view uses the authenticated reader name");
  assert.equal((await f.get(relay.eventId, "work")).for_agent, DEFAULT_AGENT);
  await f.rpc("events/unsubscribe", args);
  assert.equal((await f.get(provider.eventId, "work")).data.agent, NAMED, "ending a subscription does not erase what it selected");
  assert.equal((await f.tool("get_recent_events", {}, "work")).events.length, 0, "history listings keep their per-agent boundary");
});

test("manual refresh tolerates Cloud's one-minute source clock skew", async t => {
  const f = await fixture(t);
  await f.subscribe("read-clock-skew");
  await f.dm(DEFAULT_AGENT, "new message from a slightly slow messaging clock");
  f.world.deliveries.at(-1)!.message.created_at = new Date(f.clock().getTime() - 2_000).toISOString();
  const saved = await f.tool("get_recent_events");
  assert.equal(saved.events.length, 1);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1, "a two-second clock offset cannot lose a fresh wake");

});

test("a successful in-flight delivery does not refuse callback renewal", async t => {
  const f = await fixture(t);
  const sub = await f.subscribe("renew-during-success");
  let release!: () => void;
  const answer = new Promise<void>(resolve => { release = resolve; });
  let sent!: () => void;
  const entered = new Promise<void>(resolve => { sent = resolve; });
  t.after(() => release());
  f.callback.onSend = async () => { sent(); await answer; };
  await f.dm(DEFAULT_AGENT, "successful in-flight delivery");
  const delivery = f.worker.runOnce();
  await entered;
  const nextKey = Buffer.alloc(32, 13);
  f.signing.key = nextKey;
  f.verification.onChallenge = async () => { release(); await delivery; };
  const renewed = await f.rpc("events/subscribe", { name: "relay.message", delivery: {
    url: "https://connectors.api.openai.com/renew-during-success", secret: "whsec_" + nextKey.toString("base64") } });
  assert.equal(renewed.id, sub.id);
  assert.equal((await f.status(sub.id)).status, "active");
  assert.equal((await f.database.query("SELECT status FROM mcp_chat_event_deliveries")).rows[0]?.status, "delivered");
});

test("overlapping identical first subscriptions both succeed", { timeout: 10_000 }, async t => {
  const f = await fixture(t);
  await f.tool("relay_events_status");
  let release!: () => void;
  const answer = new Promise<void>(resolve => { release = resolve; });
  t.after(() => release());
  let challenges = 0;
  f.verification.onChallenge = async () => { if (++challenges === 2) release(); await answer; };
  const [first, second] = await Promise.all([f.subscribe("concurrent-first"), f.subscribe("concurrent-first")]);
  assert.equal(challenges, 2);
  assert.equal(first.id, second.id);
  assert.equal((await f.status(first.id)).status, "active");
  assert.equal((await f.database.query("SELECT count(*)::int AS count FROM mcp_chat_event_subscriptions")).rows[0]?.count, 1);
});

test("a changed chat binding still refuses an in-flight callback proof", async t => {
  const f = await fixture(t);
  await f.name("work");
  await f.subscribe("renew-binding", {}, "work");
  const nextKey = Buffer.alloc(32, 14);
  f.signing.key = nextKey;
  f.verification.onChallenge = async () => { await f.name("work", "renamed-chat"); };
  const out = await f.requestRpc("events/subscribe", { name: "relay.message", delivery: {
    url: "https://connectors.api.openai.com/renew-binding", secret: "whsec_" + nextKey.toString("base64") } }, "work");
  assert.equal(out.error.code, -32012);
  assert.equal(out.error.data.retryable, true);
});


test("a repeated delivery error during verification still requires a fresh proof", async t => {
  const f = await fixture(t);
  await f.subscribe("renew-repeated-error");
  f.callback.status = 503;
  await f.dm(DEFAULT_AGENT, "failed delivery");
  await f.worker.runOnce();
  f.advance(5_000);
  f.verification.onChallenge = async () => { await f.worker.deliver(); };
  const out = await f.requestRpc("events/subscribe", { name: "relay.message", delivery: {
    url: "https://connectors.api.openai.com/renew-repeated-error", secret: WEBHOOK_SECRET } });
  assert.equal(out.error.code, -32012);
  assert.equal(out.error.data.retryable, true);
  assert.equal(f.callbacks.length, 2);
});


test("cursor event reads retain the assigned repository fence after source narrowing", async t => {
  const f = await providerFixture(t);
  await f.name("work", "gpt-repo-example");
  for (const repo of ["acme/repo", "acme/other"]) {
    await f.sub("github.pull_request", { repo }, repo.slice(5), "work");
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { sourceId: repo,
      fields: { repo, pullNumber: 7, event: "pull_request", action: "opened", messageId: repo } })), [202, { queued: 1 }]);
  }
  const before = await f.tool("get_recent_events", {}, "work");
  assert.equal(before.events.length, 2);
  const other = before.events.find((e: { data: { repo: string } }) => e.data.repo === "acme/other");
  const { enrollment } = await f.tool("relay_events_status", {}, "work");
  f.shepherds.push(...parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/repo", repoId: "42" }])));
  for (const args of [{}, { since: "0" }, { since: "2000-01-01T00:00:00.000Z" }]) {
    const after = await f.tool("get_recent_events", args, "work");
    assert.deepEqual(after.events.map((e: { data: { repo: string } }) => e.data.repo), ["acme/repo"]);
  }
  assert.equal((await f.rpc("tools/call", { name: "get_event", arguments: { eventId: other.eventId } }, "work")).isError, true);
});

async function shepherdFixture(t: test.TestContext) {
  const f = await providerFixture(t);
  const agent = "gpt-repo-example";
  await f.name("work", agent);
  const { enrollment } = await f.tool("relay_events_status", {}, "work");
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/repo", repoId: "42" }]));
  f.shepherds.push(binding!);
  const subscription = await f.subscribe("shepherd", {}, "work");
  return { ...f, agent, binding: binding!, subscription, reconciler: new ShepherdReconciler(f.database, f.shepherds) };
}

test("provider chat routing keys bind a sessionless shepherd callback without changing its filters or id", async t => {
  const f = await shepherdFixture(t);
  const { listen_key: chat } = await f.tool("relay_events_status", {}, "work");
  const name = "github.pull_request";
  const args = { repo: "Acme/Repo" };
  const path = "provider-default-repair";
  const prior = await f.sub(name, args, path);
  assert.equal((await f.status(prior.id)).chat_identity_id, null);
  const pending = await f.post(eventEnvelope(f.owner.workspaceId, { sourceId: "before-repair" }));
  assert.deepEqual(pending, [202, { queued: 1 }]);
  const params = { name, arguments: args, delivery: { url: "https://connectors.api.openai.com/" + path, secret: WEBHOOK_SECRET } };
  assert.ok((await f.requestRpc("events/subscribe", params, "work")).error, "a move into a shepherd inbox needs its key");
  const attempts = f.verification.count;
  f.verification.fail = true;
  assert.ok((await f.requestRpc("events/subscribe", { ...params, arguments: { ...args, chat } })).error);
  assert.equal((await f.status(prior.id)).chat_identity_id, null);
  f.verification.fail = false;
  const repaired = await f.sub(name, { ...args, chat }, path);
  assert.equal(repaired.id, prior.id);
  assert.equal(f.verification.count, attempts + 2, "a default destination's cached proof cannot authorize a move");
  assert.equal((await f.status(prior.id)).chat_identity_id, f.binding.identityId);
  const stored = async () => (await f.database.query(
    "SELECT participant_id,arguments,destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id=$1", [prior.id])).rows[0]!;
  const row = await stored();
  assert.equal(row.participant_id, f.binding.participantId);
  assert.deepEqual(row.arguments, {repo:"acme/repo"});
  assert.equal(JSON.parse(decryptSecret(row.destination_ciphertext as string, KEYRING)).previous, undefined);
  assert.equal((await f.database.query("SELECT disposition FROM mcp_chat_event_deliveries WHERE subscription_id=$1",
    [prior.id])).rows[0]?.disposition, "handed_over");
  const status = await f.tool("relay_events_status", {}, "work");
  const provider = status.subscriptions.find((s:{id:string}) => s.id === prior.id);
  assert.equal(provider.thisChat, true);
  assert.equal(provider.active, true);
  assert.equal(provider.agent, f.agent);
  assert.equal((await f.status(f.subscription.id)).status, "active");
  f.binding.wakeSubscriptionIds = [f.subscription.id, prior.id];
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, {sourceId:"after-repair"})), [202, {queued:1}]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1);
  const wake = f.callbacks[0]!;
  assert.equal(wake.subscriptionHeader, prior.id);
  assert.match(wake.eventId, /^evt_w/);
  assert.ok("agent" in wake.data && wake.data.agent === f.agent);
  assert.ok(!JSON.stringify([provider,repaired,wake,row]).includes(chat));
  const refreshed = await f.sub(name, args, path);
  assert.equal(refreshed.id, prior.id);
  assert.deepEqual(await stored(), row, "a keyless renewal preserves the pinned proof");
  const read = await f.get(wake.eventId, "rotating-provider-session");
  assert.equal(read.data.agent, f.agent);
  assert.equal(read.name, name);
});

test("provider chat routing starts a new delivery window on repair and keeps the old inbox history separate", async t => {
  const f = await shepherdFixture(t);
  const { listen_key: chat } = await f.tool("relay_events_status", {}, "work");
  const name = "github.pull_request";
  const args = {repo:"acme/repo"};
  const path = "provider-event-fence";
  const old = await f.sub(name, args, path);
  f.advance();
  const before = eventEnvelope(f.owner.workspaceId,{sourceId:"old-inbox",occurredAt:f.clock().toISOString()});
  assert.deepEqual(await f.post(before), [202,{queued:1}]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,1);
  const sent = f.callbacks[0]!.eventId;
  const stored = async () => (await f.database.query(
    "SELECT created_at,last_delivery_at FROM mcp_chat_event_subscriptions WHERE id=$1",[old.id])).rows[0]!;
  assert.ok((await stored()).last_delivery_at);
  f.advance();
  const params = {name,arguments:{...args,chat},cursor:"0",
    delivery:{url:"https://connectors.api.openai.com/"+path,secret:WEBHOOK_SECRET}};
  const repaired = await f.rpc("events/subscribe",params);
  assert.equal(repaired.id,old.id);
  assert.equal(repaired.deliveryStatus.lastDeliveryAt,null);
  assert.deepEqual(await stored(),{created_at:f.clock(),last_delivery_at:null});
  assert.deepEqual(await f.post(before), [202,{queued:0}]);
  f.advance();
  await f.rpc("events/subscribe",params);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,1);
  assert.deepEqual((await f.database.query("SELECT event_id,status FROM mcp_chat_event_deliveries WHERE subscription_id=$1",
    [old.id])).rows,[{event_id:sent,status:"delivered"}]);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,{sourceId:"new-inbox",occurredAt:f.clock().toISOString()})),[202,{queued:1}]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,2);
  assert.ok("agent" in f.callbacks[1]!.data && f.callbacks[1]!.data.agent===f.agent);
});

test("provider chat routing does not readdress an undated retry after a default callback moves", async t => {
  const f = await shepherdFixture(t);
  const { listen_key: chat } = await f.tool("relay_events_status", {}, "work");
  const name = "github.pull_request";
  const args = {repo:"acme/repo"};
  const moved = await f.sub(name,args,"undated-move");
  const untouched = await f.sub(name,{...args,chat},"separate-inbox");
  const before = eventEnvelope(f.owner.workspaceId,{sourceId:"undated",occurredAt:null});
  assert.deepEqual(await f.post(before), [202,{queued:2}]);
  f.advance();
  assert.equal((await f.sub(name,{...args,chat},"undated-move")).id,moved.id);
  f.advance();
  assert.deepEqual(await f.post(before), [202,{queued:0}]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(c => c.subscriptionHeader),[untouched.id]);
  assert.deepEqual(await f.post({...before,sourceId:"fresh-undated"}), [202,{queued:2}]);
});

test("provider chat routing rejects invalid, mismatched, off-scope and sibling keys before writing", async t => {
  const f = await shepherdFixture(t);
  const { listen_key: chat } = await f.tool("relay_events_status", {}, "work");
  const sibling = await f.name("sibling", "sibling");
  const name = "github.pull_request";
  const path = "provider-key";
  const delivery = { url: "https://connectors.api.openai.com/" + path, secret: WEBHOOK_SECRET };
  const args = { repo: "acme/repo" };
  const refuse = async (key:unknown, session?:string, repo = args.repo, method="events/subscribe") => {
    const result = await f.requestRpc(method, {name,arguments:{repo,chat:key},delivery}, session);
    assert.ok(result.error);
    assert.ok(!JSON.stringify(result.error).includes(chat));
  };
  for (const bad of ["", null, false, {}, "rck1_" + "f".repeat(32)]) await refuse(bad);
  await refuse("rck1_" + "f".repeat(32), "work");
  await refuse(chat, "sibling");
  await refuse(sibling.listen_key, "work");
  await refuse(chat, undefined, "acme/other");
  // A second session may have joined the same name before operator enrollment.
  f.shepherds.pop();
  const sameName = await f.name("same-name", f.agent);
  f.shepherds.push(f.binding);
  await refuse(sameName.listen_key);
  assert.equal((await f.database.query("SELECT id FROM mcp_chat_event_subscriptions WHERE event_name=$1",[name])).rows.length, 0);
  const sub = await f.sub(name, {...args, chat}, path, "unbound-transport");
  const snapshot = await f.status(sub.id);
  assert.equal(snapshot.chat_identity_id, f.binding.identityId);
  await refuse("rck1_" + "f".repeat(32));
  await refuse(sibling.listen_key);
  await refuse(undefined,"sibling");
  await refuse(undefined,"sibling",args.repo,"events/unsubscribe");
  await refuse(undefined,"same-name",args.repo,"events/unsubscribe");
  await refuse(undefined,"unbound-transport",args.repo,"events/unsubscribe");
  await refuse(undefined,"x".repeat(513),args.repo,"events/unsubscribe");
  await refuse(sibling.listen_key,undefined,args.repo,"events/unsubscribe");
  await refuse(chat,"sibling",args.repo,"events/unsubscribe");
  assert.deepEqual(await f.status(sub.id),snapshot);
  await f.rpc("events/unsubscribe", {name, arguments:{...args, chat}, delivery});
  assert.equal((await f.status(sub.id)).status,"cancelled");
  for (const caller of ["work",undefined]) {
    await f.sub(name, {...args,chat}, path);
    await f.rpc("events/unsubscribe", {name,arguments:args,delivery}, caller);
    assert.equal((await f.status(sub.id)).status,"cancelled");
  }
});

test("provider chat routing checks the grant and resolves the key again after the challenge", async t => {
  const f = await providerFixture(t);
  const { listen_key: chat } = await f.name("work");
  const args = { name: "github.pull_request", arguments: {repo:"acme/repo",chat},
    delivery: {url:"https://connectors.api.openai.com/provider-scope",secret:WEBHOOK_SECRET} };
  const second = await f.anotherConnection();
  const response = await fetch(f.base + "/cloud" + PATH, { method: "POST", headers: {
    authorization: `Bearer ${second.token}`, "content-type":"application/json",
    "mcp-protocol-version":"2026-07-28","mcp-method":"events/subscribe",
  }, body: JSON.stringify({jsonrpc:"2.0",id:1,method:"events/subscribe",params:args}) });
  const denied = await response.json();
  assert.equal(denied.error.data.stage,"identity");
  assert.equal(f.verification.count,0);
  f.verification.onChallenge = async () => {
    await f.database.query("DELETE FROM mcp_chat_identities WHERE grant_id=$1",[f.owner.grantId]);
  };
  const lost = await f.requestRpc("events/subscribe",args);
  assert.equal(f.verification.count,1);
  assert.equal(lost.error.data.stage,"identity");
  assert.equal((await f.database.query("SELECT id FROM mcp_chat_event_subscriptions")).rows.length,0);
});

test("provider chat routing is advertised only on enabled events and never becomes a Slack filter", async t => {
  const f = await providerFixture(t);
  const events = (await f.rpc("events/list")).events;
  for (const event of events) assert.equal(event.inputSchema.properties.chat.type, "string");
  const { listen_key: chat } = await f.name("work");
  const name = "slack.message.created";
  const args = {channelId:"C0123456789"};
  const keyed = await f.sub(name, {...args,chat}, "keyed-slack");
  const stored = (await f.database.query("SELECT arguments FROM mcp_chat_event_subscriptions WHERE id=$1", [keyed.id])).rows[0]!;
  assert.deepEqual(stored.arguments,{channel:"c0123456789",channelId:"c0123456789"});
  assert.equal((await f.sub(name,args,"keyed-slack")).id,keyed.id);
  assert.equal((await f.status(keyed.id)).agent_name,NAMED);
});

async function wakeCiphertext(f: Awaited<ReturnType<typeof rotatingWakeFixture>>) {
  const result = await f.database.query<{ destination_ciphertext: string }>(
    "SELECT destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id=$1", [f.subscription.id]);
  return result.rows[0]!.destination_ciphertext;
}

test("a healthy shepherd renewal keeps an unclaimed alias and its original deadline", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical } = await f.deliver("unclaimed before renewal");
  const before = await wakeCiphertext(f);
  const expires = async () => (await f.database.query(
    "SELECT expires_at FROM shepherd_wake_claims WHERE event_id=$1", [canonical])).rows[0]!.expires_at;
  const original = await expires();
  f.advance(60_000);
  const renewed = await f.subscribe("shepherd", {}, "work");
  assert.equal(renewed.id, f.subscription.id);
  assert.ok(renewed.refreshBefore > f.subscription.refreshBefore);
  assert.equal((await f.get(alias, "same-binding")).data.text, "unclaimed before renewal");
  assert.equal(await wakeCiphertext(f), before);
  assert.deepEqual(await expires(), original);
  await f.deny("other-session", "get_event", { eventId: alias });
});

for (const code of [410, 503, 202, "connection failure"] as const) {
  test(`a delayed callback (${code}) settles its own DM without changing a renewed shepherd callback`, async t => {
    const f = await rotatingWakeFixture(t);
    const unread = await f.deliver("unclaimed before in-flight renewal");
    if (code === 410) {
      // Upgrade a populated subscription with an already-issued alias.
      await f.database.exec(`ALTER TABLE mcp_chat_event_subscriptions DROP COLUMN renewal_id;
        DELETE FROM control_schema_migrations WHERE name='0162_mcp_chat_callback_renewal.sql'`);
      assert.deepEqual(await migrate(f.database), ["0162_mcp_chat_callback_renewal.sql"]);
    }
    const health = async () => (await f.database.query(
      "SELECT status,last_error,last_delivery_at,delivery_revision,renewal_id FROM mcp_chat_event_subscriptions WHERE id=$1",
      [f.subscription.id])).rows[0]!;
    assert.equal((await health()).renewal_id, null);
    if (code !== 410) await f.subscribe("shepherd", {}, "work");
    const initial = await health();
    const before = await wakeCiphertext(f);
    // The receiver has the second request, but its response has not returned.
    // Renew twice at the same clock instant to exercise repeated refresh_before.
    let renewed: Awaited<ReturnType<typeof health>> | undefined;
    f.callback.onSend = async () => {
      const first = await f.subscribe("shepherd", {}, "work");
      const generation = (await health()).renewal_id;
      assert.ok(generation);
      assert.notEqual(initial.renewal_id, generation);
      assert.equal((await f.subscribe("shepherd", {}, "work")).refreshBefore, first.refreshBefore);
      const latest = await health();
      assert.notEqual(latest.renewal_id, generation);
      renewed = latest;
      if (code === "connection failure") throw new Error("simulated connection loss");
    };
    f.callback.status = typeof code === "number" ? code : 202;
    const delayed = await f.deliver("in flight across renewal");
    assert.ok(renewed);
    assert.equal(renewed.status, "active");
    assert.equal(renewed.last_error, null);
    assert.deepEqual(await health(), renewed);
    assert.equal(await wakeCiphertext(f), before);
    const outcome = (await f.database.query("SELECT status FROM mcp_chat_event_deliveries WHERE event_id=$1",
      [delayed.canonical])).rows[0]!;
    assert.equal(outcome.status, code === 410 ? "failed" : code === 202 ? "delivered" : "pending");
    assert.equal((await f.get(unread.alias, "undisturbed")).data.text, "unclaimed before in-flight renewal");
    f.callback.onSend = async () => {};
    f.callback.status = 410;
    await f.deliver("current generation refusal");
    assert.equal((await health()).status, "cancelled");
    assert.equal((await health()).last_error, "http_410");
  });
}

test("a DM claimed before renewal but dispatched afterwards can stop the current subscription", async t => {
  const f = await rotatingWakeFixture(t);
  const query = f.database.query.bind(f.database);
  let renewed = false;
  t.mock.method(f.database, "query", async (sql: string, params: unknown[] = []) => {
    if (!renewed && sql.includes("SET send_started_at = COALESCE")) {
      await f.subscribe("shepherd", {}, "work");
      renewed = true;
    }
    return query(sql, params);
  });
  f.callback.status = 410;
  await f.deliver("queued before renewal");
  assert.ok(renewed);
  assert.equal((await f.status(f.subscription.id)).status, "cancelled");
});

test("a shepherd key change invalidates the alias while equivalent encoding preserves overlap", async t => {
  const f = await rotatingWakeFixture(t);
  const first = await f.deliver("before signing rotation");
  f.signing.key = Buffer.alloc(32, 76);
  const encoded = "whsec_" + f.signing.key.toString("base64");
  const refresh = (secret: string) => f.rpc("events/subscribe", { name: "relay.message",
    delivery: { url: "https://connectors.api.openai.com/shepherd", secret } }, "work");
  assert.equal((await refresh(encoded)).id, f.subscription.id);
  await f.deny("old-key", "get_event", { eventId: first.alias });
  const before = await wakeCiphertext(f);
  const previous = JSON.parse(decryptSecret(before, KEYRING)).previous;
  assert.equal(previous.secret, WEBHOOK_SECRET);
  const next = await f.deliver("before equivalent spelling");
  assert.equal((await refresh(encoded.replace(/=+$/, ""))).id, f.subscription.id);
  assert.equal(await wakeCiphertext(f), before);
  assert.equal((await f.get(next.alias, "same-key")).data.text, "before equivalent spelling");
  f.advance(Date.parse(previous.expiresAt) - f.clock().getTime());
  await refresh(encoded);
  assert.equal(JSON.parse(decryptSecret(await wakeCiphertext(f), KEYRING)).previous, undefined);
});

test("a shepherd renewal rewraps an unchanged destination under the active encryption key", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias } = await f.deliver("before wrapping key rotation");
  const active = { id: "next", key: Buffer.alloc(32, 20) };
  const service = new ChatEvents(f.database, { active, previous: KEYRING.active }, f.clock, true,
    async (_url, init) => Response.json({ challenge: JSON.parse(String(init?.body)).challenge }), f.shepherds);
  const session = chatSessionHash({}, new Headers({ "x-openai-session": "work" }));
  await service.subscribe(await f.connection(), { name: "relay.message",
    delivery: { url: "https://connectors.api.openai.com/shepherd", secret: WEBHOOK_SECRET } },
    "fake-workspace", session, async () => assert.fail("unexpected default enrollment"));
  assert.equal(JSON.parse(decryptSecret(await wakeCiphertext(f), { active })).secret, WEBHOOK_SECRET);
  await f.deny("retired-envelope", "get_event", { eventId: alias });
});

for (const change of ["url", "realm", "removed key", "unhealthy"] as const) {
  test(`a shepherd renewal rejects stale wake evidence (${change})`, async t => {
    const f = await rotatingWakeFixture(t);
    const { alias } = await f.deliver("stale audience");
    const before = await wakeCiphertext(f);
    if (change === "url") {
      f.advance();
      const changed = await f.subscribe("other-shepherd", {}, "work");
      assert.notEqual(changed.id, f.subscription.id);
      assert.equal((await f.status(f.subscription.id)).status, "superseded");
    } else {
      if (change === "realm") {
        f.messaging.relayWorkspaceId = "other-realm";
        await f.database.query("UPDATE workspaces SET relaycast_workspace_id='other-realm' WHERE id=$1", [f.owner.workspaceId]);
        await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='other-realm' WHERE workspace_id=$1", [f.owner.workspaceId]);
      } else if (change === "removed key") {
        const unreadable = encryptSecret(decryptSecret(before, KEYRING), {id:"removed", key:Buffer.alloc(32, 29)});
        await f.database.query("UPDATE mcp_chat_event_subscriptions SET destination_ciphertext=$2 WHERE id=$1", [f.subscription.id, unreadable]);
      } else {
        await f.database.query("UPDATE mcp_chat_event_subscriptions SET last_error='http_503' WHERE id=$1", [f.subscription.id]);
      }
      assert.equal((await f.subscribe("shepherd", {}, "work")).id, f.subscription.id);
      const after = await wakeCiphertext(f);
      assert.notEqual(after, before);
      assert.equal(JSON.parse(decryptSecret(after, KEYRING)).secret, WEBHOOK_SECRET);
    }
    await f.deny("changed-audience", "get_event", {eventId: alias});
  });
}

async function rotatingWakeFixture(t: test.TestContext) {
  const f = await shepherdFixture(t);
  f.binding.wakeSubscriptionIds = [f.subscription.id];
  await f.name("peer", "test-peer");
  const consent = (reply: boolean) => f.tool("answer_reply_question", {
    inboxId: f.binding.participantId, reply, audience: "workspace",
  }, "work");
  await consent(true);
  const identities = async () => (await f.database.query(
    "SELECT id, participant_id, session_hash FROM mcp_chat_identities ORDER BY id")).rows;
  const before = await identities();
  const deliver = async (text: string, trusted = true, reply_to?: string) => {
    f.advance();
    const start = f.callbacks.length;
    if (trusted) await f.tool("send_relay_message", { to: f.agent, text, reply_to }, "peer");
    else await f.dm(f.agent, text);
    await f.worker.runOnce();
    const index = f.callbacks.findIndex((row, i) => i >= start && row.path === "/shepherd" && !!row.data.messageId);
    assert.ok(index >= start, "expected a new direct message callback");
    const { eventId: alias, data, subscriptionHeader } = f.callbacks[index]!;
    const { webhookId: canonical } = f.callbackRequests[index]!;
    assert.equal(subscriptionHeader, f.subscription.id);
    assert.match(alias, /^evt_w[a-f0-9]{32}$/);
    const event = await f.get(canonical, "work");
    assert.equal(event.eventId, canonical);
    assert.equal(event.data.text, text);
    assert.equal(event.data.messageId, data.messageId);
    assert.ok(!JSON.stringify(event).includes(alias));
    const reply = { automatic_event_id: canonical, as: f.agent, to: event.data.from, reply_to: data.messageId, text: "ack" };
    return { alias, canonical, reply };
  };
  const deny = async (session: string, name: string, args: Record<string, unknown>) => {
    const response = await f.requestRpc("tools/call", { name, arguments: args }, session);
    assert.ok(response.error?.code === -32003 || response.result?.isError === true, name + " should be denied");
  };
  const noNewIdentity = async () => assert.deepEqual(await identities(), before);
  return { ...f, consent, deliver, deny, noNewIdentity };
}

for (const prefix of ["", "PostgreSQL wake "]) test(prefix + "unread wake recovery preserves the proof and delivered receipt across concurrency and restart",
  { skip: prefix && !process.env.TEST_DATABASE_URL ? "TEST_DATABASE_URL is not set" : false }, async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical } = await f.deliver("lost accepted wake");
  const receipt = async () => (await f.database.query(`SELECT d.status,d.attempts,c.expires_at,c.recovery_attempted_at
    FROM mcp_chat_event_deliveries d JOIN shepherd_wake_claims c USING(event_id,subscription_id) WHERE d.event_id=$1`, [canonical])).rows[0]!;
  const original = await receipt();
  const originalCursor = f.callbacks.at(-1)!.cursor;
  const sent = f.callbacks.length;
  f.advance(5 * 60_000 - 1);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, sent);
  f.advance(1);
  const restarted = new ChatEventsWorker(f.worker.options);
  await Promise.all([f.worker.recoverUnreadWakes(), restarted.recoverUnreadWakes()]);
  assert.equal(f.callbacks.length, sent + 1);
  assert.equal(f.callbacks.at(-1)!.eventId, alias);
  assert.equal(f.callbacks.at(-1)!.cursor, originalCursor);
  assert.equal(f.callbackRequests.at(-1)!.webhookId, canonical);
  const recovered = await receipt();
  assert.equal(recovered.status, "delivered");
  assert.equal(recovered.attempts, original.attempts);
  assert.deepEqual(recovered.expires_at, original.expires_at);
  assert.ok(recovered.recovery_attempted_at);
  await new ChatEventsWorker(f.worker.options).recoverUnreadWakes();
  assert.equal(f.callbacks.length, sent + 1);
  assert.equal((await f.get(alias, "recovered-transport")).data.text, "lost accepted wake");
  const progress = (await f.tool("relay_events_status", {}, "work")).wake_progress;
  assert.deepEqual(progress, { unread: 0, read: 1, replyAccepted: 0, replyUnknown: 0, stalled: 0 });
});

test("PostgreSQL wake recovery rechecks a read committed while its reservation waits", {
  skip: !process.env.TEST_DATABASE_URL, timeout: 30_000,
}, async t => {
  const f = await rotatingWakeFixture(t);
  const { canonical } = await f.deliver("read wins the row lock");
  f.advance(5 * 60_000);
  let release!: () => void;
  let locked!: () => void;
  const ready = new Promise<void>(resolve => { locked = resolve; });
  const gate = new Promise<void>(resolve => { release = resolve; });
  const reading = f.database.transaction(async tx => {
    await tx.query("UPDATE shepherd_wake_claims SET session_hash='v2:test-read' WHERE event_id=$1", [canonical]);
    await tx.query("UPDATE mcp_chat_events SET wake_read_at=$2 WHERE id=$1", [canonical, f.clock()]);
    locked();
    await gate;
  });
  await ready;
  const count = f.callbacks.length;
  const recovery = f.worker.recoverUnreadWakes();
  try {
    let waiting = false;
    for (let i = 0; i < 200 && !waiting; i++) {
      waiting = (await f.database.query(`SELECT 1 FROM pg_stat_activity
        WHERE wait_event_type='Lock' AND query LIKE 'UPDATE shepherd_wake_claims claim%'`)).rows.length > 0;
      if (!waiting) await delay(10);
    }
    assert.ok(waiting, "recovery is waiting on the uncommitted read receipt");
  } finally {
    release();
    await reading;
    await recovery;
  }
  assert.equal(f.callbacks.length, count);
  assert.equal((await f.database.query("SELECT recovery_attempted_at FROM shepherd_wake_claims WHERE event_id=$1", [canonical])).rows[0]!.recovery_attempted_at, null);
});

test("PostgreSQL wake recovery 410 waits for renewal's grant lock and preserves the new generation", {
  skip: !process.env.TEST_DATABASE_URL, timeout: 30_000,
}, async t => {
  const f = await rotatingWakeFixture(t);
  const { alias } = await f.deliver("renewal wins over recovery refusal");
  f.advance(5 * 60_000);
  let release!: () => void;
  let locked!: () => void;
  const ready = new Promise<void>(resolve => { locked = resolve; });
  const gate = new Promise<void>(resolve => { release = resolve; });
  const renewing = f.database.transaction(async tx => {
    await tx.query("SELECT id FROM mcp_oauth_grants WHERE id=$1 FOR UPDATE", [f.binding.grantId]);
    locked();
    await gate;
    await tx.query("UPDATE mcp_chat_event_subscriptions SET renewal_id=$2 WHERE id=$1", [f.subscription.id, randomUUID()]);
  });
  await ready;
  f.callback.status = 410;
  const recovery = f.worker.recoverUnreadWakes();
  try {
    let waiting = false;
    for (let i = 0; i < 200 && !waiting; i++) {
      waiting = (await f.database.query(`SELECT 1 FROM pg_stat_activity
        WHERE wait_event_type='Lock' AND query LIKE 'SELECT id FROM mcp_oauth_grants%FOR UPDATE'`)).rows.length > 0;
      if (!waiting) await delay(10);
    }
    assert.ok(waiting, "recovery cancellation waits for the same grant lock as renewal");
  } finally {
    release();
    await renewing;
    await recovery;
  }
  assert.equal((await f.status(f.subscription.id)).status, "active");
  assert.equal((await f.get(alias, "renewed-receiver")).data.text, "renewal wins over recovery refusal");
});

test("expired lost wakes remain visible after claim cleanup and never gain a fresh proof", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical } = await f.deliver("no wake turn");
  f.advance(10 * 60_000);
  const count = f.callbacks.length;
  await f.worker.recoverUnreadWakes();
  await f.deny("expired-transport", "get_event", { eventId: alias });
  assert.equal(f.callbacks.length, count);
  const stalled = (await f.database.query("SELECT wake_stalled_at FROM mcp_chat_events WHERE id=$1", [canonical])).rows[0]!.wake_stalled_at;
  assert.ok(stalled);
  await f.database.query("DELETE FROM shepherd_wake_claims WHERE event_id=$1", [canonical]);
  f.advance(1);
  await new ChatEventsWorker(f.worker.options).recoverUnreadWakes();
  assert.deepEqual((await f.database.query("SELECT wake_stalled_at FROM mcp_chat_events WHERE id=$1", [canonical])).rows[0]!.wake_stalled_at, stalled);
  assert.deepEqual((await f.tool("relay_events_status", {}, "work")).wake_progress,
    { unread: 1, read: 0, replyAccepted: 0, replyUnknown: 0, stalled: 1 });
});

for (const changed of ["read", "revoked", "destination", "workspace", "unenrolled"] as const) {
  test(`wake recovery stops after ${changed}`, async t => {
    const f = await rotatingWakeFixture(t);
    const { alias } = await f.deliver("recheck authority");
    if (changed === "read") await f.get(alias, "already-read");
    if (changed === "revoked") await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=$2 WHERE id=$1", [f.binding.grantId, f.clock()]);
    if (changed === "destination") await f.database.query("UPDATE mcp_chat_event_subscriptions SET destination_ciphertext='changed' WHERE id=$1", [f.subscription.id]);
    if (changed === "workspace") await f.database.query("UPDATE workspaces SET relaycast_workspace_id='elsewhere' WHERE id=$1", [f.binding.workspaceId]);
    if (changed === "unenrolled") f.binding.wakeSubscriptionIds = [];
    f.advance(5 * 60_000);
    const count = f.callbacks.length;
    await f.worker.recoverUnreadWakes();
    assert.equal(f.callbacks.length, count);
  });
}

test("wake read and accepted reply have separate durable receipts", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical, reply } = await f.deliver("reply once");
  reply.automatic_event_id = (await f.get(alias, "receipt-session")).eventId;
  const sent = await f.tool("send_relay_message", reply, "receipt-session");
  const row = (await f.database.query("SELECT wake_read_at,wake_reply_reserved_at,wake_reply_message_id FROM mcp_chat_events WHERE id=$1", [canonical])).rows[0]!;
  assert.ok(row.wake_read_at);
  assert.ok(row.wake_reply_reserved_at);
  assert.equal(row.wake_reply_message_id, sent.message_id);
  await f.deny("receipt-session", "send_relay_message", reply);
  assert.deepEqual((await f.tool("relay_events_status", {}, "work")).wake_progress,
    { unread: 0, read: 1, replyAccepted: 1, replyUnknown: 0, stalled: 0 });
});

for (const invalid of ["destination", "key"] as const) test(`wake recovery makes progress past a full page of stale ${invalid} proofs`, async t => {
  const f = await rotatingWakeFixture(t);
  for (let i = 0; i < 30; i++) await f.deliver("old unread " + i);
  if (invalid === "destination") {
    // Re-encryption models a changed destination audience while keeping this
    // synthetic receiver's signing secret and subscription ID unchanged.
    const before = await wakeCiphertext(f);
    await f.database.query("UPDATE mcp_chat_event_subscriptions SET destination_ciphertext=$2 WHERE id=$1",
      [f.subscription.id, encryptSecret(decryptSecret(before, KEYRING), KEYRING.active)]);
  } else {
    await f.database.query("UPDATE shepherd_wake_claims SET token_hash=md5(token_hash) || md5(event_id)");
  }
  const healthy = await f.deliver("later healthy wake");
  f.advance(5 * 60_000);
  const sent = f.callbacks.length;
  await f.worker.recoverUnreadWakes();
  if (invalid === "key") {
    assert.equal(f.callbacks.length, sent, "unreconstructable proofs send nothing");
    assert.equal((await f.database.query("SELECT count(*)::int AS n FROM shepherd_wake_claims WHERE recovery_attempted_at IS NOT NULL")).rows[0]!.n, 30);
    f.advance(60_000);
    await new ChatEventsWorker(f.worker.options).recoverUnreadWakes();
  }
  assert.equal(f.callbacks.length, sent + 1);
  assert.equal(f.callbacks.at(-1)!.eventId, healthy.alias);
});

test("wake recovery rechecks a destination changed after its audience snapshot", async t => {
  const f = await rotatingWakeFixture(t);
  await f.deliver("destination changes mid-scan");
  f.advance(5 * 60_000);
  const query = f.database.query.bind(f.database);
  let changed = false;
  t.mock.method(f.database, "query", async (sql: string, params: unknown[] = []) => {
    const result = await query(sql, params);
    if (!changed && sql.includes("SELECT s.id,s.destination_ciphertext")) {
      changed = true;
      await query("UPDATE mcp_chat_event_subscriptions SET destination_ciphertext='changed' WHERE id=$1", [f.subscription.id]);
    }
    return result;
  });
  const count = f.callbacks.length;
  await f.worker.recoverUnreadWakes();
  assert.equal(changed, true);
  assert.equal(f.callbacks.length, count);
  assert.equal((await query("SELECT recovery_attempted_at FROM shepherd_wake_claims")).rows[0]!.recovery_attempted_at, null);
});

test("wake normal retry and recovery retain the first dispatch cursor despite later outstanding events", async t => {
  const f = await rotatingWakeFixture(t);
  const earlier = await f.deliver("earlier checkpoint");
  await f.get(earlier.alias, "earlier-reader");
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status='pending',next_attempt_at=$2 WHERE event_id=$1",
    [earlier.canonical, new Date(+f.clock() + 30 * 60_000)]);
  f.callback.status = 503;
  const retried = await f.deliver("lost first response");
  const originalCursor = f.callbacks.at(-1)!.cursor;
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status='delivered' WHERE event_id=$1", [earlier.canonical]);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE event_id=$1", [retried.canonical,f.clock()]);
  f.callback.status = 202;
  await f.worker.deliver();
  assert.equal(f.callbacks.at(-1)!.eventId, retried.alias);
  assert.equal(f.callbacks.at(-1)!.cursor, originalCursor);
  const later = await f.deliver("newer outstanding");
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status='pending',next_attempt_at=$2 WHERE event_id=$1",
    [later.canonical, new Date(+f.clock() + 30 * 60_000)]);
  f.advance(5 * 60_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.at(-1)!.eventId, retried.alias);
  assert.equal(f.callbacks.at(-1)!.cursor, originalCursor);
});

test("wake recovery never invents a checkpoint for a legacy claim", async t => {
  const f = await rotatingWakeFixture(t);
  const { canonical } = await f.deliver("pre-upgrade proof");
  await f.database.query("UPDATE shepherd_wake_claims SET dispatch_cursor=NULL WHERE event_id=$1", [canonical]);
  f.advance(5 * 60_000);
  const count = f.callbacks.length;
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, count);
  f.advance(5 * 60_000);
  await f.worker.recoverUnreadWakes();
  assert.ok((await f.database.query("SELECT wake_stalled_at FROM mcp_chat_events WHERE id=$1", [canonical])).rows[0]!.wake_stalled_at);
});

test("wake recovery cannot advance past an earlier pending event", async t => {
  const f = await rotatingWakeFixture(t);
  const first = await f.deliver("earlier outstanding");
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status='pending',next_attempt_at=$2 WHERE event_id=$1",
    [first.canonical, new Date(+f.clock() + 30 * 60_000)]);
  const second = await f.deliver("later accepted wake lost");
  const sequence = (await f.database.query("SELECT seq FROM mcp_chat_event_positions WHERE event_id=$1", [first.canonical])).rows[0]!.seq;
  f.advance(5 * 60_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.at(-1)!.eventId, second.alias);
  assert.equal(f.callbacks.at(-1)!.cursor, String(BigInt(String(sequence)) - 1n));
});

for (const failure of ["send outcome", "receipt bookkeeping"] as const) test(`wake recovery preserves uncertain ${failure} without repeating actions`, async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical, reply } = await f.deliver("one action only");
  reply.automatic_event_id = (await f.get(alias, "uncertain-send")).eventId;
  if (failure === "send outcome") {
    f.messaging.onRequest = async path => { if (path.endsWith("/replies")) throw new Error("unknown send outcome"); };
    await f.deny("uncertain-send", "send_relay_message", reply);
  } else {
    await f.database.exec("ALTER TABLE mcp_chat_events ADD CONSTRAINT test_receipt_failure CHECK (wake_reply_message_id IS NULL)");
    const sent = await f.tool("send_relay_message", reply, "uncertain-send");
    assert.ok(sent.message_id, "local bookkeeping failure cannot hide a known accepted send");
  }
  f.messaging.onRequest = async () => {};
  await f.deny("uncertain-send", "send_relay_message", reply);
  f.advance(10 * 60_000);
  const count = f.callbacks.length;
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, count);
  const row = (await f.database.query("SELECT wake_read_at,wake_reply_reserved_at,wake_reply_message_id,wake_stalled_at FROM mcp_chat_events WHERE id=$1", [canonical])).rows[0]!;
  assert.ok(row.wake_read_at && row.wake_reply_reserved_at && row.wake_stalled_at);
  assert.equal(row.wake_reply_message_id, null);
  assert.deepEqual((await f.tool("relay_events_status", {}, "work")).wake_progress,
    { unread: 0, read: 1, replyAccepted: 0, replyUnknown: 1, stalled: 1 });
  assert.equal((await f.reconciler.runOnce(f.clock()))[0]!.health, "wake_stalled");
});

test("wake-only identity pins require unique observer identities and exact subscription pins", () => {
  const row = { workspaceId: randomUUID(), userId: randomUUID(), grantId: randomUUID(), participantId: randomUUID(),
    identityId: randomUUID(), agentId: "first", agentName: "first", repo: "org/one", repoId: "1",
    wakeSubscriptionIds: ["sub_" + "1".repeat(32)], wakeOnlyIdentityId: randomUUID() };
  const parse = (...rows: unknown[]) => parseShepherds(JSON.stringify(rows));
  assert.equal(parse(row)[0]!.wakeOnlyIdentityId, row.wakeOnlyIdentityId);
  for (const change of [{ mode: "lead" }, { wakeSubscriptionIds: undefined }, { automationIdentityIds: [randomUUID()] },
    { wakeOnlyIdentityId: row.identityId.toUpperCase() }, { wakeOnlyIdentityId: row.participantId },
    { wakeOnlyIdentityId: "not-a-uuid" }]) assert.throws(() => parse({ ...row, ...change }));
  const other = { ...row, participantId: randomUUID(), identityId: randomUUID(), agentId: "second", agentName: "second",
    repo: "org/two", repoId: "2", wakeSubscriptionIds: ["sub_" + "2".repeat(32)] };
  assert.throws(() => parse(row, other));
  assert.throws(() => parse({ ...other, wakeOnlyIdentityId: row.identityId }, row));
  assert.throws(() => parse(row, { ...other, wakeOnlyIdentityId: undefined, wakeSubscriptionIds: undefined,
    automationIdentityIds: [row.wakeOnlyIdentityId] }));
});

const secondaryHash = (name: string) => chatSessionHash({ _meta: { "openai/session": name } }, new Headers());
async function secondaryFixture(t: test.TestContext) {
  const f = await rotatingWakeFixture(t);
  const pin = randomUUID();
  await f.database.query(`INSERT INTO mcp_chat_identities (id, grant_id, session_hash, participant_id, created_at, last_seen_at)
    SELECT $1, grant_id, $2, participant_id, now(), now() FROM mcp_chat_identities WHERE id=$3`,
    [pin, secondaryHash("secondary"), f.binding.identityId]);
  f.binding.wakeOnlyIdentityId = pin;
  return { ...f, pin };
}

for (const session of ["secondary", "work", "fresh-wake"]) test(`wake History records only the first verified read (${session})`, async t => {
  const f = await secondaryFixture(t);
  const { alias, canonical } = await f.deliver("Private event content");
  f.binding.historySync = session === "secondary" ? "messages" : "activity";
  const records = async () => (await f.database.query<{ identity_id: string; payload_ciphertext: string }>(
    "SELECT identity_id, payload_ciphertext FROM shepherd_history_outbox")).rows;
  await f.deny("secondary", "get_event", { eventId: canonical });
  assert.deepEqual(await records(), []);
  const event = await f.get(alias, session);
  assert.equal(event.data.text, "Private event content");
  await f.get(alias, session);
  await f.deny("other", "get_event", { eventId: alias });
  const rows = await records();
  assert.equal(rows.length, 1);
  assert.equal(rows[0]!.identity_id, f.binding.identityId);
  const payload = decryptSecret(rows[0]!.payload_ciphertext, KEYRING);
  assert.match(payload, /get_event: ok/);
  for (const denied of [alias, canonical, event.eventId, "Private event content", f.pin])
    assert.ok(!payload.includes(denied));
});

test("wake History stays off without a pin and a failed enqueue cannot undo a verified read", async t => {
  const f = await rotatingWakeFixture(t);
  const first = await f.deliver("capture disabled");
  assert.equal((await f.get(first.alias, "fresh-wake")).data.text, "capture disabled");
  const next = await f.deliver("outbox unavailable");
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_history_outbox")).rows.length, 0);
  f.binding.historySync = "messages";
  await f.database.query("ALTER TABLE shepherd_history_outbox ADD CONSTRAINT fixture_refuse CHECK (false)");
  assert.equal((await f.get(next.alias, "fresh-wake")).data.text, "outbox unavailable");
  await f.database.query("ALTER TABLE shepherd_history_outbox DROP CONSTRAINT fixture_refuse");
  await f.get(next.alias, "fresh-wake");
  await f.deny("other", "get_event", { eventId: next.alias });
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_history_outbox")).rows.length, 0);
});

test("PostgreSQL wake History times out a locked outbox without losing the read or holding the grant", {
  skip: !process.env.TEST_DATABASE_URL, timeout: 30_000,
}, async t => {
  const f = await rotatingWakeFixture(t);
  const { alias } = await f.deliver("read while locked");
  f.binding.historySync = "activity";
  await f.database.transaction(async tx => {
    await tx.exec("LOCK TABLE shepherd_history_outbox IN ACCESS EXCLUSIVE MODE");
    const result = await Promise.race([
      f.get(alias, "fresh-wake"),
      delay(5000, undefined, { ref: false }).then(() => assert.fail("read blocked by outbox")),
    ]);
    assert.equal(result.data.text, "read while locked");
    // A separate connection avoids a deadlock between the lock holder
    // and the writer, which could otherwise make this pass by accident.
    await f.database.transaction(async probe => {
      await probe.exec("SET LOCAL lock_timeout='2s'");
      const grant = await probe.query("SELECT id FROM mcp_oauth_grants WHERE id=$1 FOR UPDATE", [f.binding.grantId]);
      assert.equal(grant.rows.length, 1);
    });
  });
  await f.get(alias, "fresh-wake");
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_history_outbox")).rows.length, 0);
});

test("rotating shepherd wake accepts only one pinned secondary proof with no interactive access", async t => {
  const f = await secondaryFixture(t);
  const identities = async () => (await f.database.query(
    "SELECT id, session_hash, participant_id FROM mcp_chat_identities ORDER BY id")).rows;
  const before = await identities();
  const restricted = async () => {
    for (const name of ["relay_events_status", "shepherd_status", "shepherd_memory", "shepherd_ledger",
      "get_recent_events", "save_shepherd_history", "list_relay_identities", "use_relay_identity", "release_relay_identity"])
      await f.deny("secondary", name, {});
    await f.deny("secondary", "send_relay_message", { to: "test-peer", text: "manual" });
    for (const method of ["events/subscribe", "events/unsubscribe"]) {
      const response = await f.requestRpc(method, { name: "relay.message",
        delivery: { url: "https://connectors.api.openai.com/shepherd", secret: WEBHOOK_SECRET } }, "secondary");
      assert.equal(response.error?.code, -32003);
    }
  };
  await restricted();
  const { alias, canonical, reply } = await f.deliver("one verified DM");
  await f.deny("secondary", "get_event", { eventId: canonical });
  await f.deny("secondary", "send_relay_message", reply);
  // The secondary has no subscription of its own. Redeeming the callback
  // must keep it active when the primary next runs ordinary session pruning.
  await f.database.query("UPDATE mcp_chat_identities SET last_seen_at=now()-interval '31 days' WHERE id=$1", [f.pin]);
  const event = await f.get(alias, "secondary");
  const [active] = (await f.database.query("SELECT last_seen_at FROM mcp_chat_identities WHERE id=$1", [f.pin])).rows;
  assert.deepEqual(active!.last_seen_at, f.clock());
  await f.name("work", f.agent);
  assert.deepEqual(await identities(), before);
  assert.equal(event.data.text, "one verified DM");
  assert.equal(event.wakeReply.singleUse, true);
  assert.equal((await f.get(alias, "secondary")).eventId, event.eventId);
  reply.automatic_event_id = event.eventId;
  for (const session of ["work", "pool", "peer"]) {
    await f.deny(session, "get_event", { eventId: alias });
    await f.deny(session, "send_relay_message", reply);
  }
  await f.consent(false);
  await f.deny("secondary", "send_relay_message", reply);
  await f.consent(true);
  await f.tool("send_relay_message", reply, "secondary");
  await f.deny("secondary", "send_relay_message", reply);
  await f.deny("secondary", "get_event", { eventId: alias });
  await restricted();
  await f.tool("shepherd_status", {}, "work");
  assert.equal((await f.status(f.subscription.id)).chat_identity_id, f.binding.identityId);
  assert.deepEqual([...f.world.messages.values()].filter(row => row.agent_name === f.agent).map(row => row.text), ["ack"]);
  assert.deepEqual(await identities(), before);
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_wake_sessions")).rows.length, 0);
});

test("rotating shepherd wake protects a configured secondary from idle and count pruning only while pinned", async t => {
  const f = await secondaryFixture(t);
  const present = async () => (await f.database.query("SELECT 1 FROM mcp_chat_identities WHERE id=$1", [f.pin])).rows.length;
  await f.database.query("UPDATE mcp_chat_identities SET last_seen_at=now()-interval '31 days' WHERE id=$1", [f.pin]);
  await f.name("work", f.agent);
  assert.equal(await present(), 1);
  await f.database.query("UPDATE mcp_chat_identities SET last_seen_at=now()-interval '4 hours' WHERE id=$1", [f.pin]);
  await f.database.query(`INSERT INTO mcp_chat_identities (id, grant_id, session_hash, participant_id, created_at, last_seen_at)
    SELECT gen_random_uuid(), $1, 'churn-'||n, $2, now(), now()-interval '2 hours' FROM generate_series(1,21) n`,
    [f.binding.grantId, f.binding.participantId]);
  await f.name("work", f.agent);
  assert.equal(await present(), 1);
  assert.equal((await f.database.query("SELECT id FROM mcp_chat_identities WHERE session_hash LIKE 'churn-%'")).rows.length, 19);
  delete f.binding.wakeOnlyIdentityId;
  await f.name("work", f.agent);
  assert.equal(await present(), 0);
});

test("rotating shepherd wake rejects a different participant, pre-pin proofs, changed pins and expired claims", async t => {
  const f = await secondaryFixture(t);
  delete f.binding.wakeOnlyIdentityId;
  const before = await f.deliver("old audience");
  f.binding.wakeOnlyIdentityId = f.pin;
  await f.deny("secondary", "get_event", { eventId: before.alias });
  const { alias, reply } = await f.deliver("check exact participant");
  const changeParticipant = async (session: string) => f.database.query(`UPDATE mcp_chat_identities
    SET participant_id=(SELECT participant_id FROM mcp_chat_identities WHERE grant_id=$1 AND session_hash=$2)
    WHERE id=$3`, [f.binding.grantId, secondaryHash(session), f.pin]);
  await changeParticipant("peer");
  await f.deny("secondary", "get_event", { eventId: alias });
  await changeParticipant("work");
  reply.automatic_event_id = (await f.get(alias, "secondary")).eventId;
  delete f.binding.wakeOnlyIdentityId;
  await f.deny("secondary", "send_relay_message", reply);
  await f.deny("secondary", "get_event", { eventId: alias });
  f.binding.wakeOnlyIdentityId = f.pin;
  f.advance(10 * 60_000);
  await f.deny("secondary", "send_relay_message", reply);
  await f.deny("secondary", "get_event", { eventId: alias });
  const untrusted = await f.deliver("untrusted", false);
  const read = await f.get(untrusted.alias, "secondary");
  assert.equal(read.trustedSender, false);
  await f.deny("secondary", "send_relay_message", { ...untrusted.reply, automatic_event_id: read.eventId });
});

test("rotating shepherd wake rechecks the secondary under the final send lock", async t => {
  const f = await secondaryFixture(t);
  const { alias, reply, canonical } = await f.deliver("move during parent check");
  reply.automatic_event_id = (await f.get(alias, "secondary")).eventId;
  let moved = false;
  f.messaging.onRequest = async path => {
    if (moved || !path.endsWith("/messages")) return;
    moved = true;
    await f.database.query("UPDATE mcp_chat_identities SET session_hash=$1 WHERE id=$2", [secondaryHash("moved"), f.pin]);
  };
  await f.deny("secondary", "send_relay_message", reply);
  assert.equal(moved, true);
  for (const session of ["secondary", "moved"]) {
    await f.deny(session, "get_event", { eventId: alias });
    await f.deny(session, "send_relay_message", reply);
  }
  const [event] = (await f.database.query("SELECT wake_reply_reserved_at FROM mcp_chat_events WHERE id=$1", [canonical])).rows;
  assert.equal(event!.wake_reply_reserved_at, null);
  assert.ok(![...f.world.messages.values()].some(row => row.agent_name === f.agent));
});

test("rotating shepherd wake permits the exact primary without fencing it or falling back to journal replies", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical, reply } = await f.deliver("primary ping");
  await f.deny("peer", "get_event", { eventId: alias });
  await f.deny("work", "send_relay_message", reply);
  const event = await f.get(alias, "work");
  assert.notEqual(event.eventId, canonical);
  assert.equal(event.data.text, "primary ping");
  assert.deepEqual(event.wakeReply, { scope: "retained_event", hasPriorAutomaticAttempt: false, manualReplies: "unknown", singleUse: true });
  assert.match(event.nextSteps, /No prior automatic wake reply attempt/);
  assert.equal((await f.get(alias, "work")).eventId, event.eventId);
  const journal = await f.get(canonical, "work");
  assert.equal(journal.eventId, canonical);
  assert.equal(event.replyMode, "answer");
  assert.equal(journal.trustedSender, true);
  assert.equal(journal.replyMode, "never");
  assert.match(journal.nextSteps, /Journal entry only/);
  assert.equal(journal.wakeReply, undefined);
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_wake_sessions")).rows.length, 0);
  await f.deny("other", "get_event", { eventId: alias });
  reply.automatic_event_id = event.eventId;
  await f.deny("peer", "send_relay_message", reply);
  await f.deny("other", "send_relay_message", reply);
  for (const changed of [{ as: undefined }, { as: DEFAULT_AGENT }, { to: DEFAULT_AGENT },
    { automatic_event_id: canonical }, { automatic_event_id: alias }, { idempotency_key: "extra" }, { owner_approval: {} }]) {
    await f.deny("work", "send_relay_message", { ...reply, ...changed });
  }
  await f.tool("send_relay_message", reply, "work");
  await f.deny("work", "send_relay_message", reply);
  await f.deny("work", "get_event", { eventId: alias });
  await f.tool("shepherd_status", {}, "work");
  await f.tool("send_relay_message", { to: reply.to, text: "manual" }, "work");
  assert.deepEqual([...f.world.messages.values()].filter(row => row.agent_name === f.agent).map(row => row.text), ["ack", "manual"]);
  await f.noNewIdentity();
});

test("rotating shepherd wake isolates the primary from pooled claims and rechecks consent and pins", async t => {
  const f = await rotatingWakeFixture(t);
  const pooled = await f.deliver("pooled");
  const primary = await f.deliver("primary");
  pooled.reply.automatic_event_id = (await f.get(pooled.alias, "pool")).eventId;
  await f.deny("pool", "get_event", { eventId: pooled.canonical });
  await f.deny("pool", "get_event", { eventId: pooled.reply.automatic_event_id });
  await f.deny("work", "get_event", { eventId: pooled.alias });
  await f.deny("work", "send_relay_message", pooled.reply);
  primary.reply.automatic_event_id = (await f.get(primary.alias, "work")).eventId;
  await f.deny("pool", "send_relay_message", primary.reply);
  await f.consent(false);
  await f.deny("work", "send_relay_message", primary.reply);
  await f.consent(true);
  f.binding.wakeSubscriptionIds = ["sub_" + "0".repeat(32)];
  await f.deny("work", "get_event", { eventId: primary.alias });
  await f.deny("work", "send_relay_message", primary.reply);
  f.binding.wakeSubscriptionIds = [f.subscription.id];
  f.advance(10 * 60_000);
  await f.deny("work", "send_relay_message", primary.reply);
  await f.noNewIdentity();
});

test("rotating shepherd wake rejects a second identity for the same participant and a moved primary session", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, reply } = await f.deliver("session move");
  const hash = (name: string) => chatSessionHash({ _meta: { "openai/session": name } }, new Headers());
  await f.database.query(`INSERT INTO mcp_chat_identities (id, grant_id, session_hash, participant_id, created_at, last_seen_at)
    SELECT gen_random_uuid(), grant_id, $1, participant_id, now(), now() FROM mcp_chat_identities WHERE id=$2`,
    [hash("lookalike"), f.binding.identityId]);
  await f.deny("lookalike", "get_event", { eventId: alias });
  reply.automatic_event_id = (await f.get(alias, "work")).eventId;
  await f.deny("lookalike", "send_relay_message", reply);
  await f.database.query("UPDATE mcp_chat_identities SET session_hash=$1 WHERE id=$2", [hash("moved"), f.binding.identityId]);
  for (const session of ["work", "moved"]) {
    await f.deny(session, "get_event", { eventId: alias });
    await f.deny(session, "send_relay_message", reply);
  }
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_wake_sessions")).rows.length, 0);
});

test("rotating shepherd wake refuses prior automatic reservations across subscriptions for one retained event", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical, reply } = await f.deliver("retained event");
  const event = await f.get(alias, "pool");
  assert.equal(event.wakeReply.hasPriorAutomaticAttempt, false);
  reply.automatic_event_id = event.eventId;
  const other = await f.sub("github.pull_request", { repo: "Acme/Repo" }, "provider");
  await f.database.query(`INSERT INTO mcp_chat_event_deliveries (event_id,subscription_id,status,next_attempt_at)
    VALUES ($1,$2,'delivered',now())`, [canonical, other.id]);
  await f.database.query(`INSERT INTO shepherd_wake_claims
    (token_hash,event_id,subscription_id,attempt,audience_hash,expires_at,replied_at)
    VALUES ('older',$1,$2,1,'old',now()-interval '1 day',now()-interval '2 days')`, [canonical, other.id]);
  await f.deny("pool", "get_event", { eventId: alias });
  await f.deny("pool", "send_relay_message", reply);
  assert.ok(![...f.world.messages.values()].some(row => row.agent_name === f.agent));
});

test("wake recovery skips legacy reservations on another subscription", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical } = await f.deliver("already attempted elsewhere");
  const other = await f.sub("github.pull_request", { repo: "Acme/Repo" }, "provider");
  await f.database.query(`INSERT INTO mcp_chat_event_deliveries (event_id,subscription_id,status,next_attempt_at)
    VALUES ($1,$2,'delivered',now())`, [canonical, other.id]);
  await f.database.query(`INSERT INTO shepherd_wake_claims
    (token_hash,event_id,subscription_id,attempt,audience_hash,expires_at,replied_at)
    VALUES ('legacy-reservation',$1,$2,1,'old',now()-interval '1 day',now()-interval '2 days')`, [canonical, other.id]);
  f.advance(5 * 60_000);
  const sent = f.callbacks.length;
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, sent);
  assert.equal((await f.database.query("SELECT recovery_attempted_at FROM shepherd_wake_claims WHERE event_id=$1 AND subscription_id=$2",
    [canonical, f.subscription.id])).rows[0]!.recovery_attempted_at, null);
  await f.deny("work", "get_event", { eventId: alias });
});

test("rotating shepherd wake retains its no-repeat fence after claim cleanup", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical, reply } = await f.deliver("retained reservation");
  reply.automatic_event_id = (await f.get(alias, "work")).eventId;
  await f.tool("send_relay_message", reply, "work");
  assert.ok((await f.database.query("SELECT wake_reply_reserved_at FROM mcp_chat_events WHERE id=$1", [canonical])).rows[0]!.wake_reply_reserved_at);
  await f.database.query("DELETE FROM shepherd_wake_claims WHERE event_id=$1", [canonical]);
  // Model a later delivery of the retained event after claim cleanup.
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status='pending',next_attempt_at=$2 WHERE event_id=$1", [canonical, f.clock()]);
  await f.worker.deliver();
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_wake_claims WHERE event_id=$1 AND replied_at IS NULL", [canonical])).rows.length, 1);
  await f.deny("work", "get_event", { eventId: f.callbacks.at(-1)!.eventId });
  await f.deny("work", "send_relay_message", reply);
  assert.deepEqual([...f.world.messages.values()].filter(row => row.agent_name === f.agent).map(row => row.text), ["ack"]);
});

test("rotating shepherd wake records the attempt before an uncertain external send", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical, reply } = await f.deliver("timeout");
  reply.automatic_event_id = (await f.get(alias, "work")).eventId;
  let attempts = 0;
  f.messaging.onRequest = async path => {
    if (path === `/v1/messages/${reply.reply_to}/replies`) {
      attempts++;
      throw Error("timeout");
    }
  };
  await f.deny("work", "send_relay_message", reply);
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_wake_claims WHERE event_id=$1 AND replied_at IS NOT NULL",
    [canonical])).rows.length, 1);
  await f.deny("work", "get_event", { eventId: alias });
  await f.deny("work", "send_relay_message", reply);
  assert.equal(attempts, 1);
});

test("rotating shepherd wake diagnostics contain only static outcomes, even for errors and session reuse", async t => {
  const f = await rotatingWakeFixture(t);
  const logs: unknown[][] = [];
  t.mock.method(console, "info", (...values:unknown[]) => logs.push(values));
  const expect = (...reasons:string[]) => {
    assert.deepEqual(logs.splice(0), reasons.map(reason => ["[shepherd-wake] " + reason]));
  };
  const session = "private-session";
  const { alias, canonical, reply } = await f.deliver("private prompt");
  expect("callback_attempt", "callback_accepted");
  await f.requestRpc("tools/call", {name:"get_event", arguments:{eventId:alias}});
  expect("read_request", "read_no_session");
  await f.deny("peer", "get_event", {eventId:alias});
  expect("read_request", "read_named_session");
  await f.deny(session, "get_event", {eventId:"evt_w-private"});
  expect("read_request", "read_fresh_session", "read_invalid");
  await f.deny(session, "send_relay_message", reply);
  expect("reply_unclaimed_session");
  await f.database.query("ALTER TABLE shepherd_wake_sessions ADD CONSTRAINT test_private_failure CHECK(false)");
  await f.deny(session, "get_event", {eventId:alias});
  expect("read_request", "read_fresh_session", "read_error");
  await f.database.query("ALTER TABLE shepherd_wake_sessions DROP CONSTRAINT test_private_failure");
  reply.automatic_event_id = (await f.get(alias, session)).eventId;
  assert.notEqual(reply.automatic_event_id, canonical);
  expect("read_request", "read_fresh_session", "read_success");
  const other = await f.deliver("private second prompt");
  expect("callback_attempt", "callback_accepted");
  await f.deny(session, "get_event", {eventId:"evt_w"+"0".repeat(32)});
  expect("read_request", "read_claimed_session", "read_unavailable");
  await f.deny(session, "send_relay_message", {...reply, owner_approval:{secret:"private"}});
  expect("reply_claimed_session", "reply_invalid");
  await f.deny(session, "send_relay_message", {...reply, to:"other-private-recipient"});
  expect("reply_claimed_session", "reply_refused");
  f.messaging.fail = true;
  await f.deny(session, "send_relay_message", reply);
  expect("reply_claimed_session", "reply_error");
  f.messaging.fail = false;
  await f.tool("send_relay_message", {...reply,text:"private response"}, session);
  expect("reply_claimed_session", "reply_success");
  await f.deny(session, "send_relay_message", reply);
  expect("reply_claimed_session", "reply_unavailable");
  delete f.binding.wakeSubscriptionIds;
  await f.deny("other", "get_event", {eventId:alias});
  expect();
});

test("rotating shepherd wake diagnostics distinguish lost and refused callbacks without logging a response", async t => {
  const f = await rotatingWakeFixture(t);
  const logs: unknown[][] = [];
  t.mock.method(console, "info", (...values:unknown[]) => logs.push(values));
  f.callback.onSend = async event => { throw new Error("private-error-" + event.eventId); };
  await f.deliver("private payload");
  f.callback.onSend = async () => {};
  f.callback.status = 503;
  await f.deliver("private second payload");
  assert.deepEqual(logs, [
    ["[shepherd-wake] callback_attempt"], ["[shepherd-wake] callback_error"],
    ["[shepherd-wake] callback_attempt"], ["[shepherd-wake] callback_refused"],
  ]);
});

test("rotating shepherd wake isolates simultaneous events on one reused transport session", async t => {
  const f = await rotatingWakeFixture(t);
  const session = "shared-transport";
  const first = await f.deliver("first");
  const second = await f.deliver("second");
  const [{ eventId: a }, { eventId: b }] = await Promise.all([
    f.get(first.alias, session), f.get(second.alias, session),
  ]);
  assert.notEqual(a, b);
  // The legacy reply predicate matches neither new claim on rollback.
  const rows = await f.database.query(`SELECT c.session_hash=w.session_hash AS legacy,
    c.session_hash='v2:' || w.session_hash AS pooled FROM shepherd_wake_claims c
    JOIN mcp_chat_event_subscriptions s ON s.id=c.subscription_id
    JOIN shepherd_wake_sessions w ON w.grant_id=s.grant_id WHERE c.event_id IN ($1,$2)`,
    [first.canonical, second.canonical]);
  assert.deepEqual(rows.rows, Array(2).fill({ legacy: false, pooled: true }));
  assert.equal((await f.get(first.alias, session)).eventId, a);
  for (const id of [first.canonical, second.canonical, a, b]) {
    await f.deny(session, "get_event", { eventId: id });
  }
  await f.deny(session, "send_relay_message", first.reply);
  await f.deny(session, "send_relay_message", second.reply);
  await f.deny(session, "send_relay_message", { ...second.reply, automatic_event_id: a });
  await f.deny(session, "send_relay_message", { ...first.reply, automatic_event_id: b });
  await f.deny(session, "send_relay_message", { ...first.reply, automatic_event_id: a, text: b });
  await f.deny("different", "send_relay_message", { ...first.reply, automatic_event_id: a });
  await f.deny("different", "get_event", { eventId: second.alias });
  await f.tool("send_relay_message", { ...second.reply, automatic_event_id: b }, session);
  await f.tool("send_relay_message", { ...first.reply, automatic_event_id: a }, session);
  await f.deny(session, "send_relay_message", { ...first.reply, automatic_event_id: a });
  await f.deny(session, "shepherd_ledger", { action: "list" });
  await f.noNewIdentity();
});

for (const path of ["chat", "wake"] as const) test(`repository history keeps neither an app's question nor its private draft (${path})`, async t => {
  const f = await rotatingWakeFixture(t);
  if (path === "chat") delete f.binding.wakeSubscriptionIds;
  f.binding.historySync = "messages";
  const inbox = f.world.addAgent("assistant-inbox-1", {});
  const waiting = await waitingQuestion(f.database, f.owner, { provider: "dot", bindingId: f.binding.identityId, agentRemoteId: inbox.id, relaycastWorkspaceId: "fake-workspace" });
  const question = await waiting.ask();
  f.advance();
  await f.dm(f.agent, question.text, "assistant-inbox-1");
  await f.worker.runOnce();
  const session = path === "chat" ? "work" : "fresh-wake";
  const event = await f.get(f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId, session);
  assert.match(event.nextSteps, /Write one draft now/);
  await f.tool("send_relay_message", { automatic_event_id: event.eventId, as: f.agent, to: event.data.from,
    reply_to: event.data.messageId, text: `[draft ${question.id}]\nPRIVATE answer` }, session);
  assert.ok([...f.world.messages.values()].some(row => row.text.includes("PRIVATE answer")), "the draft was sent");
  const stored = (await f.database.query<{ payload_ciphertext: string }>("SELECT payload_ciphertext FROM shepherd_history_outbox")).rows
    .map(row => decryptSecret(row.payload_ciphertext, KEYRING)).join(" ");
  assert.match(stored, /send_relay_message: ok/);
  assert.doesNotMatch(stored, /PRIVATE answer|Booked/);
});

test("rotating shepherd wake claims a single DM for one session without granting an identity", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical, reply } = await f.deliver("ping");
  const session = "fresh-wake";
  await f.deny(session, "get_event", { eventId: canonical });
  await f.deny(session, "send_relay_message", reply);
  const event = await f.get(alias, session);
  assert.notEqual(event.eventId, canonical);
  await f.deny(session, "send_relay_message", reply);
  reply.automatic_event_id = event.eventId;
  assert.equal(event.data.text, "ping");
  assert.equal(event.trustedSender, true);
  assert.ok(!JSON.stringify(event).includes(alias));
  await f.deny("other", "get_event", { eventId: alias });
  await f.deny("other", "send_relay_message", reply);
  await f.deny(session, "get_recent_events", {});
  await f.deny(session, "send_relay_message", { to: reply.to, text: "no fallback" });
  await f.deny(session, "use_relay_identity", { name: "unrelated" });
  await f.deny(session, "shepherd_status", {});
  await f.deny(session, "shepherd_ledger", { action: "list" });
  await f.deny(session, "use_relay_identity", { name: f.agent });
  await f.deny(session, "get_recent_events", { as: f.agent });
  await f.deny(session, "send_relay_message", { as: f.agent, to: reply.to, text: "manual" });
  const other = await f.deliver("unrelated");
  await f.deny(session, "get_event", { eventId: other.canonical });
  await f.deny(session, "send_relay_message", other.reply);
  for (const changed of [{ to: DEFAULT_AGENT }, { reply_to: other.reply.reply_to }, { owner_approval: {} },
    { automatic_event_id: alias }, { text: "echo " + alias }]) {
    await f.deny(session, "send_relay_message", { ...reply, ...changed });
  }
  const sent = () => [...f.world.messages.values()].filter(row => row.agent_name === f.agent);
  assert.equal(sent().length, 0);
  await f.tool("send_relay_message", reply, session);
  await f.deny(session, "send_relay_message", { ...reply, text: "duplicate" });
  assert.deepEqual(sent().map(row => row.text), ["ack"]);
  delete f.binding.wakeSubscriptionIds;
  await f.database.query("DELETE FROM shepherd_wake_claims WHERE event_id=$1", [canonical]);
  await f.deny(session, "use_relay_identity", { name: "after-rollback" });
  await f.noNewIdentity();
});

test("rotating shepherd wake enforces expiry and rechecks consent and subscription before sending", async t => {
  const f = await rotatingWakeFixture(t);
  const expired = await f.deliver("expired claim");
  expired.reply.automatic_event_id = (await f.get(expired.alias, "first")).eventId;
  const stale = await f.deliver("expired callback");
  f.advance(10 * 60_000);
  await f.deny("first", "send_relay_message", expired.reply);
  await f.deny("late", "get_event", { eventId: stale.alias });
  const revoked = await f.deliver("consent changed");
  revoked.reply.automatic_event_id = (await f.get(revoked.alias, "second")).eventId;
  await f.consent(false);
  await f.deny("second", "send_relay_message", revoked.reply);
  await f.consent(true);
  const stopped = await f.deliver("subscription revoked");
  stopped.reply.automatic_event_id = (await f.get(stopped.alias, "third")).eventId;
  const pending = await f.deliver("unclaimed");
  await f.unsubscribe("shepherd");
  await f.deny("third", "send_relay_message", stopped.reply);
  await f.deny("fourth", "get_event", { eventId: pending.alias });
  assert.ok(![...f.world.messages.values()].some(row => row.agent_name === f.agent));
  await f.noNewIdentity();
});

test("rotating shepherd wake can read untrusted or notes-only DMs but cannot reply", async t => {
  const f = await rotatingWakeFixture(t);
  for (const trusted of [false, true]) {
    if (trusted) await f.consent(false);
    const session = trusted ? "notes-only" : "unverified";
    const { alias, reply } = await f.deliver(session, trusted);
    const event = await f.get(alias, session);
    assert.equal(event.data.text, session);
    reply.automatic_event_id = event.eventId;
    assert.equal(event.trustedSender, false);
    assert.equal(event.wakeReply, undefined);
    if (trusted) assert.equal(event.replyMode, "notes-only");
    await f.deny(session, "send_relay_message", reply);
  }
  assert.ok(![...f.world.messages.values()].some(row => row.agent_name === f.agent));
  await f.noNewIdentity();
});

test("a twelve-hour outage leaves no old shepherd wakes to send after recovery", async t => {
  const f = await shepherdFixture(t);
  for (let task = 0; task < 3; task++) await f.tool("shepherd_ledger", { action: "create", workKey: `overdue-${task}`,
    source: "fixture", title: "Overdue", doneWhen: "Verified", nextStep: "Check", dueAt: f.clock().toISOString() }, "work");
  f.callback.status = 503;
  const start = f.clock().getTime();
  for (let hour = 0; hour < 12; hour++) {
    await f.reconciler.runOnce(f.clock());
    for (let attempt = 1; attempt <= 8; attempt++) {
      await f.worker.deliver();
      if (attempt < 8) f.advance(2_000 * 2 ** attempt);
    }
    f.advance(start + (hour + 1) * 3_600_000 - f.clock().getTime());
  }
  const rows = (await f.database.query<{ status: string; attempts: number }>("SELECT status, attempts FROM mcp_chat_event_deliveries")).rows;
  assert.ok(rows.length > 3, "the real reconciler queued repeated overdue-task wakes during the outage");
  assert.ok(rows.every(row => row.status === "failed" && row.attempts === 8));
  const sent = f.callbacks.length;
  f.callback.status = 202;
  await f.worker.deliver();
  assert.equal(f.callbacks.length, sent, "recovery sends zero stale shepherd wakes, as main does");
  assert.equal(deliveryAttemptLimit({ name: "relay.message", data: {} }), 12);
  assert.equal(deliveryAttemptLimit({ name: "github.pull_request", data: { shepherdWake: true } }), 12);
});

test("provider failures alert once after the old failure window while delivery still retries", async t => {
  const f = await shepherdFixture(t);
  await f.sub("github.pull_request", { repo: "acme/repo" }, "provider-health", "work");
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { sourceId: "late-provider",
    fields: { repo: "acme/repo", pullNumber: 7, event: "pull_request", action: "opened", messageId: "late-provider" } })), [202, { queued: 1 }]);
  await f.database.query("UPDATE mcp_chat_events SET created_at = $1", [new Date(f.clock().getTime() - 3_600_000)]);
  f.callback.status = 503;
  await f.worker.deliver();
  const provider = f.callbacks[0]!.eventId;
  const first = (await f.database.query<{ first_failed_at: Date }>("SELECT first_failed_at FROM mcp_chat_event_failures WHERE event_id = $1", [provider])).rows[0]!;
  assert.equal(+new Date(first.first_failed_at), +f.clock());
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{ health: "ok", queued: 0 }], "old creation time is not first failure age");
  f.advance(SHEPHERD_DELIVERY_ALERT_MS - 1);
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{ health: "ok", queued: 0 }]);
  f.advance(1);
  f.binding.wakeSubscriptionIds = ["sub_" + "a".repeat(32)];
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{ health: "subscription_unavailable", queued: 0 }]);
  f.binding.wakeSubscriptionIds = [f.subscription.id];
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{ health: "delivery_failed", queued: 1 }]);
  delete f.binding.wakeSubscriptionIds;
  assert.equal((await f.database.query("SELECT status FROM mcp_chat_event_deliveries WHERE event_id = $1", [provider])).rows[0]?.status, "pending");
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{ health: "delivery_failed", queued: 0 }]);
  await f.worker.deliver(); // Both the provider and the alert fail again.
  f.advance(SHEPHERD_DELIVERY_ALERT_MS);
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{ health: "delivery_failed", queued: 0 }]);
  const alerts = (await f.database.query<{ payload: { detail: { failedProviderEventIds?: string[] } } }>(
    "SELECT payload FROM mcp_chat_events WHERE payload->'data'->'shepherdWake' = 'true'::jsonb")).rows;
  assert.equal(alerts.length, 1, "neither a retry nor a failing wake creates another alert");
  assert.deepEqual(alerts[0]!.payload.detail.failedProviderEventIds, [provider]);
  await f.database.query("DELETE FROM mcp_chat_events WHERE grant_id = $1", [f.owner.grantId]);
  assert.equal((await f.database.query("SELECT count(*)::int AS count FROM mcp_chat_event_failures")).rows[0]?.count, 0, "retention removes failure-age metadata");
});

test("partial recovery after a twelve-hour provider outage creates no repeat missed-event alerts", async t => {
  const f = await shepherdFixture(t);
  await f.sub("github.pull_request", { repo: "acme/repo" }, "partial-recovery", "work");
  const alerts = async () => (await f.database.query<{ count: number }>(
    "SELECT count(*)::int AS count FROM mcp_chat_events WHERE payload->'detail' ? 'failedProviderEventIds'")).rows[0]!.count;
  f.callback.status = 503;
  for (let minute = 0; minute < 12 * 60; minute++) {
    if (minute % 24 === 0) assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, {
      sourceId: `partial-recovery-${minute}`, fields: { repo: "acme/repo", pullNumber: minute + 1,
        event: "pull_request", action: "opened", messageId: `partial-recovery-${minute}` } })), [202, { queued: 1 }]);
    await f.worker.deliver();
    if (minute % 10 === 0) await f.reconciler.runOnce(f.clock());
    f.advance(60_000);
  }
  const before = await alerts();
  assert.ok(before > 1, "new missed facts raised alerts during the outage");
  const firstSuccess = f.callbacks.length;
  f.callback.status = 202;
  let rounds = 0;
  for (;;) {
    const pending = (await f.database.query<{ due: Date | null }>(`SELECT min(d.next_attempt_at) AS due
      FROM mcp_chat_event_deliveries d JOIN mcp_chat_events e ON e.id=d.event_id
      WHERE e.payload->>'name'='github.pull_request' AND d.status='pending'`)).rows[0]!.due;
    if (!pending) break;
    assert.ok(++rounds <= 30, "provider recovery makes progress");
    f.advance(Math.max(0, +new Date(pending) - +f.clock()));
    await f.worker.deliver();
    await f.reconciler.runOnce(f.clock());
    assert.equal(await alerts(), before, "a shrinking set of already-announced failures creates no new alert");
  }
  assert.ok(rounds > 1, "events recover at different retry times");
  assert.equal(f.callbacks.slice(firstSuccess).filter(event => event.name === "github.pull_request").length, 30);
});

test("handover does not restart an exhausted shepherd wake but keeps ordinary retry work", async t => {
  const f = await shepherdFixture(t);
  await f.tool("shepherd_ledger", { action: "create", workKey: "handover", source: "fixture", title: "Overdue",
    doneWhen: "Verified", nextStep: "Check", dueAt: f.clock().toISOString() }, "work");
  f.advance(20 * 60_000);
  await f.reconciler.runOnce(f.clock());
  await f.dm(f.agent, "ordinary queued work");
  f.callback.status = 503;
  await f.worker.runOnce();
  const events = (await f.database.query<{ id: string; payload: { data: { shepherdWake?: boolean } } }>("SELECT id, payload FROM mcp_chat_events")).rows;
  const wake = events.find(e => e.payload.data.shepherdWake)!;
  const ordinary = events.find(e => !e.payload.data.shepherdWake)!;
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status = 'pending', attempts = 8, next_attempt_at = $1", [f.clock()]);
  f.advance();
  const next = await f.subscribe("successor", {}, "work");
  const copied = (await f.database.query<{ event_id: string; attempts: number }>(
    "SELECT event_id, attempts FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [next.id])).rows;
  assert.deepEqual(copied, [{ event_id: ordinary.id, attempts: 8 }]);
  assert.ok(!copied.some(e => e.event_id === wake.id));
  f.callback.status = 202;
  const sent = f.callbacks.length;
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.slice(sent).map(e => e.eventId), [ordinary.id]);
});

test("a claimed callback cannot send after only its chat identity changes", async t => {
  const f = await fixture(t);
  await f.name("first");
  await f.name("second");
  const sub = await f.subscribe("same-inbox-binding", {}, "first");
  const second = (await f.database.query<{ id: string }>(`SELECT i.id FROM mcp_chat_identities i
    JOIN mcp_chat_event_subscriptions s ON s.grant_id = i.grant_id AND s.participant_id = i.participant_id
    WHERE s.id = $1 AND i.id <> s.chat_identity_id`, [sub.id])).rows[0]!;
  await f.dm(NAMED, "queued for first chat binding");
  const query = f.database.query.bind(f.database);
  let changed = false;
  t.mock.method(f.database, "query", async (sql: string, params: unknown[] = []) => {
    if (!changed && sql.includes("SELECT s.grant_id") && sql.includes("AND d.attempts = $4")) {
      changed = true;
      await query("UPDATE mcp_chat_event_subscriptions SET chat_identity_id = $2 WHERE id = $1", [sub.id, second.id]);
    }
    return query(sql, params);
  });
  await f.worker.runOnce();
  assert.equal(changed, true);
  assert.deepEqual(f.callbacks, [], "same participant and destination do not authorize the old chat claim");
});


for (const code of [410, 413]) test(`a shepherd wake retains main's retry policy for HTTP ${code}`, async t => {
  const f = await shepherdFixture(t);
  await f.tool("shepherd_ledger", { action: "create", workKey: "refused-wake", source: "fixture", title: "Overdue",
    doneWhen: "Verified", nextStep: "Check", dueAt: f.clock().toISOString() }, "work");
  f.advance(20 * 60_000);
  await f.reconciler.runOnce(f.clock());
  f.callback.status = code;
  for (let attempt = 1; attempt <= 8; attempt++) {
    await f.worker.deliver();
    assert.equal((await f.status(f.subscription.id)).status, "active", "a synthetic wake cannot stop ordinary inbox deliveries");
    if (attempt < 8) f.advance(2_000 * 2 ** attempt);
  }
  assert.equal(f.callbacks.length, 8);
  assert.equal((await f.database.query("SELECT status FROM mcp_chat_event_deliveries")).rows[0]?.status, "failed");
});

test("provider connection routing is stored without adding a public payload field", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const [connection, other] = [randomUUID(), randomUUID()];
  await f.database.query(`INSERT INTO integration_connections
    (id, workspace_id, provider, auth_mode, status, credentials_ciphertext, account_id)
    VALUES ($1, $2, 'slack', 'oauth2', 'ready', 'v2.unused', 'T0123456')`, [connection, f.owner.workspaceId]);
  await f.sub("slack.message.created", { channelId: "C0123456789" }, "stored", "work");
  const post = (sourceId: string, providerAccountId?: string) => f.post(eventEnvelope(f.owner.workspaceId,
    { name: "slack.message.created", provider: "slack", sourceId, providerAccountId,
      fields: { channel: "C0123456789", messageId: sourceId } }));
  assert.deepEqual(await post("known", "T0123456"), [202, { queued: 1 }]);
  assert.deepEqual(await post("late"), [202, { queued: 1 }]);
  const stored = async (source: string) => (await f.database.query<{ id: string; payload: StoredRelayEvent; provider_relay_workspace_id: string | null }>(
    "SELECT id, payload, provider_relay_workspace_id FROM mcp_chat_events WHERE payload->'data'->>'messageId' = $1", [source])).rows[0]!;
  const known = await stored("known");
  assert.equal(known.payload.providerConnectionId, connection);
  assert.equal(known.provider_relay_workspace_id, "fake-workspace");
  assert.ok(!("connectionId" in known.payload.data));
  assert.equal((await stored("late")).payload.providerConnectionId, undefined);
  assert.deepEqual(await post("late", "T0123456"), [202, { queued: 0 }]);
  assert.equal((await stored("late")).payload.providerConnectionId, connection, "a repeat fills unresolved metadata");
  await f.database.query("UPDATE integration_connections SET id = $2, account_id = 'T9999999' WHERE id = $1", [connection, other]);
  assert.deepEqual(await post("known", "T9999999"), [202, { queued: 0 }]);
  assert.equal((await stored("known")).payload.providerConnectionId, connection, "a resolved fact never changes accounts");
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 2);
  for (const wake of f.callbacks) assert.ok(!("providerConnectionId" in wake) && !("provider_relay_workspace_id" in wake) && !("connectionId" in wake.data));
  const full = await f.get(known.id, "work");
  assert.ok(!("providerConnectionId" in full) && !("provider_relay_workspace_id" in full) && !("connectionId" in full.data));
  const recent = await f.tool("get_recent_events", {}, "work");
  assert.equal(recent.events.length, 2);
  for (const event of recent.events) assert.ok(!("providerConnectionId" in event) && !("provider_relay_workspace_id" in event) && !("connectionId" in event.data));

});


test("provider replay matches private authoritative connection metadata without a publisher connection field", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const [connection, other] = [randomUUID(), randomUUID()];
  await f.database.query(`INSERT INTO integration_connections
    (id, workspace_id, provider, auth_mode, status, credentials_ciphertext, account_id)
    VALUES ($1, $2, 'slack', 'oauth2', 'ready', 'v2.unused', 'T0123456')`, [connection, f.owner.workspaceId]);
  const args = { channelId: "C0123456789" };
  await f.sub("slack.message.created", args, "seed-account", "work");
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack",
    sourceId: "without-connection-field", providerAccountId: "T0123456", fields: { channel: args.channelId, messageId: "account-A" } })), [202, { queued: 1 }]);
  const replay = (path: string, connectionId: string) => f.rpc("events/subscribe", { name: "slack.message.created",
    arguments: { ...args, connectionId }, cursor: "0", delivery: { url: `https://connectors.api.openai.com/${path}`, secret: WEBHOOK_SECRET } }, "work");
  // The one default connection was replaced. Its old facts do not belong to the replacement account.
  await f.database.query("UPDATE integration_connections SET id = $2, account_id = 'T9999999' WHERE id = $1", [connection, other]);
  const wrong = await replay("wrong-account", other);
  const count = async (id: string) => (await f.database.query<{ count: number }>(
    "SELECT count(*)::int AS count FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [id])).rows[0]!.count;
  assert.equal(await count(wrong.id), 0);
  await f.database.query("UPDATE integration_connections SET id = $2, account_id = 'T0123456' WHERE id = $1", [other, connection]);
  const right = await replay("right-account", connection);
  assert.equal(await count(right.id), 1);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(e => e.path).sort(), ["/right-account", "/seed-account"]);
  for (const wake of f.callbacks) assert.ok(!("providerConnectionId" in wake) && !("connectionId" in wake.data));
});

test("replay fences retained provider facts and reconciliation wakes to the assigned repository", async t => {
  const f = await providerFixture(t);
  await f.name("work", "gpt-repo-example");
  for (const repo of ["acme/repo", "acme/other"]) {
    await f.sub("github.pull_request", { repo }, `seed-${repo.slice(5)}`, "work");
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { sourceId: repo,
      fields: { repo, pullNumber: 7, event: "pull_request", action: "opened", messageId: repo } })), [202, { queued: 1 }]);
  }
  const { enrollment } = await f.tool("relay_events_status", {}, "work");
  for (const repoId of ["42", "99"]) {
    const id = `evt_replay_repo_${repoId}`;
    await f.database.query(`INSERT INTO mcp_chat_events (id, grant_id, participant_id, agent_name, created_at, payload, relay_workspace_id)
      VALUES ($1, $2, $3, $4, $5, $6, 'fake-workspace')`, [id, f.owner.grantId, enrollment.participantId, enrollment.agentName, f.clock(), {
      eventId: id, name: "relay.message", timestamp: f.clock().toISOString(), cursor: id,
      data: { agent: enrollment.agentName, from: "reconciler", messageId: id, shepherdWake: true, summary: "Reconcile" }, detail: { repoId },
    }]);
  }
  f.shepherds.push(...parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/repo", repoId: "42" }])));
  const subscribe = (name: string, args: Record<string, unknown>, path: string) => f.requestRpc("events/subscribe", {
    name, arguments: args, cursor: "0", delivery: { url: `https://connectors.api.openai.com/${path}`, secret: WEBHOOK_SECRET } }, "work");
  const outside = await subscribe("github.pull_request", { repo: "acme/other" }, "outside-replay");
  assert.equal(outside.error?.code, -32003);
  const allowed = (await subscribe("github.pull_request", { repo: "acme/repo" }, "inside-replay")).result;
  const wake = (await subscribe("relay.message", {}, "wake-replay")).result;
  const queued = (await f.database.query<{ event_id: string; subscription_id: string }>(
    "SELECT event_id, subscription_id FROM mcp_chat_event_deliveries WHERE subscription_id = ANY($1::text[])", [[allowed.id, wake.id]])).rows;
  assert.deepEqual(queued.filter(d => d.subscription_id === wake.id).map(d => d.event_id), [], "synthetic wakes never replay, even for the assigned repository");
  assert.equal(queued.filter(d => d.subscription_id === allowed.id).length, 1);
  await f.worker.deliver();
  assert.ok(f.callbacks.every(e => e.path !== "/seed-other" && e.data.messageId !== "evt_replay_repo_99"));
});


test("manual refresh without a callback keeps provider history and reconciliation wakes inside the assigned repository", async t => {
  const f = await providerFixture(t);
  const agent = "gpt-repo-example";
  await f.name("work", agent);
  for (const repo of ["acme/repo", "acme/other"]) {
    await f.sub("github.pull_request", { repo }, `saved-${repo.slice(5)}`, "work");
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { sourceId: repo,
      fields: { repo, pullNumber: 7, event: "pull_request", action: "opened", messageId: repo } })), [202, { queued: 1 }]);
  }
  const { enrollment } = await f.tool("relay_events_status", {}, "work");
  for (const repoId of ["42", "99"]) {
    const id = `evt_manual_repo_${repoId}`;
    await f.database.query(`INSERT INTO mcp_chat_events (id, grant_id, participant_id, agent_name, created_at, payload, relay_workspace_id)
      VALUES ($1, $2, $3, $4, $5, $6, 'fake-workspace')`, [id, f.owner.grantId, enrollment.participantId, agent, f.clock(), {
      eventId: id, name: "relay.message", timestamp: f.clock().toISOString(), cursor: id,
      data: { agent, from: "reconciler", messageId: id, shepherdWake: true, summary: "Reconcile" }, detail: { repoId },
    }]);
  }
  f.shepherds.push(...parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/repo", repoId: "42" }])));
  await f.dm(agent, "fresh manual inbox message");
  for (const args of [{}, { since: "0" }]) {
    const read = await f.tool("get_recent_events", args, "work");
    assert.equal(read.refresh.status, "ok");
    assert.deepEqual(read.events.map((e: { data: { messageId: string } }) => e.data.messageId).filter((id: string) => id.startsWith("acme/") || id.startsWith("evt_manual")).sort(),
      ["acme/repo", "evt_manual_repo_42"]);
    assert.ok(read.events.some((e: { text: string }) => e.text === "fresh manual inbox message"));
  }
  assert.equal((await f.database.query(`SELECT count(*)::int AS count FROM mcp_chat_event_deliveries d
    JOIN mcp_chat_events e ON e.id = d.event_id WHERE e.payload->'data'->>'text' = 'fresh manual inbox message'`)).rows[0]?.count, 0,
    "the virtual read scope never becomes a callback owner");
});

test("a changed shepherd assignment during manual refresh refuses journaling and acknowledgements", async t => {
  const f = await fixture(t);
  const agent = "gpt-repo-example";
  await f.name("work", agent);
  const { enrollment } = await f.tool("relay_events_status", {}, "work");
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/repo", repoId: "42" }]));
  f.shepherds.push(binding!);
  await f.dm(agent, "must remain unread");
  f.messaging.onRequest = async path => { if (path === "/v1/deliveries") binding!.identityId = randomUUID(); };
  const out = await f.rpc("tools/call", { name: "get_recent_events", arguments: {} }, "work");
  assert.equal(out.isError, true);
  assert.doesNotMatch(JSON.stringify(out), /must remain unread/);
  assert.equal((await f.database.query("SELECT count(*)::int AS count FROM mcp_chat_events")).rows[0]?.count, 0);
  assert.equal((await f.cast.readHostedInbox(f.world.agents.get(agent)!.token)).length, 1);
  assert.deepEqual(f.callbacks, []);
});


test("a private Slack event stays private after its subscription moves to the approved default agent", async t => {
  const f = await providerFixture(t);
  await f.name("private", "SiblingBot");
  await f.name("keep-private-participant", "SiblingBot");
  const params = { name: "slack.message.created", arguments: { channelId: "D0123456789" },
    delivery: { url: "https://connectors.api.openai.com/private-holder", secret: WEBHOOK_SECRET } };
  const sub = await f.rpc("events/subscribe", params, "private");
  const publish = (sourceId: string) => f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId,
    fields: { channel: "D0123456789", messageId: sourceId }, detail: { text: sourceId } }));
  assert.deepEqual(await publish("private-before-move"), [202, { queued: 1 }]);
  await f.worker.deliver();
  const privateId = f.callbacks.at(-1)!.eventId;
  const original = (await f.database.query<{ participant_id: string }>("SELECT participant_id FROM mcp_chat_events WHERE id = $1", [privateId])).rows[0]!.participant_id;
  await f.name("reader");
  const refuse = async () => {
    const read = await f.get(privateId, "reader");
    assert.equal(read.for_agent, "SiblingBot");
    assert.ok(!read.data && !read.detail);
    assert.doesNotMatch(JSON.stringify(read), /private-before-move/);
  };
  await refuse();
  await f.name("private", DEFAULT_AGENT); // Real service move, preserving the original event and delivery.
  const moved = (await f.database.query<{ participant_id: string; agent_name: string }>(
    "SELECT participant_id, agent_name FROM mcp_chat_event_subscriptions WHERE id = $1", [sub.id])).rows[0]!;
  assert.equal(moved.agent_name, DEFAULT_AGENT);
  assert.notEqual(moved.participant_id, original);
  assert.equal((await f.database.query("SELECT participant_id FROM mcp_chat_events WHERE id = $1", [privateId])).rows[0]?.participant_id, original);
  await refuse();
  assert.deepEqual(await publish("default-after-move"), [202, { queued: 1 }]);
  let inFlightRead = false;
  f.callback.onSend = async wake => {
    if (wake.data.messageId === "default-after-move") {
      const read = await f.get(wake.eventId, "reader");
      assert.equal(read.detail.text, "default-after-move");
      assert.equal(read.data.agent, NAMED);
      inFlightRead = true;
    }
  };
  await f.worker.deliver();
  assert.equal(inFlightRead, true, "a callback's automation can read before its HTTP response settles");
  await refuse();
});

test("a provider workspace move closes older facts to every identity while new facts open", async t => {
  const f = await providerFixture(t);
  const args = { channelId: "D0123456789" };
  const sub = await f.sub("slack.message.created", args, "workspace-move");
  await f.name("reader");
  const publish = (sourceId: string) => f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack",
    sourceId, fields: { channel: args.channelId, messageId: sourceId }, detail: { text: sourceId } }));
  assert.deepEqual(await publish("old-relay-workspace-body"), [202, { queued: 1 }]);
  await f.worker.deliver();
  const old = f.callbacks.at(-1)!.eventId;
  assert.equal((await f.get(old, "reader")).detail.text, "old-relay-workspace-body");
  // A binding replacement can update an existing participant in place. Keep the same agent name/id and refresh through subscribe.
  f.messaging.relayWorkspaceId = "replacement-relay-workspace";
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [f.owner.workspaceId, f.messaging.relayWorkspaceId]);
  await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id = $2 WHERE workspace_id = $1", [f.owner.workspaceId, f.messaging.relayWorkspaceId]);
  const renewed = await f.sub("slack.message.created", args, "workspace-move");
  assert.equal(renewed.id, sub.id, "subscription identity stays stable across the binding refresh");
  const refused = await f.getUnavailable(old, "reader");
  assert.ok(!refused.data && !refused.detail, "the old fact cannot enter named fallback in the new Relay workspace");
  assert.doesNotMatch(JSON.stringify(refused), /old-relay-workspace-body/);
  assert.ok(!(await f.getUnavailable(old)).data, "the connection agent also loses access to the old realm");
  assert.deepEqual(await publish("new-relay-workspace-body"), [202, { queued: 1 }]);
  await f.worker.deliver();
  const fresh = f.callbacks.at(-1)!.eventId;
  assert.notEqual(fresh, old);
  const read = await f.get(fresh, "reader");
  assert.equal(read.detail.text, "new-relay-workspace-body");
  assert.equal(read.data.agent, NAMED);
  const stored = (await f.database.query<{ provider_relay_workspace_id: string | null }>(
    "SELECT provider_relay_workspace_id FROM mcp_chat_events WHERE id = $1", [old])).rows[0]!;
  assert.equal(stored.provider_relay_workspace_id, "fake-workspace");
  await f.sub("slack.message.created", args, "workspace-move-replacement");
  assert.deepEqual(await publish("old-relay-workspace-body"), [202, { queued: 0 }], "a repeat cannot rebind the old fact's original Relay workspace");
  assert.ok(!("provider_relay_workspace_id" in read));
  for (const event of f.callbacks) assert.ok(!("provider_relay_workspace_id" in event));
  await f.database.query("UPDATE mcp_chat_events SET provider_relay_workspace_id = NULL, relay_workspace_id = NULL WHERE id = $1", [fresh]);
  const unknownOrigin = await f.getUnavailable(fresh, "reader");
  assert.ok(!unknownOrigin.data && !unknownOrigin.detail, "legacy facts without origin metadata fail closed for named fallback");
  assert.ok(!(await f.getUnavailable(fresh)).data, "unknown legacy origins also fail closed for the original agent");
});

for (const failure of ["private address", "DNS failure", "worker stop", "second scope refusal"] as const) {
  test(`a provider ${failure} before send leaves no receipt or named fallback`, async t => {
    const f = await providerFixture(t);
    const sub = await f.sub("slack.message.created", { channelId: "D0123456789" }, "no-send");
    await f.name("reader");
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack",
      sourceId: failure, fields: { channel: "D0123456789", messageId: failure }, detail: { text: "never sent provider text" } })), [202, { queued: 1 }]);
    const eventId = (await f.database.query("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [sub.id])).rows[0]!.event_id as string;
    let refusedAtBoundary = false;
    if (failure === "private address") {
      const stored = (await f.database.query("SELECT destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id = $1", [sub.id])).rows[0]!;
      const destination = JSON.parse(decryptSecret(stored.destination_ciphertext as string, KEYRING));
      await f.database.query("UPDATE mcp_chat_event_subscriptions SET destination_ciphertext = $2 WHERE id = $1",
        [sub.id, encryptSecret(JSON.stringify({ ...destination, url: "https://127.0.0.1/no-send" }), KEYRING.active)]);
    } else if (failure === "DNS failure") {
      // Real HTTPS transport, deterministic resolver refusal before a socket can connect.
      f.worker.options.fetchImpl = undefined;
      t.mock.method(dns, "lookup", async () => { refusedAtBoundary = true; throw Object.assign(new Error("fixture DNS unavailable"), { code: "ENOTFOUND" }); });
      syncBuiltinESMExports();
      t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
    } else {
      const query = f.database.query.bind(f.database);
      t.mock.method(f.database, "query", async (sql: string, params: unknown[] = []) => {
        const result = await query(sql, params);
        if (sql.includes("SET send_started_at = COALESCE") && result.rows.length) {
          refusedAtBoundary = true;
          if (failure === "worker stop") { await f.worker.stop(); return result; }
          const scope = result.rows[0]!;
          f.shepherds.push(...parseShepherds(JSON.stringify([{ workspaceId: scope.workspace_id, userId: scope.user_id,
            grantId: scope.grant_id, participantId: scope.participant_id, identityId: randomUUID(),
            agentId: scope.agent_remote_id, agentName: scope.agent_name, repoId: "42", repo: "acme/repo" }])));
        }
        return result;
      });
    }
    await f.worker.deliver();
    assert.deepEqual(f.callbacks, []);
    if (failure !== "private address") assert.equal(refusedAtBoundary, true);
    const delivery = (await f.database.query("SELECT attempts, send_started_at FROM mcp_chat_event_deliveries WHERE event_id = $1", [eventId])).rows[0]!;
    assert.equal(delivery.attempts, 1, "the actual worker claimed this row");
    assert.equal(delivery.send_started_at, null, "no request left, so no dispatch proof survives");
    // Isolate receipt authorization from the separately tested assignment refusal.
    f.shepherds.splice(0);
    const read = await f.get(eventId, "reader");
    assert.ok(!read.data && !read.detail);
    assert.doesNotMatch(JSON.stringify(read), /never sent provider text/);
  });
}

test("a pre-send retry failure keeps an earlier real dispatch receipt even at the same timestamp", async t => {
  const f = await providerFixture(t);
  const sub = await f.sub("slack.message.created", { channelId: "D0123456789" }, "receipt-retry");
  await f.name("reader");
  await f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId: "receipt-retry",
    fields: { channel: "D0123456789", messageId: "receipt-retry" }, detail: { text: "previously sent provider text" } }));
  f.callback.onSend = async () => { throw new Error("connection lost after observing the request"); };
  await f.worker.deliver();
  const eventId = f.callbacks[0]!.eventId;
  const receipt = (await f.database.query("SELECT send_started_at FROM mcp_chat_event_deliveries WHERE event_id = $1", [eventId])).rows[0]!.send_started_at;
  assert.ok(receipt, "a failure after an actual request keeps dispatch proof");
  const stored = (await f.database.query("SELECT destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id = $1", [sub.id])).rows[0]!;
  const destination = JSON.parse(decryptSecret(stored.destination_ciphertext as string, KEYRING));
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET destination_ciphertext = $2 WHERE id = $1",
    [sub.id, encryptSecret(JSON.stringify({ ...destination, url: "https://127.0.0.1/no-send" }), KEYRING.active)]);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at = $2 WHERE event_id = $1", [eventId, f.clock()]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1);
  assert.deepEqual((await f.database.query("SELECT send_started_at FROM mcp_chat_event_deliveries WHERE event_id = $1", [eventId])).rows[0]!.send_started_at, receipt);
  assert.equal((await f.get(eventId, "reader")).detail.text, "previously sent provider text");
});

for (const moveAt of ["before claim", "before scope check", "before receipt"] as const) {
  test(`a provider fact queued before an in-place workspace move ${moveAt} is never sent`, async t => {
    const f = await providerFixture(t);
    const sub = await f.sub("slack.message.created", { channelId: "D0123456789" }, "queued-move");
    await f.name("reader");
    await f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId: "queued-move",
      fields: { channel: "D0123456789", messageId: "queued-move" }, detail: { text: "queued in the older workspace" } }));
    const eventId = (await f.database.query("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [sub.id])).rows[0]!.event_id as string;
    const query = f.database.query.bind(f.database);
    let moved = false;
    const move = async () => {
      moved = true;
      f.messaging.relayWorkspaceId = "replacement-relay-workspace";
      await query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [f.owner.workspaceId, f.messaging.relayWorkspaceId]);
      await query("UPDATE hosted_relay_participants SET relaycast_workspace_id = $2 WHERE workspace_id = $1", [f.owner.workspaceId, f.messaging.relayWorkspaceId]);
    };
    if (moveAt === "before claim") await move();
    else t.mock.method(f.database, "query", async (sql: string, params: unknown[] = []) => {
      if (!moved && (moveAt === "before scope check" ? sql.includes("SELECT s.grant_id") && sql.includes("AND d.attempts = $4")
        : sql.includes("SET send_started_at = COALESCE"))) await move();
      return query(sql, params);
    });
    await f.worker.deliver();
    assert.equal(moved, true);
    assert.deepEqual(f.callbacks, [], "no old-workspace body crosses into the new callback context");
    assert.equal((await query("SELECT send_started_at FROM mcp_chat_event_deliveries WHERE event_id = $1", [eventId])).rows[0]!.send_started_at, null);
    const read = await f.getUnavailable(eventId, "reader");
    assert.ok(!read.data && !read.detail);
    assert.ok(!(await f.getUnavailable(eventId)).data, "unsent older-workspace facts stay closed to their own agent");
  });
}

for (const renew of [false, true]) {
  test(`moving the binding while its original participant stays put denies old provider reads, renewal=${renew}`, async t => {
    const f = await providerFixture(t);
    const args = { channelId: "D0123456789" };
    await f.sub("slack.message.created", args, "participant-stays");
    await f.name("reader");
    await f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId: "participant-stays",
      fields: { channel: args.channelId, messageId: "participant-stays" }, detail: { text: "old unmoved participant fact" } }));
    await f.worker.deliver();
    const eventId = f.callbacks.at(-1)!.eventId;
    f.messaging.relayWorkspaceId = "replacement-relay-workspace";
    await f.database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [f.owner.workspaceId, f.messaging.relayWorkspaceId]);
    await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id = $2 WHERE workspace_id = $1 AND chat_grant_id IS NOT NULL", [f.owner.workspaceId, f.messaging.relayWorkspaceId]);
    if (renew) await f.sub("slack.message.created", args, "participant-stays", "reader");
    const read = await f.getUnavailable(eventId, "reader");
    assert.ok(!read.data && !read.detail);
    assert.doesNotMatch(JSON.stringify(read), /old unmoved participant fact/);
  });
}

test("a provider claim followed by subscription expiry never opens an unsent fact to a named chat", async t => {
  const f = await providerFixture(t);
  const sub = await f.sub("slack.message.created", { channelId: "D0123456789" }, "claim-expire");
  await f.name("reader");
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack",
    sourceId: "claim-expire", fields: { channel: "D0123456789", messageId: "claim-expire" },
    detail: { text: "provider body that was never sent" } })), [202, { queued: 1 }]);
  const eventId = (await f.database.query<{ event_id: string }>(
    "SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [sub.id])).rows[0]!.event_id;
  const query = f.database.query.bind(f.database);
  let expired = false;
  let claimed: { attempts: number; status: string; send_started_at: Date | null } | undefined;
  let read: Record<string, unknown> | undefined;
  t.mock.method(f.database, "query", async (sql: string, params: unknown[] = []) => {
    if (!expired && sql.includes("SELECT s.grant_id") && sql.includes("AND d.attempts = $4")) {
      expired = true;
      claimed = (await query<{ attempts: number; status: string; send_started_at: Date | null }>(
        "SELECT attempts, status, send_started_at FROM mcp_chat_event_deliveries WHERE event_id = $1 AND subscription_id = $2",
        [eventId, sub.id])).rows[0];
      await query("UPDATE mcp_chat_event_subscriptions SET refresh_before = $2 WHERE id = $1", [sub.id, new Date(+f.clock() - 1)]);
      // The real claim committed, but neither expiry rejection nor handover cleanup has settled yet.
      read = await f.get(eventId, "reader");
    }
    return query(sql, params);
  });
  await f.worker.deliver();
  assert.equal(expired, true);
  assert.deepEqual(claimed, { attempts: 1, status: "sending", send_started_at: null });
  assert.ok(read, "the named read ran between the committed claim and send validation");
  assert.ok(!read.data && !read.detail, "a claim count without a dispatch receipt grants no provider read");
  assert.doesNotMatch(JSON.stringify(read), /provider body that was never sent/);
  assert.deepEqual(f.callbacks, [], "expiry was rechecked before any callback request");
  assert.equal((await query("SELECT send_started_at FROM mcp_chat_event_deliveries WHERE event_id = $1", [eventId])).rows[0]?.send_started_at, null);
});

test("a real handed-over provider copy opens only after that delivery row starts its own send", async t => {
  const f = await providerFixture(t);
  const args = { channelId: "D0123456789" };
  const old = await f.sub("slack.message.created", args, "copy-source");
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId: "handover-copy",
    fields: { channel: args.channelId, messageId: "handover-copy" }, detail: { text: "copy content" } })), [202, { queued: 1 }]);
  f.callback.status = 503;
  await f.worker.deliver();
  const eventId = f.callbacks[0]!.eventId;
  await f.name("reader");
  assert.equal((await f.get(eventId, "reader")).detail.text, "copy content", "the source really attempted its callback");
  const next = await f.sub("slack.message.created", args, "copy-target");
  const target = (await f.database.query<{ id: string; participant_id: string; sender_filter: string | null; agent_name: string }>(
    "SELECT * FROM mcp_chat_event_subscriptions WHERE id = $1", [next.id])).rows[0]!;
  const service = new ChatEvents(f.database, KEYRING, f.clock, true, undefined, f.shepherds);
  // Exercise the real transaction helper used by subscription takeover; do not fabricate a copy or its marker.
  const domain = service as unknown as { handover(tx: SqlExecutor, from: string[], destination: typeof target, now: Date): Promise<void> };
  await f.database.transaction(tx => domain.handover(tx, [old.id], target, f.clock()));
  const copy = (await f.database.query<{ attempts: number; send_started_at: Date | null }>(
    "SELECT attempts, send_started_at FROM mcp_chat_event_deliveries WHERE event_id = $1 AND subscription_id = $2", [eventId, next.id])).rows[0]!;
  assert.equal(copy.attempts, 1, "handover inherited the source attempt count");
  assert.equal(copy.send_started_at, null, "it did not inherit a send receipt");
  const closed = await f.get(eventId, "reader");
  assert.ok(!closed.data && !closed.detail);
  assert.doesNotMatch(JSON.stringify(closed), /copy content/);
  f.callback.status = 202;
  await f.worker.deliver();
  assert.equal(f.callbacks.at(-1)!.path, "/copy-target");
  assert.equal((await f.get(eventId, "reader")).detail.text, "copy content");
});

test("grant-delivery provider reads apply the named reader's repository assignment", async t => {
  const f = await providerFixture(t);
  const ids: Record<string, string> = {};
  for (const repo of ["acme/repo", "acme/other"]) {
    await f.sub("github.pull_request", { repo }, `default-${repo.slice(5)}`);
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { sourceId: repo,
      fields: { repo, pullNumber: 7, event: "pull_request", action: "opened", messageId: repo } })), [202, { queued: 1 }]);
    await f.worker.deliver();
    ids[repo] = f.callbacks.at(-1)!.eventId;
  }
  await f.name("work", "gpt-repo-example");
  const { enrollment } = await f.tool("relay_events_status", {}, "work");
  f.shepherds.push(...parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/repo", repoId: "42" }])));
  assert.equal((await f.get(ids["acme/repo"]!, "work")).data.repo, "acme/repo");
  const outside = await f.rpc("tools/call", { name: "get_event", arguments: { eventId: ids["acme/other"]! } }, "work");
  assert.equal(outside.isError, true);
  assert.doesNotMatch(JSON.stringify(outside), /acme\/other/);
});

test("cursor replay skips delivered and formerly pending shepherd wakes but keeps ordinary history", async t => {
  const f = await shepherdFixture(t);
  const ordinary = "evt_ordinary_replay_after_wakes";
  for (let i = 0; i <= 40; i++) {
    const synthetic = i < 40;
    const id = synthetic ? `evt_shepherd_replay_${i}` : ordinary;
    const payload = { eventId: id, name: "relay.message", timestamp: f.clock().toISOString(), cursor: id,
      data: { agent: f.agent, from: "reconciler", messageId: id, summary: synthetic ? "Reconcile" : "Ordinary message",
        ...(synthetic ? { shepherdWake: true } : {}) }, ...(synthetic ? { detail: { repoId: f.binding.repoId } } : {}) };
    await f.database.query(`INSERT INTO mcp_chat_events (id, grant_id, participant_id, agent_name, created_at, payload, relay_workspace_id)
      VALUES ($1, $2, $3, $4, $5, $6, 'fake-workspace')`, [id, f.owner.grantId, f.binding.participantId, f.agent, f.clock(), payload]);
    await f.database.query(`INSERT INTO mcp_chat_event_deliveries (event_id, subscription_id, status, attempts, next_attempt_at)
      VALUES ($1, $2, $3, 1, $4)`, [id, f.subscription.id, i >= 20 && synthetic ? "pending" : "delivered", f.clock()]);
  }
  // Cancelling retires owed work; an explicit history cursor must not resurrect it as new synthetic turns.
  await f.unsubscribe("shepherd");
  const replacement = await f.rpc("events/subscribe", { name: "relay.message", cursor: "0", delivery: {
    url: "https://connectors.api.openai.com/replay-without-wakes", secret: WEBHOOK_SECRET } }, "work");
  const queued = (await f.database.query<{ event_id: string }>(
    "SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [replacement.id])).rows;
  assert.deepEqual(queued.map(row => row.event_id), [ordinary]);
  assert.equal(replacement.truncated, false);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(event => event.data.messageId), [ordinary]);
});

test("direct recent reads refuse a changed shepherd assignment without advancing the cursor", async t => {
  const f = await shepherdFixture(t);
  await f.sub("github.pull_request", { repo: "acme/repo" }, "direct-recent", "work");
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { sourceId: "direct-recent",
    fields: { repo: "acme/repo", pullNumber: 7, event: "pull_request", action: "opened" } })), [202, { queued: 1 }]);
  const oauth = await f.connection();
  const service = new ChatEvents(f.database, KEYRING, f.clock, true, undefined, f.shepherds);
  const session = chatSessionHash({ _meta: { "openai/session": "work" } }, new Headers());
  const read = () => service.recent(oauth, session, "fake-workspace", { limit: 50, since: "0" });
  assert.equal((await read()).events.length, 1);
  for (const change of [{ agentId: "replacement-agent" }, { agentName: "replacement-name" }, { identityId: randomUUID() },
    { grantId: randomUUID() }, { userId: randomUUID() }, { workspaceId: randomUUID() }]) {
    f.shepherds[0] = { ...f.binding, ...change };
    assert.deepEqual(await read(), { events: [], cursor: "0" }, JSON.stringify(change));
  }
  f.shepherds[0] = f.binding;
  assert.equal((await read()).events.length, 1);
});

test("history binds encrypted messages to the original Relaycast realm at capture, send, gate and ingest", async t => {
  const { enqueueHistory, HistoryPump, HISTORY_CHECK } = await import("../src/shepherd/history.js");
  const { eventRecord, deliveryRequest } = await import("../src/shepherd/history-records.js");
  const f = await shepherdFixture(t);
  const aud = f.config.relayhistoryPublicUrl;
  f.config.relayhistoryAudiences = [aud];
  f.config.introspectSecret = randomUUID();
  const secrets = { gate: randomUUID(), ingest: randomUUID() };
  f.config.shepherdHistorySecrets = secrets;
  f.binding.historySync = "messages";
  const owner = { ...f.binding, organizationId: f.owner.organizationId };
  const original = "fake-workspace";
  const moved = "replacement-workspace";
  const rebind = async (realm:string) => f.database.transaction(async tx => {
    await tx.query("UPDATE workspaces SET relaycast_workspace_id=$1 WHERE id=$2", [realm, owner.workspaceId]);
    await tx.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$1 WHERE id=$2", [realm, owner.participantId]);
  });
  const capture = async (messageId:string) => {
    const record = eventRecord(owner, { name:"relay.message", trustedSender:true, timestamp:f.clock().toISOString(),
      data:{messageId, agent:owner.agentName, senderAgentId:"verified", text:"Realm-specific status"} })!;
    await f.database.transaction(tx => enqueueHistory(tx, f.binding, [record], f.clock(), KEYRING, aud, original));
    return record;
  };
  const rows = async () => (await f.database.query<{status:string; payload_ciphertext:string|null; consumed_at:Date|null}>(
    "SELECT status,payload_ciphertext,consumed_at FROM shepherd_history_outbox")).rows;
  const check = async (token:string, stage:"gate"|"ingest") => {
    const res = await fetch(f.base+HISTORY_CHECK, {method:"POST", headers:{"content-type":"application/json",
      authorization:"Bearer "+secrets[stage]}, body:JSON.stringify({token,aud,stage:stage==="gate" ? "gate" : undefined})});
    return (await res.json() as {active:boolean}).active;
  };
  const checks:boolean[] = [], bodies:string[] = [];
  const pump = new HistoryPump(f.database, f.config, async (_url, init) => {
    const token = new Headers(init?.headers).get("authorization")!.slice(7);
    bodies.push(String(init?.body));
    if (bodies.length === 1) await rebind(moved);
    checks.push(await check(token, "gate"));
    await rebind(moved);
    checks.push(await check(token, "ingest"));
    return new Response(null, {status:403});
  });
  await capture("before-move");
  await rebind(moved);
  await capture("stale-producer");
  assert.equal((await rows()).length, 1);
  await pump.runOnce();
  assert.deepEqual(await rows(), [{status:"refused", payload_ciphertext:null, consumed_at:null}]);
  await rebind(original);
  const legacy = await capture("missing-binding");
  await f.database.query("UPDATE shepherd_history_outbox SET payload_ciphertext=$1 WHERE event_id=$2",
    [encryptSecret(JSON.stringify(legacy), KEYRING.active), legacy.eventId]);
  await pump.runOnce();
  assert.equal(bodies.length, 0);
  const beforeGate = await capture("before-gate");
  await pump.runOnce();
  await rebind(original);
  const beforeIngest = await capture("before-ingest");
  await pump.runOnce();
  assert.deepEqual(bodies, [beforeGate, beforeIngest].map(record => JSON.stringify(deliveryRequest(owner,[record]))));
  assert.deepEqual(checks, [false,false,true,false]);
  assert.equal((await rows()).length, 4);
  assert.ok((await rows()).every(r => r.status==="refused" && !r.payload_ciphertext && !r.consumed_at));
});

test("pinned history captures explicit notes and opted-in trusted DMs before callback", async t => {
  const f = await fixture(t);
  const agent = "gpt-repo-history";
  await f.name("lead", agent);
  await f.name("peer", "test-peer");
  const status = () => f.tool("relay_events_status", {}, "lead");
  const { enrollment, inboxId } = await status();
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "example/repo", repoId: "12" }]));
  assert.ok(binding);
  f.shepherds.push(binding);
  const tool = "save_shepherd_history";
  const available = async (session: string) => (await f.rpc("tools/list", {}, session)).tools.some(
    (entry: { name: string }) => entry.name === tool,
  );
  assert.deepEqual((await status()).session_history, { mode: "disabled" });
  assert.equal(await available("lead"), false);
  const rows = async () => (await f.database.query<{ payload_ciphertext: string }>(
    "SELECT payload_ciphertext FROM shepherd_history_outbox WHERE workspace_id=$1 AND identity_id=$2",
    [binding.workspaceId, binding.identityId],
  )).rows.map(row => decryptSecret(row.payload_ciphertext, KEYRING));
  assert.deepEqual(await rows(), []);
  binding.historySync = "activity";
  assert.equal(await available("lead"), true);
  assert.equal(await available("peer"), false);
  assert.equal((await f.tool("relay_events_status", {}, "peer")).session_history, undefined);
  const activity = (await status()).session_history;
  assert.equal(activity.mode, "activity");
  assert.ok(activity.session_id);
  const note = { kind: "decision", key: "repo-decision-1", summary: "Preserve branch order", source: "review 17" };
  assert.ok((await f.rpc("tools/call", { name: tool, arguments: note }, "peer")).isError);
  const first = await f.tool(tool, note, "lead");
  assert.equal(first.queued, true);
  assert.equal(first.session_id, activity.session_id);
  assert.deepEqual(await f.tool(tool, note, "lead"), first);
  assert.equal((await rows()).filter(row => row.includes(note.summary)).length, 1);
  await f.tool("answer_reply_question", { inboxId, reply: true, audience: "workspace" }, "lead");
  await f.subscribe("history", {}, "lead");
  const send = (text: string) => f.tool("send_relay_message", { to: agent, text }, "peer");
  await send("activity mode excluded");
  await f.worker.runOnce();
  binding.historySync = "messages";
  assert.equal((await status()).session_history.mode, "messages");
  await f.dm(agent, "unverified excluded");
  f.advance();
  await f.worker.runOnce();
  const incoming = "Verified test update";
  let queuedAtCallback = false;
  f.callback.onSend = async event => {
    if (event.data.messageId) queuedAtCallback = (await rows()).some(row => row.includes(incoming));
  };
  await send(incoming);
  f.advance();
  await f.worker.runOnce();
  assert.equal(queuedAtCallback, true);
  const id = f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId;
  const verified = await f.get(id, "lead");
  assert.equal(verified.trustedSender, true);
  await f.tool("send_relay_message", {
    as: agent, automatic_event_id: id, to: verified.data.from, reply_to: verified.data.messageId, text: "Verified response",
  }, "lead");
  await f.tool("send_relay_message", { to: "test-peer", text: "manual send excluded" }, "lead");
  const stored = await rows();
  assert.equal(stored.filter(row => row.includes(incoming)).length, 1);
  assert.equal(stored.filter(row => row.includes("Verified response")).length, 1);
  assert.doesNotMatch(stored.join(" "), /activity mode excluded|unverified excluded|manual send excluded/);
});

test("history requires gate and one body-bound ingest check, rechecks authorization and waits for admission",async t=>{
  const {HistoryPump,HISTORY_CHECK}=await import("../src/shepherd/history.js");
  const {createHash}=await import("node:crypto");
  const f=await fixture(t);
  const aud=f.config.relayhistoryPublicUrl;
  f.config.relayhistoryAudiences=[aud];
  f.config.introspectSecret=randomUUID();
  const secrets={gate:randomUUID(),ingest:randomUUID()};
  f.config.shepherdHistorySecrets=secrets;
  await f.name("lead","gpt-repo-history");
  const {enrollment}=await f.tool("relay_events_status",{},"lead");
  const [pin]=parseShepherds(JSON.stringify([{...enrollment,repo:"example/repo",repoId:"12",historySync:"activity"}]));
  f.shepherds.push(pin!);
  const save=(key:string)=>f.tool("save_shepherd_history",{kind:"decision",summary:"Use exact receipts",source:"test",key},"lead");
  await save("decision-123");
  const otherPump=new HistoryPump(f.database,{...f.config,mcpOAuth:{...f.config.mcpOAuth!,shepherds:[{...pin!,identityId:randomUUID()}]}});
  assert.equal(await otherPump.runOnce(),false);
  await otherPump.stop();
  const check=async (token:string, stage?:string, audience=aud, path=HISTORY_CHECK, credential:string=stage==="gate"?secrets.gate:secrets.ingest)=>{
    const res=await fetch(f.base+path,{method:"POST",headers:{"content-type":"application/json",
      authorization:"Bearer "+credential},body:JSON.stringify({token,aud:audience,stage})});
    return res.json() as Promise<Record<string,unknown>>;
  };
  const attempts:{body:string;token:string}[]=[];
  const outcomes:unknown[]=[];
  const pump=new HistoryPump(f.database,f.config,async (url,init)=>{
    const token=new Headers(init?.headers).get("authorization")!.slice(7);
    const body=String(init?.body);
    attempts.push({body,token});
    const {batch}=JSON.parse(body);
    if(attempts.length===3) {
      // A matching receipt without redemption must not settle the outbox.
      return Response.json({protocolVersion:1,receiptId:"rhr_"+"1".repeat(64),batchId:batch.batch_id,
        acceptedRevisionIds:[batch.records[0].revision_id],unsupportedRevisionIds:[],acceptanceLevel:"durable"},
        {headers:{"x-relay-admission":JSON.stringify({version:1,state:"admitted"})}});
    }
    f.config.shepherdHistoryRequiresMTLS = true;
    assert.equal((await check(token,"gate")).error,"unauthorized");
    assert.equal((await check(token)).error,"unauthorized");
    f.config.shepherdHistoryRequiresMTLS = false;
    assert.equal((await check(token,"gate",aud,HISTORY_CHECK,secrets.ingest)).error,"forbidden");
    assert.equal((await check(token,"gate",aud,HISTORY_CHECK,f.config.introspectSecret!)).error,"unauthorized");
    const wrong=await check(token,"gate","https://wrong.example");
    const early=await check(token);
    const gate=await check(token,"gate");
    assert.equal((await check(token,undefined,aud,HISTORY_CHECK,secrets.gate)).error,"forbidden");
    const used=await check(token);
    const replay=await check(token);
    outcomes.push([url,wrong.active,early.active,gate.active,used.active,replay.active,
      gate.sha256===createHash("sha256").update(body).digest("hex"),used.bytes===Buffer.byteLength(body),
      used.sub===pin!.userId,used.workspace===pin!.workspaceId,typeof gate.email,used.email,used.scope]);
    return Response.json({protocolVersion:1,receiptId:"rhr_"+"1".repeat(64),batchId:batch.batch_id,
      acceptedRevisionIds:[batch.records[0].revision_id],unsupportedRevisionIds:[],acceptanceLevel:"durable"},
      {status:attempts.length===1?202:200,headers:{"x-relay-admission":JSON.stringify({version:1,state:attempts.length===1?"queued":"admitted"})}});
  });
  const stored=async()=> (await f.database.query("SELECT status,payload_ciphertext,token_hash FROM shepherd_history_outbox ORDER BY created_at")).rows;
  await pump.runOnce();
  const expected=[aud+"/v1/delivery/batches",false,false,true,true,false,true,true,true,true,"string",undefined,"shepherd:batch"];
  assert.deepEqual(outcomes,[expected]);
  assert.equal((await stored())[0]?.status,"pending");
  await f.database.query("UPDATE shepherd_history_outbox SET due_at=now()");
  await pump.runOnce();
  assert.deepEqual(outcomes,[expected,expected]);
  assert.equal(attempts[0]?.body,attempts[1]?.body);
  assert.ok(attempts[0]?.token!==attempts[1]?.token);
  assert.deepEqual(await stored(),[{status:"delivered",payload_ciphertext:null,token_hash:null}]);
  for (const mode of ["selected","new"] as const) {
    f.config.defaultSharingMode=mode;
    await save("restricted-"+mode);
    await pump.runOnce();
    assert.equal(attempts.length,2);
  }
  delete f.config.defaultSharingMode;
  const refused = await f.rpc("tools/call", {name:"save_shepherd_history",arguments:{
    kind:"decision",key:"restricted-selected",summary:"Use exact receipts",source:"test"}}, "lead");
  assert.equal(refused.isError,true);
  await save("changed-site");
  f.config.relayhistoryPublicUrl="https://new.example.test";
  f.config.relayhistoryAudiences=[f.config.relayhistoryPublicUrl];
  await pump.runOnce();
  assert.equal(attempts.length,2);
  f.config.relayhistoryPublicUrl=aud;
  f.config.relayhistoryAudiences=[aud];
  await save("decision-456");
  await pump.runOnce();
  assert.equal((await stored()).filter(r=>r.status==="pending" && !r.token_hash).length,1);
  await f.database.query("UPDATE shepherd_history_outbox SET due_at=now()");
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=now()");
  await pump.runOnce();
  assert.equal(attempts.length,3);
  assert.equal((await stored()).filter(r=>r.status==="refused").length,4);
  await pump.stop();
});

test("only an authenticated queued receipt for this batch extends the History retry window", async t => {
  const { HistoryPump, HISTORY_CHECK } = await import("../src/shepherd/history.js");
  const { historyReceiptId } = await import("../src/shepherd/history-records.js");
  const f = await fixture(t);
  const aud = f.config.relayhistoryPublicUrl;
  f.config.relayhistoryAudiences = [aud];
  f.config.introspectSecret = randomUUID();
  const secrets = { gate: randomUUID(), ingest: randomUUID() };
  f.config.shepherdHistorySecrets = secrets;
  await f.name("lead", "gpt-repo-queue");
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  f.shepherds.push(...parseShepherds(JSON.stringify([{
    ...enrollment, repo: "example/repo", repoId: "12", historySync: "activity",
  }])));
  let mode = "queued";
  let agedRedemption: boolean | undefined;
  const requests: string[] = [];
  const tokens = new Set<string>();
  const pump = new HistoryPump(f.database, f.config, async (_url, init) => {
    const token = new Headers(init?.headers).get("authorization")!.slice(7);
    tokens.add(token);
    const body = String(init?.body);
    requests.push(body);
    const request = JSON.parse(body);
    const receiptId = historyReceiptId(f.owner, request);
    for (const stage of ["gate", "ingest"] as const) {
      if (mode === "gate-only" && stage === "ingest") break;
      if (mode === "aged-lease" && stage === "ingest") {
        // A legacy lease may still be live after the capture window closes.
        await f.database.query("UPDATE shepherd_history_outbox SET created_at=now()-interval '24 hours' WHERE status='pending'");
      }
      const response = await fetch(f.base + HISTORY_CHECK, {
        method: "POST", headers: { authorization: "Bearer " + secrets[stage], "content-type": "application/json" },
        body: JSON.stringify({ token, aud, ...(stage === "gate" ? { stage } : {}) }),
      });
      const active = (await response.json() as { active: boolean }).active;
      if (mode === "aged-lease" && stage === "ingest") agedRedemption = active;
      if (!active) throw new Error("inactive");
    }
    if (mode === "delivered") return Response.json({
      protocolVersion: 1, receiptId, batchId: request.batch.batch_id, acceptanceLevel: "durable",
      acceptedRevisionIds: [request.batch.records[0].revision_id], unsupportedRevisionIds: [],
    }, { headers: { "x-relay-admission": '{"version":1,"state":"admitted"}' } });
    const headers = { "x-relay-admission": mode === "bad-header" ? '{"version":2,"state":"queued"}' : '{"version":1,"state":"queued"}' };
    if (mode === "oversized") return new Response(" ".repeat(65537) + JSON.stringify({ receiptId, state: "queued" }), { status: 202, headers });
    return Response.json({
      state: mode === "bad-state" ? "admitted" : "queued",
      receiptId: mode === "other-batch" ? "rhr_" + "0".repeat(64) : receiptId,
    }, { status: mode === "unavailable" ? 503 : 202, headers });
  });
  t.after(() => pump.stop());
  const enqueue = async (key: string) => {
    await f.tool("save_shepherd_history", { kind: "decision", source: "fixture", summary: "Review admission", key }, "lead");
    await f.database.query("UPDATE shepherd_history_outbox SET attempts=11, due_at=now() WHERE status='pending'");
  };
  const forceDue = () => f.database.query("UPDATE shepherd_history_outbox SET due_at=now() WHERE status='pending'");
  const rows = async () => (await f.database.query(`SELECT status,attempts,token_hash IS NULL AS cleared,
    payload_ciphertext IS NOT NULL AS retained, settled_at IS NOT NULL AS settled,
    due_at BETWEEN now()+interval '14 minutes' AND now()+interval '15 minutes' AS backed_off
    FROM shepherd_history_outbox WHERE status='pending'`)).rows;
  await enqueue("valid-queued");
  assert.equal(await pump.runOnce(true), false, "ordinary work deferred during startup");
  assert.equal(requests.length, 0);
  await f.database.query("UPDATE shepherd_history_outbox SET created_at=now()-interval '24 hours'+interval '20 seconds' WHERE status='pending'");
  for (const attempts of [12, 13]) {
    assert.ok(await pump.runOnce(attempts === 12));
    assert.deepEqual(await rows(), [{ status: "pending", attempts, cleared: true, retained: true, settled: false, backed_off: true }]);
    assert.equal(await pump.runOnce(), false);
    await forceDue();
  }
  mode = "delivered";
  assert.ok(await pump.runOnce());
  assert.equal(tokens.size, 3);
  assert.equal(new Set(requests).size, 1);
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_history_outbox WHERE status='delivered' AND payload_ciphertext IS NULL")).rows.length, 1);
  let failures = 0;
  for (const invalid of ["gate-only", "bad-state", "other-batch", "bad-header", "unavailable", "oversized"]) {
    mode = invalid;
    await enqueue("invalid-" + invalid);
    if (mode === "gate-only") {
      await f.database.query("UPDATE shepherd_history_outbox SET attempts=9 WHERE status='pending'");
      const before = (await f.database.query("SELECT now() AS start_at")).rows[0]!.start_at;
      assert.ok(await pump.runOnce());
      const proof = await f.database.query(`SELECT attempts, gate_checked_at IS NOT NULL AS checked,
        consumed_at IS NULL AS unconsumed, token_hash IS NULL AS cleared,
        due_at BETWEEN $1::timestamptz + interval '2560 seconds' AND now() + interval '2560 seconds' AS ordinary
        FROM shepherd_history_outbox WHERE status='pending'`, [before]);
      assert.deepEqual(proof.rows, [{ attempts: 10, checked: true, unconsumed: true, cleared: true, ordinary: true }]);
      await f.database.query("UPDATE shepherd_history_outbox SET attempts=11,due_at=now() WHERE status='pending'");
    }
    assert.ok(await pump.runOnce());
    assert.deepEqual(await rows(), [], invalid);
    assert.equal((await f.database.query(`SELECT 1 FROM shepherd_history_outbox WHERE status='failed' AND attempts=12
      AND token_hash IS NULL AND payload_ciphertext IS NULL AND settled_at IS NOT NULL`)).rows.length, ++failures);
  }
  mode = "aged-lease";
  await enqueue("expired-during-lease");
  assert.ok(await pump.runOnce());
  assert.equal(agedRedemption, false);
  assert.deepEqual(await rows(), []);
  mode = "queued";
  await enqueue("age-limit");
  await pump.runOnce();
  assert.equal((await rows()).length, 1);
  await f.database.query("UPDATE shepherd_history_outbox SET created_at=now()-interval '24 hours',due_at=now() WHERE status='pending'");
  const sent = requests.length;
  assert.equal(await pump.runOnce(), false, "no new lease between hourly sweeps");
  assert.equal(requests.length, sent);
  // New leases require age < 24h, but the hourly purge requires age > 24h.
  // Several PGlite queries can share a millisecond. Move this pending row
  // strictly past the cutoff without waiting for the wall clock to tick.
  const expired = await f.database.query(`UPDATE shepherd_history_outbox SET created_at=created_at-interval '1 second',token_hash='expired-fixture',due_at=now()
    WHERE status='pending' AND attempts=12 AND payload_ciphertext IS NOT NULL RETURNING event_id`);
  assert.equal(expired.rows.length, 1);
  const sweep = new HistoryPump(f.database, f.config, async () => { throw new Error("unexpected send"); });
  assert.equal(await sweep.runOnce(), false);
  assert.deepEqual(await rows(), []);
  assert.deepEqual((await f.database.query(`SELECT status,attempts,settled_at IS NOT NULL AS settled,
    token_hash IS NULL AND payload_ciphertext IS NULL AS cleared FROM shepherd_history_outbox WHERE event_id=$1`,
    [expired.rows[0]!.event_id])).rows, [{ status: "failed", attempts: 12, settled: true, cleared: true }]);
  await sweep.stop();
});

test("History service credentials must be present and independent", async () => {
  const {loadShepherdHistorySecrets: load}=await import("../src/config.js");
  const general=randomUUID(),gate=randomUUID(),ingest=randomUUID();
  const env={RELAYGATE_SHEPHERD_HISTORY_SECRET:gate,RELAYHISTORY_SELFHOST_SHEPHERD_SECRET:ingest};
  assert.deepEqual(load(env,general),{gate,ingest});
  for(const value of [undefined, "", "short", general, gate, " "+general+" ", ingest+" invalid"]) {
    assert.throws(()=>load({...env,RELAYHISTORY_SELFHOST_SHEPHERD_SECRET:value},general),/separate gate/);
  }
  assert.throws(()=>load(env,gate),/separate gate/);
});

test("rotating shepherd wake survives a lost callback ACK without granting early access or extending expiry", async t => {
  const f = await rotatingWakeFixture(t);
  const session = "deduplicating-receiver";
  let early: Awaited<ReturnType<typeof f.requestRpc>>;
  f.callback.onSend = async event => {
    if (event.path !== "/shepherd") return;
    early = await f.requestRpc("tools/call", { name: "get_event", arguments: { eventId: event.eventId } }, session);
    throw new Error("receiver accepted the callback but the ACK was lost");
  };
  const { alias, canonical, reply } = await f.deliver("check delivery");
  assert.equal(early.result.isError, true);
  assert.match(early.result.content[0].text, /delivery pending.*same get_event/);
  await f.deny(session, "send_relay_message", reply);
  const claim = async () => (await f.database.query(`SELECT token_hash, attempt, expires_at, session_hash
    FROM shepherd_wake_claims WHERE event_id=$1`, [canonical])).rows[0]!;
  const first = await claim();
  assert.equal(first.session_hash, null);
  assert.equal(first.attempt, 1);
  f.callback.onSend = async () => {};
  f.advance(5_000);
  // An ordinary key rotation keeps the original alias while the previous key is retained.
  await new ChatEventsWorker({ ...f.worker.options, keyring: {
    active: { id: "next-key", key: Buffer.alloc(32, 9) }, previous: KEYRING.active,
  } }).deliver();
  const retries = f.callbackRequests.filter(r => r.webhookId === canonical);
  assert.equal(retries.length, 2);
  assert.equal(retries[0]!.body, retries[1]!.body);
  assert.deepEqual(await claim(), { ...first, attempt: 2 });
  reply.automatic_event_id = (await f.get(alias, session)).eventId;
  assert.notEqual(reply.automatic_event_id, canonical);
  f.advance(10 * 60_000 - 5_000);
  await f.deny(session, "send_relay_message", reply);
  await f.noNewIdentity();
});

test("rotating shepherd wake retries fail closed after a destination refresh or original expiry", async t => {
  const f = await rotatingWakeFixture(t);
  f.callback.status = 503;
  const initial = await f.deliver("first");
  const { id } = await f.subscribe("shepherd", {}, "work");
  assert.equal(id, f.subscription.id);
  f.callback.status = 202;
  f.advance(5_000);
  await f.worker.deliver();
  assert.equal(f.callbackRequests.filter(r => r.webhookId === initial.canonical).length, 1);
  await f.deny("refreshed", "get_event", { eventId: initial.alias });
  f.callback.status = 503;
  const expired = await f.deliver("second");
  f.callback.status = 202;
  f.advance(10 * 60_000);
  await f.worker.deliver();
  assert.equal(f.callbackRequests.filter(r => r.webhookId === expired.canonical).length, 1);
  await f.deny("late", "get_event", { eventId: expired.alias });
});

test("rotating shepherd wake does not revive an old alias if the event is ingested again after retention", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical } = await f.deliver("retained message");
  f.advance(11 * 60_000);
  await f.database.transaction(async tx => {
    await tx.query("CREATE TEMP TABLE wake_replay ON COMMIT DROP AS SELECT * FROM mcp_chat_events WHERE id=$1", [canonical]);
    await tx.query("DELETE FROM mcp_chat_events WHERE id=$1", [canonical]);
    await tx.query("INSERT INTO mcp_chat_events SELECT * FROM wake_replay");
    // Real re-ingestion starts a new journal position with no observations
    // from the retained-away event. The payload ID alone cannot revive them.
    await tx.query(`UPDATE mcp_chat_events SET wake_started_at=NULL,wake_read_at=NULL,
      wake_reply_reserved_at=NULL,wake_reply_message_id=NULL,wake_stalled_at=NULL WHERE id=$1`, [canonical]);
    await tx.query("INSERT INTO mcp_chat_event_deliveries(event_id,subscription_id,next_attempt_at) VALUES ($1,$2,$3)",
      [canonical, f.subscription.id, f.clock()]);
  });
  await f.worker.deliver();
  const copies = f.callbackRequests.filter(row => row.webhookId === canonical);
  assert.equal(copies.length, 2);
  const newAlias = JSON.parse(copies[1]!.body).eventId;
  assert.notEqual(newAlias, alias);
  await f.deny("retained", "get_event", { eventId: alias });
  assert.notEqual((await f.get(newAlias, "new-receiver")).eventId, canonical);
});

test("rotating shepherd wake waits for a replacement pin without burning attempts and reads mentions only", async t => {
  const f = await rotatingWakeFixture(t);
  const named = f.world.agents.get(f.agent)!;
  const human = f.world.addAgent("human-sender");
  human.type = "human";
  await f.cast.createChannel(named.token, "support");
  await f.cast.joinChannel(human.token, "support");
  f.binding.wakeSubscriptionIds = ["sub_" + "a".repeat(32)];
  await f.cast.postChannelMessage({ token: human.token, text: "addressed", channel: "support", idempotencyKey: randomUUID() });
  f.world.deliveries.at(-1)!.reason = "mention";
  await f.worker.runOnce();
  await f.worker.deliver();
  assert.equal(f.callbacks.filter(c => c.name === "relay.channel_message").length, 0);
  const pending = await f.database.query(`SELECT d.status,d.attempts FROM mcp_chat_event_deliveries d
    JOIN mcp_chat_events e ON e.id=d.event_id WHERE d.subscription_id=$1 AND e.payload->>'name'='relay.channel_message'`,[f.subscription.id]);
  assert.deepEqual(pending.rows, [{ status: "pending", attempts: 0 }]);
  f.binding.wakeSubscriptionIds = [f.subscription.id];
  await f.worker.deliver();
  const callbacks = f.callbacks.filter(c => c.name === "relay.channel_message");
  assert.equal(callbacks.length, 1);
  const event = await f.get(callbacks[0]!.eventId, "mention-wake");
  assert.equal(event.data.addressed, "mention");
  assert.equal(event.replyMode, "never");
  await f.deny("mention-wake", "send_relay_message", { as: f.agent, to: human.name, text: "no",
    reply_to: event.data.messageId, automatic_event_id: event.eventId });
});

for (const provider of [false, true]) for (const route of ["after send", "queued then refresh", "never refreshed", "same participant moved"] as const) {
  test(`workspace isolation ${provider ? "provider" : "relay message"}: ${route}`, async t => {
    const f = await providerFixture(t);
    const args = { channelId: "D0123456789" };
    const subscribe = () => provider ? f.sub("slack.message.created", args, "isolation") : f.subscribe("isolation");
    const sub = await subscribe();
    const body = `workspace-isolation-${provider}-${route}`;
    if (provider) await f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId: body,
      fields: { channel: args.channelId, messageId: body }, detail: { text: body } }));
    else { const sent = await f.dm(DEFAULT_AGENT, body); f.world.messages.get(sent.message.id)!.created_at = f.clock().toISOString(); await f.tool("get_recent_events"); }
    const eventId = (await f.database.query<{id:string}>("SELECT id FROM mcp_chat_events WHERE check_subscription_id IS NULL ORDER BY created_at DESC LIMIT 1")).rows[0]!.id;
    if (route === "after send") await f.worker.deliver();
    const sentBefore = f.callbacks.length;
    f.messaging.relayWorkspaceId = "isolation-B";
    await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1", [f.owner.workspaceId, "isolation-B"]);
    if (route !== "never refreshed") await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$2 WHERE workspace_id=$1", [f.owner.workspaceId,"isolation-B"]);
    if (route === "queued then refresh" || route === "after send") await subscribe();
    const service = new ChatEvents(f.database, KEYRING, f.clock, true);
    const oauth = await f.connection();
    assert.equal(await service.getEvent(oauth, null, "isolation-B", eventId), null, "own read cannot cross the live workspace");
    assert.deepEqual((await service.recent(oauth, null, "isolation-B", {limit:50,since:"0"})).events, []);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, sentBefore, "no message content is sent after the move");
    if (route !== "after send") {
      const row = (await f.database.query("SELECT status,send_started_at FROM mcp_chat_event_deliveries WHERE event_id=$1 AND subscription_id=$2", [eventId,sub.id])).rows[0]!;
      assert.equal(row.status, "failed", "withheld rows must not pin the cursor");
      assert.equal(row.send_started_at,null);
    }
    await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1", [f.owner.workspaceId]);
    await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='fake-workspace' WHERE workspace_id=$1", [f.owner.workspaceId]);
    f.messaging.relayWorkspaceId = "fake-workspace";
    const back = await service.getEvent(oauth, null, "fake-workspace", eventId);
    assert.equal(Boolean(back && "data" in back), !provider || route === "after send", "only actually delivered provider facts reopen; messages reopen");
    await f.worker.deliver();
    assert.equal(f.callbacks.length,sentBefore,"a withheld wake never revives on move back");
  });
}


for (const value of [null,"","   "]) test(`workspace isolation unknown live binding ${JSON.stringify(value)} defers without attempts`,async t=>{
 const f=await providerFixture(t);const sub=await f.sub("slack.message.created",{channelId:"D0123456789"},"unknown");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",fields:{channel:"D0123456789"},sourceId:"unknown"}));
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2,relaycast_api_key_ciphertext=CASE WHEN $2::text IS NULL THEN NULL ELSE relaycast_api_key_ciphertext END WHERE id=$1",[f.owner.workspaceId,value]);
 await f.worker.deliver();assert.equal(f.callbacks.length,0);
 const row=(await f.database.query("SELECT status,attempts,next_attempt_at,send_started_at FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!;
 assert.equal(row.status,"pending");assert.equal(row.attempts,0);assert.equal(row.send_started_at,null);assert.equal(+new Date(row.next_attempt_at as string | Date),+f.clock()+60_000);
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace',relaycast_api_key_ciphertext=$2 WHERE id=$1",[f.owner.workspaceId,encryptSecret("rk_fake",KEYRING.active)]);
 f.advance(60_000);await f.worker.deliver();assert.equal(f.callbacks.length,1);
});


test("workspace isolation stale subscriptions cannot wake new provider facts before refresh",async t=>{
 const f=await providerFixture(t);const args={channelId:"D0123456789"};
 await f.sub("slack.message.created",args,"stale-provider");
 f.messaging.relayWorkspaceId="provider-B";
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1",[f.owner.workspaceId,"provider-B"]);
 await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$2 WHERE workspace_id=$1",[f.owner.workspaceId,"provider-B"]);
 const publish=(sourceId:string)=>f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId,fields:{channel:args.channelId}}));
 assert.deepEqual(await publish("stale-B"),[202,{queued:0}]);await f.worker.deliver();assert.equal(f.callbacks.length,0);
 await f.sub("slack.message.created",args,"stale-provider");assert.deepEqual(await publish("fresh-B"),[202,{queued:1}]);
 await f.worker.deliver();assert.equal(f.callbacks.length,1);
});

test("workspace isolation provider withholding survives unsubscribe and cursor replay",async t=>{
 const f=await providerFixture(t);const args={channelId:"D0123456789"};const sub=await f.sub("slack.message.created",args,"withheld");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"withheld",fields:{channel:args.channelId}}));
 const id=(await f.database.query("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!.event_id as string;
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='withheld-B' WHERE id=$1",[f.owner.workspaceId]);await f.worker.deliver();
 await f.database.query("DELETE FROM mcp_chat_event_subscriptions WHERE id=$1",[sub.id]);
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
 await f.rpc("events/subscribe",{name:"slack.message.created",arguments:args,cursor:"0",delivery:{url:"https://connectors.api.openai.com/withheld-replay",secret:WEBHOOK_SECRET}});
 await f.worker.deliver();assert.equal(f.callbacks.length,0);
 assert.equal(await new ChatEvents(f.database,KEYRING,f.clock,true).getEvent(await f.connection(),null,"fake-workspace",id),null);
 assert.equal((await f.database.query("SELECT count(*)::int AS n FROM mcp_chat_event_deliveries WHERE event_id=$1",[id])).rows[0]!.n,0);
});

test("workspace isolation successful provider delivery elsewhere survives withholding and subscription cleanup",async t=>{
 const f=await providerFixture(t);const args={channelId:"D0123456789"};
 const first=await f.sub("slack.message.created",args,"delivered-first");const second=await f.sub("slack.message.created",args,"withheld-second");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"delivered-elsewhere",fields:{channel:args.channelId}}));
 await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE subscription_id=$1",[second.id,new Date(+f.clock()+60_000)]);
 await f.worker.deliver();assert.equal(f.callbacks.length,1);const id=f.callbacks[0]!.eventId;
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='elsewhere-B' WHERE id=$1",[f.owner.workspaceId]);f.advance(60_000);await f.worker.deliver();
 assert.ok((await f.database.query("SELECT withheld_after_move_at,provider_delivered_at FROM mcp_chat_events WHERE id=$1",[id])).rows[0]!.withheld_after_move_at);
 await f.database.query("DELETE FROM mcp_chat_event_subscriptions WHERE id=ANY($1::text[])",[[first.id,second.id]]);
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
 assert.ok(await new ChatEvents(f.database,KEYRING,f.clock,true).getEvent(await f.connection(),null,"fake-workspace",id));
});

test("workspace isolation Relay messages received before rebind refresh are history, never later wakes",async t=>{
 const f=await fixture(t);await f.subscribe("relay-stale");
 f.messaging.relayWorkspaceId="relay-B";await f.database.query("UPDATE workspaces SET relaycast_workspace_id='relay-B' WHERE id=$1",[f.owner.workspaceId]);
 await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='relay-B' WHERE workspace_id=$1",[f.owner.workspaceId]);
 const sent=await f.dm(DEFAULT_AGENT,"while subscription stale");f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
 await f.worker.runOnce();assert.equal(f.callbacks.length,0);
 f.advance(10_000);await f.subscribe("relay-stale");await f.worker.runOnce();assert.equal(f.callbacks.length,0);
 const fresh=await f.dm(DEFAULT_AGENT,"after refreshed binding");f.world.messages.get(fresh.message.id)!.created_at=f.clock().toISOString();
 await f.worker.runOnce();assert.equal(f.callbacks.length,1);assert.equal(f.callbacks[0]!.data.messageId,fresh.message.id);
});


for (const boundary of ["scope", "dispatch"] as const) test(`workspace isolation binding becomes unknown before ${boundary}: claim refunded`,async t=>{
 const f=await providerFixture(t);const sub=await f.sub("slack.message.created",{channelId:"D0123456789"},"unknown-claim");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"unknown-claim",fields:{channel:"D0123456789"}}));
 const query=f.database.query.bind(f.database);let changed=false;
 t.mock.method(f.database,"query",async(sql:string,params:unknown[]=[])=>{
   if(!changed && (boundary==="scope" ? sql.includes("SELECT s.grant_id") && sql.includes("AND d.attempts = $4") : sql.includes("SET send_started_at = COALESCE"))){
     changed=true;await query("UPDATE workspaces SET relaycast_workspace_id='' WHERE id=$1",[f.owner.workspaceId]);
   }
   return query(sql,params);
 });
 await f.worker.deliver();assert.equal(changed,true);assert.equal(f.callbacks.length,0);
 const row=(await query("SELECT status,attempts,send_started_at FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!;
 assert.equal(row.status,"pending");assert.equal(row.attempts,0);assert.equal(row.send_started_at,null);
});

test("workspace isolation unknown binding defers only until subscription expiry",async t=>{
 const f=await providerFixture(t);const sub=await f.sub("slack.message.created",{channelId:"D0123456789"},"unknown-expiry");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"unknown-expiry",fields:{channel:"D0123456789"}}));
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='' WHERE id=$1",[f.owner.workspaceId]);
 await f.worker.deliver();await f.database.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1",[sub.id,f.clock()]);
 f.advance(60_000);await f.worker.deliver();
 const row=(await f.database.query("SELECT status,attempts FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!;
 assert.equal(row.status,"failed");assert.equal(row.attempts,0);assert.equal(f.callbacks.length,0);
});


test("workspace isolation legacy subscription needs refresh without inventing an event origin",async t=>{
 const f=await providerFixture(t);const args={channelId:"D0123456789"};const sub=await f.sub("slack.message.created",args,"legacy-realm");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"legacy-realm",fields:{channel:args.channelId}}));
 await f.database.query("UPDATE mcp_chat_event_subscriptions SET relay_workspace_id=NULL WHERE id=$1",[sub.id]);
 await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id=NULL WHERE grant_id=$1",[f.owner.grantId]);
 await f.worker.deliver();assert.equal(f.callbacks.length,0);
 assert.equal((await f.database.query("SELECT attempts FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!.attempts,0);
 await f.sub("slack.message.created",args,"legacy-realm");f.advance(60_000);await f.worker.deliver();assert.equal(f.callbacks.length,1);
 const row=(await f.database.query("SELECT relay_workspace_id,provider_relay_workspace_id FROM mcp_chat_events WHERE id=$1",[f.callbacks[0]!.eventId])).rows[0]!;
 assert.equal(row.relay_workspace_id,null,"a refresh never rewrites historical origin");assert.equal(row.provider_relay_workspace_id,"fake-workspace");
});


test("workspace isolation fresh Relay messages resume on a return without waking intervening history",async t=>{
 const f=await fixture(t);await f.subscribe("return-fresh");
 const old=await f.dm(DEFAULT_AGENT,"old unread message in A");f.world.messages.get(old.message.id)!.created_at=f.clock().toISOString();
 f.messaging.relayWorkspaceId="return-B";await f.database.query("UPDATE workspaces SET relaycast_workspace_id='return-B' WHERE id=$1",[f.owner.workspaceId]);
 await f.worker.runOnce();assert.equal(f.callbacks.length,0);
 f.advance(10_000);f.messaging.relayWorkspaceId="fake-workspace";await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
 await f.worker.runOnce();assert.equal(f.callbacks.length,0);
 f.advance();const fresh=await f.dm(DEFAULT_AGENT,"fresh after return");f.world.messages.get(fresh.message.id)!.created_at=f.clock().toISOString();
 await f.worker.runOnce();assert.equal(f.callbacks.length,1);assert.equal(f.callbacks[0]!.data.messageId,fresh.message.id);
});


test("workspace isolation settles a distant retry immediately and releases its owed cursor",async t=>{
 const f=await providerFixture(t);const args={channelId:"D0123456789"};const sub=await f.sub("slack.message.created",args,"distant-retry");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"distant-retry",fields:{channel:args.channelId}}));
 await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE subscription_id=$1",[sub.id,new Date(+f.clock()+2*86_400_000)]);
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='retry-B' WHERE id=$1",[f.owner.workspaceId]);await f.worker.deliver();
 const row=(await f.database.query("SELECT status,attempts FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!;
 assert.equal(row.status,"failed");assert.equal(row.attempts,0);assert.equal(f.callbacks.length,0);
 await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='retry-B' WHERE workspace_id=$1",[f.owner.workspaceId]);f.messaging.relayWorkspaceId="retry-B";
 const renewed=await f.sub("slack.message.created",args,"distant-retry");assert.equal(renewed.cursor,"1");
});


for (const route of ["after send", "queued then refresh", "never refreshed", "same participant moved"] as const) {
 test(`workspace isolation rotating wake: ${route}`,async t=>{
  const f=await rotatingWakeFixture(t);const text="rotating-origin-A";
  await f.tool("send_relay_message",{to:f.agent,text},"peer");
  const message=[...f.world.messages.values()].find(row=>row.text===text)!;message.created_at=f.clock().toISOString();
  await f.tool("get_recent_events",{},"work");
  const canonical=(await f.database.query("SELECT id FROM mcp_chat_events WHERE payload->'data'->>'messageId'=$1",[message.id])).rows[0]!.id as string;
  let alias:string|undefined, replyId:string|undefined;
  if(route==="after send"){
   await f.worker.deliver();alias=f.callbacks.at(-1)!.eventId;
   replyId=(await f.get(alias,"moving-wake-receiver")).eventId;
   assert.notEqual(replyId,canonical);
  }
  const before=f.callbacks.length;
  f.messaging.relayWorkspaceId="wake-B";await f.database.query("UPDATE workspaces SET relaycast_workspace_id='wake-B' WHERE id=$1",[f.owner.workspaceId]);
  if(route!=="never refreshed") await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='wake-B' WHERE workspace_id=$1",[f.owner.workspaceId]);
  if(route==="after send" || route==="queued then refresh") await f.subscribe("shepherd",{},"work");
  await f.worker.deliver();assert.equal(f.callbacks.length,before);
  await f.deny("work","get_event",{eventId:canonical});
  if(alias){
   await f.deny("moving-wake-receiver","get_event",{eventId:alias});
   await f.deny("moving-wake-receiver","send_relay_message",{automatic_event_id:replyId,as:f.agent,to:"test-peer",reply_to:message.id,text:"must stay closed"});
  }else assert.equal((await f.database.query("SELECT count(*)::int AS n FROM shepherd_wake_claims WHERE event_id=$1",[canonical])).rows[0]!.n,0);
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
  await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='fake-workspace' WHERE workspace_id=$1",[f.owner.workspaceId]);f.messaging.relayWorkspaceId="fake-workspace";
  assert.equal((await f.get(canonical,"work")).data.text,text,"the canonical message opens to its own identity after return");
  await f.noNewIdentity();
 });
}

test("workspace isolation rotating aliases refuse unknown-origin reads and replies independently of delivery proof",async t=>{
 const f=await rotatingWakeFixture(t);const {alias,canonical,reply}=await f.deliver("read-boundary-proof");
 await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id=NULL WHERE id=$1",[canonical]);
 await f.deny("origin-receiver","get_event",{eventId:alias});
 assert.equal((await f.database.query("SELECT session_hash FROM shepherd_wake_claims WHERE event_id=$1",[canonical])).rows[0]!.session_hash,null);
 await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id='fake-workspace' WHERE id=$1",[canonical]);
 reply.automatic_event_id=(await f.get(alias,"origin-receiver")).eventId;
 await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id=NULL WHERE id=$1",[canonical]);
 await f.deny("origin-receiver","send_relay_message",reply);
 assert.equal((await f.database.query("SELECT replied_at FROM shepherd_wake_claims WHERE event_id=$1",[canonical])).rows[0]!.replied_at,null);
});

for(const origin of [null,"another-relay-workspace"]) test(`workspace isolation cannot issue a rotating alias for origin ${origin}`,async t=>{
 const f=await rotatingWakeFixture(t);const {canonical}=await f.deliver("issue-boundary-proof");
 await f.database.query("DELETE FROM shepherd_wake_claims WHERE event_id=$1",[canonical]);
 await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id=$2 WHERE id=$1",[canonical,origin]);
 await f.database.query("UPDATE mcp_chat_event_deliveries SET status='sending' WHERE event_id=$1",[canonical]);
 const row=(await f.database.query<{event_id:string;event_seq:string;subscription_id:string;destination_ciphertext:string;attempts:number;cursor:string}>(`
   SELECT (p.seq-1)::text AS cursor,d.event_id,p.seq::text AS event_seq,d.subscription_id,s.destination_ciphertext,d.attempts
   FROM mcp_chat_event_deliveries d JOIN mcp_chat_event_positions p ON p.event_id=d.event_id
   JOIN mcp_chat_event_subscriptions s ON s.id=d.subscription_id WHERE d.event_id=$1`,[canonical])).rows[0]!;
 const {issueWake}=await import("../src/mcp/chatgpt-events/shepherd-wake.js");
 assert.equal(await issueWake(f.database,f.binding,"fake-workspace",row,f.clock(),KEYRING),null);
 assert.equal((await f.database.query("SELECT count(*)::int AS n FROM shepherd_wake_claims WHERE event_id=$1",[canonical])).rows[0]!.n,0);
});

async function reportFixture(t: test.TestContext) {
  const f = await rotatingWakeFixture(t);
  f.binding.mode = "lead";
  const peer = f.world.agents.get("test-peer")!;
  const ledger = async (command: Record<string, unknown>) =>
    (await f.tool("shepherd_ledger", command, "work")).task;
  const task = await ledger({ action: "create", workKey: "receipt", title: "Progress", source: "request",
    doneWhen: "Check independent evidence", nextStep: "Verify", owner: { id: peer.id, name: "test-peer" } });
  const taskId = task.id;
  const read = () => ledger({ action: "get", taskId });
  const progress = (sequence: number, fields = {}) =>
    JSON.stringify({ taskId, generation: 1, sequence, status: "active", note: "Checking", ...fields });
  const reserve = async () => ledger({ action: "reserve_dispatch", taskId, revision: (await read()).revision });
  let parent: string | undefined;
  const sent = async () => {
    const current = await read();
    const { message_id } = await f.tool("send_relay_message", { to: current.owner_agent_name,
      text: current.details.dispatch.manualRoot + "\nCheck progress" }, "work");
    parent = message_id;
    return ledger({ action: "receipt", taskId, revision: current.revision, dispatchId: current.details.dispatch.id,
      delivery: "sent", messageId: message_id, note: "Accepted by Relay" });
  };
  const threaded = (text: string) => f.deliver(text, true, parent);
  return { ...f, ledger, taskId, peer, read, progress, reserve, sent, threaded };
}

test("manual receipt verifies the exact lead DM and dispatch before settling uncertainty", async t => {
  const f = await reportFixture(t);
  const reservation = await f.reserve();
  const { id, manualRoot } = reservation.details.dispatch;
  assert.equal(manualRoot, "Task " + f.taskId + ", generation 1, dispatch " + id + ".");
  const held = await f.ledger({ action:"receipt", taskId:f.taskId, revision:reservation.revision,
    dispatchId:id, delivery:"uncertain", note:"Verify first" });
  const sent = { action:"receipt", taskId:f.taskId, revision:held.revision, dispatchId:id,
    delivery:"sent", note:"Receipt from Relay" };
  const deny = (messageId:string) => f.deny("work", "shepherd_ledger", {...sent, messageId});
  const send = async (text:string, to="test-peer", session="work", reply_to?:string) =>
    (await f.tool("send_relay_message", {to,text,reply_to}, session)).message_id;
  await deny("123");
  for (const text of ["Unrelated", manualRoot.replace(id,randomUUID()), manualRoot.replace(f.taskId,randomUUID()),
    manualRoot.replace("generation 1","generation 2"), "Quoted\n"+manualRoot]) await deny(await send(text));
  await f.name("other-worker","test-other");
  await deny(await send(manualRoot,"test-other"));
  await deny(await send(manualRoot,f.agent,"peer"));
  await f.worker.runOnce(); // drain the peer-authored negative case
  const root = await send(manualRoot);
  await deny(await send(manualRoot,"test-peer","work",root));
  assert.equal((await f.read()).revision, held.revision);
  f.binding.mode = "observe"; // read-only reconciliation on handback
  await f.consent(false);
  const confirmed = await f.ledger({...sent,messageId:root});
  await f.consent(true);
  f.binding.mode = "lead";
  assert.equal(confirmed.details.dispatch.state,"sent");
  assert.equal(confirmed.details.dispatch.manualProof,undefined);
  const unrelated = await send("Another thread");
  await f.deliver(f.progress(1),true,unrelated);
  assert.equal((await f.read()).revision,confirmed.revision);
  await f.deliver(f.progress(1),true,root);
  assert.equal((await f.read()).details.sequence,1);
});

test("manual receipt after worker departure settles only the historical root and permits reassignment", async t => {
  const f = await reportFixture(t);
  const reservation = await f.reserve();
  const {id, manualRoot} = reservation.details.dispatch;
  const send = async (text:string) => (await f.tool("send_relay_message", {to:"test-peer",text}, "work")).message_id;
  const unrelated = await send("Unrelated");
  const root = await send(manualRoot);
  const held = await f.ledger({action:"receipt",taskId:f.taskId,revision:reservation.revision,
    dispatchId:id,delivery:"uncertain",note:"Verify first"});
  // The report was sent while still a member but arrives after departure.
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(1),reply_to:root},"peer");
  await f.database.query("DELETE FROM hosted_relay_participants WHERE agent_remote_id=$1", [f.peer.id]);
  const sent = {action:"receipt",taskId:f.taskId,revision:held.revision,dispatchId:id,
    delivery:"sent",note:"Confirmed historical send"};
  await f.deny("work","shepherd_ledger",{...sent,messageId:unrelated});
  const confirmed = await f.ledger({...sent,messageId:root});
  assert.equal(confirmed.details.dispatch.state,"sent");
  await f.worker.runOnce();
  assert.equal((await f.read()).details.sequence,0);
  const event = (await f.database.query<{id:string}>(`SELECT id FROM mcp_chat_events
    WHERE participant_id=$1 AND payload->'data'->>'threadId'=$2`, [f.binding.participantId,root])).rows[0];
  assert.ok(event);
  await f.deny("work","shepherd_report",{eventId:event.id});
  f.advance(16*60_000);
  await new ShepherdReconciler(f.database,f.shepherds,undefined,f.worker.options).runOnce(f.clock());
  const task = await f.read();
  assert.equal(task.revision,confirmed.revision);
  assert.equal([...f.world.messages.values()].filter(m=>m.thread_id===root && m.agent_id===f.binding.agentId).length,0);
  await f.name("replacement","test-next");
  const replacement = f.world.agents.get("test-next")!;
  const moved = await f.ledger({action:"reassign",taskId:f.taskId,revision:confirmed.revision,
    owner:{id:replacement.id,name:"test-next"},note:"Original worker left"});
  assert.equal(moved.details.generation,2);
  assert.equal(moved.details.dispatch,undefined);
});

test("manual legacy receipt stays reconcilable without automatic progress or reminders", async t => {
  const f = await reportFixture(t);
  const reserved = await f.reserve();
  await f.database.query("UPDATE shepherd_tasks SET details=details #- '{dispatch,manualRoot}' WHERE task_id=$1",[f.taskId]);
  const {message_id} = await f.tool("send_relay_message",{to:"test-peer",text:"Earlier dispatch"},"work");
  const old = await f.ledger({action:"receipt",taskId:f.taskId,revision:reserved.revision,
    dispatchId:reserved.details.dispatch.id,delivery:"sent",note:"Reconciled",messageId:message_id});
  const {canonical} = await f.deliver(f.progress(1),true,message_id);
  assert.equal((await f.read()).revision,old.revision);
  f.advance(16*60_000);
  await new ShepherdReconciler(f.database,f.shepherds,undefined,f.worker.options).runOnce(f.clock());
  assert.equal((await f.read()).revision,old.revision);
  assert.equal([...f.world.messages.values()].filter(m=>m.thread_id===message_id && m.agent_id===f.binding.agentId).length,0);
  const restored = await f.tool("shepherd_report",{eventId:canonical},"work");
  assert.equal(restored.state,"active");
});

test("worker report ingestion verifies assignment before callback, keeps rotating chats read-only and awaits review", async t => {
  const f = await reportFixture(t);
  await f.deliver(f.progress(1)); // assigned alone is insufficient
  assert.equal((await f.read()).details.sequence, 0);
  await f.reserve();
  await f.deliver(f.progress(1)); // no confirmed dispatch yet
  assert.equal((await f.read()).details.sequence, 0);
  const sent = await f.sent();
  await f.deliver(f.progress(1)); // standalone reports never update a manual assignment
  assert.equal((await f.read()).revision, sent.revision);
  const { alias, canonical, reply } = await f.threaded(f.progress(1));
  const update = await f.read();
  assert.equal(update.details.sequence, 1);
  assert.equal(update.state, "active");
  assert.equal(update.revision, sent.revision + 1);
  const wake = await f.get(alias, "worker-wake");
  assert.equal(wake.trustedSender, false);
  assert.equal(wake.replyMode, "notes-only");
  assert.equal((await f.get(canonical, "work")).trustedSender, false);
  await f.deny("worker-wake", "send_relay_message", { ...reply, automatic_event_id: wake.eventId });
  await f.deny("work", "send_relay_message", reply);
  await f.deny("worker-wake", "shepherd_report", { eventId: canonical });
  await f.deny("worker-wake", "shepherd_ledger", { action: "get", taskId: f.taskId });
  await f.deny("work", "shepherd_report", { eventId: canonical });
  await f.threaded(f.progress(1, { status: "done" }));
  await f.threaded(f.progress(2, { generation: 2 }));
  await f.threaded(f.progress(2, { senderId: f.peer.id, messageId: "fake" }));
  await f.deliver(f.progress(2), false);
  assert.equal((await f.read()).revision, update.revision);
  await f.tool("send_relay_message", { to: f.agent, reply_to: sent.details.dispatch.receipt,
    text: f.progress(2, { status: "done" }) }, "peer");
  await f.worker.runOnce();
  const reviewed = await f.read();
  assert.equal(reviewed.state, "review");
  assert.equal(reviewed.details.sequence, 2);
  assert.equal(reviewed.details.verifiedAt, undefined);
  await f.threaded(f.progress(3));
  assert.equal((await f.read()).revision, reviewed.revision);
  const evidence = await f.tool("shepherd_evidence", { kind: "report", taskId: f.taskId }, "work");
  assert.equal(evidence.items.length, 2);
  await f.noNewIdentity();
});

test("worker report ingestion preserves ordinary delivery and rolls back on audit failure", async t => {
  const f = await reportFixture(t);
  await f.reserve();
  const sent = await f.sent();
  f.binding.mode = "observe";
  const observed = await f.deliver(f.progress(1));
  const wake = await f.get(observed.alias, "observe-worker");
  const journal = await f.get(observed.canonical, "work");
  assert.equal(wake.trustedSender, true);
  assert.equal(wake.replyMode, "answer");
  assert.equal(journal.trustedSender, true);
  assert.equal(journal.replyMode, "never");
  assert.equal((await f.read()).revision, sent.revision);
  f.binding.mode = "lead";
  const bad = await f.deliver(f.progress(1).slice(0, -1));
  assert.equal((await f.get(bad.alias, "malformed")).trustedSender, false);
  const ordinary = await f.deliver("ordinary coordination");
  assert.equal((await f.get(ordinary.alias, "normal")).trustedSender, true);
  await f.database.query(`CREATE FUNCTION refuse_report() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN IF NEW.action = 'report' THEN RAISE EXCEPTION 'audit unavailable'; END IF; RETURN NEW; END $$`);
  await f.database.query("CREATE TRIGGER refuse_report BEFORE INSERT ON shepherd_history FOR EACH ROW EXECUTE FUNCTION refuse_report()");
  const failed = await f.threaded(f.progress(1));
  assert.equal((await f.get(failed.alias, "audit-outage")).trustedSender, false);
  assert.equal((await f.read()).revision, sent.revision);
  await f.database.query("DROP TRIGGER refuse_report ON shepherd_history");
  const restored = await f.tool("shepherd_report", { eventId: failed.canonical }, "work");
  assert.equal(restored.state, "active");
  assert.equal((await f.read()).revision, sent.revision + 1);
});

test("worker report ingestion cannot follow a reassigned worker or an uncertain dispatch", async t => {
  const f = await reportFixture(t);
  const reservation = await f.reserve();
  const uncertain = await f.ledger({ action: "receipt", taskId: f.taskId, revision: reservation.revision,
    dispatchId: reservation.details.dispatch.id, delivery: "uncertain", note: "Receipt missing" });
  await f.deliver(f.progress(1));
  assert.equal((await f.read()).revision, uncertain.revision);
  await f.sent();
  await f.name("replacement", "test-next");
  const next = f.world.agents.get("test-next")!;
  const moved = await f.ledger({ action: "reassign", taskId: f.taskId, revision: (await f.read()).revision,
    owner: { id: next.id, name: "test-next" }, note: "Transfer" });
  await f.reserve();
  const accepted = await f.sent();
  await f.deliver(f.progress(2, { generation: moved.details.generation }));
  assert.equal((await f.read()).revision, accepted.revision);
  await f.tool("send_relay_message", { to: f.agent, reply_to: accepted.details.dispatch.receipt, text: f.progress(1, { generation: moved.details.generation }) }, "replacement");
  await f.worker.runOnce();
  assert.equal((await f.read()).details.sequence, 1);
});

test("worker report ingestion requires both grant scopes and the enrolled active subscription at intake", async t => {
  const f = await reportFixture(t);
  await f.reserve();
  const sent = await f.sent();
  const pinned = f.binding.wakeSubscriptionIds;
  f.binding.wakeSubscriptionIds = ["sub_" + "0".repeat(32)];
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(1),reply_to:sent.details.dispatch.receipt},"peer");
  await f.worker.runOnce();
  assert.equal((await f.read()).revision, sent.revision);
  f.binding.wakeSubscriptionIds = pinned;
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(2),reply_to:sent.details.dispatch.receipt},"peer");
  await f.database.query("UPDATE mcp_oauth_grants SET scopes=ARRAY['relay:events'] WHERE id=$1", [f.owner.grantId]);
  await f.worker.runOnce();
  await f.database.query("UPDATE mcp_oauth_grants SET scopes=ARRAY['relay:events','relay:mcp'] WHERE id=$1", [f.owner.grantId]);
  await f.worker.runOnce();
  assert.equal((await f.read()).revision, sent.revision);
  await f.threaded(f.progress(3));
  assert.equal((await f.read()).details.sequence, 3);
});

test("worker report ingestion binds a native worker to its ready, confirmed launch only", async t => {
  const f = await rotatingWakeFixture(t);
  f.binding.mode = "lead";
  const { task } = await f.tool("shepherd_ledger", { action: "create", workKey: "launch", title: "Check worker",
    source: "test", doneWhen: "Verification", nextStep: "Check" }, "work");
  const launch = randomUUID();
  const worker = f.world.addAgent("native-worker", {});
  await f.database.query(`INSERT INTO relay_spawns(id,workspace_id,user_id,authority_hash,relaycast_workspace_id,
    actor_id,idempotency_hash,request_hash,agent_name,cli,node_id,state,audit)
    VALUES ($1,$2,$3,'test','fake-workspace','leader','once','request','native-worker','codex','node','reserved','[]')`,
    [launch, f.owner.workspaceId, f.owner.userId]);
  await f.database.query("UPDATE relay_tasks SET spawn_id=$1,owner_spawn_id=$1 WHERE id=$2", [launch, task.id]);
  await f.database.query("UPDATE shepherd_tasks SET details=jsonb_set(details,'{dispatch}',$1) WHERE task_id=$2",
    [JSON.stringify({ kind: "spawn", id: randomUUID(), state: "sent", receipt: launch }), task.id]);
  const report = async (sequence: number) => {
    await f.dm(f.agent, JSON.stringify({ taskId: task.id, generation: 1, sequence, status: "active", note: "Starting" }),
      "native-worker");
    await f.worker.runOnce();
    return (await f.tool("shepherd_ledger", { action: "get", taskId: task.id }, "work")).task.details.sequence;
  };
  await f.database.query("UPDATE relay_spawns SET state='ready',worker_id=$1,task_unconfirmed=true WHERE id=$2", [worker.id,launch]);
  assert.equal(await report(1), 0);
  await f.database.query("UPDATE relay_spawns SET task_unconfirmed=false WHERE id=$1", [launch]);
  assert.equal(await report(2), 2);
  await f.database.query("UPDATE relay_spawns SET state='released' WHERE id=$1", [launch]);
  assert.equal(await report(3), 2);
});

async function followUpFixture(t: test.TestContext) {
  const f = await reportFixture(t);
  await f.reserve();
  const sent = await f.sent();
  const parent = sent.details.dispatch.receipt;
  const reconciler = new ShepherdReconciler(f.database, f.shepherds, undefined, f.worker.options);
  const run = () => reconciler.runOnce(f.clock());
  const replies = () => [...f.world.messages.values()].filter(m => m.thread_id === parent);
  return { ...f, run, replies, parent };
}

test("lead follow-up uses only the verified assignment thread, honors cadence and escalates after two", async t => {
  const f = await followUpFixture(t);
  f.advance(14*60_000);
  await f.run();
  assert.equal(f.replies().length, 0);
  f.advance(60_000);
  await Promise.all([f.run(), f.run()]);
  assert.equal(f.replies().length, 1);
  const [reply] = f.replies();
  assert.equal(reply!.agent_id, f.binding.agentId);
  assert.ok(reply!.text.includes(f.taskId));
  assert.ok(!reply!.text.includes("Check independent evidence"));
  assert.equal((await f.read()).details.followUps, 1);
  f.advance(15*60_000);
  await f.run();
  assert.equal(f.replies().length, 2);
  assert.equal((await f.read()).details.followUps, 2);
  f.advance(15*60_000);
  await f.run();
  assert.equal(f.replies().length, 2);
  const wakes = await f.database.query("SELECT details->>'reason' AS reason FROM shepherd_history WHERE task_id=$1 AND action='wake' ORDER BY recorded_at", [f.taskId]);
  assert.deepEqual(wakes.rows.map(row => row.reason), ["check_follow_up","check_follow_up","escalate"]);
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(1),reply_to:f.parent},"peer");
  await f.worker.runOnce();
  assert.equal((await f.read()).details.followUps, 0);
});

test("lead follow-up never replays an ambiguous send", async t => {
  const f = await followUpFixture(t);
  f.world.failNext("POST", "/v1/messages/"+f.parent+"/replies", 503, {after:true});
  f.advance(15*60_000);
  await f.run();
  assert.equal(f.replies().length, 1);
  assert.ok((await f.read()).details.pendingFollowUp);
  f.advance(15*60_000);
  await f.run();
  assert.equal(f.replies().length, 1);
  assert.equal((await f.read()).details.followUps, 0);
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(1),reply_to:f.parent},"peer");
  await f.worker.runOnce();
  assert.equal((await f.read()).details.pendingFollowUp, undefined);
});

test("lead follow-up refuses observation, missing consent, human or stale assignment and rechecks before commit", async t => {
  const f = await followUpFixture(t);
  f.advance(15*60_000);
  const retry = async () => {
    await f.database.query("UPDATE shepherd_tasks SET next_wake_at=$1 WHERE task_id=$2", [f.clock(), f.taskId]);
    await f.run();
    assert.equal(f.replies().length, 0);
    assert.equal((await f.read()).details.pendingFollowUp, undefined);
  };
  f.binding.mode = "observe";
  await retry();
  f.binding.mode = "lead";
  await f.consent(false);
  await retry();
  const reminders = await f.database.query("SELECT details->>'reason' AS reason FROM shepherd_history WHERE task_id=$1 AND action='wake'", [f.taskId]);
  assert.deepEqual(reminders.rows.map(row => row.reason), ["follow_up", "follow_up"]);
  await f.consent(true);
  const id = f.peer.id;
  f.peer.id = "replacement";
  await retry();
  f.peer.id = id;
  const author = f.world.messages.get(f.parent)!;
  author.agent_id = id;
  await retry();
  author.agent_id = f.binding.agentId;
  const original = author.text;
  author.text = "Unrelated conversation";
  await retry();
  author.text = original;
  f.messaging.onRequest = async path => {
    if (path.endsWith("/messages")) {
      await f.database.query("UPDATE mcp_chat_reply_preferences SET reply=false WHERE participant_id=$1", [f.binding.participantId]);
    }
  };
  await retry();
  await f.consent(true);
  f.messaging.onRequest = async () => {};
  await f.database.query("DELETE FROM hosted_relay_participants WHERE agent_remote_id=$1", [id]);
  await retry();
  await f.database.query(`INSERT INTO person_identities (id,workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,token_ciphertext)
    VALUES ($1,$2,$3,'fake-workspace','test-peer',$4,'unused')`, [randomUUID(), f.owner.workspaceId, f.owner.userId, id]);
  await retry();
});


for (const staleFirst of [false, true]) test(`workspace isolation stale subscription cannot poison a valid provider delivery: stale first=${staleFirst}`, async t => {
  const f = await providerFixture(t), args = {channelId:"D0123456789"};
  const valid = await f.sub("slack.message.created", args, "valid-realm");
  const stale = await f.sub("slack.message.created", args, "stale-realm");
  await f.post(eventEnvelope(f.owner.workspaceId, {name:"slack.message.created",provider:"slack",sourceId:"shared-unsent",fields:{channel:args.channelId}}));
  // Refresh only the second instruction in B, then return before either delivery is attempted.
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id='stale-B' WHERE id=$1", [f.owner.workspaceId]);
  await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='stale-B' WHERE workspace_id=$1", [f.owner.workspaceId]);
  f.messaging.relayWorkspaceId="stale-B"; await f.sub("slack.message.created", args, "stale-realm");
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1", [f.owner.workspaceId]);
  await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='fake-workspace' WHERE workspace_id=$1", [f.owner.workspaceId]);
  f.messaging.relayWorkspaceId="fake-workspace";
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE subscription_id=$1", [stale.id,new Date(+f.clock()-(staleFirst?2000:1000))]);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE subscription_id=$1", [valid.id,new Date(+f.clock()-(staleFirst?1000:2000))]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(c=>c.subscriptionHeader),[valid.id]);
  const id=f.callbacks[0]!.eventId;
  const event=(await f.database.query("SELECT withheld_after_move_at FROM mcp_chat_events WHERE id=$1",[id])).rows[0]!;
  assert.equal(event.withheld_after_move_at,null,"a stale instruction never closes the shared fact");
  assert.ok(await new ChatEvents(f.database,KEYRING,f.clock,true).getEvent(await f.connection(),null,"fake-workspace",id));
  assert.equal((await f.database.query("SELECT disposition FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[stale.id])).rows[0]!.disposition,"relay_workspace_moved");
});

test("workspace isolation upgrade seeds matching live instructions and sends the next message without refresh", async t => {
  const f=await fixture(t);const sub=await f.subscribe("upgrade-live");
  // Existing routine plus callback: real Control grant, participant, tenancy and credential shapes.
  await f.database.query("INSERT INTO grok_bot_routines(grant_id,credentials_ciphertext) VALUES($1,$2)",[f.owner.grantId,encryptSecret("{}",KEYRING.active)]);
  await beforeWorkspaceIsolation(f.database);
  assert.deepEqual(await migrate(f.database),["0161_mcp_event_workspace_isolation.sql"]);
  assert.equal((await f.database.query("SELECT relay_workspace_id FROM mcp_chat_event_subscriptions WHERE id=$1",[sub.id])).rows[0]!.relay_workspace_id,"fake-workspace");
  assert.equal((await f.database.query("SELECT relay_workspace_id FROM grok_bot_routines WHERE grant_id=$1",[f.owner.grantId])).rows[0]!.relay_workspace_id,"fake-workspace");
  const sent=await f.dm(DEFAULT_AGENT,"next message after plain upgrade");f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
  await f.worker.runOnce();assert.equal(f.callbacks.length,1);assert.equal(f.callbacks[0]!.data.messageId,sent.message.id);
  assert.deepEqual(await migrate(f.database),[],"a second migration pass changes no rows");
  const counts=async()=>({subscriptions:(await f.database.query("SELECT count(*)::int AS n FROM mcp_chat_event_subscriptions WHERE relay_workspace_id IS NOT NULL")).rows[0]!.n,
    routines:(await f.database.query("SELECT count(*)::int AS n FROM grok_bot_routines WHERE relay_workspace_id IS NOT NULL")).rows[0]!.n});
  assert.deepEqual(await counts(),{subscriptions:1,routines:1});
  const before=(await f.database.query("SELECT ctid::text,relay_workspace_id,relay_rebound_at FROM mcp_chat_event_subscriptions ORDER BY id")).rows;
  const routineBefore=(await f.database.query("SELECT ctid::text,relay_workspace_id,relay_rebound_at FROM grok_bot_routines ORDER BY grant_id")).rows;
  const seed=readFileSync(new URL("../migrations/0161_mcp_event_workspace_isolation.sql",import.meta.url),"utf8").split("-- BEGIN MATCHING INSTRUCTION SEED")[1]!.split("-- END MATCHING INSTRUCTION SEED")[0]!;
  await f.database.exec(seed);await f.database.exec(seed);
  assert.deepEqual((await f.database.query("SELECT ctid::text,relay_workspace_id,relay_rebound_at FROM mcp_chat_event_subscriptions ORDER BY id")).rows,before,"repeating seed rewrites zero callback rows");
  assert.deepEqual((await f.database.query("SELECT ctid::text,relay_workspace_id,relay_rebound_at FROM grok_bot_routines ORDER BY grant_id")).rows,routineBefore,"repeating seed rewrites zero routine rows");
});

test("workspace isolation first verified refresh of an unknown instruction does not turn intervening messages into history",async t=>{
  const f=await fixture(t);await f.subscribe("first-refresh");
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET relay_workspace_id=NULL WHERE grant_id=$1",[f.owner.grantId]);
  const sent=await f.dm(DEFAULT_AGENT,"before first known snapshot");f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
  f.advance(10_000);await f.subscribe("first-refresh");await f.worker.runOnce();
  assert.equal(f.callbacks.length,1);assert.equal(f.callbacks[0]!.data.messageId,sent.message.id);
  assert.equal((await f.database.query("SELECT relay_rebound_at FROM mcp_chat_event_subscriptions WHERE grant_id=$1",[f.owner.grantId])).rows[0]!.relay_rebound_at,null);
});

test("workspace isolation legacy originless queued message is closed and settled without inventing provenance",async t=>{
  const f=await fixture(t);const sub=await f.subscribe("legacy-queued");
  const sent=await f.dm(DEFAULT_AGENT,"queued before origin metadata");f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
  await f.tool("get_recent_events");const row=(await f.database.query<{event_id:string}>("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!;
  await beforeWorkspaceIsolation(f.database);await migrate(f.database);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE event_id=$1",[row.event_id,new Date(+f.clock()+86_400_000)]);
  await f.worker.deliver();assert.equal(f.callbacks.length,0);await f.getUnavailable(row.event_id);
  const delivery=(await f.database.query("SELECT status,disposition,attempts FROM mcp_chat_event_deliveries WHERE event_id=$1",[row.event_id])).rows[0]!;
  assert.deepEqual(delivery,{status:"failed",disposition:"event_origin_unknown",attempts:0});
  const realm=(await f.database.query("SELECT relay_workspace_id FROM mcp_chat_events WHERE id=$1",[row.event_id])).rows[0]!.relay_workspace_id;
  assert.equal(realm,null);
  const renewed=await f.rpc("events/subscribe",{name:"relay.message",delivery:{url:"https://connectors.api.openai.com/legacy-queued",secret:WEBHOOK_SECRET}});
  assert.equal(renewed.cursor,"1","settled unknown historical rows do not hold the subscription cursor");
});

test("workspace isolation source-rebind race refuses journaling and History capture",async t=>{
 const f=await fixture(t);const agent="gpt-repo-history-peer-audit";
 await f.name("lead",agent);const {enrollment}=await f.tool("relay_events_status",{},"lead");
 const [b]=parseShepherds(JSON.stringify([{...enrollment,repo:"example/repo",repoId:"12",historySync:"messages"}]));f.shepherds.push(b!);
 await f.subscribe("history-peer-audit",{},"lead");
 await f.tool("answer_reply_question",{inboxId:b!.participantId,reply:true,audience:"own"},"lead");
 const sender=f.world.addAgent("history-old-realm-owner",{});
 await f.database.query(`INSERT INTO desktop_relay_identities(id,workspace_id,organization_id,user_id,relaycast_workspace_id,source_id,agent_name,agent_remote_id,address,token_ciphertext)
   VALUES($1,$2,$3,$4,'fake-workspace',$5,$6,$7,'test@desktop',$8)`,[randomUUID(),f.owner.workspaceId,f.owner.organizationId,f.owner.userId,randomUUID(),sender.name,sender.id,encryptSecret(sender.token,KEYRING.active)]);
 const body="original-A body captured after live binding becomes B";
 const sent=await f.dm(agent,body,sender.name);f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
 let changed=false;
 f.messaging.onRequest=async path=>{
   if(changed || path!=="/v1/deliveries")return;changed=true;
   f.messaging.relayWorkspaceId="history-race-B";
   await f.database.query("UPDATE workspaces SET relaycast_workspace_id='history-race-B' WHERE id=$1",[f.owner.workspaceId]);
   await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='history-race-B' WHERE workspace_id=$1",[f.owner.workspaceId]);
   await f.subscribe("history-peer-audit",{},"lead");
 };
 await f.worker.runOnce();assert.equal(changed,true);assert.equal(f.callbacks.length,0);
 const rows=(await f.database.query("SELECT event_id FROM shepherd_history_outbox WHERE identity_id=$1",[b!.identityId])).rows;
 assert.equal(rows.length,0,"A text must not enter History after the live source became B");
 assert.equal((await f.database.query("SELECT id FROM mcp_chat_events WHERE payload->'data'->>'messageId'=$1",[sent.message.id])).rows.length,0,"do not acknowledge or journal a source read that lost its binding");
});


for(const live of [null,"","different-workspace"]) test(`workspace isolation upgrade leaves disagreeing or unknown instructions unset: ${JSON.stringify(live)}`,async t=>{
  const f=await fixture(t);const sub=await f.subscribe("upgrade-untrusted");
  await f.database.query("INSERT INTO grok_bot_routines(grant_id,credentials_ciphertext) VALUES($1,$2)",[f.owner.grantId,encryptSecret("{}",KEYRING.active)]);
  await beforeWorkspaceIsolation(f.database);
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2,relaycast_api_key_ciphertext=CASE WHEN $2::text IS NULL THEN NULL ELSE relaycast_api_key_ciphertext END WHERE id=$1",[f.owner.workspaceId,live]);
  await migrate(f.database);
  assert.equal((await f.database.query("SELECT relay_workspace_id FROM mcp_chat_event_subscriptions WHERE id=$1",[sub.id])).rows[0]!.relay_workspace_id,null);
  assert.equal((await f.database.query("SELECT relay_workspace_id FROM grok_bot_routines WHERE grant_id=$1",[f.owner.grantId])).rows[0]!.relay_workspace_id,null);
  await f.worker.deliver();assert.equal(f.callbacks.length,0);
});



test("workspace isolation rebound report cannot bypass canonical event read",async t=>{
 const f=await fixture(t);const name="gpt-repo-peer-audit";
 await f.name("lead",name);await f.name("worker","peer-audit-worker");
 const {enrollment}=await f.tool("relay_events_status",{},"lead");
 f.shepherds.push(...parseShepherds(JSON.stringify([{...enrollment,repo:"example/repo",repoId:"12"}])));
 await f.subscribe("peer-audit",{},"lead");
 const owner=(await f.database.query<{agent_remote_id:string}>("SELECT agent_remote_id FROM hosted_relay_participants WHERE agent_name='peer-audit-worker'")).rows[0]!;
 const {task}=await f.tool("shepherd_ledger",{action:"create",workKey:"peer-audit",title:"Progress",source:"test",doneWhen:"Evidence",nextStep:"Verify",owner:{id:owner.agent_remote_id,name:"peer-audit-worker"}},"lead");
 const report={taskId:task.id,generation:1,sequence:1,status:"done",note:"report from original Relay realm"};
 await f.tool("send_relay_message",{to:name,text:JSON.stringify(report)},"worker");await f.worker.runOnce();
 const eventId=f.callbacks.find(c=>c.path==="/peer-audit" && !c.data.identityCheck)!.eventId;
 f.messaging.relayWorkspaceId="peer-audit-B";
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='peer-audit-B' WHERE id=$1",[f.owner.workspaceId]);
 await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='peer-audit-B' WHERE workspace_id=$1",[f.owner.workspaceId]);
 const read=await f.rpc("tools/call",{name:"get_event",arguments:{eventId}},"lead");assert.equal(read.isError,true);
 const applied=await f.rpc("tools/call",{name:"shepherd_report",arguments:{eventId}},"lead");
 assert.equal(applied.isError,true,JSON.stringify(applied));
 assert.equal((await f.tool("shepherd_ledger",{action:"get",taskId:task.id},"lead")).task.revision,task.revision);
 f.messaging.relayWorkspaceId="fake-workspace";
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
 await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='fake-workspace' WHERE workspace_id=$1",[f.owner.workspaceId]);
 assert.equal((await f.tool("shepherd_report",{eventId},"lead")).state,"review","original fact reopens only when the connection returns");

});




for(const route of ["replacement","delete-old","create-in-B"] as const) test(`workspace isolation no replay of withheld message through ${route}`,async t=>{
 const f=await fixture(t);const old=await f.subscribe("old-move");const sent=await f.dm(DEFAULT_AGENT,"withheld original message");
 f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();await f.tool("get_recent_events");
 const id=(await f.database.query<{event_id:string}>("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[old.id])).rows[0]!.event_id;
 const move=async(realm:string)=>{f.messaging.relayWorkspaceId=realm;await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1",[f.owner.workspaceId,realm]);await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$2 WHERE workspace_id=$1",[f.owner.workspaceId,realm]);};
 await move("replay-B");await f.worker.deliver();f.advance(10_000);
 if(route==="create-in-B")await f.subscribe("replacement-move");
 await move("fake-workspace");f.advance(10_000);
 await f.rpc("events/subscribe",{name:"relay.message",cursor:"0",delivery:{url:"https://connectors.api.openai.com/replacement-move",secret:WEBHOOK_SECRET}});
 if(route==="delete-old")await f.unsubscribe(old.id);
 await f.worker.deliver();assert.equal(f.callbacks.length,0,"an older cursor cannot revive a withheld message for another callback");
 assert.equal((await f.get(id)).data.text,"withheld original message","own historical read remains open after return");
});

test("workspace isolation decision and durable mark use the same binding snapshot",async t=>{
 const f=await providerFixture(t);const sub=await f.sub("slack.message.created",{channelId:"D0123456789"},"atomic-move");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"atomic-move",fields:{channel:"D0123456789"}}));
 const id=(await f.database.query<{event_id:string}>("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!.event_id;
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='atomic-B' WHERE id=$1",[f.owner.workspaceId]);
 const transact=f.database.transaction.bind(f.database);let returned=false;
 t.mock.method(f.database,"transaction",async(run:any)=>transact(tx=>run({...tx,query:async(sql:string,args:unknown[]=[])=>{
   const result=await tx.query(sql,args);
   if(!returned && sql.includes("AS subscribed")){
     returned=true;await tx.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
   }
   return result;
 }})));
 await f.worker.deliver();assert.equal(returned,true,"interleave return after the move-decision statement");assert.equal(f.callbacks.length,0);
 assert.ok((await f.database.query("SELECT withheld_after_move_at FROM mcp_chat_events WHERE id=$1",[id])).rows[0]!.withheld_after_move_at);
 assert.equal(await new ChatEvents(f.database,KEYRING,f.clock,true).getEvent(await f.connection(),null,"fake-workspace",id),null);
});

test("workspace isolation unread pre-move message cannot wake a new instruction after return",async t=>{
 const f=await fixture(t);await f.subscribe("original-unread");const sent=await f.dm(DEFAULT_AGENT,"unread before move");
 f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
 for(const realm of ["unread-B","fake-workspace"]){
   f.messaging.relayWorkspaceId=realm;await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1",[f.owner.workspaceId,realm]);
   await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$2 WHERE workspace_id=$1",[f.owner.workspaceId,realm]);
 }
 f.advance(10_000);await f.subscribe("replacement-unread");await f.worker.runOnce();assert.equal(f.callbacks.length,0);
 const id=(await f.database.query<{id:string}>("SELECT id FROM mcp_chat_events WHERE payload->'data'->>'messageId'=$1",[sent.message.id])).rows[0]!.id;
 assert.equal((await f.get(id)).data.text,"unread before move");
 f.advance(10_000);const fresh=await f.dm(DEFAULT_AGENT,"fresh after connection returned");f.world.messages.get(fresh.message.id)!.created_at=f.clock().toISOString();
 await f.worker.runOnce();assert.equal(f.callbacks.length,1);assert.equal(f.callbacks[0]!.data.messageId,fresh.message.id);
});


test("workspace isolation connection cutoff records actual moves and survives unknown intervals",async t=>{
 const f=await fixture(t);
 const move=(realm:string|null)=>f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2,relaycast_api_key_ciphertext=CASE WHEN $2::text IS NULL THEN NULL ELSE $3 END WHERE id=$1",[f.owner.workspaceId,realm,encryptSecret("rk_fake",KEYRING.active)]);
 const state=async()=>(await f.database.query<{mcp_relay_last_workspace_id:string|null;mcp_relay_wake_after:Date|null}>("SELECT mcp_relay_last_workspace_id,mcp_relay_wake_after FROM workspaces WHERE id=$1",[f.owner.workspaceId])).rows[0]!;
 await move(null);await move("fake-workspace");assert.equal((await state()).mcp_relay_wake_after,null,"a transient unknown binding is not a move");
 await move("");await move("cutoff-B");const left=await state();assert.equal(left.mcp_relay_last_workspace_id,"cutoff-B");assert.ok(left.mcp_relay_wake_after);
 await move(null);await move("fake-workspace");const back=await state();assert.equal(back.mcp_relay_last_workspace_id,"fake-workspace");assert.ok(+new Date(back.mcp_relay_wake_after!)>=+new Date(left.mcp_relay_wake_after!));
});

// The real publisher package builds these V2 envelopes. Storage setup below covers
// all catalogue events without claiming the separately staged public subscribe port.
async function publishedProviderFixture(t: test.TestContext, name: string, args: Record<string, unknown>) {
  const f = await providerFixture(t);
  await f.name("work");
  await f.subscribe("published", {}, "work");
  const entry = MCP_EVENT_REGISTRY.get(name)!;
  await f.database.query(`UPDATE mcp_chat_event_subscriptions SET event_name = $2, arguments = $3,
    created_at = '2020-01-01T00:00:00Z' WHERE grant_id = $1`, [f.owner.grantId, name, entry.parseFilters(args)]);
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id = $2 WHERE id = $1", [f.owner.workspaceId, PUBLISHED_WORKSPACE]);
  await f.database.query(`INSERT INTO integration_connections (id, workspace_id, provider, auth_mode, status, credentials_ciphertext, account_id)
    VALUES ($1, $2, $3, 'oauth2', 'ready', 'v2.unused', $4)`, [PUBLISHED_CONNECTION, f.owner.workspaceId, entry.providerId, PUBLISHED_CONNECTION]);
  return f;
}

const publishedIdentities = JSON.parse(readFileSync(new URL("./fixtures/mcp-events/published-030-identities.json", import.meta.url), "utf8")) as { version: string; cases: Record<string, { sourceId: string; match: Record<string, unknown>; arguments: Record<string, unknown> }> };
const publishedWorkflowIdentity = JSON.parse(readFileSync(new URL("./fixtures/mcp-events/published-040-workflow.json", import.meta.url), "utf8")) as {
  sourceId: string; match: Record<string, unknown>; arguments: Record<string, unknown>; recordRefId: string;
};

for (const row of PUBLISHED_EVENT_FIXTURES) for (const variant of ["oversized", "degenerate"]) {
  test(`published 0.4.0 ${row.name} ${variant} crosses Control's verified V2 seam`, async t => {
    const text = variant === "oversized" ? '文😀"\\\n'.repeat(30_000) : row.name === "slack.message.created" ? " \t\n " : "";
    const { entry, event, wire } = await publishedEnvelope(row.name, row.make(text));
    const f = await publishedProviderFixture(t, row.name, row.args);
    assert.equal(publishedIdentities.version, "0.3.0");
    const identity = row.name === "github.workflow_run" ? publishedWorkflowIdentity : publishedIdentities.cases[row.name]!;
    assert.ok(identity, "each event has an explicit identity fixture");
    assert.deepEqual(entry.parseFilters(row.args), identity.arguments, "published canonical subscription arguments");
    assert.equal(event.sourceId, identity.sourceId, "published source identity");
    for (const field of new Set(entry.filters.flatMap(rule => rule.fields)))
      assert.deepEqual(event.match[field], identity.match[field], `published match field ${field}`);
    assert.ok(entry.matches(entry.parseFilters(row.args), wire.fields));
    assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
    assert.deepEqual(await f.post(wire), [202, { queued: 0 }], "transport retry deduplicates");
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 1);
    const wake = f.callbacks[0]!;
    assert.equal(wake.name, row.name);
    assert.equal("detail" in wake, false);
    assert.equal("recordRef" in wake, false);
    assert.deepEqual(wake.data, { ...wire.fields, summary: wire.summary, agent: NAMED, ...(wire.truncated ? { truncated: true } : {}) });
    const read = await f.get(wake.eventId, "work");
    assert.deepEqual(read.detail, wire.detail);
    assert.deepEqual(read.recordRef, wire.recordRef);
    if (row.name === "github.workflow_run") {
      assert.equal(read.recordRef.id, publishedWorkflowIdentity.recordRefId);
      assert.equal(read.detail.workflow.name, variant === "oversized" ? null : text);
      assert.equal(read.detail.truncated === true, variant === "oversized");
      assert.equal(read.data.truncated, undefined, "workflow-name detail omission must not mark the wake fields");
    }
    else {
      assert.equal(read.recordRef.id, event.sourceId);
      assert.equal(read.recordRef.path, `/${entry.providerId}/record`);
    }
    assert.equal(Buffer.from(JSON.stringify(read)).toString("utf8"), JSON.stringify(read), "no malformed UTF-16 reaches jsonb");
    if (row.name === "slack.message.created" && variant === "degenerate") assert.equal(wire.summary, "New Slack message");
  });
}

for (const name of ["github.pull_request", "slack.message.created"]) for (const over of [false, true]) {
  test(`published 0.4.0 ${name} exact UTF-8 detail boundary ${over ? "above" : "at"} 65536 reaches reads`, async t => {
    const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === name)!;
    const entry = MCP_EVENT_REGISTRY.get(name)!;
    let actor = "";
    const source = (text: string) => {
      const input = row.make(text);
      if (actor) input.payload.sender = { login: actor };
      return input;
    };
    const bytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value));
    const copies = name === "github.pull_request" ? 2 : 1;
    let baseline = (await publishedEnvelope(name, source("x"))).wire.detail;
    if ((65_536 - bytes(baseline)) % copies) {
      actor = "k";
      baseline = (await publishedEnvelope(name, source("x"))).wire.detail;
    }
    const size = 1 + (65_536 - bytes(baseline)) / copies;
    assert.ok(Number.isInteger(size));
    const text = "文".repeat(Math.floor(size / 3)) + "x".repeat(size % 3) + (over ? "文" : "");
    const { wire } = await publishedEnvelope(name, source(text));
    assert.ok(bytes(wire.detail) <= 65_536);
    if (!over) assert.equal(bytes(wire.detail), 65_536);
    assert.ok(text.startsWith(String(wire.detail.text)));
    const f = await publishedProviderFixture(t, name, row.args);
    assert.ok(entry.matches(entry.parseFilters(row.args), wire.fields));
    assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 1);
    assert.deepEqual((await f.get(f.callbacks[0]!.eventId, "work")).detail, wire.detail);
  });
}

test("published 0.4.0 seam preserves reference/depth limits and permanent malformed-field errors", async t => {
  const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === "github.pull_request")!;
  const { wire } = await publishedEnvelope(row.name, row.make("Body"));
  const f = await publishedProviderFixture(t, row.name, row.args);
  const nested = (depth: number): unknown => depth ? { value: nested(depth - 1) } : "leaf";
  // Envelope root at zero: `detail` is at one, then 63 object edges reach the leaf at 64.
  assert.deepEqual(await f.post({ ...wire, detail: nested(64) }), [400, { error: "invalid_request" }]);
  assert.deepEqual(await f.post({ ...wire, name: "future.event", detail: nested(64) }), [400, { error: "invalid_request" }], "permanent depth error wins over retryable unknown event");
  assert.deepEqual(await f.post({ ...wire, fields: { ...wire.fields, truncated: true } }), [400, { error: "invalid_request" }]);
  assert.deepEqual(await f.post({ ...wire, recordRef: { url: "x".repeat(4_097) } }), [400, { error: "invalid_request" }]);
  const recordRef = { id: "i".repeat(512), url: "x".repeat(4_094) + "😀", path: "/original/path" };
  assert.equal(recordRef.url.length, 4_096);
  assert.deepEqual(await f.post({ ...wire, detail: nested(63), recordRef }), [202, { queued: 1 }]);
  await f.worker.deliver();
  const read = await f.get(f.callbacks[0]!.eventId, "work");
  assert.deepEqual(read.recordRef, recordRef);
  assert.deepEqual(read.detail, nested(63));
});

for (const name of ["jira.issue", "jira.comment", "notion.page.updated"]) {
  test(`published 0.4.0 ${name} projected deep content or reference loss remains readable`, async t => {
    const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === name)!;
    let nested: Record<string, unknown> = { type: "text", text: "Deep note" };
    for (let i = 0; i < 16; i++) nested = { type: "bulletList", content: [{ type: "listItem", content: [nested] }] };
    const input = row.make({ type: "doc", version: 1, content: [nested] });
    const url = "https://notion.so/" + "文😀".repeat(1_500);
    if (name === "notion.page.updated") input.payload.url = url;
    const { wire } = await publishedEnvelope(name, input);
    const f = await publishedProviderFixture(t, name, row.args);
    assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
    await f.worker.deliver();
    const read = await f.get(f.callbacks[0]!.eventId, "work");
    assert.deepEqual(read.detail, wire.detail);
    assert.deepEqual(read.recordRef, wire.recordRef);
    if (name === "notion.page.updated") {
      assert.equal(read.recordRef.url, undefined);
      assert.equal(read.data.truncated, true);
      assert.ok(JSON.stringify(read.detail).includes(url));
    } else {
      assert.equal(read.detail.text, "Deep note");
      assert.equal(read.detail.truncated, true);
      assert.equal(read.data.truncated, undefined, "detail-only loss does not mark the wake");
    }
  });
}

test("provider chat routing follows the same renamed identity on expired and cancelled renewals", async t => {
  const f = await providerFixture(t);
  const name = "github.pull_request";
  const args = { repo: "acme/repo" };
  await f.name("work", "review-old");
  const sibling = await f.name("sibling", "private-review");
  const cases = [];
  for (const inactive of ["expired", "cancelled"]) {
    for (const keyed of [true, false]) {
      const path = "retained-" + inactive + "-" + keyed;
      const { id } = await f.sub(name, args, path, "work");
      const delivery = {url:"https://connectors.api.openai.com/"+path,secret:WEBHOOK_SECRET};
      cases.push({inactive, keyed, path, id, delivery, identity:(await f.status(id)).chat_identity_id});
    }
  }
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,{sourceId:"old-name"})),[202,{queued:4}]);
  f.advance();
  for (const row of cases) {
    if (row.inactive === "expired") {
      await f.database.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1",[row.id,f.clock()]);
    } else {
      await f.rpc("events/unsubscribe",{name,arguments:args,delivery:row.delivery},"work");
    }
  }
  f.advance();
  const { listen_key: chat } = await f.name("work", "review-new");
  for (const row of cases) {
    assert.equal((await f.status(row.id)).agent_name, "review-old");
    const refused = await f.requestRpc("events/subscribe",{name,delivery:row.delivery,arguments:{...args,chat:sibling.listen_key}});
    assert.ok(refused.error);
    const count = f.verification.count;
    const renewed = await f.sub(name,row.keyed ? {...args,chat} : args,row.path);
    assert.equal(renewed.id,row.id);
    assert.equal(f.verification.count,count+1);
    assert.deepEqual(await f.status(row.id),{id:row.id,agent_name:"review-new",chat_identity_id:row.identity,status:"active"});
  }
  await f.worker.deliver();
  assert.equal(f.callbacks.length,0);
  // Put the original named participant on the second page of retained IDs.
  await f.database.query(`INSERT INTO mcp_chat_events (id,grant_id,participant_id,agent_name,created_at,payload)
    SELECT 'retained-' || n, grant_id, ('00000000-0000-0000-0000-' || lpad(n::text,12,'0'))::uuid,
      'previous-' || n, created_at, payload
    FROM (SELECT * FROM mcp_chat_events WHERE agent_name='review-old' LIMIT 1) old_event
    CROSS JOIN generate_series(1,32) n`);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,{sourceId:"old-name",occurredAt:null})),[202,{queued:0}]);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,{sourceId:"new-name"})),[202,{queued:4}]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,4);
  for (const callback of f.callbacks) assert.ok("agent" in callback.data && callback.data.agent === "review-new");
});

test("provider chat routing declines ambiguous cursor replay during and after a callback repair", async t => {
  const f = await shepherdFixture(t);
  const { listen_key: chat } = await f.tool("relay_events_status", {}, "work");
  const name = "github.pull_request";
  const args = { repo:"acme/repo" };
  const old = await f.sub(name,args,"repair-replay");
  await f.sub(name,{...args,chat},"named-copy");
  const event = eventEnvelope(f.owner.workspaceId,{sourceId:"shared",occurredAt:null});
  assert.deepEqual(await f.post(event),[202,{queued:2}]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,2);
  f.advance();
  const params = {name,arguments:{...args,chat},cursor:"0",
    delivery:{url:"https://connectors.api.openai.com/repair-replay",secret:WEBHOOK_SECRET}};
  const repaired = await f.rpc("events/subscribe",params);
  assert.equal(repaired.id,old.id);
  assert.equal(repaired.truncated,true);
  f.advance();
  const renewed = await f.rpc("events/subscribe",{...params,arguments:args});
  assert.equal(renewed.truncated,true);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,2);
  const fresh = await f.rpc("events/subscribe",{...params,delivery:{...params.delivery,url:params.delivery.url+"-fresh"}});
  assert.equal(fresh.truncated,false);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.slice(2).map(c => c.subscriptionHeader),[fresh.id]);
  assert.deepEqual(await f.post({...event,sourceId:"live"}),[202,{queued:3}]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,6);
});

test("provider chat routing protects an ordinary named callback from siblings even at the same address", async t => {
  const f = await providerFixture(t);
  const name = "github.pull_request";
  const args = {repo:"acme/repo"};
  await f.name("work","review");
  await f.name("sibling","private-review");
  const alias = await f.name("alias","review");
  const saved = await f.sub(name,args,"ordinary","work");
  const before = await f.status(saved.id);
  const count = f.verification.count;
  const params = {name,arguments:args,delivery:{url:"https://connectors.api.openai.com/ordinary",secret:WEBHOOK_SECRET}};
  const sibling = await f.requestRpc("events/subscribe",params,"sibling");
  assert.ok(sibling.error);
  const sameName = await f.requestRpc("events/subscribe",{...params,arguments:{...args,chat:alias.listen_key}},"alias");
  assert.ok(sameName.error);
  assert.equal(f.verification.count,count);
  assert.deepEqual(await f.status(saved.id),before);
});

for (const suffix of ["x", "😀"]) {
  test(`reference URL enforces UTF-16 units for ${suffix === "x" ? "ASCII" : "emoji"} at 4096/4097`, async t => {
    const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === "github.pull_request")!;
    const { entry, event, wire } = await publishedEnvelope(row.name, row.make("Body"));
    const f = await publishedProviderFixture(t, row.name, row.args);
    const url = (length: number) => "https://example.com/" + "x".repeat(length - "https://example.com/".length - suffix.length) + suffix;
    const over = url(4_097), fits = url(4_096);
    assert.equal(over.length, 4_097);
    assert.equal(fits.length, 4_096);
    const recordRef = { id: event.sourceId, path: "/unchanged/path", url: over };
    // Consumer and published producer must agree on JavaScript UTF-16 length.
    const omitted = entry.projectFields(event.data, { ...event, recordRef });
    assert.equal(omitted.recordRef?.url, undefined);
    assert.equal(omitted.truncated, true);
    assert.deepEqual(await f.post({ ...wire, recordRef }), [400, { error: "invalid_request" }]);
    const kept = { ...recordRef, url: fits };
    const projected = entry.projectFields(event.data, { ...event, recordRef: kept });
    assert.deepEqual(projected.recordRef, kept);
    assert.deepEqual(await f.post({ ...wire, recordRef: kept }), [202, { queued: 1 }]);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 1);
    assert.deepEqual((await f.get(f.callbacks[0]!.eventId, "work")).recordRef, kept);
  });
}

test("provider chat routing lets only the renamed owner unsubscribe retained inactive callbacks", async t => {
  const f = await providerFixture(t);
  const name = "github.pull_request";
  const args = {repo:"acme/repo"};
  await f.name("work", "review-old");
  const sibling = await f.name("sibling", "private-review");
  const cases = [];
  for (const state of ["expired","cancelled"]) {
    for (const keyed of [true,false]) {
      const path = "cancel-" + state + "-" + keyed;
      const {id} = await f.sub(name,args,path,"work");
      cases.push({id,state,keyed,delivery:{url:"https://connectors.api.openai.com/"+path}});
    }
  }
  f.advance();
  for (const row of cases) {
    await f.database.query(`UPDATE mcp_chat_event_subscriptions SET last_error='http_410',
      status=CASE WHEN $2='cancelled' THEN 'cancelled' ELSE 'active' END,
      refresh_before=CASE WHEN $2='expired' THEN $3 ELSE refresh_before END WHERE id=$1`,[row.id,row.state,f.clock()]);
  }
  const owner = await f.name("work","review-new");
  const state = async (id:string) => (await f.database.query(
    "SELECT agent_name,status,last_error FROM mcp_chat_event_subscriptions WHERE id=$1",[id])).rows[0];
  for (const {id,keyed,delivery} of cases) {
    const cancel = (session:string,chat:string) => f.requestRpc("events/unsubscribe",
      {name,delivery,arguments:keyed ? {...args,chat} : args},keyed ? undefined : session);
    assert.ok((await cancel("sibling",sibling.listen_key)).error);
    assert.equal((await state(id))?.last_error,"http_410");
    assert.deepEqual((await cancel("work",owner.listen_key)).result,{resultType:"complete"});
    assert.deepEqual(await state(id),{agent_name:"review-old",status:"cancelled",last_error:null});
  }
});

test("provider chat routing enriches an existing destination copy without redelivering a moved callback", async t => {
  const f = await providerFixture(t);
  const name = "github.pull_request";
  const args = {repo:"acme/repo"};
  const {listen_key:chat} = await f.name("work","review");
  await f.sub(name,args,"moved");
  const before = eventEnvelope(f.owner.workspaceId,{sourceId:"old-only"});
  assert.deepEqual(await f.post(before),[202,{queued:1}]);
  await f.sub(name,{...args,chat},"existing");
  const shared = {...before,sourceId:"shared"};
  assert.deepEqual(await f.post(shared),[202,{queued:2}]);
  await f.rpc("events/unsubscribe",{name,arguments:args,delivery:{url:"https://connectors.api.openai.com/existing"}},"work");
  await f.sub(name,{...args,chat},"moved");
  for (const event of [before,shared]) {
    assert.deepEqual(await f.post({...event,fields:{...event.fields,added:event.sourceId}}),[202,{queued:0}]);
  }
  const rows = await f.database.query("SELECT payload->'data'->>'added' AS added FROM mcp_chat_events WHERE agent_name='review'");
  assert.deepEqual(rows.rows,[{added:"shared"}]);
});

async function workflowConsumer(t: test.TestContext, args: Record<string, unknown> = { repo: "acme/api" }, agent = NAMED) {
  const f = await providerFixture(t);
  await f.name("work", agent);
  const sub = await f.sub("github.workflow_run", args, "workflow-completed", "work");
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id=$2 WHERE id=$1", [f.owner.workspaceId, PUBLISHED_WORKSPACE]);
  await f.database.query(`INSERT INTO integration_connections (id,workspace_id,provider,auth_mode,status,credentials_ciphertext,installation_id)
    VALUES ($1,$2,'github','oauth2','ready','v2.unused',$3)`, [PUBLISHED_CONNECTION, f.owner.workspaceId, PUBLISHED_CONNECTION]);
  const wire = async (run: Record<string, unknown> = {}, deliveryId = "workflow-completed-1", top: Record<string, unknown> = {}) => {
    const source = { ...publishedWorkflowInput({ updated_at: f.clock().toISOString(), ...run }, top), deliveryId };
    return (await publishedEnvelope("github.workflow_run", source)).wire;
  };
  return { ...f, subscription: sub, wire };
}

test("workflow_run public subscription delivers V2 snapshots, read guidance and canonical per-chat status", async t => {
  const args = { repo: "ACME/API", headRepo: "Contributor/API", headSha: PUBLISHED_WORKFLOW_SHA.toUpperCase(),
    branchPrefix: "review/*", workflowId: 17, runId: "12345", runAttempt: "1", conclusions: ["failure", "UNKNOWN"] };
  const f = await workflowConsumer(t, args);
  const entry = MCP_EVENT_REGISTRY.get("github.workflow_run")!;
  const listed = (await f.rpc("events/list")).events.find((row: { name: string }) => row.name === entry.name);
  const { chat, ...properties } = listed.inputSchema.properties;
  assert.ok(chat, "provider discovery preserves the host chat argument");
  assert.deepEqual({ ...listed, inputSchema: { ...listed.inputSchema, properties } },
    { name: entry.name, description: entry.description, delivery: entry.delivery, inputSchema: entry.inputSchema, payloadSchema: entry.payloadSchema });
  const wire = await f.wire({}, "workflow-snapshot", { inputs: { secret: "EXCLUDED_INPUT_SENTINEL" }, artifacts: ["EXCLUDED_ARTIFACT_SENTINEL"] });
  assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(wire), [202, { queued: 0 }]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1);
  const wake = f.callbacks[0]!;
  assert.equal(wake.name, entry.name);
  assert.equal("detail" in wake, false);
  assert.equal("recordRef" in wake, false);
  assert.equal((wake.data as Record<string, unknown>).headSha, PUBLISHED_WORKFLOW_SHA);
  const read = await f.get(wake.eventId, "work");
  assert.deepEqual(read.recordRef, wire.recordRef);
  assert.equal(read.recordRef.id, "github:workflow-run:42:12345:1");
  assert.deepEqual(read.detail, wire.detail);
  assert.equal(read.nextSteps, entry.nextSteps);
  assert.match(read.nextSteps, /not job checkout evidence/);
  assert.ok(!JSON.stringify(read).includes("EXCLUDED_"));
  const recent = await f.tool("get_recent_events", {}, "work");
  assert.equal(recent.events.filter((row: { name: string }) => row.name === entry.name).length, 1);
  const status = await f.tool("relay_events_status", {}, "work");
  const saved = status.subscriptions.find((row: { id: string }) => row.id === f.subscription.id);
  assert.equal(saved.thisChat, true);
  assert.deepEqual(saved.arguments, entry.parseFilters(args));
});

test("workflow_run retains late attempts, independent deliveries and conflicting run-reported heads", async t => {
  const f = await workflowConsumer(t);
  const snapshots = [
    await f.wire({ run_attempt: 2 }, "attempt-2"),
    await f.wire({ run_attempt: 1 }, "late-attempt-1"),
    await f.wire({ run_attempt: 2 }, "same-attempt-other-delivery"),
    await f.wire({ run_attempt: 2, head_sha: "f".repeat(40) }, "conflicting-head"),
  ];
  for (const wire of snapshots) assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(snapshots[0]!), [202, { queued: 0 }]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 4);
  const reads = await Promise.all(f.callbacks.map(wake => f.get(wake.eventId, "work")));
  assert.equal(new Set(reads.map(read => read.eventId)).size, 4);
  assert.equal(reads.filter(read => read.recordRef.id === "github:workflow-run:42:12345:2").length, 3);
  assert.equal(reads.filter(read => read.recordRef.id === "github:workflow-run:42:12345:1").length, 1);
  assert.deepEqual(reads.filter(read => read.recordRef.id.endsWith(":2")).map(read => read.data.headSha).sort(),
    [PUBLISHED_WORKFLOW_SHA, PUBLISHED_WORKFLOW_SHA, "f".repeat(40)].sort());
  const first = reads.find(read => read.detail.deliveryId === "attempt-2")!;
  assert.equal(first.data.headSha, PUBLISHED_WORKFLOW_SHA, "later conflicting metadata cannot rewrite an earlier observation");
  assert.ok(reads.every(read => read.nextSteps.includes("not proof of the current or latest CI state")));
});

test("workflow_run live and replay apply exact run-head, fork, attempt, prefix and outcome selectors", async t => {
  const f = await workflowConsumer(t);
  const selected = await f.wire({}, "selected");
  const otherFork = await f.wire({ head_repository: { id: 44, full_name: "Other/API" } }, "other-fork");
  const otherHead = await f.wire({ head_sha: "f".repeat(40) }, "other-head");
  const otherAttempt = await f.wire({ run_attempt: 2 }, "other-attempt");
  const otherBranch = await f.wire({ head_branch: "Review/fix" }, "other-branch");
  const otherOutcome = await f.wire({ conclusion: "success" }, "other-outcome");
  for (const wire of [selected, otherFork, otherHead, otherAttempt, otherBranch, otherOutcome])
    assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 6);
  const args = { repo: "acme/api", headRepo: "contributor/api", headSha: PUBLISHED_WORKFLOW_SHA,
    branchPrefix: "review/*", runId: "12345", runAttempt: 1, conclusions: ["failure"] };
  const replay = await f.rpc("events/subscribe", { name: "github.workflow_run", arguments: args, cursor: "0",
    delivery: { url: "https://connectors.api.openai.com/workflow-selected", secret: WEBHOOK_SECRET } }, "work");
  assert.equal(replay.truncated, false);
  await f.worker.deliver();
  assert.equal(f.callbacks.filter(row => row.path === "/workflow-selected").length, 1);
  assert.equal((await f.get(f.callbacks.find(row => row.path === "/workflow-selected")!.eventId, "work")).detail.deliveryId, "selected");
  assert.deepEqual(await f.post(await f.wire({ head_repository: { id: 44, full_name: "Other/API" } }, "new-other-fork")), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(await f.wire({}, "new-selected")), [202, { queued: 2 }]);
  await f.worker.deliver();
  assert.equal(f.callbacks.filter(row => row.path === "/workflow-selected").length, 2);
});

test("workflow_run keeps provider/caller/host time provenance and excludes unrelated GitHub event wakes", async t => {
  const f = await workflowConsumer(t);
  await f.sub("github.pull_request", { repo: "acme/api" }, "workflow-no-pr", "work");
  await f.sub("github.issue", { repo: "acme/api" }, "workflow-no-issue", "work");
  await f.sub("github.branch", { repo: "acme/api" }, "workflow-no-branch", "work");
  const wire = await f.wire({ conclusion: null, updated_at: "not-a-date", created_at: "2020-01-01T00:00:00Z",
    run_started_at: "2020-01-02T00:00:00Z", head_commit: { id: "f".repeat(40) }, inputs: { sha: "f".repeat(40) } }, "unknown-host-time");
  assert.equal(wire.occurredAt, null);
  assert.equal(wire.fields.conclusion, "unknown");
  assert.equal(wire.fields.headSha, PUBLISHED_WORKFLOW_SHA);
  assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => row.name), ["github.workflow_run"]);
  const read = await f.get(f.callbacks[0]!.eventId, "work");
  assert.equal(read.timestamp, f.clock().toISOString());
  assert.equal(read.detail.occurredAtSource, "unknown");
  assert.equal(read.detail.sourceTimestamped, false);
  const before = read.timestamp;
  f.advance();
  assert.deepEqual(await f.post(wire), [202, { queued: 0 }]);
  assert.equal((await f.get(read.eventId, "work")).timestamp, before, "a retry reuses stored initial arrival");
});

test("workflow_run obeys workspace origin and assigned shepherd repository boundaries", async t => {
  const f = await workflowConsumer(t);
  const first = await f.wire({}, "workflow-origin-A");
  assert.deepEqual(await f.post({ ...first, workspaceId: randomUUID() }), [404, { error: "workspace_not_found" }]);
  assert.deepEqual(await f.post(first), [202, { queued: 1 }]);
  await f.worker.deliver();
  const id = f.callbacks[0]!.eventId;
  await f.name("reviewer", "gpt-repo-workflow-review");
  const { enrollment } = await f.tool("relay_events_status", {}, "reviewer");
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "other/api", repoId: "99", workflow: "pulls" }]));
  f.shepherds.push(binding!);
  const refused = await f.requestRpc("events/subscribe", { name: "github.workflow_run", arguments: { repo: "acme/api" },
    delivery: { url: "https://connectors.api.openai.com/workflow-wrong-repo", secret: WEBHOOK_SECRET } }, "reviewer");
  assert.equal(refused.error.code, -32003);
  await f.getUnavailable(id, "reviewer");
  f.messaging.relayWorkspaceId = "workflow-origin-B";
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1", [f.owner.workspaceId, "workflow-origin-B"]);
  await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$2 WHERE workspace_id=$1", [f.owner.workspaceId, "workflow-origin-B"]);
  await f.getUnavailable(id, "work");
});

test("published 0.4.0 GitHub deletions use arrival without backdating or changing delivery identity", async t => {
  const f = await workflowConsumer(t);
  await f.sub("github.issue", { repo: "acme/api" }, "deleted-issues", "work");
  await f.sub("github.pull_request", { repo: "acme/api" }, "deleted-pr-comments", "work");
  const issue = { number: 7, title: "Old issue", created_at: "2020-01-01T00:00:00Z", updated_at: "2020-01-02T00:00:00Z" };
  const comment = { id: 8, body: "Deleted text", created_at: "2020-01-01T00:00:00Z", updated_at: "2020-01-02T00:00:00Z" };
  const routes = [
    { name: "github.issue", type: "issues.deleted", payload: { issue } },
    { name: "github.issue", type: "issue_comment.deleted", payload: { issue, comment } },
    { name: "github.pull_request", type: "issue_comment.deleted", payload: { issue: { ...issue, pull_request: {} }, comment } },
    { name: "github.pull_request", type: "pull_request_review_comment.deleted", payload: { pull_request: issue, comment } },
  ];
  for (const [index, row] of routes.entries()) {
    const source = { ...publishedInput(row.type, { repository: { full_name: "acme/api" }, action: "deleted", ...row.payload }), deliveryId: `deleted-${index}` };
    const { event, wire } = await publishedEnvelope(row.name, source);
    assert.equal(event.sourceId, `github:deleted-${index}`);
    assert.equal(wire.occurredAt, null, "old payload dates cannot become a deletion time");
    assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
    assert.deepEqual(await f.post(wire), [202, { queued: 0 }]);
  }
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 4);
  for (const wake of f.callbacks) assert.equal((await f.get(wake.eventId, "work")).timestamp, f.clock().toISOString());
  const { wire } = await publishedEnvelope("github.issue", { ...publishedInput("issues.deleted", {
    repository: { full_name: "acme/api" }, action: "deleted", issue }), deliveryId: "deleted-with-arrival", timestamp: f.clock().toISOString() });
  assert.equal(wire.occurredAt, f.clock().toISOString(), "a valid publisher arrival is retained");
  assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
});

test("workflow_run named listen-key enrollment binds a sessionless callback without changing provider filters", async t => {
  const f = await workflowConsumer(t);
  const identity = await f.name("work");
  const delivery = { url: "https://connectors.api.openai.com/workflow-listen-key", secret: WEBHOOK_SECRET };
  const args = { repo: "Acme/API", branchPrefix: "review/*" };
  const linked = await f.rpc("events/subscribe", { name: "github.workflow_run", arguments: { ...args, chat: identity.listen_key }, delivery });
  assert.ok((await f.status(linked.id)).chat_identity_id);
  assert.equal((await f.status(linked.id)).agent_name, NAMED);
  const same = await f.rpc("events/subscribe", { name: "github.workflow_run", arguments: args, delivery }, "work");
  assert.equal(same.id, linked.id, "host chat routing never changes the canonical provider subscription hash");
  const status = await f.tool("relay_events_status", {}, "work");
  const saved = status.subscriptions.find((row: { id: string }) => row.id === linked.id);
  assert.equal(saved.thisChat, true);
  assert.deepEqual(saved.arguments, { repo: "acme/api", branchPrefix: "review/" });
  assert.ok(!Object.hasOwn(saved.arguments, "chat"));
  assert.deepEqual(await f.post(await f.wire({}, "sessionless-named-workflow")), [202, { queued: 2 }]);
  await f.worker.deliver();
  const wake = f.callbacks.find(row => row.path === "/workflow-listen-key")!;
  assert.ok(wake);
  assert.equal((await f.get(wake.eventId, "work")).data.agent, NAMED);
});

test("workflow_run pinned Work shepherd redeems its callback as observation only without unrelated access", async t => {
  const f = await workflowConsumer(t, { repo: "acme/api" }, "gpt-repo-workflow");
  const { enrollment } = await f.tool("relay_events_status", {}, "work");
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/api", repoId: "42",
    wakeSubscriptionIds: [f.subscription.id] }]));
  f.shepherds.push(binding!);
  await f.tool("answer_reply_question", { inboxId: binding!.participantId, reply: true, audience: "workspace" }, "work");
  await f.name("other", "unrelated-agent");
  await f.sub("github.workflow_run", { repo: "other/api" }, "workflow-unrelated", "other");
  const own = await f.wire({}, "pinned-workflow");
  const unrelated = await f.wire({}, "unrelated-workflow", { repository: { id: 99, full_name: "Other/API" } });
  assert.deepEqual(await f.post(own), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(unrelated), [202, { queued: 1 }]);
  await f.worker.deliver();
  const callback = f.callbacks.find(row => row.path === "/workflow-completed")!;
  const otherCallback = f.callbacks.find(row => row.path === "/workflow-unrelated")!;
  assert.ok(callback && otherCallback);
  assert.match(callback.eventId, /^evt_w[a-f0-9]{32}$/);
  assert.equal(callback.subscriptionHeader, f.subscription.id);
  const read = await f.get(callback.eventId, "work");
  assert.equal(read.name, "github.workflow_run");
  assert.equal(read.data.repo, "acme/api");
  assert.equal(read.data.headSha, PUBLISHED_WORKFLOW_SHA);
  assert.deepEqual(read.recordRef, own.recordRef);
  assert.deepEqual(read.detail, own.detail);
  assert.equal(read.replyMode, "never");
  assert.equal(read.trustedSender, false);
  assert.equal(read.wakeReply, undefined);
  await f.getUnavailable(otherCallback.eventId, "work");
  const message = await f.dm(binding!.agentName, "A real DM reference does not turn a workflow observation into reply authority");
  const before = f.world.messages.size;
  const reply = await f.requestRpc("tools/call", { name: "send_relay_message", arguments: {
    automatic_event_id: read.eventId, as: binding!.agentName, to: "sender", reply_to: message.message.id, text: "must not send",
  } }, "work");
  assert.ok(reply.error?.code === -32003 || reply.result?.isError === true, "workflow callback never grants automatic reply authority");
  assert.equal(f.world.messages.size, before, "the refused automatic reply sends no message");
});
