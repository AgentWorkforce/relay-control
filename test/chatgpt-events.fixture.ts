import { parseShepherds, type ShepherdBinding } from "../src/shepherd/bindings.js";
import assert from "node:assert/strict";
import { createHmac, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test from "node:test";
import pg from "pg";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { encryptSecret } from "../src/crypto.js";
import { createChatgptSessionHistory } from "../src/mcp/chatgpt-events/session-history.js";
import { ChatEventsWorker } from "../src/mcp/chatgpt-events/worker.js";
import { ShepherdReconciler } from "../src/shepherd/reconcile.js";
import { McpOAuthConnection } from "../src/mcp/oauth/admission.js";
import { PROVIDER_EVENTS_PATH } from "../src/mcp/chatgpt-events/provider-ingest.js";
import { createMcpOAuthProtocol } from "../src/mcp/oauth/protocol.js";
import { McpOAuthSessions } from "../src/mcp/oauth/sessions.js";
import { createRelaycastClient } from "../src/messaging/relaycast.js";
import { PostgresDatabase } from "../src/database.js";
import { isolatedPostgresPool } from "./support/postgres.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen } from "./support/harness.js";
import { freshMigratedDatabase } from "./support/migrated-database.js";
import { createRelaycastWorld } from "./support/relaycast-world.js";

export const ORIGIN = "https://relay.example.test";
export const PATH = "/api/v1/mcp/relay-events";
export const DEFAULT_AGENT = "connection-agent";
export const NAMED = "strategy-advisor";
export const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 8) } };
export const WEBHOOK_KEY = Buffer.alloc(32, 9);
export const WEBHOOK_SECRET = "whsec_" + WEBHOOK_KEY.toString("base64");
export const PROVIDER_TOKEN = "provider-event-publisher-test-only";
export const BOOTSTRAP_TOKEN = "fake-bootstrap-token-at-least-thirty-two-bytes";

type Subscription = { id: string; agent_name: string; status: string; chat_identity_id: string | null };
export type Check = { id: string; subscription_id: string; check_trigger: string };
type Callback = { cursor?: string; signature?: string; subscriptionHeader: string | null; path: string; eventId: string; name: string; data: { identityCheck?: boolean; messageId: string } };
type CallbackRequest = { body: string; timestamp: string; webhookId: string };

export function assertCallbackSignatures(event: Callback, request: CallbackRequest, keys: readonly Buffer[]) {
  const expected = keys.map(key => "v1," + createHmac("sha256", key)
    .update(`${event.eventId}.${request.timestamp}.${request.body}`).digest("base64"));
  assert.deepEqual(event.signature!.split(" "), expected, "exact current and previous signatures, in order");
}

export async function fixture(t: test.TestContext, scopes = ["relay:events", "relay:mcp"], taskGithubFetch?: typeof fetch,
  shepherdReadApp?: SelfhostConfig["shepherdReadApp"], providerEventsEnabled = true, postgresUrl?: string, relayHistoryPilot = false) {
  const database = postgresUrl ? await (async () => {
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
  const historyRequests: Array<{ batch: { batch_id: string; records: Array<{ record_id: string; revision_id: string; payload: Record<string, unknown> }> } }> = [];
  const history = createChatgptSessionHistory(database, relayHistoryPilot ? [owner.workspaceId] : [], async scope => {
    assert.equal(scope.workspaceId, owner.workspaceId);
    assert.equal(scope.userId, owner.userId);
    assert.equal(scope.organizationId, owner.organizationId);
    return { baseUrl: "https://safe-pipeline-contract.test", accessToken: "fake-internal-push" };
  }, async (_url, init) => {
    const request = JSON.parse(String(init?.body));
    historyRequests.push(request);
    return Response.json({ batchId: request.batch.batch_id, acceptedRevisionIds: request.batch.records.map((r: { revision_id: string }) => r.revision_id) });
  });
  t.after(() => history.drain());
  const callback = { status: 202, onSend: async (_event: Callback) => {} };
  const shepherds: ShepherdBinding[] = [];
  const worker = new ChatEventsWorker({ sessionHistory: history, database, shepherds, historyOrigin: "https://history.example.test", keyring: KEYRING, client: cast, now: () => now, fetchImpl: async (input, init) => {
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
  const server = createServer(createApp({ config, store, chatgptSessionHistory: history, messagingFetch: relayFetch, taskGithubFetch, now: () => now }));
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
  return { history, historyRequests, config, messaging, anotherConnection, signing, shepherds, verification, rpc, requestRpc, tool, name, get, getUnavailable, dm, subscribe, unsubscribe, checks, status, worker, callbacks, callbackRequests, callback, database, world, store, owner, cast, base, connection,
    clock: () => now, advance: (ms = 1_000) => { now = new Date(now.getTime() + ms); } };
}

export async function providerFixture(t: test.TestContext, postgresUrl?: string, github?: typeof fetch) {
  const f = await fixture(t, undefined, github, undefined, true, postgresUrl);
  const sub = (name: string, args: Record<string, unknown>, path: string, session?: string) => f.rpc("events/subscribe",
    { name, arguments: args, delivery: { url: `https://connectors.api.openai.com/${path}`, secret: WEBHOOK_SECRET } }, session);
  const post = async (body: object): Promise<[number, unknown]> => {
    // Simulated outages can leave the local socket idle between provider
    // deliveries. Close after each POST so a stale socket cannot reset the
    // next request. Never retry a potentially accepted delivery.
    const response = await fetch(f.base + PROVIDER_EVENTS_PATH, { method: "POST",
      headers: { connection: "close", "content-type": "application/json", authorization: `Bearer ${PROVIDER_TOKEN}` }, body: JSON.stringify(body) });
    return [response.status, await response.json()];
  };
  return { ...f, sub, post };
}

export async function shepherdFixture(t: test.TestContext, postgresUrl?: string, agent = "gpt-repo-example", github?: typeof fetch) {
  const f = await providerFixture(t, postgresUrl, github);
  await f.name("work", agent);
  const { enrollment } = await f.tool("relay_events_status", {}, "work");
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/repo", repoId: "42" }]));
  f.shepherds.push(binding!);
  const subscription = await f.subscribe("shepherd", {}, "work");
  return { ...f, agent, binding: binding!, subscription, reconciler: new ShepherdReconciler(f.database, f.shepherds) };
}

export async function rotatingWakeFixture(t: test.TestContext, postgresUrl?: string, agent?: string, github?: typeof fetch) {
  const f = await shepherdFixture(t, postgresUrl, agent, github);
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

export async function verifyUnreadWake(t: test.TestContext, postgresUrl?: string) {
  const f = await rotatingWakeFixture(t, postgresUrl);
  const { alias, canonical } = await f.deliver("lost accepted wake");
  const receipt = async () => (await f.database.query(`SELECT d.status,d.attempts,c.expires_at,c.recovery_attempted_at
    FROM mcp_chat_event_deliveries d JOIN shepherd_wake_claims c USING(event_id,subscription_id) WHERE d.event_id=$1`, [canonical])).rows[0]!;
  const original = await receipt();
  const originalCursor = f.callbacks.at(-1)!.cursor;
  const sent = f.callbacks.length;
  f.advance(90_000 - 1);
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
}

export const eventEnvelope = (workspaceId: string, over: Record<string, unknown> = {}) => ({
  version: 2, catalogVersion: "test-publisher", name: "github.pull_request", provider: "github", eventType: "pull_request.opened",
  workspaceId, sourceId: "github:delivery-1", deliveryId: "delivery-1", occurredAt: null,
  fields: { repo: "Acme/Repo", pullNumber: 10, event: "pull_request", action: "opened", actor: "developer", title: "Change", url: null },
  summary: 'developer opened pull request Acme/Repo#10 "Change"', ...over,
});
