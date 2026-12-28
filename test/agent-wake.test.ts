import { pruneDeliveryTiming } from "../src/messaging/delivery-timing.js";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { signWebhook, verifyWebhook } from "../src/amp/webhook.js";
import {
  AgentWakeError,
  CHANNEL_EVENT,
  createAgentWakeWebhook,
  deleteAgentWakeWebhook,
  DM_EVENT,
  listAgentWakeWebhooks,
  MAX_WEBHOOKS_PER_WORKSPACE,
  receiveRelayEvent,
  relayEventsUrl,
  type AgentWakeActor,
  type AgentWakeDeps,
} from "../src/agent-wake/service.js";
import { loadHttpsOrigins } from "../src/config.js";
import { decryptSecret, encryptSecret } from "../src/crypto.js";
import { migrate } from "../src/migrations.js";
import { PGliteDatabase } from "./support/harness.js";

// Agent wake webhooks (docs/agent-wake-webhooks.md) on PGlite with a fake
// Relaycast and a fake callback.

const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const BASE = "https://control.example.test/cloud";
const CALLBACK_ORIGIN = "https://wake.example.test";
const CALLBACK = `${CALLBACK_ORIGIN}/cloud/api/v1/layered-agents/sales/wake`;
const AGENT = "layered-sales";
const NOW = new Date("2026-12-12T12:00:00.000Z");

type Created = { id: string; events: string[]; url: string; secret: string; filter?: Record<string, unknown> };
type Posted = { url: string; headers: Record<string, string>; body: string };

async function fixture(t: TestContext) {
  const database = new PGliteDatabase();
  t.after(() => database.close());
  await migrate(database);
  const organizationId = randomUUID();
  const workspaceId = randomUUID();
  const owner: AgentWakeActor = { userId: randomUUID(), workspaceId, organizationId };
  const member: AgentWakeActor = { userId: randomUUID(), workspaceId, organizationId };
  await database.query("INSERT INTO organizations(id,name) VALUES ($1,'Org')", [organizationId]);
  for (const [actor, role] of [[owner, "owner"], [member, "member"]] as const) {
    await database.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'User')", [actor.userId, `${actor.userId}@example.test`]);
    await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,$3)",
      [organizationId, actor.userId, role]);
  }
  await database.query(
    "INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES ($1,$2,'W','rc-1',$3)",
    [workspaceId, organizationId, encryptSecret("rk_live_1", KEYRING.active)]);
  const state = {
    subscriptions: new Map<string, Created>(),
    deleted: [] as string[],
    keys: new Set<string>(),
    failCreateAt: null as number | null,
    /** name -> immutable agent id */
    agents: new Map([[AGENT, "agent-sales-1"], ["someone-else", "agent-else"]]),
    /** message id -> author */
    messages: new Map<string, { agentId: string | null; agentName: string }>(),
    getAgentFails: false,
    getMessageFails: false,
    /** getMessage calls (thread parent lookups) */
    lookups: 0,
    deleteFails: new Set<string>(),
    posted: [] as Posted[],
    reply: (): Response | Promise<Response> => new Response("{}", { status: 200 }),
  };
  let created = 0;
  const deps: AgentWakeDeps = {
    database,
    keyring: KEYRING,
    publicBaseUrl: BASE,
    callbackOrigins: [CALLBACK_ORIGIN],
    now: () => NOW,
    relaycast: {
      getAgent: async (key, name) => {
        state.keys.add(key);
        if (state.getAgentFails) throw new Error("relaycast down");
        const id = state.agents.get(name);
        return id ? { id, name, metadata: {} } as never : null;
      },
      getMessage: async (key, messageId) => {
        state.keys.add(key);
        state.lookups += 1;
        if (state.getMessageFails) throw new Error("relaycast down");
        const message = state.messages.get(messageId);
        return message ? { id: messageId, agentName: message.agentName, agentId: message.agentId, threadId: null, channelId: "ch" } : null;
      },
      createSubscription: async (key, input) => {
        state.keys.add(key);
        created += 1;
        if (state.failCreateAt === created) throw new Error("relaycast down");
        const id = `sub_${created}`;
        state.subscriptions.set(id, { id, ...input });
        return id;
      },
      deleteSubscription: async (_key, id) => {
        if (state.deleteFails.has(id)) throw new Error("relaycast down");
        state.deleted.push(id);
        state.subscriptions.delete(id);
      },
    },
    fetchImpl: (async (url: string | URL, init?: RequestInit) => {
      state.posted.push({ url: String(url), headers: init!.headers as Record<string, string>, body: String(init!.body) });
      return state.reply();
    }) as typeof fetch,
  };
  return { database, deps, owner, member, state };
}

function secret(): string {
  return `whsec_${randomBytes(32).toString("base64")}`;
}

/** Relaycast's signed delivery of `event` to one webhook's receiver. */
async function deliver(deps: AgentWakeDeps, id: string, event: Record<string, unknown>, hookSecret?: string) {
  const row = (await deps.database.query<{ hook_secret_ciphertext: string }>(
    "SELECT hook_secret_ciphertext FROM agent_wake_webhooks WHERE id = $1", [id])).rows[0];
  const key = hookSecret ?? decryptSecret(row!.hook_secret_ciphertext, KEYRING);
  const body = JSON.stringify(event);
  const timestamp = Math.floor(NOW.getTime() / 1000);
  const webhookId = `msg_${randomUUID()}`;
  return receiveRelayEvent(deps, id, { id: webhookId, timestamp: String(timestamp),
    signature: signWebhook(key, webhookId, timestamp, body) }, body);
}

const dm = (to: string, from = "khaliq", text = "Can you look at the deal desk?") => ({
  type: "dm.received", workspace_id: "rc-1", timestamp: NOW.toISOString(),
  data: { id: "m_dm1", to, from_name: from, conversation_id: "c_1", text, created_at: "2026-12-12T11:59:00.000Z",
    message: { id: "m_dm1", agent_name: from, text } },
});
const post = (channel: string, text: string, from = "khaliq", id = "m_ch1") => ({
  type: "message.created", workspace_id: "rc-1", timestamp: NOW.toISOString(),
  data: { id, channel_name: channel, from_name: from, agent_name: from, text, created_at: "2026-12-12T11:58:00.000Z" },
});

test("an owner creates a webhook: Relaycast subscriptions for DMs, mentions and each channel, at Control's receiver", async (t) => {
  const { deps, owner, state } = await fixture(t);
  const callbackSecret = secret();
  const made = await createAgentWakeWebhook(deps, owner, { agent: `@${AGENT}`, url: CALLBACK, secret: callbackSecret, channels: ["#sales", "deals", "sales"] });
  assert.equal(made.agent, AGENT);
  assert.deepEqual(made.channels, ["sales", "deals"]);
  assert.equal(made.url, CALLBACK);
  assert.equal(JSON.stringify(made).includes(callbackSecret), false, "the callback secret is never echoed");
  const subs = [...state.subscriptions.values()];
  assert.deepEqual(subs.map(sub => [sub.events, sub.filter]), [
    [["dm.received", "thread.reply"], { recipients: [AGENT, "agent-sales-1"] }],
    [["message.created"], { mentions: AGENT }],
    [["message.created", "thread.reply"], { channel: "sales" }],
    [["message.created", "thread.reply"], { channel: "deals" }],
  ]);
  for (const sub of subs) {
    assert.equal(sub.url, relayEventsUrl(deps, made.id));
    assert.match(sub.secret, /^whsec_/);
    assert.notEqual(sub.secret, callbackSecret, "Relaycast signs with Control's own secret, not the subscriber's");
  }
  assert.deepEqual([...state.keys], ["rk_live_1"]);
  const listed = await listAgentWakeWebhooks(deps, owner);
  assert.deepEqual(listed.webhooks.map(hook => [hook.id, hook.agent, hook.url, hook.status]), [[made.id, AGENT, CALLBACK, "active"]]);
});

test("create refuses members, other origins, bad secrets, unknown agents and too many webhooks", async (t) => {
  const { deps, owner, member } = await fixture(t);
  const refused = async (actor: AgentWakeActor, body: Record<string, unknown>, code: string) => {
    await assert.rejects(createAgentWakeWebhook(deps, actor, body), (error: unknown) =>
      error instanceof AgentWakeError && error.code === code);
  };
  const good = { agent: AGENT, url: CALLBACK, secret: secret() };
  await refused(member, good, "forbidden");
  await refused(owner, { ...good, url: "https://evil.example.test/wake" }, "invalid_callback");
  await refused(owner, { ...good, url: "http://wake.example.test/wake" }, "invalid_callback");
  await refused(owner, { ...good, url: "https://user:pw@wake.example.test/wake" }, "invalid_callback");
  await refused(owner, { ...good, url: "https://wake.example.test:8443/wake" }, "invalid_callback");
  await refused(owner, { ...good, secret: "whsec_short" }, "invalid_secret");
  await refused(owner, { ...good, agent: "no-such-agent" }, "unknown_agent");
  await refused(owner, { ...good, channels: ["bad channel"] }, "invalid_channels");
  await refused(owner, { ...good, extra: true }, "invalid_request");
  for (let index = 0; index < MAX_WEBHOOKS_PER_WORKSPACE; index += 1) await createAgentWakeWebhook(deps, owner, good);
  await refused(owner, good, "limit_reached");
});

test("a Relaycast outage while checking the agent is a 502, not a crash", async (t) => {
  const { deps, owner, state } = await fixture(t);
  state.getAgentFails = true;
  await assert.rejects(createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret() }),
    (error: unknown) => error instanceof AgentWakeError && error.status === 502 && error.code === "relay_unavailable");
});

test("a rollback that cannot delete every subscription keeps the ids left, and a later delete finishes it", async (t) => {
  const { database, deps, owner, state } = await fixture(t);
  state.failCreateAt = 3;
  state.deleteFails.add("sub_2");
  await assert.rejects(createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret(), channels: ["sales"] }),
    (error: unknown) => error instanceof AgentWakeError && error.code === "relay_subscription_failed");
  const rows = (await database.query<{ id: string; status: string; relaycast_subscription_ids: string[] }>(
    "SELECT id, status, relaycast_subscription_ids FROM agent_wake_webhooks")).rows;
  assert.equal(rows.length, 1);
  assert.equal(rows[0]!.status, "cleanup");
  assert.deepEqual(rows[0]!.relaycast_subscription_ids, ["sub_2"]);
  assert.deepEqual((await listAgentWakeWebhooks(deps, owner)).webhooks.map(hook => hook.status), ["cleanup"]);
  // A cleanup row never delivers.
  assert.equal((await deliver(deps, rows[0]!.id, dm(AGENT))).status, 410);
  await assert.rejects(deleteAgentWakeWebhook(deps, owner, rows[0]!.id),
    (error: unknown) => error instanceof AgentWakeError && error.status === 502);
  state.deleteFails.clear();
  assert.deepEqual(await deleteAgentWakeWebhook(deps, owner, rows[0]!.id), { id: rows[0]!.id, deleted: true });
  assert.deepEqual(state.deleted.sort(), ["sub_1", "sub_2"]);
  assert.equal((await database.query("SELECT 1 FROM agent_wake_webhooks")).rows.length, 0);
});

test("a delete that lands mid-create makes the create fail, not report an active webhook", async (t) => {
  const { database, deps, owner, state } = await fixture(t);
  const create = deps.relaycast.createSubscription;
  let calls = 0;
  deps.relaycast.createSubscription = async (key, input) => {
    const made = await create(key, input);
    if (++calls === 2) await database.query("UPDATE agent_wake_webhooks SET status = 'cleanup'");
    return made;
  };
  await assert.rejects(createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret() }),
    (error: unknown) => error instanceof AgentWakeError && error.code === "relay_subscription_failed");
  assert.deepEqual(state.deleted.sort(), ["sub_1", "sub_2"]);
  assert.equal((await database.query("SELECT 1 FROM agent_wake_webhooks")).rows.length, 0);
});

test("each subscription id is recorded as soon as Relaycast returns it", async (t) => {
  const { database, deps, owner, state } = await fixture(t);
  const seen: string[][] = [];
  const create = deps.relaycast.createSubscription;
  deps.relaycast.createSubscription = async (key, input) => {
    const rows = (await database.query<{ relaycast_subscription_ids: string[]; status: string }>(
      "SELECT relaycast_subscription_ids, status FROM agent_wake_webhooks")).rows;
    seen.push([rows[0]!.status, ...rows[0]!.relaycast_subscription_ids]);
    return create(key, input);
  };
  await createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret(), channels: ["sales"] });
  assert.deepEqual(seen, [["creating"], ["creating", "sub_1"], ["creating", "sub_1", "sub_2"]]);
  assert.equal(state.subscriptions.size, 3);
});

test("a failed Relaycast subscription removes the webhook and the subscriptions already made", async (t) => {
  const { database, deps, owner, state } = await fixture(t);
  state.failCreateAt = 2;
  await assert.rejects(createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret() }),
    (error: unknown) => error instanceof AgentWakeError && error.code === "relay_subscription_failed");
  assert.deepEqual(state.deleted, ["sub_1"]);
  assert.equal((await database.query("SELECT 1 FROM agent_wake_webhooks")).rows.length, 0);
});

test("a stalled timing write cannot hold the acknowledgement of a delivered wake", async t => {
  const { database, deps, owner } = await fixture(t);
  const { id } = await createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret() });
  const query = database.query.bind(database);
  let release!: () => void;
  const busy = new Promise<void>(resolve => { release = resolve; });
  let recording = false;
  database.query = async (sql, params) => {
    if (sql.includes("INSERT INTO agent_wake_delivery_timing")) {
      recording = true;
      await busy;
      return { rows: [] };
    }
    return query(sql, params);
  };
  let timedOut = false;
  const guard = setTimeout(() => { timedOut = true; release(); }, 2_000);
  try {
    const result = await deliver(deps, id, dm(AGENT));
    assert.equal(recording, true);
    assert.equal(timedOut, false);
    assert.deepEqual(result, { status: 200, body: { ok: true, delivered: true } });
  } finally {
    clearTimeout(guard);
    release();
  }
});

test("a DM to the agent reaches the callback as a signed MCP Events relay.message, without the text", async (t) => {
  const { deps, owner, state } = await fixture(t);
  const callbackSecret = secret();
  const { id } = await createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: callbackSecret });
  const result = await deliver(deps, id, dm(AGENT));
  assert.deepEqual(result, { status: 200, body: { ok: true, delivered: true } });
  assert.equal(state.posted.length, 1);
  const [sent] = state.posted;
  assert.equal(sent!.url, CALLBACK);
  assert.ok(!("deliveries" in (await listAgentWakeWebhooks(deps, owner)).webhooks[0]!));
  const timed = (await listAgentWakeWebhooks(deps, owner, true)).webhooks[0]!;
  assert.deepEqual(timed.deliveries, [{ eventId: sent!.headers["webhook-id"],
    timing: { transport: "webhook", startedAt: NOW.toISOString(), acceptedAt: NOW.toISOString(), fetchedAt: null } }]);
  assert.ok(verifyWebhook(callbackSecret, { id: sent!.headers["webhook-id"]!, timestamp: sent!.headers["webhook-timestamp"]!,
    signature: sent!.headers["webhook-signature"]! }, sent!.body, Math.floor(NOW.getTime() / 1000)));
  const body = JSON.parse(sent!.body) as Record<string, unknown>;
  await deps.database.query("UPDATE agent_wake_delivery_timing SET callback_started_at=now()-interval '31 days'");
  await pruneDeliveryTiming(deps.database);
  assert.deepEqual((await listAgentWakeWebhooks(deps, owner, true)).webhooks[0]!.deliveries, []);
  assert.equal(body.name, DM_EVENT);
  assert.equal(body.eventId, sent!.headers["webhook-id"]);
  assert.equal(body.cursor, body.eventId);
  assert.equal(body.timestamp, "2026-12-12T11:59:00.000Z");
  assert.deepEqual(body.data, { messageId: "m_dm1", agent: AGENT, from: "khaliq", summary: "Can you look at the deal desk?",
    conversationId: "c_1", threadId: null });
  assert.equal("text" in (body.data as object), false);
  // A Relaycast retry of the same message carries the same webhook-id.
  await deliver(deps, id, dm(AGENT));
  assert.equal(state.posted[1]!.headers["webhook-id"], sent!.headers["webhook-id"]);
});

test("only the agent's DMs, mentions and chosen channels are forwarded; its own messages never are", async (t) => {
  const { deps, owner, state } = await fixture(t);
  const { id } = await createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret(), channels: ["sales"] });
  const skipped = { status: 200, body: { ok: true, delivered: false } };
  assert.deepEqual(await deliver(deps, id, dm("someone-else")), skipped);
  assert.deepEqual(await deliver(deps, id, dm(AGENT, AGENT)), skipped);
  assert.deepEqual(await deliver(deps, id, post("general", "nothing for the agent")), skipped);
  assert.deepEqual(await deliver(deps, id, post("general", `cc @${AGENT}x`)), skipped, "a longer name is not a mention");
  assert.deepEqual(await deliver(deps, id, post("sales", "from the agent", AGENT)), skipped);
  assert.deepEqual(await deliver(deps, id, { type: "agent.status.idle", data: { agent: { name: AGENT } } }), skipped);
  assert.equal(state.posted.length, 0);

  assert.equal((await deliver(deps, id, post("sales", "New inbound lead", "khaliq", "m_s1"))).status, 200);
  assert.equal((await deliver(deps, id, post("general", `@${AGENT}, can you take this?`, "khaliq", "m_g1"))).status, 200);
  const bodies = state.posted.map(sent => JSON.parse(sent.body) as { name: string; data: Record<string, unknown> });
  assert.deepEqual(bodies.map(body => [body.name, body.data.channel, body.data.addressed, body.data.messageId]), [
    [CHANNEL_EVENT, "sales", "channel", "m_s1"],
    [CHANNEL_EVENT, "general", "mention", "m_g1"],
  ]);
  assert.ok(bodies.every(body => body.data.agent === AGENT));
});

test("thread replies: a DM thread reply is relay.message; a channel reply wakes only in the agent's own thread", async (t) => {
  const { deps, owner, state } = await fixture(t);
  const { id } = await createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret(), channels: ["sales"] });
  const reply = (input: { id: string; parent: string; channel?: string; to?: string; text?: string }) => ({
    type: "thread.reply", workspace_id: "rc-1", timestamp: NOW.toISOString(),
    data: { id: input.id, thread_id: input.parent, from_name: "khaliq", agent_name: "khaliq", text: input.text ?? "Following up",
      ...(input.channel ? { channel_name: input.channel } : {}), ...(input.to ? { to: input.to } : {}) },
  });
  state.messages.set("p_agent", { agentId: "agent-sales-1", agentName: AGENT });
  state.messages.set("p_other", { agentId: "agent-else", agentName: "someone-else" });
  const skipped = { status: 200, body: { ok: true, delivered: false } };
  assert.deepEqual(await deliver(deps, id, reply({ id: "r_dm", parent: "p_dm", to: AGENT })), { status: 200, body: { ok: true, delivered: true } });
  assert.deepEqual(await deliver(deps, id, reply({ id: "r_own", parent: "p_agent", channel: "general" })),
    { status: 200, body: { ok: true, delivered: true } });
  assert.deepEqual(await deliver(deps, id, reply({ id: "r_other", parent: "p_other", channel: "general", to: AGENT })), skipped,
    "being a recipient of a channel thread is not enough");
  assert.deepEqual(await deliver(deps, id, reply({ id: "r_listed", parent: "p_other", channel: "sales" })),
    { status: 200, body: { ok: true, delivered: true } });
  // Relaycast's recipients objects, with no data.to.
  const recipientsOnly = (msgId: string, recipients: unknown[]) => ({ type: "dm.received", workspace_id: "rc-1", timestamp: NOW.toISOString(),
    data: { id: msgId, from_name: "khaliq", conversation_id: "c1", recipients, message: { id: msgId, agent_name: "khaliq", text: "hi" } } });
  assert.deepEqual(await deliver(deps, id, recipientsOnly("m_rcpt", [{ agent_id: "agent-sales-1", agent_name: AGENT, delivery_id: "d1" }])),
    { status: 200, body: { ok: true, delivered: true } });
  assert.deepEqual(await deliver(deps, id, recipientsOnly("m_stale", [{ agent_id: "agent-other", agent_name: AGENT, delivery_id: "d2" }])), skipped,
    "a recipient with this name but another agent id is not this agent");
  const withTo = (msgId: string, recipients: unknown[]) => {
    const event = recipientsOnly(msgId, recipients);
    return { ...event, data: { ...event.data, to: AGENT } };
  };
  assert.deepEqual(await deliver(deps, id, withTo("m_reused", [{ agent_id: "agent-other", agent_name: AGENT, delivery_id: "d3" }])), skipped,
    "data.to naming this agent does not override a recipient id for another agent that reused the name");
  assert.deepEqual(await deliver(deps, id, withTo("m_both", [{ agent_id: "agent-other", agent_name: "someone-else", delivery_id: "d4" },
    { agent_id: "agent-sales-1", agent_name: AGENT, delivery_id: "d5" }])), { status: 200, body: { ok: true, delivered: true } },
    "a matching recipient id among several still wakes");
  // Relaycast's own DM thread replies: thread.reply on the DM's channel (dm-<pair>) with its conversation_id.
  const dmThread = (msgId: string, input: { channel: string; parent: string; conversation?: string; recipients: unknown[] }) => ({
    type: "thread.reply", workspace_id: "rc-1", timestamp: NOW.toISOString(),
    data: { id: msgId, channel_name: input.channel, thread_id: input.parent, agent_id: "human-1", agent_name: "khaliq",
      text: "Replying in your DM thread", recipients: input.recipients,
      ...(input.conversation ? { conversation_id: input.conversation } : {}) },
  });
  const me = { agent_id: "agent-sales-1", agent_name: AGENT, delivery_id: "d6" };
  // A DM thread reply (conversation_id) is a DM or nothing. Addressed to another agent id
  // (a later agent reusing the name), it is skipped with no parent lookup and no callback,
  // even when it mentions the name, is on a listed channel or answers a parent the agent wrote.
  const foreign = [{ agent_id: "agent-other", agent_name: AGENT, delivery_id: "d7" }];
  const negatives = [
    { label: "plain", event: dmThread("m_dmt_foreign", { channel: "dm-pair1", parent: "p_other", conversation: "c_9", recipients: foreign }) },
    { label: "mention", event: dmThread("m_dmt_mention", { channel: "dm-pair2", parent: "p_other", conversation: "c_8", recipients: foreign }) },
    { label: "listed channel", event: dmThread("m_dmt_listed", { channel: "sales", parent: "p_other", conversation: "c_7", recipients: foreign }) },
    { label: "parent by the agent", event: dmThread("m_dmt_parent", { channel: "dm-pair3", parent: "p_agent", conversation: "c_6", recipients: foreign }) },
  ];
  negatives[1]!.event.data.text = `@${AGENT} can you take this?`;
  for (const { label, event } of negatives) {
    const [posted, lookups] = [state.posted.length, state.lookups];
    assert.deepEqual(await deliver(deps, id, event), skipped, `foreign-id DM thread reply (${label}) is skipped`);
    assert.equal(state.posted.length, posted, `foreign-id DM thread reply (${label}) posts no callback`);
    assert.equal(state.lookups, lookups, `foreign-id DM thread reply (${label}) makes no parent lookup`);
  }
  // Control: a user channel named dm-* (no conversation_id) keeps the channel rules, parent
  // lookup included, even when the agent is a member recipient.
  const roomLookups = state.lookups;
  assert.deepEqual(await deliver(deps, id, dmThread("m_room", { channel: "dm-room", parent: "p_other", recipients: [me] })), skipped,
    "a user channel named dm-* keeps the channel rules even when the agent is a member recipient");
  assert.equal(state.lookups, roomLookups + 1, "the dm-* user channel reply looks up its parent like any channel reply");
  state.getMessageFails = true;
  // Control: no parent lookup for a DM thread reply addressed to the agent (a lookup would 503 here).
  const liveLookups = state.lookups;
  assert.deepEqual(await deliver(deps, id, dmThread("m_dmt_live", { channel: "dm-pair1", parent: "p_human", conversation: "c_9", recipients: [me] })),
    { status: 200, body: { ok: true, delivered: true } }, "a live DM thread reply to the agent wakes it as relay.message");
  assert.equal(state.lookups, liveLookups, "a DM thread reply to the agent needs no parent lookup");
  assert.equal((await deliver(deps, id, reply({ id: "r_retry", parent: "p_agent", channel: "general" }))).status, 503);
  const bodies = state.posted.map(sent => JSON.parse(sent.body) as { name: string; data: Record<string, unknown> });
  assert.deepEqual(bodies.map(body => [body.name, body.data.messageId, body.data.addressed ?? null, body.data.threadId]), [
    [DM_EVENT, "r_dm", null, "p_dm"],
    [CHANNEL_EVENT, "r_own", "thread", "p_agent"],
    [CHANNEL_EVENT, "r_listed", "channel", "p_other"],
    [DM_EVENT, "m_rcpt", null, null],
    [DM_EVENT, "m_both", null, null],
    [DM_EVENT, "m_dmt_live", null, "p_human"],
  ]);
});

test("the webhook follows the agent it was made for, not its name", async (t) => {
  const { deps, owner, state } = await fixture(t);
  const { id } = await createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret() });
  state.agents.set(AGENT, "agent-sales-2");
  assert.deepEqual(await deliver(deps, id, dm(AGENT)), { status: 200, body: { ok: true, delivered: false, agent_changed: true } });
  state.agents.delete(AGENT);
  assert.equal((await deliver(deps, id, dm(AGENT))).body.agent_changed, true);
  assert.equal(state.posted.length, 0);
  state.agents.set(AGENT, "agent-sales-1");
  state.getAgentFails = true;
  assert.equal((await deliver(deps, id, dm(AGENT))).status, 503);
});

test("callback failures are retried by Relaycast; a permanent refusal is not", async (t) => {
  const { deps, owner, state } = await fixture(t);
  const { id } = await createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret() });
  state.reply = () => new Response("waking", { status: 503, headers: { "retry-after": "5" } });
  assert.deepEqual(await deliver(deps, id, dm(AGENT)), { status: 503, body: { ok: false, retry: true } });
  state.reply = () => { throw new TypeError("fetch failed"); };
  assert.equal((await deliver(deps, id, dm(AGENT))).status, 503);
  state.reply = () => new Response("", { status: 429 });
  assert.equal((await deliver(deps, id, dm(AGENT))).status, 503);
  state.reply = () => new Response("", { status: 400 });
  assert.deepEqual(await deliver(deps, id, dm(AGENT)), { status: 200, body: { ok: true, delivered: false, refused: 400 } });
});

test("the receiver refuses bad signatures and stops for a removed origin, a demoted creator or a deleted webhook", async (t) => {
  const { database, deps, owner, state } = await fixture(t);
  const { id } = await createAgentWakeWebhook(deps, owner, { agent: AGENT, url: CALLBACK, secret: secret() });
  assert.equal((await deliver(deps, id, dm(AGENT), secret())).status, 401);
  assert.equal((await receiveRelayEvent(deps, "not-a-uuid", { id: "x", timestamp: "1", signature: "v1,x" }, "{}")).status, 410);
  assert.equal((await deliver({ ...deps, callbackOrigins: ["https://other.example.test"] }, id, dm(AGENT))).status, 410);
  await database.query("UPDATE organization_memberships SET role = 'member' WHERE user_id = $1", [owner.userId]);
  assert.equal((await deliver(deps, id, dm(AGENT))).status, 410);
  await database.query("UPDATE organization_memberships SET role = 'admin' WHERE user_id = $1", [owner.userId]);
  assert.equal((await deliver(deps, id, dm(AGENT))).status, 200);
  assert.equal(state.posted.length, 1);

  assert.deepEqual(await deleteAgentWakeWebhook(deps, owner, id), { id, deleted: true });
  assert.deepEqual(state.deleted.sort(), ["sub_1", "sub_2"]);
  assert.equal((await listAgentWakeWebhooks(deps, owner)).webhooks.length, 0);
  await assert.rejects(deleteAgentWakeWebhook(deps, owner, id), (error: unknown) => error instanceof AgentWakeError && error.status === 404);
  const gone = await receiveRelayEvent(deps, id, { id: "x", timestamp: String(Math.floor(NOW.getTime() / 1000)), signature: "v1,x" }, "{}");
  assert.equal(gone.status, 410);
});

test("SELFHOST_AGENT_WAKE_CALLBACK_ORIGINS takes https origins only", () => {
  const name = "SELFHOST_AGENT_WAKE_CALLBACK_ORIGINS";
  assert.equal(loadHttpsOrigins({}, name), null);
  assert.deepEqual(loadHttpsOrigins({ [name]: "https://agentrelay.com, https://agentrelay.com/" }, name), ["https://agentrelay.com"]);
  assert.throws(() => loadHttpsOrigins({ [name]: "http://agentrelay.com" }, name), /SELFHOST_AGENT_WAKE_CALLBACK_ORIGINS/);
  assert.throws(() => loadHttpsOrigins({ [name]: "https://agentrelay.com/cloud" }, name), /without credentials, path/);
});
