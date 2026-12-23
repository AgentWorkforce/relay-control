import { parseShepherds } from "../src/shepherd/bindings.js";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import dns from "node:dns/promises";
import { syncBuiltinESMExports } from "node:module";
import test from "node:test";
import { decryptSecret, encryptSecret } from "../src/crypto.js";
import { chatSessionHash, deliveryAttemptLimit, SHEPHERD_DELIVERY_ALERT_MS } from "../src/mcp/chatgpt-events/protocol.js";
import { ChatEvents, type StoredRelayEvent } from "../src/mcp/chatgpt-events/service.js";
import { type SqlExecutor } from "../src/database.js";
import {
  eventEnvelope,
  DEFAULT_AGENT,
  NAMED,
  KEYRING,
  WEBHOOK_SECRET,
  type Check,
  fixture,
  providerFixture,
  shepherdFixture,
} from "./chatgpt-events.fixture.js";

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
