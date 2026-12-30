import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import type { SelfhostConfig } from "../src/config.js";
import { decryptSecret, encryptSecret, hashSecret } from "../src/crypto.js";
import { CHATGPT_CALLBACK_REFUSED } from "../src/mcp/chatgpt-events/callback.js";
import { automationPrompt, deliveryRetryDelay, MAX_DELIVERY_ATTEMPTS } from "../src/mcp/chatgpt-events/protocol.js";
import { PROVIDER_EVENTS_PATH } from "../src/mcp/chatgpt-events/provider-ingest.js";
import { type SqlExecutor } from "../src/database.js";
import {
  PATH,
  DEFAULT_AGENT,
  NAMED,
  KEYRING,
  WEBHOOK_KEY,
  WEBHOOK_SECRET,
  PROVIDER_TOKEN,
  assertCallbackSignatures,
  fixture,
  providerFixture,
  shepherdFixture,
} from "./chatgpt-events.fixture.js";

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

test("staging setup keeps subscription instructions in both shepherd prompt variants", async t => {
  const f = await shepherdFixture(t);
  await f.unsubscribe("shepherd");
  f.binding.wakeSubscriptionIds = [f.subscription.id];
  const steps = async () => JSON.stringify((await f.tool("relay_events_status", {}, "work")).next_steps);
  const keep = "Never unsubscribe, pause or change this subscription unless the person asks.";
  const observer = await steps();
  assert.match(observer, /Never select another identity or subscribe/);
  assert.ok(observer.includes(keep));
  f.binding.mode = "lead";
  f.binding.writerEpoch = "1";
  const fenced = await steps();
  assert.match(fenced, /Do not send replies or assignments/);
  assert.ok(fenced.includes(keep));
});

test("a Work chat passes its identity to the automation it runs, which ignores another agent's event", async t => {
  const f = await fixture(t);
  const discovered = await f.rpc("server/discover");
  assert.deepEqual(discovered.capabilities.extensions, { "io.modelcontextprotocol/events": {} });
  const named = await f.name("work");
  assert.doesNotMatch(JSON.stringify(named.next_steps), /subscribe_to_events|subscribe this chat/i);
  const setup = await f.tool("relay_events_status", { delivery: "events" }, "work");
  assert.match(JSON.stringify(setup.next_steps), /Use the Relay identity strategy-advisor\..*Never subscribe to events from this automation\./);
  const keep = "Never unsubscribe, pause or change this subscription unless the person asks.";
  assert.ok(JSON.stringify(setup.next_steps).includes(keep));
  assert.ok(automationPrompt().endsWith(keep));
  const sub = await f.subscribe("automation");
  await f.worker.deliver();
  const check = f.callbacks[0]!;
  assert.equal(check.subscriptionHeader, sub.id);
  const summary = (check.data as Record<string, unknown>).summary;
  assert.equal(summary, "Agent Relay identity check, not a message: call get_event with this eventId only if this chat uses its own Relay identity. Otherwise ignore it: no reply, no note. Keep the subscription unless asked.");
  assert.ok(summary.length <= 200);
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

test("get_event only returns the matching successful callback timing on request", async t => {
  const f = await fixture(t);
  await f.subscribe("first");
  await f.dm(DEFAULT_AGENT, "measure this callback");
  f.callback.status = 503;
  f.callback.onSend = async () => { f.advance(35); };
  await f.worker.runOnce();
  const { eventId } = f.callbacks[0]!;
  const { timestamp } = JSON.parse(f.callbackRequests[0]!.body);
  const timed = () => f.tool("get_event", { eventId, includeTiming: true });
  assert.equal((await timed()).timing, null);

  f.advance(deliveryRetryDelay(1));
  const startedAt = f.clock().toISOString();
  f.callback.status = 202;
  await f.worker.deliver();
  const acceptedAt = f.clock().toISOString();
  f.advance();
  const plain = await f.get(eventId);
  assert.equal(plain.timestamp, timestamp);
  assert.ok(!("timing" in plain));
  assert.deepEqual(await f.tool("get_event", { eventId, includeTiming: false }), plain);
  assert.deepEqual(await timed(), { ...plain, timing: { startedAt, acceptedAt } });
  assert.ok(!f.callbackRequests.some(request => "timing" in JSON.parse(request.body)));
  const invalid = await f.rpc("tools/call", { name: "get_event", arguments: { eventId, includeTiming: "true" } });
  assert.equal(invalid.isError, true);

  await f.name("other");
  const other = await f.tool("get_event", { eventId, includeTiming: true }, "other");
  assert.equal(other.for_agent, DEFAULT_AGENT);
  assert.ok(!("timing" in other));

  // A later delivery must not supply timing for this event.
  await f.dm(DEFAULT_AGENT, "second");
  await f.worker.runOnce();
  assert.deepEqual((await timed()).timing, { startedAt, acceptedAt });
  const second = await f.subscribe("second");
  await f.database.query(`INSERT INTO mcp_chat_event_deliveries
    (event_id, subscription_id, status, attempts, next_attempt_at, callback_started_at, callback_accepted_at)
    VALUES ($1, $2, 'delivered', 1, now(), now(), now())`, [eventId, second.id]);
  assert.equal((await timed()).timing, null, "two accepted callbacks are ambiguous");
  // Rebinding one subscription leaves both completed deliveries on the event.
  const moved = await f.database.query(`UPDATE mcp_chat_event_subscriptions s
    SET participant_id = i.participant_id FROM mcp_chat_identities i
    WHERE s.id = $1 AND i.grant_id = s.grant_id AND i.participant_id <> s.participant_id RETURNING s.id`, [second.id]);
  assert.equal(moved.rows.length, 1);
  assert.equal((await timed()).timing, null, "moving a callback cannot disambiguate a past delivery");
});

test("get_event never estimates callback timing for an in-flight or legacy delivery", async t => {
  const f = await fixture(t);
  await f.subscribe("in-flight");
  await f.dm(DEFAULT_AGENT, "read during the callback");
  const timed = (eventId: string) => f.tool("get_event", { eventId, includeTiming: true });
  let during;
  f.callback.onSend = async ({ eventId }) => { during = (await timed(eventId)).timing; };
  await f.worker.runOnce();
  assert.equal(during, null);
  const { eventId } = f.callbacks[0]!;
  assert.ok((await timed(eventId)).timing);
  await f.database.query(`UPDATE mcp_chat_event_deliveries SET callback_started_at = NULL, callback_accepted_at = NULL
    WHERE event_id = $1`, [eventId]);
  assert.equal((await timed(eventId)).timing, null);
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
