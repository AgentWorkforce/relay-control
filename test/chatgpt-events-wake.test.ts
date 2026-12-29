import { parseShepherds } from "../src/shepherd/bindings.js";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import type { SelfhostConfig } from "../src/config.js";
import { decryptSecret, encryptSecret } from "../src/crypto.js";
import { chatSessionHash } from "../src/mcp/chatgpt-events/protocol.js";
import { ChatEventsWorker } from "../src/mcp/chatgpt-events/worker.js";
import { ChatEvents } from "../src/mcp/chatgpt-events/service.js";
import { migrate } from "../src/migrations.js";
import { waitingQuestion } from "./support/draft-request.js";
import {
  eventEnvelope,
  PATH,
  DEFAULT_AGENT,
  NAMED,
  KEYRING,
  WEBHOOK_SECRET,
  providerFixture,
  shepherdFixture,
  rotatingWakeFixture,
  verifyUnreadWake,
} from "./chatgpt-events.fixture.js";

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

test("a rotating wake can request timing only in its authorized session", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias } = await f.deliver("time this wake");
  const now = f.clock().toISOString();
  f.advance();
  const args = { eventId: alias, includeTiming: true };
  const timed = await f.tool("get_event", args, "woken");
  assert.deepEqual(timed.timing, { startedAt: now, acceptedAt: now });
  assert.ok(!("timing" in await f.get(alias, "woken")));
  await f.deny("different-session", "get_event", args);
});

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

test("unread wake recovery preserves the proof and delivered receipt across concurrency and restart", t => verifyUnreadWake(t));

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

test("wake-only identity pins require distinct identities and exact subscription pins", () => {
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
  if (session !== "work") {
    const name = "save_shepherd_history";
    assert.ok((await f.rpc("tools/list", {}, session)).tools.some((tool: { name: string }) => tool.name === name));
    await f.deny(session, name, { kind: "decision", key: "wake", source: "review", summary: "Check CI" });
  }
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

test("secondary lookup independently enforces the named pin and fenced lead epoch", async t => {
  const f = await secondaryFixture(t);
  const { wakeTool } = await import("../src/mcp/chatgpt-events/shepherd-wake.js");
  const service = new ChatEvents(f.database, KEYRING, f.clock, true, undefined, f.shepherds);
  const { alias } = await f.deliver("secondary proof");

  // Exercise lookup directly. The RPC router and configuration parser
  // normally reject these cases before the grant-locked lookup sees them.
  const read = async (name: string, id: string) => {
    const context = { oauth: await f.connection(), workspace: { relaycastWorkspaceId: f.messaging.relayWorkspaceId } };
    const session = secondaryHash(name);
    assert.ok(session);
    return wakeTool(service, context as Parameters<typeof wakeTool>[1], session,
      "get_event", { eventId: alias }, false, { kind: "secondary", id });
  };
  // An unfenced lead and observer share the unversioned audience. The
  // exact pin and proof alone must not suffice for an unfenced lead.
  f.binding.mode = "lead";
  assert.equal((await read("secondary", f.pin)).isError, true);

  // A different live named session for the same participant also has a
  // valid grant, but it is not the configured automation transport.
  f.binding.mode = "observe";
  const other = randomUUID();
  await f.database.query(`INSERT INTO mcp_chat_identities (id, grant_id, session_hash, participant_id, created_at, last_seen_at)
    SELECT $1, grant_id, $2, participant_id, now(), now() FROM mcp_chat_identities WHERE id=$3`,
    [other, secondaryHash("another-secondary"), f.binding.identityId]);
  assert.equal((await read("another-secondary", other)).isError, true);
  const allowed = await read("secondary", f.pin);
  assert.ok(allowed.structuredContent && "data" in allowed.structuredContent);
  assert.equal(allowed.structuredContent.data.text, "secondary proof");
});

test("fenced lead secondary can only read its exact current wake, even with prior reply consent", async t => {
  const f = await secondaryFixture(t);
  const old = await f.deliver("observer callback");
  f.binding.mode = "lead";
  f.binding.writerEpoch = "1";
  await f.deny("secondary", "get_event", { eventId: old.alias });
  const { alias, canonical, reply } = await f.deliver("lead callback");
  const before = f.world.messages.size;
  await f.deny("peer", "get_event", { eventId: alias });
  await f.deny("secondary", "get_event", { eventId: canonical });
  f.binding.wakeOnlyIdentityId = randomUUID();
  await f.deny("secondary", "get_event", { eventId: alias });
  f.binding.wakeOnlyIdentityId = f.pin;
  const event = await f.get(alias, "secondary");
  assert.equal(event.data.text, "lead callback");
  assert.equal(event.replyMode, "notes-only");
  assert.equal(event.trustedSender, false);
  assert.equal(event.wakeReply, undefined);
  await f.deny("work", "get_event", { eventId: alias });
  await f.deny("secondary", "send_relay_message", { ...reply, automatic_event_id: event.eventId });
  await f.deny("secondary", "send_relay_message", { to: "test-peer", text: "manual" });
  await f.deny("secondary", "triage_shepherd_event", { eventId: event.eventId });
  await f.deny("secondary", "shepherd_ledger", { action: "list" });
  await f.deny("secondary", "shepherd_worker", { action: "status", taskId: randomUUID(), revision: 0 });
  for (const name of ["get_recent_events", "shepherd_status", "list_relay_identities"])
    await f.deny("secondary", name, {});
  assert.equal(f.world.messages.size, before);
  const [row] = (await f.database.query(
    "SELECT wake_read_at, wake_reply_reserved_at FROM mcp_chat_events WHERE id=$1", [canonical])).rows;
  assert.ok(row!.wake_read_at);
  assert.equal(row!.wake_reply_reserved_at, null);
  f.binding.writerEpoch = "2";
  await f.deny("secondary", "get_event", { eventId: alias });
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

test("pinned PR callbacks request a read and keep GitHub text behind get_event on first send and recovery", async t => {
  const f = await rotatingWakeFixture(t);
  const repo = f.binding.repo;
  const pr = await f.sub("github.pull_request", { repo }, "pr", "work");
  f.binding.wakeSubscriptionIds!.push(pr.id);
  const fields = { repo, pullNumber: 10, event: "issue_comment", action: "created",
    actor: "private-author", title: "private-title", url: "https://example.com/private-url" };
  const summary = "private-comment";
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, {
    eventType: "issue_comment.created", fields, summary,
  })), [202, { queued: 1 }]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1);
  const first = f.callbacks[0]!;
  assert.match(first.eventId, /^evt_w/);
  const preview = JSON.parse(f.callbackRequests[0]!.body).data;
  assert.match(preview.summary, /call get_event now with this eventId/i);
  assert.deepEqual(first.data, { repo, pullNumber: 10, event: "issue_comment", action: "created",
    agent: f.agent, summary: preview.summary });
  f.advance(120_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, 2);
  assert.equal(f.callbackRequests[1]!.webhookId, f.callbackRequests[0]!.webhookId);
  assert.equal(f.callbackRequests[1]!.body, f.callbackRequests[0]!.body);
  assert.doesNotMatch(f.callbackRequests[0]!.body, /private-/);
  const read = await f.get(first.eventId, "rotating-provider-session");
  assert.deepEqual(read.data, { ...fields, agent: f.agent, summary });
});

test("ordinary PR callbacks retain the publisher preview", async t => {
  const f = await providerFixture(t);
  await f.sub("github.pull_request", { repo: "Acme/Repo" }, "normal-pr");
  const event = eventEnvelope(f.owner.workspaceId);
  assert.deepEqual(await f.post(event), [202, { queued: 1 }]);
  await f.worker.deliver();
  const preview = JSON.parse(f.callbackRequests[0]!.body).data;
  assert.equal(preview.summary, event.summary);
  assert.equal(preview.title, event.fields.title);
});
