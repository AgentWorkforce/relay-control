import assert from "node:assert/strict";
import test from "node:test";
import { ClaudeChatInbox } from "../src/messaging/claude-chat-inbox.js";
import { deliveryFixture } from "./claude-chat-delivery-attempts.fixture.js";

test("inbox paging fences an expired dispatch without a status poll, retry or ACK", { timeout: 60_000 }, async t => {
  const f = await deliveryFixture(t, process.env.TEST_DATABASE_URL);
  const inbox = new ClaudeChatInbox(f.options);
  const expired = f.scope;
  const active = { ...expired, messageId: "2" };
  const offPage = { ...expired, messageId: "3" };
  const dispatch = async (scope: typeof expired) => {
    const claim = await f.store.claim(scope, "desktop", "delivery-" + scope.messageId);
    assert.ok(claim);
    assert.equal(await f.store.begin(scope, "desktop", claim.attemptId), true);
    return claim.attemptId;
  };
  const attempt = await dispatch(expired);
  await dispatch(active);
  await dispatch(offPage);

  // page() uses the database clock, independent of the fixture's injected
  // store clock. Read the rows directly because status() also expires leases.
  await f.database.query(`UPDATE claude_chat_delivery_attempts
    SET lease_expires_at = clock_timestamp() + CASE WHEN message_id=$1 THEN interval '1 hour' ELSE interval '-1 hour' END
    WHERE relay_agent_id=$2`, [active.messageId, expired.relayAgentId]);
  const states = async () => (await f.database.query(
    "SELECT message_id,state FROM claude_chat_delivery_attempts WHERE relay_agent_id=$1 ORDER BY message_id",
    [expired.relayAgentId])).rows;
  const items = [{ message_id: active.messageId, seq: 1 }, { message_id: expired.messageId, seq: 2 }];
  const before = await states();
  assert.deepEqual(before.map(row => row.state), ["dispatching", "dispatching", "dispatching"]);
  await inbox.page({ ...expired, relayAgentId: "other-actor" }, 0, items);
  assert.deepEqual(await states(), before, "another actor cannot age these attempts");

  const page = await inbox.page(expired, 0, items);
  assert.deepEqual(page, { deliveries: [items[0]], next_after_seq: 2 });
  assert.deepEqual(await states(), before.map(row =>
    row.message_id === expired.messageId ? { ...row, state: "uncertain" } : row));
  assert.deepEqual(await inbox.page(expired, 0, items), page);
  assert.equal(await f.store.claim(expired, "another-desktop"), null);
  assert.deepEqual((await f.store.pendingAcknowledgements(expired)).map(({message_id,delivery_id})=>({message_id,delivery_id})), []);
  assert.equal(await f.store.settle(expired, "desktop", attempt, "delivered"), true);
  assert.deepEqual((await f.store.pendingAcknowledgements(expired)).map(({message_id,delivery_id})=>({message_id,delivery_id})),
    [{ message_id: expired.messageId, delivery_id: "delivery-" + expired.messageId }]);
});
