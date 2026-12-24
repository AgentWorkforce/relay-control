import assert from "node:assert/strict";
import test from "node:test";
import { ClaudeChatInbox } from "../src/messaging/claude-chat-inbox.js";
import { deliveryFixture } from "./claude-chat-delivery-attempts.fixture.js";

test("PostgreSQL terminal offsets survive reconnect, preserve gaps and recheck revocation", {
  skip: !process.env.TEST_DATABASE_URL ? "TEST_DATABASE_URL is not set" : false, timeout: 60_000,
}, async t => {
  const f = await deliveryFixture(t, process.env.TEST_DATABASE_URL), s = f.scope;
  const items = Array.from({ length: 201 }, (_, i) => ({ message_id: String(i + 1), seq: i + 1 }));
  await f.database.query(`INSERT INTO claude_chat_delivery_attempts
    (user_id,workspace_id,grant_id,participant_id,relay_workspace_id,relay_agent_id,message_id,
     native_organization_id,native_session_id,association_id,desktop_source_id,attempt_id,state,lease_expires_at,created_at,updated_at)
    SELECT $1,$2,$3,$4,$5,$6,value::text,$7,$8,$9,'seed',gen_random_uuid(),'uncertain',now(),now(),now()
    FROM generate_series(1,200) AS value`, [s.userId,s.workspaceId,s.grantId,s.participantId,s.relayWorkspaceId,
    s.relayAgentId,s.nativeOrganizationId,s.nativeSessionId,s.associationId]);
  const inbox = () => new ClaudeChatInbox(f.options);
  assert.equal(await inbox().cursor(s), 0);
  assert.deepEqual((await inbox().page(s, 0, items.slice(0,100))).deliveries, []);
  assert.equal(await inbox().cursor(s), 100);
  assert.deepEqual((await inbox().page(s, 100, items.slice(100,200))).deliveries, []);
  assert.equal(await inbox().cursor(s), 200);
  const later = { ...s, messageId: "202" };
  const claim = await f.store.claim(later, "seed");
  assert.ok(claim);
  assert.equal(await f.store.begin(later, "seed", claim.attemptId), true);
  assert.equal(await f.store.settle(later, "seed", claim.attemptId, "uncertain"), true);
  const mixed = [items[200]!, { message_id: "202", seq: 202 }];
  await Promise.all(Array.from({ length: 5 }, async () => {
    assert.deepEqual((await inbox().page(s, 200, mixed)).deliveries, items.slice(200));
  }));
  assert.equal(await inbox().cursor(s), 200, "an unclaimed fresh item cannot be skipped");
  await inbox().page(s, 500, []);
  assert.equal(await inbox().cursor(s), 200, "a later page cannot prove an unscanned gap terminal");
  assert.equal(await inbox().cursor({ ...s, relayAgentId: "a-different-actor" }), 0);
  f.revokeAssociation();
  await assert.rejects(inbox().cursor(s), /refused/);
  await assert.rejects(inbox().page(s, 200, items.slice(200)), /refused/);
});
