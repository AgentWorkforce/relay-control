import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import type test from "node:test";
import { ClaudeChatDeliveryAttempts, type ClaudeDeliveryScope } from "../src/messaging/claude-chat-delivery-attempts.js";
import { fixture } from "./chatgpt-events.fixture.js";

export async function deliveryFixture(t: test.TestContext, postgresUrl?: string) {
  const prior = process.env.CLAUDE_CHAT_IDENTITIES_ENABLED;
  const priorDelivery = process.env.CLAUDE_CHAT_DELIVERY_ENABLED;
  process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = "true";
  process.env.CLAUDE_CHAT_DELIVERY_ENABLED = "true";
  t.after(() => { if(priorDelivery===undefined)delete process.env.CLAUDE_CHAT_DELIVERY_ENABLED;else process.env.CLAUDE_CHAT_DELIVERY_ENABLED=priorDelivery; });
  t.after(() => { if (prior === undefined) delete process.env.CLAUDE_CHAT_IDENTITIES_ENABLED; else process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = prior; });
  const f = await fixture(t, undefined, undefined, undefined, true, postgresUrl);
  await f.name("chat", "claude-delivery-test");
  const participant = (await f.database.query<{ id: string; agent_remote_id: string; relaycast_workspace_id: string }>(
    "SELECT id,agent_remote_id,relaycast_workspace_id FROM hosted_relay_participants WHERE chat_grant_id=$1", [f.owner.grantId])).rows[0]!;
  const scope: ClaudeDeliveryScope = { associationId: randomUUID(), userId: f.owner.userId, workspaceId: f.owner.workspaceId, grantId: f.owner.grantId,
    participantId: participant.id, relayWorkspaceId: participant.relaycast_workspace_id, relayAgentId: participant.agent_remote_id,
    messageId: "123456789", nativeOrganizationId: randomUUID(), nativeSessionId: "cse_01NativeDeliveryTest" };
  let allowed = true, authorizations = 0;
  const options = { database: f.database, now: f.clock, authorize: async (_tx: unknown, target: ClaudeDeliveryScope) => {
    authorizations++;
    if (!allowed || target.userId !== f.owner.userId || target.workspaceId !== f.owner.workspaceId) throw new Error("Personal routing association refused");
  } };
  const store = new ClaudeChatDeliveryAttempts(options);
  return { ...f, controlStore: f.store, scope, store, options, revokeAssociation: () => { allowed = false; }, authorizations: () => authorizations };
}

export async function verifyDeliveryDeferral(t: test.TestContext, postgresUrl?: string) {
  const f=await deliveryFixture(t,postgresUrl);
  const claim=(await f.store.claim(f.scope,"desktop","defer-fixture"))!;
  assert.equal(await f.store.begin(f.scope,"desktop",claim.attemptId),true);
  assert.equal(await f.store.defer(f.scope,"other",claim.attemptId),null);
  assert.equal(await f.store.defer(f.scope,"desktop",randomUUID()),null);
  assert.ok(await f.store.defer(f.scope,"desktop",claim.attemptId));
  assert.equal(await f.store.begin(f.scope,"desktop",claim.attemptId),false);
  assert.equal(await f.store.settle(f.scope,"desktop",claim.attemptId,"delivered"),false);
  assert.equal(await f.store.acknowledgement(f.scope),null);
  assert.equal(await f.store.claim(f.scope,"other"),null);
  f.advance(30_000);
  const next=(await f.store.claim(f.scope,"other"))!;
  assert.notEqual(next.attemptId,claim.attemptId);
  assert.equal(await f.store.begin(f.scope,"other",next.attemptId),true);
  f.advance(120_001);
  assert.equal(await f.store.defer(f.scope,"other",next.attemptId),null);
  assert.equal(await f.store.settle(f.scope,"other",next.attemptId,"refused"),false);
  assert.equal((await f.store.status(f.scope))?.state,"uncertain");
  assert.equal(await f.store.defer(f.scope,"other",next.attemptId),null);
  assert.equal(await f.store.settle(f.scope,"other",next.attemptId,"refused"),false);
  assert.equal(await f.store.acknowledgement(f.scope),null);
  assert.equal(await f.store.settle(f.scope,"other",next.attemptId,"delivered"),true);
}

export async function verifyDeliveryAttempts(t: test.TestContext, postgresUrl?: string) {
  const f = await deliveryFixture(t, postgresUrl);
  const second = new ClaudeChatDeliveryAttempts(f.options);
  const claims = await Promise.all([f.store.claim(f.scope, "desktop-a"), second.claim(f.scope, "desktop-b")]);
  assert.equal(claims.filter(Boolean).length, 1, "only one Desktop can hold the durable claim");
  const source = claims[0] ? "desktop-a" : "desktop-b", other = source === "desktop-a" ? "desktop-b" : "desktop-a";
  const initial = claims.find(Boolean)!;
  assert.equal(await second.begin(f.scope, other, initial.attemptId), false);
  assert.equal(await f.store.begin(f.scope, source, randomUUID()), false);
  f.advance(30_000);
  const reclaimed = await second.claim(f.scope, other);
  assert.ok(reclaimed);
  assert.notEqual(reclaimed.attemptId, initial.attemptId);
  assert.equal(await f.store.begin(f.scope, source, initial.attemptId), false, "expired claimant cannot dispatch after takeover");
  assert.equal(await second.begin(f.scope, other, reclaimed.attemptId), true);
  assert.equal(await second.begin(f.scope, other, reclaimed.attemptId), false, "lost begin response never authorizes a second injection");
  f.advance(120_001);
  const restarted = new ClaudeChatDeliveryAttempts(f.options);
  assert.equal((await restarted.status(f.scope))?.state, "uncertain");
  assert.equal(await restarted.claim(f.scope, source), null, "unknown native outcome must not be retried on another Desktop");
  assert.equal(await restarted.settle(f.scope, source, initial.attemptId, "delivered"), false);
  assert.equal(await restarted.settle(f.scope, other, reclaimed.attemptId, "delivered"), true, "a late success can settle the same attempt");
  assert.equal(await restarted.settle(f.scope, other, reclaimed.attemptId, "delivered"), true, "acknowledgement retries are idempotent");
  assert.equal(await restarted.settle(f.scope, other, reclaimed.attemptId, "uncertain"), false, "success cannot regress");
  assert.equal(await restarted.claim(f.scope, source), null);
  assert.equal((await restarted.status(f.scope))?.state, "delivered");
  await f.database.query("UPDATE claude_chat_delivery_attempts SET delivery_id='unavailable-fixture' WHERE message_id=$1",[f.scope.messageId]);
  await restarted.unavailable(f.scope,"wrong-delivery");
  assert.equal((await f.database.query<{missing:boolean}>("SELECT ack_unavailable_at IS NULL AS missing FROM claude_chat_delivery_attempts WHERE message_id=$1",[f.scope.messageId])).rows[0]!.missing,true);
  await restarted.unavailable(f.scope,"unavailable-fixture");
  assert.deepEqual((await f.database.query<{acknowledged:boolean;unavailable:boolean}>(
    "SELECT acknowledged_at IS NOT NULL AS acknowledged,ack_unavailable_at IS NOT NULL AS unavailable FROM claude_chat_delivery_attempts WHERE message_id=$1",[f.scope.messageId])).rows[0],
    {acknowledged:false,unavailable:true});
  assert.deepEqual(await restarted.pendingAcknowledgements(f.scope),[]);
  assert.equal(await restarted.claim(f.scope,"new-desktop"),null,"unavailable ACK does not reopen the dispatch fence");
  const race={...f.scope,messageId:"987654321"};
  const next=(await restarted.claim(race,"desktop","ack-race"))!;
  await restarted.begin(race,"desktop",next.attemptId);
  await restarted.settle(race,"desktop",next.attemptId,"delivered");
  const writes=await Promise.all([restarted.acknowledged(race,"ack-race"),second.unavailable(race,"ack-race")]);
  assert.equal(writes.filter(Boolean).length,1,"opposite acknowledgement writers have one winner");
  const winner=(await restarted.acknowledgement(race))!;
  assert.equal(winner.outcome,writes[0]?"acknowledged":"unavailable");
  assert.equal(await restarted.acknowledged(race,"ack-race"),false);
  assert.equal(await second.unavailable(race,"ack-race"),false);
  const bounded={...f.scope,messageId:"987654322"};
  const boundedClaim=(await restarted.claim(bounded,"desktop","bounded-ack"))!;
  await restarted.begin(bounded,"desktop",boundedClaim.attemptId);
  await restarted.settle(bounded,"desktop",boundedClaim.attemptId,"delivered");
  // Advance only the clock condition so the real send count drives backoff.
  const makeDue = () => f.database.query(
    "UPDATE claude_chat_delivery_attempts SET next_ack_at=clock_timestamp()-interval '1 second' WHERE message_id=$1",
    [bounded.messageId]);
  for (let attempt = 1; attempt <= 12; attempt++) {
    await makeDue();
    const rows = await restarted.pendingAcknowledgements(bounded);
    assert.deepEqual(rows.map(row => row.message_id), [bounded.messageId]);
    assert.equal(rows[0]!.ack_attempts,attempt-1,"reserving never charges an unsent ACK");
    assert.equal(await restarted.acknowledgementAttempted(bounded,rows[0]!),true);
    assert.equal(await restarted.acknowledgementAttempted(bounded,rows[0]!),false,"a reservation cannot be charged twice");
    const row = (await f.database.query<{ count: number; stopped: boolean; seconds: string | null }>(
      `SELECT ack_attempts AS count, next_ack_at='infinity'::timestamptz AS stopped,
        CASE WHEN isfinite(next_ack_at) THEN extract(epoch FROM next_ack_at-clock_timestamp()) END AS seconds
       FROM claude_chat_delivery_attempts WHERE message_id=$1`, [bounded.messageId])).rows[0]!;
    assert.equal(row.count, attempt);
    assert.equal(row.stopped, attempt === 12, "only the last charged attempt sets infinity");
    if (attempt < 12) {
      const expected = Math.min(3600, 30 * 2 ** (attempt - 1));
      assert.ok(Number(row.seconds) > expected - 2 && Number(row.seconds) <= expected);
    }
  }
  // Exercise the count guard independently of the infinity timestamp.
  await makeDue();
  assert.deepEqual(await restarted.pendingAcknowledgements(bounded), [], "no thirteenth automatic ACK");
  const summary=await restarted.acknowledgementSummary(bounded);
  assert.ok(summary.pending>=1);assert.ok(summary.retry_exhausted>=1);
  assert.equal((await restarted.acknowledgement(bounded))?.outcome,"pending");
  assert.equal(await restarted.claim(bounded,"other-desktop"),null);
  assert.equal(await restarted.acknowledged(bounded,"bounded-ack"),true);

}

export async function verifyDeliveryRebinding(t: test.TestContext, postgresUrl?: string) {
  const f = await deliveryFixture(t, postgresUrl);
  const rebound = { ...f.scope, associationId: randomUUID(), nativeOrganizationId: randomUUID(), nativeSessionId: "cse_01ReboundNativeChat" };
  const first = await f.store.claim(f.scope, "old-desktop");
  assert.ok(first);
  assert.equal(await f.store.claim(rebound, "new-desktop"), null, "an unexpired claim remains fenced across route changes");
  f.advance(30_001);
  const next = await f.store.claim(rebound, "new-desktop");
  assert.ok(next, "an expired undispatched claim follows the current authorized association");
  assert.notEqual(next.attemptId, first.attemptId);
  assert.equal(await f.store.begin(f.scope, "old-desktop", first.attemptId), false);
  assert.equal(await f.store.begin(f.scope, "new-desktop", next.attemptId), false, "the old native destination cannot begin the new claim");
  assert.equal(await f.store.begin(rebound, "new-desktop", next.attemptId), true);
  const third = { ...rebound, associationId: randomUUID() };
  f.advance(120_001);
  assert.equal((await f.store.status(third))?.state, "uncertain", "a later association sees a possibly dispatched receipt");
  assert.equal(await f.store.claim(third, "third-desktop"), null);
  assert.equal(await f.store.settle(third, "new-desktop", next.attemptId, "delivered"), false, "a new association cannot settle an older dispatch");
  assert.equal(await f.store.settle(rebound, "new-desktop", next.attemptId, "delivered"), true);
  assert.equal((await f.store.status(third))?.state, "delivered", "durable success remains visible for lost-ack recovery");
  assert.equal(await f.store.claim(third, "third-desktop"), null, "a completed message is never reinjected after relinking");
}

export async function verifyParticipantReprovision(t: test.TestContext, postgresUrl?: string) {
  const f = await deliveryFixture(t, postgresUrl);
  const states = ["uncertain", "delivered", "refused"] as const;
  for (const [index, state] of states.entries()) {
    const scope = { ...f.scope, messageId: String(900 + index) };
    const attempt = await f.store.claim(scope, "desktop", "retained-" + state);
    assert.ok(attempt);
    assert.equal(await f.store.begin(scope, "desktop", attempt.attemptId), true);
    assert.equal(await f.store.settle(scope, "desktop", attempt.attemptId, state), true);
  }
  const saved = (await f.database.query<{ value: Record<string, unknown> }>(
    "SELECT to_jsonb(p) AS value FROM hosted_relay_participants p WHERE id=$1", [f.scope.participantId])).rows[0]!.value;
  await f.database.query("DELETE FROM hosted_relay_participants WHERE id=$1", [f.scope.participantId]);
  assert.equal((await f.database.query("SELECT 1 FROM claude_chat_delivery_attempts WHERE participant_id IS NULL")).rows.length, 3,
    "participant deletion must detach provenance rather than erase dispatch fences");
  const participantId = randomUUID();
  await f.database.query("INSERT INTO hosted_relay_participants SELECT (jsonb_populate_record(NULL::hosted_relay_participants,$1::jsonb)).*",
    [JSON.stringify({ ...saved, id: participantId })]);
  const rebound = { ...f.scope, participantId, associationId: randomUUID() };
  for (const [index, state] of states.entries()) {
    const scope = { ...rebound, messageId: String(900 + index) };
    assert.equal((await f.store.status(scope))?.state, state);
    assert.equal(await f.store.claim(scope, "reprovisioned-desktop"), null,
      "the same immutable upstream actor never gets a new dedupe domain");
  }
  const repair = [];
  for (let n = 0; n < 2; n++) {
    const row = (await f.store.pendingAcknowledgements(rebound))[0];
    assert.ok(row);
    repair.push(row);
    await f.store.acknowledged({ ...rebound, messageId: row.message_id }, row.delivery_id);
  }
  assert.deepEqual(repair.map(row => row.delivery_id).sort(), ["retained-delivered", "retained-refused"]);
  assert.equal((await f.store.pendingAcknowledgements(rebound)).length, 0);
}
