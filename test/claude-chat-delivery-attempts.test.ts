import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { deliveryFixture, verifyDeliveryAttempts, verifyDeliveryDeferral, verifyDeliveryRebinding, verifyParticipantReprovision } from "./claude-chat-delivery-attempts.fixture.js";

test("Claude delivery claim takeover stops at dispatch and survives an uncertain Desktop restart", t => verifyDeliveryAttempts(t));
test("Claude certain non-delivery backs off without ACK and fences the old attempt",t=>verifyDeliveryDeferral(t));
test("Claude delivery receipts survive association changes without repeating dispatch", t => verifyDeliveryRebinding(t));
test("Claude delivery fences survive participant deletion and same-actor reprovision", t => verifyParticipantReprovision(t));

test("Claude delivery attempts bind the personal scope, immutable Relay actor and exact native destination", async t => {
  const f = await deliveryFixture(t);
  const claim = await f.store.claim(f.scope, "desktop-a");
  assert.ok(claim);
  for (const field of ["userId", "workspaceId", "grantId", "participantId"] as const) {
    await assert.rejects(f.store.claim({ ...f.scope, [field]: randomUUID() }, "desktop-b"));
  }
  await assert.rejects(f.store.claim({ ...f.scope, relayWorkspaceId: "other-realm" }, "desktop-b"));
  await assert.rejects(f.store.claim({ ...f.scope, relayAgentId: "other-actor" }, "desktop-b"));
  for (const changed of [{ nativeOrganizationId: randomUUID() }, { nativeSessionId: "cse_01AnotherNativeChat" }]) {
    assert.equal(await f.store.claim({ ...f.scope, ...changed }, "desktop-b"), null);
    assert.equal(await f.store.begin({ ...f.scope, ...changed }, "desktop-a", claim.attemptId), false);
    assert.equal((await f.store.status({ ...f.scope, ...changed }))?.state, "claimed", "authorized current routes can see the earlier receipt fence");
  }
  await assert.rejects(f.store.claim({ ...f.scope, nativeSessionId: "local-claude-code-uuid" }, "desktop-a"));
  await assert.rejects(f.store.claim({ ...f.scope, messageId: "not-a-message-id" }, "desktop-a"));
  await assert.rejects(f.store.claim({ ...f.scope, messageId: `0${f.scope.messageId}` }, "desktop-a"), /Invalid Claude delivery target/);
  assert.equal(await f.store.begin(f.scope, "desktop-a", claim.attemptId), true);
  await assert.rejects(f.store.settle(f.scope, "desktop-a", claim.attemptId, "claimed" as never), /Invalid Claude delivery outcome/);
  f.revokeAssociation();
  await assert.rejects(f.store.settle(f.scope, "desktop-a", claim.attemptId, "delivered"), /association refused/);
  await assert.rejects(f.store.status(f.scope), /association refused/);
  assert.ok(f.authorizations() >= 10, "authorization is rechecked for every transition");
});

test("Claude delivery refuses a revoked grant, removed scope, released chat or changed workspace binding", async t => {
  const f = await deliveryFixture(t);
  const claim = await f.store.claim(f.scope, "desktop-a");
  assert.ok(claim);
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=now() WHERE id=$1", [f.scope.grantId]);
  await assert.rejects(f.store.begin(f.scope, "desktop-a", claim.attemptId), /no longer authorized/);
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=NULL,scopes=ARRAY['relay:events']::text[] WHERE id=$1", [f.scope.grantId]);
  await assert.rejects(f.store.begin(f.scope, "desktop-a", claim.attemptId), /no longer authorized/);
  await f.database.query("UPDATE mcp_oauth_grants SET scopes=ARRAY['relay:mcp']::text[] WHERE id=$1", [f.scope.grantId]);
  await f.database.query("UPDATE hosted_relay_participants SET chat_grant_id=NULL WHERE id=$1", [f.scope.participantId]);
  await assert.rejects(f.store.begin(f.scope, "desktop-a", claim.attemptId), /no longer authorized/);
  await f.database.query("UPDATE hosted_relay_participants SET chat_grant_id=$2 WHERE id=$1", [f.scope.participantId, f.scope.grantId]);
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id='new-realm' WHERE id=$1", [f.scope.workspaceId]);
  await assert.rejects(f.store.begin(f.scope, "desktop-a", claim.attemptId), /no longer authorized/);
});
