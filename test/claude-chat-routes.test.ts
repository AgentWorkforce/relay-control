import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { routesFixture } from "./claude-chat-routes.fixture.js";


test("Claude destination links require personal selection, live Claude admission and unique Relay/native destinations", async t => {
  const f = await routesFixture(t);
  assert.deepEqual(await f.routes.list(f.owner), []);
  const route = await f.routes.bind(f.owner, f.native);
  assert.equal((await f.routes.list(f.owner))[0]!.id, route.id);
  assert.equal(route.participant_id, f.scope.participantId);
  assert.ok(!JSON.stringify(route).includes("ciphertext"));
  await assert.rejects(f.routes.bind(f.owner, { ...f.native, nativeSessionId: "cse_01OtherDestination" }), /already linked/);
  await f.name("second", "second-claude-route");
  const second = (await f.routes.targets(f.owner)).find(r => r.agent_name === "second-claude-route")!;
  await assert.rejects(f.routes.bind(f.owner, { ...f.native, identityId: second.identity_id }), /already linked/);
  await assert.rejects(f.routes.bind(f.owner, { ...f.native, identityId: randomUUID() }), /unavailable/);
  await assert.rejects(f.routes.bind({ ...f.owner, userId: randomUUID() }, f.native), /Personal authentication refused/);
  await assert.rejects(f.routes.bind(f.owner, { ...f.native, nativeSessionId: "local-code-session" }), /Select a native/);
  await f.database.query(`UPDATE mcp_oauth_clients SET redirect_uris=ARRAY['https://claude.ai/api/mcp/auth_callback','https://attacker.example/callback']
    WHERE client_id=(SELECT client_id FROM mcp_oauth_grants WHERE id=$1)`, [f.scope.grantId]);
  assert.deepEqual(await f.routes.targets(f.owner), []);
  assert.deepEqual(await f.routes.list(f.owner), []);
  await assert.rejects(f.attempts.claim({ ...f.scope, associationId: route.id }, "a"), /unavailable/);
  f.revokePersonal();
  await assert.rejects(f.routes.unbind(f.owner, route.id), /Personal authentication refused/);
});

test("Unlink/relink changes generation and preserves receipts that might already have injected", async t => {
  const f = await routesFixture(t);
  const first = await f.routes.bind(f.owner, f.native);
  const oldScope = { ...f.scope, associationId: first.id };
  const claim = await f.attempts.claim(oldScope, "desktop-a");
  assert.ok(claim);
  assert.equal(await f.attempts.begin(oldScope, "desktop-a", claim.attemptId), true);
  await f.routes.unbind(f.owner, first.id);
  await f.routes.unbind(f.owner, first.id);
  assert.equal((await f.database.query("SELECT 1 FROM claude_chat_delivery_attempts")).rows.length, 1);
  await assert.rejects(f.attempts.settle(oldScope, "desktop-a", claim.attemptId, "delivered"), /unavailable/);
  const second = await f.routes.bind(f.owner, f.native);
  assert.notEqual(first.id, second.id);
  f.advance(150_000);
  assert.equal(await f.attempts.claim({ ...f.scope, associationId: second.id }, "desktop-b"), null);
  assert.equal(await f.attempts.begin({ ...f.scope, associationId: second.id }, "desktop-a", claim.attemptId), false);
  await assert.rejects(f.attempts.begin(oldScope, "desktop-a", claim.attemptId), /unavailable/);
});

test("Reset/reuse never resurrects a destination, including when another chat keeps the named actor", async t => {
  const f = await routesFixture(t);
  await f.name("sibling", "claude-delivery-test");
  const route = await f.routes.bind(f.owner, f.native);
  await f.name("chat", "connection-agent");
  await f.name("chat", "claude-delivery-test");
  assert.deepEqual(await f.routes.list(f.owner), []);
  assert.equal((await f.database.query("SELECT 1 FROM claude_chat_routes WHERE id=$1", [route.id])).rows.length, 0);
  await assert.rejects(f.attempts.claim({ ...f.scope, associationId: route.id }, "desktop-a"), /unavailable/);
});

test("Grant, actor, realm and membership changes permanently invalidate routes even when restored", async t => {
  const f = await routesFixture(t);
  const changes: [string, unknown[], string, unknown[]][] = [
    ["UPDATE mcp_oauth_grants SET revoked_at=now() WHERE id=$1", [f.scope.grantId], "UPDATE mcp_oauth_grants SET revoked_at=NULL WHERE id=$1", [f.scope.grantId]],
    ["UPDATE hosted_relay_participants SET agent_remote_id='changed' WHERE id=$1", [f.scope.participantId], "UPDATE hosted_relay_participants SET agent_remote_id=$2 WHERE id=$1", [f.scope.participantId, f.scope.relayAgentId]],
    ["UPDATE workspaces SET relaycast_workspace_id='changed' WHERE id=$1", [f.owner.workspaceId], "UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1", [f.owner.workspaceId, f.scope.relayWorkspaceId]],
    ["UPDATE organization_memberships SET role='admin' WHERE user_id=$1", [f.owner.userId], "UPDATE organization_memberships SET role='member' WHERE user_id=$1", [f.owner.userId]],
  ];
  for (const [change, params, restore, restored] of changes) {
    const route = await f.routes.bind(f.owner, f.native);
    await f.database.query(change, params);
    await f.database.query(restore, restored);
    assert.deepEqual(await f.routes.list(f.owner), []);
    await assert.rejects(f.attempts.claim({ ...f.scope, associationId: route.id }, "a"), /unavailable/);
  }
});
