import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { routesFixture } from "./claude-chat-routes.fixture.js";
import { MAX_CLAUDE_CALLBACK_URIS } from "../src/messaging/claude-chat-routes.js";
import { pruneChatSessions } from "../src/mcp/chatgpt-events/identities.js";

test("idle cleanup retains a linked destination while pruning an abandoned unlinked sibling", async t => {
  const f = await routesFixture(t);
  await f.name("first", "claude-delivery-test");
  await f.name("unlinked", "claude-delivery-test");
  const route = await f.routes.bind(f.owner, f.native);
  await f.database.query("UPDATE mcp_chat_identities SET last_seen_at=$1", [new Date(f.clock().getTime() - 31 * 86400000)]);
  await f.database.query(`UPDATE mcp_chat_identities SET created_at=CASE WHEN id=$1 THEN $2::timestamptz
    ELSE $2::timestamptz-interval '1 day' END`, [route.identity_id, f.clock()]);
  const before = (await f.database.query("SELECT count(*)::int AS n FROM mcp_chat_identities")).rows[0]!.n;
  await f.database.transaction(tx => pruneChatSessions(tx, f.scope.grantId, route.participant_id, "no-current-session", f.clock()));
  assert.equal((await f.database.query("SELECT count(*)::int AS n FROM mcp_chat_identities")).rows[0]!.n, Number(before) - 1);
  assert.equal((await f.routes.list(f.owner))[0]!.id, route.id);
});

test("route admission deduplicates consumed callbacks and refuses an overflowing distinct set", async t => {
  const f = await routesFixture(t);
  const insert = async (count: number, variants: boolean) => f.database.query(`INSERT INTO mcp_oauth_authorization_codes
    (code_hash,client_id,user_id,organization_id,workspace_id,agent_name,redirect_uri,code_challenge,scopes,resource,grant_id,expires_at,consumed_at)
    SELECT md5(random()::text)||md5(random()::text),g.client_id,g.user_id,g.organization_id,g.workspace_id,g.agent_name,
      'https://claude.ai/api/mcp/auth_callback'||CASE WHEN $3 THEN '?variant='||n ELSE '' END,
      'challenge',g.scopes,g.resource,g.id,now()+interval '1 hour',now()
    FROM mcp_oauth_grants g CROSS JOIN generate_series(1,$2::int) n WHERE g.id=$1`, [f.scope.grantId, count, variants]);
  await insert(2000, false);
  assert.equal((await f.routes.targets(f.owner)).length, 1);
  const route = await f.routes.bind(f.owner, f.native);
  await insert(MAX_CLAUDE_CALLBACK_URIS, true);
  assert.deepEqual(await f.routes.targets(f.owner), []);
  assert.deepEqual(await f.routes.list(f.owner), []);
  await assert.rejects(f.routes.read(f.owner, route.id), /unavailable/);
  await assert.rejects(f.routes.bind(f.owner, f.native), /unavailable/);
});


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
