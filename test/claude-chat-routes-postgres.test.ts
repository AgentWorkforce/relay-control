import assert from "node:assert/strict";
import test from "node:test";
import { routesFixture } from "./claude-chat-routes.fixture.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
test("PostgreSQL competing native routes select one destination and retain an uncertain generation fence",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, async t => {
    const f = await routesFixture(t, postgresUrl);
    await f.name("other", "second-claude-route");
    const other = (await f.routes.targets(f.owner)).find(r => r.agent_name === "second-claude-route")!;
    const binds = await Promise.allSettled([
      f.routes.bind(f.owner, f.native), f.routes.bind(f.owner, { ...f.native, identityId: other.identity_id }),
    ]);
    assert.equal(binds.filter(r => r.status === "fulfilled").length, 1);
    const winner = binds.find(r => r.status === "fulfilled");
    assert.equal(winner?.status, "fulfilled");
    if (winner?.status !== "fulfilled") return;
    const route = winner.value;
    const scope = { ...f.scope, associationId: route.id, participantId: route.participant_id,
      relayAgentId: route.relay_agent_id, relayWorkspaceId: route.relay_workspace_id };
    const claim = await f.attempts.claim(scope, "desktop-a");
    assert.ok(claim);
    assert.equal(await f.attempts.begin(scope, "desktop-a", claim.attemptId), true);
    await f.routes.unbind(f.owner, route.id);
    const rebound = await f.routes.bind(f.owner, { ...f.native, identityId: route.identity_id });
    assert.notEqual(rebound.id, route.id);
    assert.equal(await f.attempts.claim({ ...scope, associationId: rebound.id }, "desktop-b"), null);
    await assert.rejects(f.attempts.settle(scope, "desktop-a", claim.attemptId, "delivered"), /unavailable/);
    await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=now() WHERE id=$1", [scope.grantId]);
    await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=NULL WHERE id=$1", [scope.grantId]);
    assert.deepEqual(await f.routes.list(f.owner), []);
  });

test("PostgreSQL route authorization locks only its destination, not shared authority rows",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, async t => {
    const f=await routesFixture(t,postgresUrl),route=await f.routes.bind(f.owner,f.native);
    const scope={...f.scope,associationId:route.id,participantId:route.participant_id,
      relayAgentId:route.relay_agent_id,relayWorkspaceId:route.relay_workspace_id};
    let ready!:()=>void,release!:()=>void;
    const started=new Promise<void>(resolve=>{ready=resolve;}),finish=new Promise<void>(resolve=>{release=resolve;});
    const held=f.database.transaction(async tx=>{await f.routes.authorize(tx,scope);ready();await finish;});
    await started;
    try{
      await f.database.transaction(async tx=>{
        await tx.query("SELECT 1 FROM workspaces WHERE id=$1 FOR UPDATE NOWAIT",[scope.workspaceId]);
        await tx.query("SELECT 1 FROM organization_memberships WHERE user_id=$1 FOR UPDATE NOWAIT",[scope.userId]);
        await tx.query("SELECT 1 FROM mcp_oauth_grants WHERE id=$1 FOR UPDATE NOWAIT",[scope.grantId]);
        await tx.query("SELECT 1 FROM hosted_relay_participants WHERE id=$1 FOR UPDATE NOWAIT",[scope.participantId]);
      });
      await assert.rejects(f.database.transaction(tx=>tx.query("SELECT 1 FROM claude_chat_routes WHERE id=$1 FOR UPDATE NOWAIT",[route.id])),{code:"55P03"});
    }finally{release();await held;}
  });
