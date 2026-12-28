import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { ClaudeChatRoutes } from "../src/messaging/claude-chat-routes.js";
import { pruneChatSessions } from "../src/mcp/chatgpt-events/identities.js";
import { lockUser } from "../src/tenancy.js";
import { routesFixture } from "./claude-chat-routes.fixture.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
for (const operation of ["bind", "unbind"] as const) {
  test(`PostgreSQL personal revocation completes while HTTP ${operation} waits on the user lock`,
    { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false, timeout: 60_000 }, async t => {
      const f = await routesFixture(t, postgresUrl);
      const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
      const route = operation === "unbind" ? await f.routes.bind(f.owner, f.native) : undefined;
      let ready!: (pid: number) => void, release!: () => void;
      const started = new Promise<number>(resolve => { ready = resolve; });
      const finish = new Promise<void>(resolve => { release = resolve; });
      const revoking = f.database.transaction(async tx => {
        await tx.query("SET LOCAL statement_timeout='5s'");
        await lockUser(tx, f.owner.userId);
        ready((await tx.query<{ pid: number }>("SELECT pg_backend_pid() AS pid")).rows[0]!.pid);
        await finish;
        return f.controlStore.revokeAllForUser(tx, f.owner.userId, "route-race-fixture");
      });
      let pending: Promise<{ status: number; body: { error?: string } }> | undefined;
      try {
        const pid = await started;
        const root = `${f.base}/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes`;
        pending = fetch(route ? `${root}/${route.id}` : root, {
          method: route ? "DELETE" : "PUT",
          headers: { authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" },
          ...(route ? {} : { body: JSON.stringify({ identity_id: f.native.identityId,
            native_organization_id: f.native.nativeOrganizationId, native_session_id: f.native.nativeSessionId, confirmed: true }) }),
        }).then(async response => ({ status: response.status, body: await response.json() }));
        let waiting = false;
        for (let n = 0; n < 100; n++) {
          if ((await f.database.query("SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1::int=ANY(pg_blocking_pids(pid))", [pid])).rows.length) { waiting = true; break; }
          await delay(10);
        }
        assert.equal(waiting, true, "HTTP route management must wait for the revoking user");
        release();
        assert.ok((await revoking).sessions > 0);
        const refused = await pending;
        assert.equal(refused.status, 403);
        assert.equal(refused.body.error, "claude_route_unavailable");
        assert.deepEqual((await f.database.query("SELECT 1 FROM claude_chat_routes WHERE user_id=$1", [f.owner.userId])).rows, []);
      } finally {
        release();
        await Promise.allSettled([revoking, pending]);
      }
    });
}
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


test("PostgreSQL idle pruning skips an actual uncommitted native bind and preserves its committed route",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false, timeout: 60_000 }, async t => {
    const f = await routesFixture(t, postgresUrl);
    await f.name("first", "claude-delivery-test");
    await f.name("unlinked", "claude-delivery-test");
    await f.database.query(`UPDATE mcp_chat_identities SET last_seen_at=$1,
      created_at=CASE WHEN id=$2 THEN $3::timestamptz ELSE $3::timestamptz-interval '1 day' END`,
      [new Date(f.clock().getTime()-31*86400000), f.native.identityId, f.clock()]);
    let started!: () => void, release!: () => void;
    const inserted = new Promise<void>(resolve => { started=resolve; });
    const commit = new Promise<void>(resolve => { release=resolve; });
    const routes = new ClaudeChatRoutes({ ...f.routes.options, database: {
      query: f.database.query.bind(f.database), exec: f.database.exec.bind(f.database), close: async () => {},
      transaction: run => f.database.transaction(async tx => {
        const result = await run(tx); started(); await commit; return result;
      }),
    } });
    const binding = routes.bind(f.owner, f.native);
    void binding.catch(() => {});
    let pruning: Promise<void> | undefined;
    try {
      await inserted;
      pruning = f.database.transaction(async tx => {
        await tx.exec("SET LOCAL statement_timeout='5s'");
        await pruneChatSessions(tx, f.scope.grantId, f.scope.participantId, "no-current-session", f.clock());
      });
      await Promise.race([pruning, delay(3_000).then(() => { throw new Error("Cleanup waited for the native bind instead of skipping it"); })]);
      assert.equal((await f.database.query("SELECT count(*)::int AS n FROM mcp_chat_identities")).rows[0]!.n, 2);
      release(); const route = await binding;
      assert.equal((await f.routes.list(f.owner))[0]!.id, route.id);
      await f.database.transaction(tx => pruneChatSessions(tx, f.scope.grantId, f.scope.participantId, "no-current-session", f.clock()));
      assert.equal((await f.routes.list(f.owner))[0]!.id, route.id);
    } finally { release(); await Promise.allSettled([binding, pruning]); }
  });
