import pg from "pg";
import assert from "node:assert/strict";
import test from "node:test";
import { PostgresDatabase } from "../src/database.js";
import { preferenceThresholds, thresholdsHash } from "../src/delegation/preferences/config.js";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { preferenceCursorName, runPreferenceSweep } from "../src/delegation/preferences/sweep.js";

// scripts/test-postgres-suites.sh gives this file a fresh disposable database.
const url=process.env.TEST_DATABASE_URL;
test("PostgreSQL: overlapping pipeline sweeps serialize and preserve exact source timestamps",{skip:!url},async t=>{
  const env=await copilotDesktopSetup(t,{},undefined,{},new PostgresDatabase(url!));
  await env.database.query(`INSERT INTO delegation_approval_requests(id,workspace_id,owner_user_id,requester_agent_id,
    requester_agent_name,actions,single_use,status,created_at,decided_at,decided_auth_method,expires_at,environment)
    SELECT 'apq_pgsweep000'||n,$1,$2,'agent','worker','[{"class":"merge","target":"acme/web#1","conditions":[{"type":"ci_green"}]}]',
      true,'approved','2026-12-01'::timestamptz + n*interval '1 second',
      '2026-12-01'::timestamptz + n*interval '1 second' + interval '0.000001 second','session','2026-12-02','staging'
    FROM generate_series(1,3) n`,[env.workspaceId,env.ownerId]);
  const args={orgId:env.orgId,workspaceId:env.workspaceId,limit:1};
  const batches=await Promise.all([runPreferenceSweep(env.database,args),runPreferenceSweep(env.database,args),runPreferenceSweep(env.database,args)]);
  assert.equal(batches.reduce((n,r)=>n+r.ingested,0),3);
  assert.equal((await runPreferenceSweep(env.database,args)).ingested,0);
  assert.equal((await env.database.query("SELECT count(*)::int n FROM approval_preference_observations")).rows[0]!.n,3);
  assert.equal((await env.database.query("SELECT count(*)::int n FROM approval_preference_shadow")).rows[0]!.n,3);
  assert.equal((await env.database.query(`SELECT count(*)::int n FROM approval_preference_observations o
    JOIN delegation_approval_requests r ON r.id=o.request_id WHERE o.decided_at<>r.decided_at OR o.request_created_at<>r.created_at`)).rows[0]!.n,0);
  assert.equal((await env.database.query("SELECT count(*)::int n FROM delegation_approvals")).rows[0]!.n,0);
  const blocker = new pg.Client({connectionString:url});
  await blocker.connect();
  try {
    await blocker.query("BEGIN");
    await blocker.query("SELECT 1 FROM approval_preference_cursors WHERE name=$1 FOR UPDATE",
      [preferenceCursorName(thresholdsHash(preferenceThresholds()),env.workspaceId)]);
    const started = Date.now();
    await assert.rejects(runPreferenceSweep(env.database,args), (error: unknown) => (error as {code?:string}).code === "55P03");
    assert.ok(Date.now()-started < 4000,"held cursor must time out before the HTTP deadline");
  } finally { await blocker.query("ROLLBACK"); await blocker.end(); }
  assert.equal((await runPreferenceSweep(env.database,args)).ingested,0,"retry recovers after the blocked transaction rolls back");
  // Statement limits alone cannot bound time spent between queries. Hold the
  // transaction callback between reads to prove the overall abort destroys it.
  let cancelled: AbortSignal | undefined;
  const delayed = Object.create(env.database) as PostgresDatabase;
  delayed.transaction = (run,signal) => {
    cancelled=signal;
    return env.database.transaction(async tx => {
      await tx.query("SELECT 1");
      await new Promise(resolve=>setTimeout(resolve,4200));
      return run(tx);
    },signal);
  };
  await assert.rejects(runPreferenceSweep(delayed,args), (error: unknown) => (error as Error).name === "TimeoutError");
  assert.equal(cancelled?.aborted,true);
  assert.equal((await runPreferenceSweep(env.database,args)).ingested,0,"pool remains usable after a deadline abort");
  await t.test("paged sweeps use native instants through a repeated DST hour",async()=>{
    const localZone=new PostgresDatabase(url!,{beforeBegin:async tx=>{await tx.exec("SET TIME ZONE 'America/New_York'");}});
    try {
      await env.database.query(`INSERT INTO delegation_approval_requests(id,workspace_id,owner_user_id,requester_agent_id,
        requester_agent_name,actions,single_use,status,created_at,decided_at,decided_auth_method,expires_at,environment)
        VALUES ('apq_dst_earlier',$1,$2,'agent','worker','[{"class":"merge","target":"acme/web#1"}]',
          true,'approved','2026-10-31','2026-11-01 01:50:00.123456-04','session','2026-12-02','staging'),
        ('apq_dst_later',$1,$2,'agent','worker','[{"class":"merge","target":"acme/web#1"}]',
          true,'approved','2026-10-31','2026-11-01 01:05:00.123457-05','session','2026-12-02','staging')`,
      [env.otherWorkspaceId,env.ownerId]);
      const page={orgId:env.orgId,workspaceId:env.otherWorkspaceId,limit:1};
      assert.equal((await runPreferenceSweep(localZone,page)).ingested,1);
      assert.deepEqual((await env.database.query("SELECT request_id FROM approval_preference_shadow WHERE workspace_id=$1",[env.otherWorkspaceId])).rows,
        [{request_id:"apq_dst_earlier"}],"native earlier instant must be first, even when its local text sorts later");
      assert.equal((await runPreferenceSweep(localZone,page)).ingested,1);
      assert.equal((await runPreferenceSweep(localZone,page)).ingested,0);
      assert.equal((await env.database.query(`SELECT count(*)::int n FROM approval_preference_observations o
        JOIN delegation_approval_requests r ON r.id=o.request_id WHERE o.workspace_id=$1 AND o.decided_at=r.decided_at`,[env.otherWorkspaceId])).rows[0]!.n,2);
    } finally {await localZone.close();}
  });
});
