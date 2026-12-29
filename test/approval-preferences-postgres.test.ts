import assert from "node:assert/strict";
import test from "node:test";
import { PostgresDatabase } from "../src/database.js";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { runPreferenceSweep } from "../src/delegation/preferences/sweep.js";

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
});
