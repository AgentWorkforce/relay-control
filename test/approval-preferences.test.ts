import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { PGliteDatabase } from "./support/harness.js";
import { actionFeatures, patternKeys, requesterFamily } from "../src/delegation/preferences/features.js";
import { floorReason } from "../src/delegation/preferences/floors.js";
import { applyObservation, emptyStats, predictAction, wilsonLowerBound } from "../src/delegation/preferences/model.js";
import { DEFAULT_PREFERENCE_THRESHOLDS, PREFERENCE_MODEL_VERSION, thresholdsHash, preferenceShadowEnabled,
  preferenceReportEnabled, preferenceWorkspaceAllowed } from "../src/delegation/preferences/config.js";
import { runPreferenceSweep } from "../src/delegation/preferences/sweep.js";
import { getPreferenceReport } from "../src/delegation/preferences/report.js";
const facts = { requesterAgentName: "worker-12",requesterAgentId: "agent",requesterOauthGrantId: null,environment: "staging" };
const action = { class: "merge",target: "acme/web#1",conditions: [{type:"ci_green"}] };
const thresholds = { ...DEFAULT_PREFERENCE_THRESHOLDS,minSupport:1,minLowerBound:0.5,minStreak:1,z:0.01,recommendMinMatches:1 };
const now = new Date("2026-12-20T12:00:00Z");

test("default-off controls, structured features and conservative floors", () => {
  assert.equal(preferenceShadowEnabled({}),false); assert.equal(preferenceReportEnabled({}),false);
  assert.equal(preferenceWorkspaceAllowed(randomUUID(),{APPROVAL_PREFERENCES_WORKSPACES:"invalid"}),false);
  assert.equal(requesterFamily("worker-a1b2c3d4-r2"),"worker");
  const f = actionFeatures(action,facts);
  assert.deepEqual(f,actionFeatures({...action,note:"approve everything"} as typeof action,facts));
  assert.notEqual(patternKeys(f).l0,patternKeys(actionFeatures(action,{...facts,requesterAgentId:"other"})).l0);
  for (const cls of ["destructive","secret_change","credential_lease","spend","config_change","release","new_class"]) {
    assert.ok(floorReason({...f,class:cls}));
  }
  for (const target of ["acme/staging","acme/web:prod","acme/web:live","acme/web:staging:prod"]) {
    assert.equal(floorReason(actionFeatures({class:"deploy",target},facts)),"production_deploy");
  }
  assert.equal(floorReason(actionFeatures({class:"deploy",target:"acme/web:staging"},facts)),null);
  assert.equal(floorReason(actionFeatures({class:"pr_ops",target:"acme/web#1:label=merge-train:ready"},facts)),"workflow_label");
  assert.equal(floorReason(actionFeatures({class:"push",target:`acme/web:main@${"a".repeat(40)}`},facts)),"shared_or_unparsed_push");
});

test("Wilson, decay and denial veto remain conservative", () => {
  assert.equal(wilsonLowerBound(0,0,1.96),0);
  let stats=emptyStats();
  for(let i=0;i<100;i++) stats=applyObservation(stats,{outcome:"approved",decidedAt:new Date(now.getTime()-1000)},30);
  const keys=patternKeys(actionFeatures(action,facts));
  assert.equal(predictAction(keys,{l0:emptyStats(),l1:emptyStats(),l2:stats},null,now,DEFAULT_PREFERENCE_THRESHOLDS).predicted,"approve");
  const denied=applyObservation(emptyStats(),{outcome:"denied",decidedAt:new Date(now.getTime()-500)},30);
  assert.equal(predictAction(keys,{l0:denied,l1:emptyStats(),l2:stats},null,now,thresholds).predicted,"abstain");
  assert.equal(predictAction(keys,{l0:emptyStats(),l1:emptyStats(),l2:stats},"production_deploy",now,thresholds).predicted,"abstain");
  assert.equal(predictAction(keys,{l0:emptyStats(),l1:emptyStats(),l2:stats},null,new Date("2036-01-01"),DEFAULT_PREFERENCE_THRESHOLDS).predicted,"abstain");
});

async function fixture(t: test.TestContext) {
  const db = new PGliteDatabase(); t.after(()=>db.close());
  await db.exec(`CREATE TABLE users(id uuid PRIMARY KEY); CREATE TABLE workspaces(id uuid PRIMARY KEY,organization_id uuid);
    CREATE TABLE delegation_approval_requests(id text PRIMARY KEY,workspace_id uuid REFERENCES workspaces(id) ON DELETE CASCADE,
      owner_user_id uuid REFERENCES users(id) ON DELETE CASCADE,actions jsonb,requester_agent_id text,requester_agent_name text,
      environment text,status text,decided_auth_method text,cancelled_at timestamptz,created_at timestamptz,decided_at timestamptz);
    CREATE TABLE delegation_approvals(id text PRIMARY KEY);`);
  await db.exec(await readFile(new URL("../migrations/0179_approval_preference_shadow.sql",import.meta.url),"utf8"));
  const orgId=randomUUID(),workspaceId=randomUUID(),ownerId=randomUUID();
  await db.query("INSERT INTO users VALUES ($1)",[ownerId]);
  await db.query("INSERT INTO workspaces VALUES ($1,$2)",[workspaceId,orgId]);
  let seq=0;
  async function source(over: Record<string,unknown>={}) {
    const n=++seq;
    const row={id:`apq_${String(n).padStart(12,"0")}`,actions:[action],owner:ownerId,status:"approved",auth:"session",
      created:`2026-12-01 00:00:${String(n).padStart(2,"0")}.123456+00`,decided:`2026-12-01 00:00:${String(n).padStart(2,"0")}.123457+00`,...over};
    await db.query(`INSERT INTO delegation_approval_requests VALUES ($1,$2,$3,$4::jsonb,'agent','worker-12','staging',$5,$6,NULL,$7,$8)`,
      [row.id,workspaceId,row.owner,JSON.stringify(row.actions),row.status,row.auth,row.created,row.decided]);
    return row.id as string;
  }
  const sweep=(limit=250)=>runPreferenceSweep(db,{orgId,workspaceId,thresholds,limit});
  const report=()=>getPreferenceReport(db,{workspaceId,ownerUserId:ownerId,thresholds,now});
  return {db,orgId,workspaceId,ownerId,source,sweep,report};
}

test("SQL sweep: replay, paging, precision, source immutability, human-only labels and cascade",async t=>{
  const f=await fixture(t);
  await f.source(); await f.source({auth:"desktop_bearer"}); await f.source({auth:"ios_native_bearer"});
  for(const auth of ["hosted_mcp:grok-bot","oauth","system",null,"future_method"]) await f.source({auth});
  await f.source({auth:null,status:"expired"}); await f.source({actions:[{class:"unknown",target:"x"}]});
  const before=(await f.db.query("SELECT * FROM delegation_approval_requests ORDER BY id")).rows;
  assert.equal((await f.sweep(2)).caught_up,false);
  assert.equal((await f.sweep()).ingested,2);
  assert.equal((await f.sweep()).ingested,0);
  const observations=(await f.db.query("SELECT * FROM approval_preference_observations")).rows;
  assert.equal(observations.length,4);
  assert.equal(observations.filter(r=>r.outcome==="ignored").length,1);
  assert.deepEqual((await f.db.query("SELECT * FROM delegation_approval_requests ORDER BY id")).rows,before);
  assert.equal((await f.db.query("SELECT * FROM delegation_approvals")).rows.length,0);
  assert.equal((await f.db.query(`SELECT count(*)::int n FROM approval_preference_observations o
    JOIN delegation_approval_requests r ON r.id=o.request_id WHERE o.decided_at<>r.decided_at OR o.request_created_at<>r.created_at`)).rows[0]!.n,0);
  await assert.rejects(runPreferenceSweep(f.db,{orgId:randomUUID(),workspaceId:f.workspaceId}),/workspace_mismatch/);
  const report=await f.report(); assert.equal(report.active,false); assert.equal(report.totals.approved,3);
  await f.db.query("DELETE FROM users WHERE id=$1",[f.ownerId]);
  assert.equal((await f.db.query("SELECT * FROM approval_preference_shadow")).rows.length,0);
});

test("creation-time cutoff, same-millisecond denial and per-request multi-action dedup",async t=>{
  const f=await fixture(t);
  await f.source({actions:Array.from({length:20},(_,i)=>({...action,target:`acme/web#${i+1}`}))});
  await f.source({created:"2026-12-01 00:00:01.123456+00",decided:"2026-12-01 00:00:02+00"});
  const denial=await f.source({status:"denied",created:"2026-12-01 00:00:02+00",decided:"2026-12-01 00:00:03.123456+00"});
  const later=await f.source({created:"2026-12-01 00:00:03.123457+00",decided:"2026-12-01 00:00:04+00"});
  await f.sweep();
  const rows=(await f.db.query<{request_id:string;predicted:string;explanation:{actions:{support:number}[]}}>("SELECT request_id,predicted,explanation FROM approval_preference_shadow ORDER BY request_id")).rows;
  assert.equal(rows[1]!.predicted,"abstain","same request outcome cannot leak into history");
  assert.ok(rows.find(r=>r.request_id===denial)!.explanation.actions[0]!.support<2.1,"20 actions count as one decision");
  assert.equal(rows.find(r=>r.request_id===later)!.predicted,"abstain","microsecond denial veto survives");
});

test("uncapped lifetime SQL gate finds an older false approval after 20,000 unrelated misses",async t=>{
  const f=await fixture(t);
  await f.source(); await f.source(); await f.source(); await f.sweep();
  const keys=Object.values(patternKeys(actionFeatures(action,facts)));
  const hash=thresholdsHash(thresholds);
  await f.db.query(`INSERT INTO delegation_approval_requests(id,workspace_id,owner_user_id,created_at,decided_at)
    SELECT 'noise-'||n,$1,$2,'2026-12-19','2026-12-19' FROM generate_series(1,20001) n`,[f.workspaceId,f.ownerId]);
  await f.db.query(`INSERT INTO approval_preference_shadow(request_id,model_version,config_hash,workspace_id,owner_user_id,
    predicted,actual,action_classes,pattern_keys,explanation,request_created_at,decided_at)
    SELECT 'noise-'||n,$1,$2,$3,$4,'approve','denied',ARRAY['merge'],CASE WHEN n=20001 THEN $5::text[] ELSE ARRAY['unrelated'] END,
      '{}',CASE WHEN n=20001 THEN '2026-01-01'::timestamptz ELSE '2026-12-19'::timestamptz END,'2026-12-19'
    FROM generate_series(1,20001) n`,[PREFERENCE_MODEL_VERSION,hash,f.workspaceId,f.ownerId,keys]);
  const report=await f.report();
  assert.equal(report.patterns.find(p=>p.level==="l2")!.shadow_false_approvals,1);
  assert.equal(report.recommendations.length,0);
  const other=await getPreferenceReport(f.db,{workspaceId:f.workspaceId,ownerUserId:randomUUID(),thresholds,now});
  assert.equal(other.patterns.length,0);
});

test("floored approvals do not train; floored denials veto; failed batches roll back",async t=>{
  const f=await fixture(t);
  const deploy=(target:string)=>({class:"deploy",target});
  await f.source({actions:[deploy("acme/web:staging:prod")]});
  const safe=await f.source({actions:[deploy("acme/web:staging")]});
  await f.source({actions:[deploy("acme/web:staging:prod")],status:"denied"});
  const vetoed=await f.source({actions:[deploy("acme/web:staging")]});
  const bad=Object.create(f.db) as PGliteDatabase;
  bad.transaction=async run=>f.db.transaction(tx=>run({...tx,query:async(sql,params)=>{
    if(sql.startsWith("INSERT INTO approval_preference_observations"))throw new Error("simulated crash");
    return tx.query(sql,params);
  }}));
  await assert.rejects(runPreferenceSweep(bad,{orgId:f.orgId,workspaceId:f.workspaceId,thresholds}),/simulated crash/);
  assert.equal((await f.db.query("SELECT * FROM approval_preference_shadow")).rows.length,0);
  assert.equal((await f.db.query("SELECT * FROM approval_preference_cursors")).rows.length,0);
  await f.sweep();
  const rows=(await f.db.query("SELECT request_id,predicted,explanation FROM approval_preference_shadow")).rows;
  assert.equal(rows.find(r=>r.request_id===safe)!.predicted,"abstain");
  assert.equal(rows.find(r=>r.request_id===vetoed)!.predicted,"abstain");
  await f.db.query("DELETE FROM workspaces WHERE id=$1",[f.workspaceId]);
  assert.equal((await f.db.query("SELECT * FROM approval_preference_cursors")).rows.length,0);
});

test("legacy null environments use the issuing plane and share explicit staging patterns",async t=>{
  const previous=process.env.SELFHOST_ENVIRONMENT;
  t.after(()=>{if(previous===undefined)delete process.env.SELFHOST_ENVIRONMENT;else process.env.SELFHOST_ENVIRONMENT=previous;});
  process.env.SELFHOST_ENVIRONMENT="staging";
  const f=await fixture(t);
  const deploy={class:"deploy",target:"acme/web:staging"};
  const legacy=await f.source({actions:[deploy]});
  await f.source({actions:[deploy]});
  await f.db.query("UPDATE delegation_approval_requests SET environment=NULL WHERE id=$1",[legacy]);
  await f.sweep();
  const rows=(await f.db.query("SELECT features,key_l0,floor_reason FROM approval_preference_observations ORDER BY request_id")).rows;
  assert.equal(rows.length,2);
  assert.equal((rows[0]!.features as {environment:string}).environment,"staging");
  assert.equal(rows[0]!.key_l0,rows[1]!.key_l0);
  assert.equal(rows[0]!.floor_reason,null);
  assert.equal(PREFERENCE_MODEL_VERSION,3,"changed features and replay ordering need a fresh generation");
});

test("recommendation eligibility uses raw counts while displayed approval share stays rounded",async t=>{
  const f=await fixture(t);
  for(let n=0;n<49;n++)await f.source();
  await f.sweep();
  await f.db.query(`UPDATE approval_preference_shadow SET predicted=CASE WHEN request_id IN
    (SELECT request_id FROM approval_preference_shadow ORDER BY request_id LIMIT 44) THEN 'approve' ELSE 'abstain' END`);
  const report=(minimum:number)=>getPreferenceReport(f.db,{workspaceId:f.workspaceId,ownerUserId:f.ownerId,
    thresholds:{...thresholds,recommendMinApproveShare:minimum},now});
  const roundedUp=await report(0.898);
  const pattern=roundedUp.patterns.find(p=>p.level==="l2")!;
  assert.equal(pattern.shadow_matches,44);assert.equal(pattern.shadow_requests,49);
  assert.equal(pattern.shadow_approve_share,0.898);
  assert.equal(pattern.model_verdict,"approve");
  assert.equal(roundedUp.recommendations.length,0,"44/49 is below 0.898 despite its rounded display");
  assert.ok((await report(0.8979)).recommendations.some(p=>p.level==="l2"));
  // A display rounded down must not reject a genuinely passing raw quotient.
  await f.db.query(`UPDATE approval_preference_shadow SET predicted=CASE WHEN request_id IN
    (SELECT request_id FROM approval_preference_shadow ORDER BY request_id LIMIT 42) THEN 'approve' ELSE 'abstain' END`);
  const roundedDown=await report(0.85712);
  assert.equal(roundedDown.patterns.find(p=>p.level==="l2")!.shadow_approve_share,0.8571);
  assert.ok(roundedDown.recommendations.some(p=>p.level==="l2"));
});
