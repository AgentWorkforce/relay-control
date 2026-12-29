import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";
import { PREFERENCE_SWEEP_PATH } from "../src/delegation/routes.js";

test("HTTP default-off, service auth, strict job tenant binding and owner-only reports",async t=>{
  const names=["APPROVAL_PREFERENCES_SHADOW_ENABLED","APPROVAL_PREFERENCES_REPORT_ENABLED","APPROVAL_PREFERENCES_WORKSPACES","APPROVAL_PREFERENCES_SERVICE_TOKEN"];
  const old=names.map(name=>process.env[name]);
  t.after(()=>names.forEach((name,i)=>{if(old[i]===undefined)delete process.env[name];else process.env[name]=old[i];}));
  names.forEach(name=>delete process.env[name]);
  const env=await copilotDesktopSetup(t);
  const desktop=await env.desktopSignIn();
  const reportPath=`/cloud/api/v1/workspaces/${env.workspaceId}/delegates/approval-preferences`;
  const body={org_id:env.orgId,workspace_id:env.workspaceId};
  const sweep=(data:unknown=body,token="test-preference-service")=>request(env.origin,PREFERENCE_SWEEP_PATH,{method:"POST",token,body:data});
  assert.equal((await sweep()).status,404);
  assert.equal((await request(env.origin,reportPath,{cookie:desktop.session})).status,404);
  process.env.APPROVAL_PREFERENCES_SHADOW_ENABLED="true";
  process.env.APPROVAL_PREFERENCES_REPORT_ENABLED="true";
  process.env.APPROVAL_PREFERENCES_WORKSPACES=env.workspaceId;
  process.env.APPROVAL_PREFERENCES_SERVICE_TOKEN="test-preference-service";
  assert.equal((await sweep(body,"wrong")).status,401);
  assert.equal((await sweep({...body,org_id:randomUUID()})).status,404);
  assert.equal((await sweep({...body,workspace_id:env.otherWorkspaceId})).status,404);
  assert.equal((await sweep({...body,limit:251})).status,400);
  assert.equal((await sweep({...body,actions:[]})).status,400,"service cannot supply labels or actions");
  const swept=await sweep();assert.equal(swept.status,200,swept.raw);assert.equal(swept.body.active,false);
  assert.equal((await request(env.origin,reportPath)).status,401);
  const cli=await env.deviceLogin();
  assert.equal((await request(env.origin,reportPath,{token:cli})).status,403);
  assert.equal((await request(env.origin,reportPath,{token:"test-preference-service"})).status,401);
  const report=await request(env.origin,reportPath,{cookie:desktop.session});
  assert.equal(report.status,200,report.raw);assert.equal(report.body.active,false);
  assert.equal((await request(env.origin,reportPath,{cookie:desktop.session,method:"POST",body:{}})).status,405);
  const other=await env.addMember("other-preferences@example.test");
  const otherSession=await env.browserSession(other);
  const otherReport=await request(env.origin,reportPath,{cookie:otherSession});
  assert.equal(otherReport.status,200,otherReport.raw);assert.deepEqual(otherReport.body.patterns,[]);
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id=NULL,relaycast_api_key_ciphertext=NULL WHERE id=$1",[env.workspaceId]);
  const unbound=await request(env.origin,reportPath.replace(env.workspaceId,env.workspaceId.toUpperCase()),{cookie:desktop.session});
  assert.equal(unbound.status,200,unbound.raw);
  assert.equal((await env.database.query("SELECT relaycast_workspace_id FROM workspaces WHERE id=$1",[env.workspaceId])).rows[0]!.relaycast_workspace_id,null);
  await env.database.query("DELETE FROM organization_memberships WHERE organization_id=$1 AND user_id=$2",[env.orgId,other]);
  assert.equal((await request(env.origin,reportPath,{cookie:otherSession})).status,401,"membership removal invalidates the session without provisioning a binding");
});

test("equivalent UUID spellings share sweep pagination and the HTTP rate limit",async t=>{
  const names=["APPROVAL_PREFERENCES_SHADOW_ENABLED","APPROVAL_PREFERENCES_WORKSPACES","APPROVAL_PREFERENCES_SERVICE_TOKEN"];
  const old=names.map(name=>process.env[name]);
  t.after(()=>names.forEach((name,i)=>{if(old[i]===undefined)delete process.env[name];else process.env[name]=old[i];}));
  const env=await copilotDesktopSetup(t);
  process.env.APPROVAL_PREFERENCES_SHADOW_ENABLED="true";
  process.env.APPROVAL_PREFERENCES_WORKSPACES=env.workspaceId;
  process.env.APPROVAL_PREFERENCES_SERVICE_TOKEN="test-preference-service";
  await env.database.query(`INSERT INTO delegation_approval_requests(id,workspace_id,owner_user_id,requester_agent_id,
    requester_agent_name,actions,single_use,status,created_at,decided_at,decided_auth_method,expires_at,environment)
    SELECT 'apq_case000'||n,$1,$2,'agent','worker','[{"class":"merge","target":"acme/web#1"}]',
      true,'approved','2026-12-01'::timestamptz+n*interval '1 second',
      '2026-12-01'::timestamptz+n*interval '1 second','session','2026-12-02','staging'
    FROM generate_series(1,2) n`,[env.workspaceId,env.ownerId]);
  const sweep=(upper:boolean)=>request(env.origin,PREFERENCE_SWEEP_PATH,{method:"POST",token:"test-preference-service",
    body:{org_id:upper?env.orgId.toUpperCase():env.orgId,workspace_id:upper?env.workspaceId.toUpperCase():env.workspaceId,limit:1}});
  for(let i=0;i<12;i++) {
    const result=await sweep(i%2===1);
    assert.equal(result.status,200,result.raw);
    assert.equal(result.body.ingested,i<2?1:0,"alternate casing must advance the same cursor");
  }
  assert.equal((await env.database.query("SELECT count(*)::int n FROM approval_preference_cursors")).rows[0]!.n,1);
  assert.equal((await sweep(true)).status,429,"alternate casing cannot multiply the rate limit");
});
