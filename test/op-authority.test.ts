import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { composeOpAuthority } from "../src/op-authority.js";
import { decideOpRequest, enrollmentPath, verifierPath } from "../src/op-intake.js";
import { migrate, grantRuntimeDatabaseRole } from "../src/migrations.js";
import { PGliteDatabase } from "./support/harness.js";

test("opt-in server composition reads canonical authority and rechecks every grant", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  const workspace = "400000000000000000", agent = "400000000000000001", broker = "400000000000000002";
  const message = "400000000000000003", epoch = "si_test";
  const owner = "10000000-0000-4000-8000-000000000001", org = "10000000-0000-4000-8000-000000000002";
  const app = "10000000-0000-4000-8000-000000000003", family = "10000000-0000-4000-8000-000000000004";
  const key = Buffer.alloc(32, 1).toString("base64url"), audience = "https://control.test";
  assert.equal(composeOpAuthority({}, audience, db), undefined);
  assert.throws(() => composeOpAuthority({OP_AUTHORITY_ENABLED:"true"}, audience,db), /invalid OP/);
  await migrate(db);
  await db.query("INSERT INTO users(id,email,name) VALUES($1,'fixture@example.test','fixture')",[owner]);
  await db.query("INSERT INTO organizations(id,name) VALUES($1,'fixture')",[org]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES($1,$2,'owner')",[org,owner]);
  await db.query("INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES($1,$2,'fixture',$3,'fixture')",[app,org,workspace]);
  await db.query("INSERT INTO delegation_claims(id,workspace_id,user_id,code_hash,expires_at,consumed_at,agent_id) VALUES('claim',$1,$2,'fixture',now(),now(),$3)",[app,owner,agent]);
  await db.query("INSERT INTO delegation_agent_bindings(workspace_id,relaycast_workspace_id,agent_id,agent_name,user_id,claim_id) VALUES($1,$2,$3,'fixture',$4,'claim')",[app,workspace,agent,owner]);
  await db.query(`INSERT INTO delegation_grants(id,workspace_id,organization_id,owner_user_id,delegate_agent_id,delegate_agent_name,scopes,expires_at,created_auth_method)
    VALUES('parent',$1,$2,$3,$4,'fixture','[]',now()+interval '1 hour','session')`,[app,org,owner,agent]);
  async function approve(previous: string | null, runtimeKey = key) {
    const {rows} = await db.query<{enrollment_ref:string;revision:string}>(`INSERT INTO op_runtime_enrollments
      (family_id,owner_id,org_id,workspace_id,relay_workspace_id,agent_id,claim_id,logical_runtime_id,runtime_key,translator_id,predecessor_epoch,valid_until)
      VALUES($1,$2,$3,$4,$5,$6,'claim','host-1',$7,'gate',$8,now()+interval '1 hour') RETURNING enrollment_ref,revision`,
      [family,owner,org,app,workspace,agent,runtimeKey,previous]);
    return rows[0]!;
  }
  const first = await approve(null);
  const text = JSON.stringify({provider:"onepassword",profile:"dev",targetHostId:"host-1",grantMinutes:2});
  const digest = createHash("sha256").update(text).digest("hex");
  const channel = "dmch_" + createHash("sha256").update([workspace,agent,broker].join(":")).digest("hex").slice(0,24);
  let accepted = new Date().toISOString();
  const env = {OP_AUTHORITY_ENABLED:"true",OP_ENGINE_ORIGIN:"https://engine.test",OP_ENGINE_WORKSPACE:workspace,
    OP_BROKER_ACTOR:broker,OP_ENGINE_OBSERVER_TOKEN:"observer".repeat(5),OP_ENGINE_RESOLVER_TOKEN:"engine".repeat(6),
    OP_GATE_RESOLVER_TOKEN:"gate".repeat(8),OP_BROKER_VERIFIER_TOKEN:"broker".repeat(6)};
  let revision = first.revision;
  const authority = composeOpAuthority(env,audience,db,async url => {
    const at = new Date().toISOString();
    return Response.json({ok:true,data:String(url).endsWith("/sender-incarnation") ? {
      status:"bound",purpose:"op-credential-intake.v3",message_id:message,workspace_id:workspace,agent_id:agent,registration_epoch:epoch,
      approved_enrollment_ref:first.enrollment_ref,logical_runtime_id:"host-1",accepted_at:accepted,original_proof_sha256:digest,
      accepted_request_sha256:digest,content:{accepted_text_sha256:digest,current_text_sha256:digest,unchanged:true},
      current:{local_observed_at:at,local_epoch_active:true,retired_at:null,enrollment_revision:revision,observed_at:at,
        valid_until:new Date(Date.now()+30000).toISOString()}
    } : {id:message,agent_id:agent,channel_id:channel,text}});
  })!;
  const resolve = (operation:string,id:string|null,ref=first.enrollment_ref,runtimeKey=key) => decideOpRequest(enrollmentPath,{
    purpose:"op-runtime-enrollment:resolve",operation,approved_enrollment_ref:ref,workspace_id:workspace,agent_id:agent,
    runtime_public_key:runtimeKey,sender_incarnation_id:id},authority);
  const verify = () => decideOpRequest(verifierPath,{messageId:message},authority);
  assert.equal((await resolve("enroll",null)).status,200);
  assert.equal((await resolve("send",epoch)).status,403);
  await db.query("UPDATE op_runtime_enrollments SET epoch=$2 WHERE enrollment_ref=$1",[first.enrollment_ref,epoch]);
  accepted = (await db.query<{at:string}>(`SELECT to_char((epoch_bound_at + interval '1 millisecond') AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS at FROM op_runtime_enrollments WHERE enrollment_ref=$1`,[first.enrollment_ref])).rows[0]!.at;
  assert.equal((await resolve("renew",epoch)).status,200);
  assert.equal((await verify()).status,403);
  await db.query(`INSERT INTO op_runtime_profile_grants(enrollment_ref,delegation_id,profile,environment,max_minutes,valid_until)
    VALUES($1,'parent','dev','development',5,now()+interval '12 seconds')`,[first.enrollment_ref]);
  const positive = await verify();
  assert.equal(positive.status,200);
  assert.equal((positive.body as {acceptedTextSha256:string}).acceptedTextSha256,digest);
  assert.ok(Date.parse((positive.body as {validUntil:string}).validUntil)<=Date.now()+12000);
  await db.query("UPDATE workspaces SET relaycast_workspace_id='another' WHERE id=$1", [app]);
  assert.equal((await verify()).status,403);
  await db.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1", [app,workspace]);
  await db.exec("UPDATE delegation_grants SET expires_at=now()-interval '1 second'");
  assert.equal((await verify()).status,403);
  await db.exec("UPDATE delegation_grants SET expires_at=now()+interval '1 hour'");
  revision = family;
  assert.equal((await verify()).status,403);
  revision = first.revision;
  await db.exec("UPDATE op_runtime_profile_grants SET revoked_at=now()");
  assert.equal((await verify()).status,403);
  await assert.rejects(db.exec("UPDATE op_runtime_profile_grants SET revoked_at=NULL"),/retired/);
  await db.exec("UPDATE op_runtime_enrollments SET revoked_at=now()");
  await assert.rejects(approve(epoch), /predecessor/);
  const nextKey = Buffer.alloc(32,2).toString("base64url");
  const replacement = await approve(epoch,nextKey);
  assert.equal((await resolve("renew",epoch)).status,403);
  assert.equal((await resolve("enroll",epoch,replacement.enrollment_ref,nextKey)).status,200);
  await db.exec("UPDATE delegation_claims SET released_at=now()");
  assert.equal((await resolve("enroll",epoch,replacement.enrollment_ref,nextKey)).status,403);
  await db.exec("CREATE ROLE op_fixture_reader NOLOGIN");
  await grantRuntimeDatabaseRole(db,"op_fixture_reader");
  await db.exec("SET ROLE op_fixture_reader");
  await db.query("SELECT revision FROM op_runtime_enrollments");
  await assert.rejects(db.exec("DELETE FROM op_runtime_profile_grants"),/permission denied/);
  await db.exec("RESET ROLE");
});
