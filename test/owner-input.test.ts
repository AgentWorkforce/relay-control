import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { encryptSecret } from "../src/crypto.js";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";
import { createMcpOAuthProtocol } from "../src/mcp/oauth/protocol.js";
import { McpOAuthSessions } from "../src/mcp/oauth/sessions.js";
import { admitMcpOAuthBearer } from "../src/mcp/oauth/admission.js";

const KEYRING = {active:{id:"test-key",key:Buffer.alloc(32,7)}};
async function setup(t: TestContext) {
  const env = await copilotDesktopSetup(t);
  const desktop = await env.desktopSignIn({hostName:"owner-box"});
  const sessionId = randomUUID();
  const receiver = env.world.addAgent("native-receiver",{source:"relay-desktop",
    owner_hash:createHash("sha256").update(env.ownerId).digest("hex")});
  receiver.status="active";
  await env.database.query(`INSERT INTO desktop_relay_identities
    (id,workspace_id,organization_id,user_id,relaycast_workspace_id,source_id,agent_name,agent_remote_id,
     address,token_ciphertext,native_session_kind,native_session_id)
    VALUES ($1,$2,$3,$4,'rw_primary',$5,$6,$7,$8,$9,'claude',$10)`,
  [randomUUID(),env.workspaceId,env.orgId,env.ownerId,randomUUID(),receiver.name,receiver.id,
    `${receiver.name}@ip-10-98-0-13`,encryptSecret(receiver.token,KEYRING.active),sessionId]);
  const sender = env.world.addAgent("owned-grok");sender.status="active";
  for (const row of env.roster as Array<{id:string;status:string}>) if (row.id===sender.id) row.status="active";
  const claimId = `clm_${randomUUID().replaceAll("-","")}`;
  await env.database.query(`INSERT INTO delegation_claims
    (id,workspace_id,user_id,code_hash,expires_at,consumed_at,agent_id)
    VALUES ($1,$2,$3,$4,now()+interval '1 hour',now()-interval '1 minute',$5)`,
  [claimId,env.workspaceId,env.ownerId,randomUUID(),sender.id]);
  await env.database.query(`INSERT INTO delegation_agent_bindings
    (workspace_id,relaycast_workspace_id,agent_id,agent_name,user_id,claim_id)
    VALUES ($1,'rw_primary',$2,$3,$4,$5)`,[env.workspaceId,sender.id,sender.name,env.ownerId,claimId]);
  const send = (from=sender.name,createdAt?: string) => env.world.sendApprovalAs(from,receiver.name,
    "private owner instruction",null,{createdAt}).message.id;
  const messageId = send();
  const body = {owner_user_id:env.ownerId,sender_agent_id:sender.id,recipient_agent_id:receiver.id,
    recipient_session_id:sessionId,message_id:messageId};
  const path=`/api/v1/workspaces/${env.workspaceId}/messaging/owner-input/attest`;
  const attest = (changes:Record<string,unknown>={},token=desktop.accessToken,cloud=false) => request(env.origin,
    `${cloud?"/cloud":""}${path}`,{method:"POST",token,body:{...body,...changes}});
  return {...env,desktop,sessionId,receiver,sender,claimId,send,body,path,attest};
}

test("owner input: exact stored claim/message/session proof works on both aliases without delegation signing",async t=>{
  const e=await setup(t);
  for(const cloud of [false,true]) {
    const r=await e.attest({},e.desktop.accessToken,cloud);
    assert.equal(r.status,200,r.raw);assert.equal(r.body.verdict,"owner_bot");
    assert.deepEqual(r.body.binding,{workspace_id:e.workspaceId,owner_user_id:e.ownerId,sender_agent_id:e.sender.id,
      recipient_agent_id:e.receiver.id,session_id:e.sessionId,message_id:e.body.message_id});
    assert.ok(Date.parse(r.body.expires_at)>Date.now()+25_000);
    assert.ok(Date.parse(r.body.expires_at)<=Date.now()+30_000);
    assert.equal(r.headers.get("cache-control"),"no-store");assert.ok(r.headers.get("x-request-id"));
  }
  assert.equal(e.world.pending(e.receiver.name).length,1,"attestation must not consume a delivery");
});

test("owner input: bearer authority, strict body and immutable bindings fail closed",async t=>{
  const e=await setup(t);
  assert.equal((await request(e.origin,e.path,{method:"POST",body:e.body})).status,401);
  assert.equal((await request(e.origin,`/cloud${e.path}`,{method:"POST",cookie:e.desktop.session,body:e.body})).status,401);
  assert.equal((await e.attest({},await e.deviceLogin())).status,403);
  assert.equal((await e.attest({owner_user_id:randomUUID()})).status,403);
  assert.equal((await e.attest({recipient_token:"caller cannot supply recipient authority"})).status,400);
  for(const changes of [{recipient_session_id:randomUUID()},{recipient_agent_id:"foreign"},{sender_agent_id:"forged"},{message_id:"missing"}]) {
    const r=await e.attest(changes);assert.equal(r.status,200,r.raw);assert.equal(r.body.verdict,"refused");
  }
});

test("owner input: names and metadata cannot elevate a peer; unregistered participants refuse",async t=>{
  const e=await setup(t);
  const forged=e.world.addAgent("khaliq-gant-grok",{owner:true,provider:"grok"});forged.status="active";
  assert.equal((await e.attest({sender_agent_id:forged.id,message_id:e.send(forged.name)})).body.verdict,"not_owner_bot");
  for(const status of ["released","suspended","unknown",""]) {
    e.sender.status=status;for(const row of e.roster as Array<{id:string;status:string}>) if(row.id===e.sender.id) row.status=status;assert.equal((await e.attest()).body.verdict,"refused",status);
  }
  e.sender.status="active";for(const row of e.roster as Array<{id:string;status:string}>) if(row.id===e.sender.id) row.status="active";e.receiver.metadata.owner_hash="wrong";
  assert.equal((await e.attest()).body.verdict,"refused");
});

test("owner input: every registered sender and recipient work state can prove the same identity",async t=>{
  const e=await setup(t);
  for(const status of ["active","idle","waiting","blocked","offline","online","away"]) {
    e.sender.status=status;e.receiver.status=status;
    for(const row of e.roster as Array<{id:string;status:string}>) if(row.id===e.sender.id) row.status=status;
    assert.equal((await e.attest()).body.verdict,"owner_bot",status);
  }
  for(const status of ["released","suspended","unknown",""]) {
    e.receiver.status=status;
    assert.equal((await e.attest()).body.verdict,"refused",status);
  }
});

test("owner input: the proof-time lower bound refuses 999ms and accepts exactly 1000ms",async t=>{
  const e=await setup(t), proofAt=new Date(Date.now()-10_000);
  await e.database.query("UPDATE delegation_claims SET consumed_at=$1 WHERE id=$2",[proofAt,e.claimId]);
  for(const [elapsed,verdict] of [[999,"refused"],[1000,"owner_bot"]] as const) {
    const message_id=e.send(e.sender.name,new Date(proofAt.getTime()+elapsed).toISOString());
    assert.equal((await e.attest({message_id})).body.verdict,verdict,String(elapsed));
  }
});

test("owner input: released roots stay refused and message times never predate authority",async t=>{
  const e=await setup(t);
  assert.equal((await e.attest({message_id:e.send(e.sender.name,new Date(Date.now()-120_000).toISOString())})).body.verdict,"refused");
  assert.equal((await e.attest({message_id:e.send(e.sender.name,new Date(Date.now()+60_000).toISOString())})).body.verdict,"refused");
  await e.database.query("UPDATE delegation_claims SET released_at=now() WHERE id=$1",[e.claimId]);
  await e.database.query("DELETE FROM delegation_agent_bindings WHERE claim_id=$1",[e.claimId]);
  assert.equal((await e.attest()).body.verdict,"refused","revocation must never downgrade an old owner bot to peer");
});

test("owner input: late sign-out, recipient remap and membership removal invalidate the verdict",async t=>{
  for(const change of ["signout","recipient","membership"]) await t.test(change,async t=>{
    const e=await setup(t),handle=e.world.handle;
    let changed=false;
    e.world.handle=async(...args:Parameters<typeof handle>)=>{
      const result=await handle(...args);
      if(!changed&&args[1].startsWith("/v1/deliveries/by-message/")) {
        changed=true;
        if(change==="signout") await e.database.query("UPDATE token_sessions SET revoked_at=now() WHERE access_token_hash=$1",
          [createHash("sha256").update(e.desktop.accessToken).digest("hex")]);
        else if(change==="recipient") await e.database.query("UPDATE desktop_relay_identities SET native_session_id=$1",[randomUUID()]);
        else await e.database.query("DELETE FROM organization_memberships WHERE organization_id=$1 AND user_id=$2",[e.orgId,e.ownerId]);
      }
      return result;
    };
    const r=await e.attest();assert.ok(r.status===200||r.status===403,r.raw);assert.equal(r.body.verdict,"refused",r.raw);
  });
});

test("owner input: dependency auth, rate-limit and availability errors are opaque retryable 503s",async t=>{
  const e=await setup(t),handle=e.world.handle;
  for(const status of [401,403,429,503]) {
    e.world.handle=async(...args:Parameters<typeof handle>)=>args[1]==="/v1/agent"
      ? {status,body:{ok:false,error:{code:"private_upstream_code",message:"private upstream error"}}}:handle(...args);
    const r=await e.attest();assert.equal(r.status,503,r.raw);assert.equal(r.body.code,"owner_input_unavailable");
    assert.doesNotMatch(r.raw,/private_upstream|private upstream|at_native|instruction/);assert.equal(r.headers.get("cache-control"),"no-store");
  }
});

test("owner input: admission is 120 per verified owner across workspace paths and Desktop tokens, before membership IO",async t=>{
  const e=await setup(t), second=await e.desktopSignIn({hostName:"other-owner-box"});
  const query=e.database.query.bind(e.database);
  let membershipQueries=0;
  e.database.query=async(...args:Parameters<typeof query>)=>{
    if(/SELECT w.organization_id FROM workspaces w/.test(args[0])) membershipQueries++;
    return query(...args);
  };
  assert.equal((await request(e.origin,e.path,{method:"POST",body:e.body})).status,401);
  for(let i=0;i<120;i++) {
    const path=`/api/v1/workspaces/${randomUUID()}/messaging/owner-input/attest`;
    assert.equal((await request(e.origin,path,{method:"POST",token:i%2?second.accessToken:e.desktop.accessToken,body:e.body})).status,403);
  }
  const limited=await e.attest({},second.accessToken);
  assert.equal(limited.status,429,limited.raw);assert.equal(limited.body.code,"rate_limited");
  assert.ok(Number(limited.headers.get("retry-after"))>0);
  assert.equal(limited.headers.get("cache-control"),"no-store");
  assert.equal(membershipQueries,0,"a limited request must not reach membership or Relaycast queries");
});

test("owner input: OAuth pin time is database-owned, legacy evidence renews only for the authenticated grant",async t=>{
  const e=await setup(t);
  await e.database.query("DELETE FROM delegation_agent_bindings WHERE claim_id=$1",[e.claimId]);
  await e.database.query("DELETE FROM delegation_claims WHERE id=$1",[e.claimId]);
  const clientId="client-"+randomUUID(),grantId=randomUUID(),family=randomUUID();
  await e.database.query("INSERT INTO mcp_oauth_clients(client_id,client_name,redirect_uris) VALUES ($1,'Grok Bot',$2)",[clientId,["https://grok.com/callback"]]);
  await e.database.query(`INSERT INTO mcp_oauth_grants
    (id,client_id,user_id,organization_id,workspace_id,agent_name,agent_remote_id,scopes,resource,token_family_id,agent_remote_id_pinned_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'2000-01-01')`,
  [grantId,clientId,e.ownerId,e.orgId,e.workspaceId,e.sender.name,e.sender.id,["relay:mcp"],"https://control.test/cloud/api/v1/mcp/shared-sessions",family]);
  await e.database.query(`INSERT INTO hosted_relay_participants
    (id,workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,token_ciphertext,created_at)
    VALUES ($1,$2,$3,'rw_primary',$4,$5,$6,now()-interval '5 minutes')`,
  [randomUUID(),e.workspaceId,e.ownerId,e.sender.name,e.sender.id,encryptSecret(e.sender.token,KEYRING.active)]);
  const protocol=createMcpOAuthProtocol({publicOrigin:"https://control.test",enabledResources:["/api/v1/mcp/shared-sessions"]});
  const sessions=new McpOAuthSessions(e.database,{protocol,tenancyMode:"multi"});
  const pair=await e.database.transaction(tx=>sessions.issue(tx,{userId:e.ownerId,organizationId:e.orgId,workspaceId:e.workspaceId,
    grantId,tokenFamilyId:family,scopes:["relay:mcp"]}));
  const pin=async()=> (await e.database.query<{at:Date}>("SELECT agent_remote_id_pinned_at AS at FROM mcp_oauth_grants WHERE id=$1",[grantId])).rows[0]!.at;
  const messageAfterPin=async()=> {
    const row=(await e.database.query<{at:Date|null}>(`SELECT max(GREATEST(created_at,agent_remote_id_pinned_at)) AS at
      FROM mcp_oauth_grants WHERE workspace_id=$1 AND user_id=$2 AND agent_remote_id=$3
      AND agent_remote_id_pinned_at IS NOT NULL AND revoked_at IS NULL`,[e.workspaceId,e.ownerId,e.sender.id])).rows[0]!;
    return e.send(e.sender.name,new Date((row.at?new Date(row.at).getTime():Date.now())+1000).toISOString());
  };
  const original=await pin();assert.ok(new Date(original).getTime()>Date.now()-60_000);
  await e.database.query("UPDATE mcp_oauth_grants SET agent_remote_id_pinned_at='1999-01-01' WHERE id=$1",[grantId]);
  assert.equal(new Date(await pin()).getTime(),new Date(original).getTime());
  assert.equal((await e.attest({message_id:await messageAfterPin()})).body.verdict,"owner_bot");
  await e.database.exec("ALTER TABLE mcp_oauth_grants DISABLE TRIGGER mcp_oauth_grant_pin_time_trigger");
  await e.database.query("UPDATE mcp_oauth_grants SET agent_remote_id_pinned_at=NULL WHERE id=$1",[grantId]);
  await e.database.exec("ALTER TABLE mcp_oauth_grants ENABLE TRIGGER mcp_oauth_grant_pin_time_trigger");
  await e.database.query("UPDATE mcp_oauth_grants SET agent_remote_id=agent_remote_id WHERE id=$1",[grantId]);
  assert.equal(await pin(),null,"a compatibility writer repeating an id must not renew legacy evidence");
  assert.equal((await e.attest({message_id:await messageAfterPin()})).body.verdict,"refused");
  const siblings: string[]=[];
  for(let i=0;i<21;i++) {
    const id=randomUUID(),tokenFamilyId=randomUUID();siblings.push(id);
    await e.database.query(`INSERT INTO mcp_oauth_grants
      (id,client_id,user_id,organization_id,workspace_id,agent_name,agent_remote_id,scopes,resource,token_family_id,created_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now()-interval '10 minutes')`,
    [id,clientId,e.ownerId,e.orgId,e.workspaceId,e.sender.name,e.sender.id,["relay:mcp"],
      protocol.mcpResourceUrl("/api/v1/mcp/shared-sessions"),tokenFamilyId]);
    await e.database.transaction(tx=>sessions.issue(tx,{userId:e.ownerId,organizationId:e.orgId,
      workspaceId:e.workspaceId,grantId:id,tokenFamilyId,scopes:["relay:mcp"]}));
  }
  await e.database.exec("ALTER TABLE mcp_oauth_grants DISABLE TRIGGER mcp_oauth_grant_pin_time_trigger");
  await e.database.query("UPDATE mcp_oauth_grants SET agent_remote_id_pinned_at=NULL WHERE id=ANY($1::uuid[])",[siblings.slice(0,20)]);
  await e.database.exec("ALTER TABLE mcp_oauth_grants ENABLE TRIGGER mcp_oauth_grant_pin_time_trigger");
  assert.equal((await e.attest({message_id:await messageAfterPin()})).body.verdict,"owner_bot",
    "legacy siblings cannot hide the dated grant behind the reader limit");
  await e.database.query("UPDATE mcp_oauth_grants SET revoked_at=now() WHERE id=$1",[siblings[20]]);
  assert.equal((await e.attest({message_id:await messageAfterPin()})).body.verdict,"refused");
  const admitted=await admitMcpOAuthBearer({sessions,token:pair.accessToken,resourcePath:"/api/v1/mcp/shared-sessions"});
  assert.ok(admitted.ok);
  await e.database.transaction(async tx=>{await admitted.connection.lock(tx);await admitted.connection.pin(tx,
    {workspaceId:e.workspaceId,userId:e.ownerId,agentName:e.sender.name,agentRemoteId:e.sender.id});});
  assert.ok(await pin());assert.equal((await e.attest({message_id:await messageAfterPin()})).body.verdict,"owner_bot");
  assert.equal((await e.database.query("SELECT id FROM mcp_oauth_grants WHERE id=ANY($1::uuid[]) AND agent_remote_id_pinned_at IS NOT NULL",
    [siblings.slice(0,20)])).rows.length,0,"authenticated renewal does not renew sibling legacy grants");
  await e.database.query("DELETE FROM mcp_oauth_grants WHERE id=$1",[grantId]);
  assert.equal((await e.attest({message_id:await messageAfterPin()})).body.verdict,"refused");
});

test("owner input: historical sender evidence is purged with its user or workspace",async t=>{
  for(const parent of ["users","workspaces"]) await t.test(parent,async t=>{
    const e=await setup(t);
    await e.database.query(`INSERT INTO mcp_oauth_owner_input_senders(workspace_id,user_id,agent_remote_id)
      VALUES ($1,$2,$3)`,[e.workspaceId,e.ownerId,e.sender.id]);
    await e.database.query(`DELETE FROM ${parent} WHERE id=$1`,[parent==="users"?e.ownerId:e.workspaceId]);
    assert.equal((await e.database.query("SELECT 1 FROM mcp_oauth_owner_input_senders")).rows.length,0);
  });
});
