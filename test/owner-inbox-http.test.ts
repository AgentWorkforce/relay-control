import assert from "node:assert/strict";
import test from "node:test";
import { openApprovalRequest } from "../src/delegation/approval-requests.js";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";

test("owner confirmation HTTP admits only the owner's live browser or verified Desktop client", async t => {
  const env = await copilotDesktopSetup(t,{},undefined,{approvalsPageEnabled:true});
  const desktop = await env.desktopSignIn({hostName:"owner-client"});
  await env.database.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES ($1,true)",[env.workspaceId]);
  const created = await openApprovalRequest(env.database,{workspaceId:env.workspaceId,ownerUserId:env.ownerId,
    authMethod:"mcp",origin:env.origin,requester:{agentId:"requester",name:"Requester"},
    request:{actions:[{class:"merge",target:"acme/web#7",conditions:[{type:"ci_green"}]}]}});
  const path = `/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox/requests/${created.request_id}`;
  const json = (suffix:string,body:unknown,cookie=desktop.session,origin=env.origin) => request(env.origin,path+suffix,
    {method:"POST",cookie,body,headers:{origin}});
  assert.equal((await request(env.origin,path)).status,401);
  const cli = await env.deviceLogin();
  assert.equal((await request(env.origin,path,{token:cli})).status,403);
  const card = await request(env.origin,path,{cookie:desktop.session});
  assert.equal(card.status,200,card.raw); assert.match(card.body.action_digest,/^[a-f0-9]{64}$/u);
  assert.equal((await request(env.origin,path.replace(env.workspaceId,env.otherWorkspaceId),{cookie:desktop.session})).status,404);
  const other = await env.addMember("other@example.test"), otherSession = await env.browserSession(other);
  assert.equal((await request(env.origin,path,{cookie:otherSession})).status,404);
  const payload={decision:"approve",action_digest:card.body.action_digest};
  assert.equal((await json("/confirmations",payload,desktop.session,"https://phishing.example.test")).status,403);
  const prepared=await json("/confirmations",payload);assert.equal(prepared.status,201,prepared.raw);
  const c=prepared.body;
  const confirm={confirmation_token:c.confirmation_token,action_digest:c.action_digest};
  const tokenClient=await request(env.origin,path+`/confirmations/${c.confirmation_id}`,{method:"POST",token:desktop.accessToken,body:confirm});
  assert.equal(tokenClient.status,404,tokenClient.raw); // Same person, different verified client.
  const decided=await json(`/confirmations/${c.confirmation_id}`,confirm);assert.equal(decided.status,200,decided.raw);
  assert.equal(decided.body.status,"approved");
  assert.equal((await json(`/confirmations/${c.confirmation_id}`,confirm)).status,409);
  const inbox=await request(env.origin,`/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox?inbox_version=1`,{token:desktop.accessToken});
  assert.equal(inbox.status,200,inbox.raw);assert.equal(inbox.body.items.length,0);
});
