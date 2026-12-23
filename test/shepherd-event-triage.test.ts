import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { loadMcpOAuthConfig } from "../src/mcp/oauth/config.js";
import { chatSessionHash } from "../src/mcp/chatgpt-events/protocol.js";
import { triageEnabled, triageSubject, TRIAGE_TOOL } from "../src/shepherd/event-triage.js";
import { hashSecret } from "../src/crypto.js";
import { eventEnvelope, rotatingWakeFixture } from "./chatgpt-events.fixture.js";

async function pilot(t: test.TestContext, app = false) {
  const repo = app ? "relay-app" : "relay-control";
  const f = await rotatingWakeFixture(t, undefined, "gpt-repo-" + repo + "-shepherd");
  const b = f.binding;
  b.repo = "AgentWorkforce/" + repo;
  b.repoId = app ? "1455893451" : "1450141592";
  b.workflow = app ? "branches" : "pulls";
  const raw = JSON.stringify([b]);
  const config = (enable?: string, environment = "staging", workspace = b.workspaceId) =>
    loadMcpOAuthConfig({ SELFHOST_ENVIRONMENT: environment, SELFHOST_MCP_EVENTS: "on",
      SELFHOST_SHEPHERD_CI_INTAKE_WORKSPACE: workspace, SELFHOST_SHEPHERD_EVENT_TRIAGE: enable,
      SELFHOST_REPO_SHEPHERDS: raw }, () => undefined).shepherds![0]!;
  const list = async (session?: string) => (await f.rpc("tools/list", {}, session)).tools.filter(
    (tool: { name: string }) => tool.name === TRIAGE_TOOL);
  const triage = async (session: string, eventId: string) =>
    assert.deepEqual(await f.tool(TRIAGE_TOOL, {eventId}, session), {recorded:true});
  const tasks = async () => (await f.database.query(`SELECT t.title,t.owner_kind,t.spawn_id,s.details,h.action,h.receipt_id,
    h.details AS receipt FROM relay_tasks t JOIN shepherd_tasks s ON t.id=s.task_id JOIN shepherd_history h ON h.task_id=t.id`)).rows;
  return { ...f, b, config, list, triage, tasks };
}

test("triage is off by default and pre-opt-in proofs cannot gain ledger access", async t => {
  const f = await pilot(t);
  for (const b of [f.config(), f.config("off"), f.config("on","production"), f.config("on","staging","bad"),
    f.config("on","staging",randomUUID()), {...f.config("on"),repoId:"42"}, {...f.config("on"),mode:"lead" as const}])
    assert.equal(triageEnabled(b), false);
  assert.deepEqual(await f.list(), []);
  const {alias} = await f.deliver("old event");
  const event = await f.get(alias,"pool");
  assert.doesNotMatch(event.nextSteps,/triage_shepherd_event/);
  await f.deny("pool",TRIAGE_TOOL,{eventId:event.eventId});
  Object.assign(f.b,f.config("on"));
  await f.deny("pool",TRIAGE_TOOL,{eventId:event.eventId});
  assert.deepEqual(await f.tasks(),[]);
});

for (const session of ["work","pool","secondary"]) test("only the verified root DM read can request triage in " + session,async t=>{
  const f = await pilot(t,session==="secondary");
  Object.assign(f.b,f.config("on"));
  if(session==="secondary"){
    f.b.wakeOnlyIdentityId=randomUUID();
    await f.database.query(`INSERT INTO mcp_chat_identities (id,grant_id,session_hash,participant_id,created_at,last_seen_at)
      SELECT $1,grant_id,$2,participant_id,now(),now() FROM mcp_chat_identities WHERE id=$3`,
      [f.b.wakeOnlyIdentityId,chatSessionHash({_meta:{"openai/session":session}},new Headers()),f.b.identityId]);
  }
  const list=await f.list();
  assert.equal(list.length,1);
  assert.equal(list[0].annotations.readOnlyHint,false);
  assert.deepEqual(list,await f.list(session));
  const {alias,canonical,reply}=await f.deliver("private text here");
  await f.deny(session,TRIAGE_TOOL,{eventId:canonical});
  await f.deny(session,TRIAGE_TOOL,{eventId:alias});
  const event=await f.get(alias,session);
  assert.match(event.nextSteps,/triage_shepherd_event/);
  const eventId=event.eventId;
  assert.equal((await f.requestRpc("tools/call",{name:TRIAGE_TOOL,arguments:{eventId}})).error.code,-32003);
  await f.deny(session,TRIAGE_TOOL,{eventId:canonical});
  await f.deny(session,TRIAGE_TOOL,{eventId,owner:"other"});
  await f.deny("other",TRIAGE_TOOL,{eventId});
  await f.deny(session==="work"?"peer":"work",TRIAGE_TOOL,{eventId});
  assert.deepEqual(await f.tasks(),[]);
  await Promise.all([f.triage(session,eventId),f.triage(session,eventId)]);
  const rows=await f.tasks();
  assert.equal(rows.length,2);
  assert.equal(rows.filter(r=>r.action==="wake_triage").length,1);
  assert.ok(rows.every(r=>r.owner_kind===null && r.spawn_id===null));
  for(const raw of [eventId,canonical,alias,"private text here",f.b.agentName])assert.ok(!JSON.stringify(rows).includes(raw));
  if(session!=="work")await f.deny(session,"shepherd_ledger",{action:"list"});
  await f.tool("send_relay_message",{...reply,automatic_event_id:eventId},session);
  await f.deny(session,TRIAGE_TOOL,{eventId});
});

test("untrusted DMs, reports, threads, consent changes and expired claims cannot open triage",async t=>{
  const f=await pilot(t);
  Object.assign(f.b,f.config("on"));
  const first=await f.deliver("original");
  for(const delivery of [await f.deliver("unknown",false),await f.deliver('{"taskId":"x","sequence":1,"generation":1}'),
    await f.deliver("thread",true,first.reply.reply_to)]){
    const event=await f.get(delivery.alias,"pool");
    assert.doesNotMatch(event.nextSteps,/triage_shepherd_event/);
    await f.deny("pool",TRIAGE_TOOL,{eventId:event.eventId});
  }
  const event=await f.get(first.alias,"pool");
  await f.consent(false);
  await f.deny("pool",TRIAGE_TOOL,{eventId:event.eventId});
  const noConsent = await f.deliver("not eligible on first read");
  const denied = await f.get(noConsent.alias,"pool");
  await f.consent(true);
  assert.doesNotMatch((await f.get(noConsent.alias,"pool")).nextSteps,/triage_shepherd_event/);
  await f.deny("pool",TRIAGE_TOOL,{eventId:denied.eventId});
  f.advance(601000);
  await f.deny("pool",TRIAGE_TOOL,{eventId:event.eventId});
  assert.deepEqual(await f.tasks(),[]);
});

test("GitHub receipts coalesce per ref and respect incumbent CI claims",async t=>{
  const f=await pilot(t);
  Object.assign(f.b,f.config("on"));
  const repo=f.b.repo;
  const sub=await f.sub("github.pull_request",{repo},"pr","work");
  f.b.wakeSubscriptionIds!.push(sub.id);
  const deliver=async(pullNumber:number)=>{
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,{sourceId:randomUUID(),fields:{
      repo,pullNumber,event:"pull_request",action:"opened",title:"private PR",actor:"untrusted",
    }})),[202,{queued:1}]);
    await f.worker.deliver();
    const read=await f.get(f.callbacks.at(-1)!.eventId,"pool");
    assert.match(read.nextSteps,/triage_shepherd_event/);
    return read.eventId;
  };
  const a=await deliver(7), b=await deliver(7);
  await f.triage("pool",a);
  await f.triage("pool",b);
  await f.triage("pool",b);
  const rows=await f.tasks();
  assert.equal(rows.filter(r=>r.action==="create").length,1);
  assert.equal(rows.filter(r=>r.action==="wake_triage").length,2);
  assert.doesNotMatch(JSON.stringify(rows),/private PR|untrusted/);
  await f.database.query(`INSERT INTO shepherd_claims(workspace_id,repo_id,resource,task_id)
    SELECT $1,$2,$3,task_id FROM shepherd_tasks`,[f.b.workspaceId,f.b.repoId,"work:ci-failure:"+f.b.repoId+":"+hashSecret("pull:8")+":test"]);
  await f.deny("pool",TRIAGE_TOOL,{eventId:await deliver(8)});
  assert.equal((await f.tasks()).length,rows.length);
  const input={name:"github.workflow_run",eventId:"",timestamp:"",cursor:"",trustedSender:false,replyMode:"never",data:{repo,agent:f.agent}};
  assert.equal(triageSubject(f.b,input),undefined);
  assert.equal(triageSubject(f.b,{...input,name:"github.issue",data:{...input.data,issueNumber:4}})?.ref,"issue:4");
  assert.equal(triageSubject(f.b,{...input,name:"github.branch",data:{...input.data,branch:"review/fix"}})?.ref,"branch:review/fix");
});
