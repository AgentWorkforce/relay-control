import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import test from "node:test";
import {encryptSecret} from "../src/crypto.js";
import {migrate} from "../src/migrations.js";
import {parseShepherds, type ShepherdBinding} from "../src/shepherd/bindings.js";
import {pilotKeys} from "../src/shepherd/worker-pilot.js";
import {registerShepherdTools} from "../src/shepherd/tools.js";
import {runLedger, sweepLedger, prepareLaunch, type FollowUp} from "../src/shepherd/ledger.js";
import {applyWorkerReport, ingestWorkerReport} from "../src/shepherd/reports.js";
import {ShepherdReconciler} from "../src/shepherd/reconcile.js";
import {HOSTED_SOURCE, ownerHash} from "../src/mcp/relay-participants.js";
import type {McpContext} from "../src/mcp/context.js";
import type {ChatEvents} from "../src/mcp/chatgpt-events/service.js";
import type {SqlExecutor} from "../src/database.js";
import {PGliteDatabase} from "./support/harness.js";

const workers=[{id:"agent-a",name:"gpt-shepherd-test-a"},{id:"agent-b",name:"gpt-shepherd-test-b"}] as const;
const now=new Date(Math.floor(Date.now()/1000)*1000);
const at=(minutes:number)=>new Date(+now+minutes*60_000);
const sub="sub_"+"a".repeat(32);
const relay="test-relay";
const parse=(row:unknown)=>parseShepherds(JSON.stringify([row]))[0]!;
function binding(app=false){
  return parse({workspaceId:randomUUID(),userId:randomUUID(),grantId:randomUUID(),participantId:randomUUID(),identityId:randomUUID(),
    agentName:app?"gpt-repo-relay-app-shepherd":"gpt-repo-relay-control-shepherd",agentId:"test-shepherd",
    repo:app?"AgentWorkforce/relay-app":"AgentWorkforce/relay-control",repoId:app?"46":"45",
    workflow:app?"branches":"pulls",wakeSubscriptionIds:[sub],workerPilot:{
      startsAt:at(-1).toISOString(),expiresAt:at(119).toISOString(),workers}});
}

test("only explicit observer pilots with fixed workers and at most two hours are valid",()=>{
  for(const b of [binding(),binding(true)]) {
    const p=b.workerPilot!;
    for(const changes of [{mode:"lead"},{wakeSubscriptionIds:undefined},{targets:[{node:"n",harness:"h",cwd:"/tmp"}]},
      {repoId:"0"},{workflow:b.workflow==="pulls"?"branches":"pulls"},{repo:"AgentWorkforce/other"},{agentName:"anonymous"},{slackChannelIds:["C0123456789"]}])
      assert.throws(()=>parse({...b,...changes}));
    for(const changes of [{expiresAt:at(120).toISOString()},{expiresAt:p.startsAt},{startsAt:"bad"},{workers:[workers[0]]},
      {workers:[...workers].reverse()},{workers:[{...workers[0],id:workers[1].id},workers[1]]},
      {workers:[{...workers[0],id:b.agentId},workers[1]]},{workers:[{...workers[0],name:"real"},workers[1]]}])
      assert.throws(()=>parse({...b,workerPilot:{...p,...changes}}));
    assert.deepEqual(pilotKeys(b),["a","b"].map(k=>"shepherd-test:"+b.repoId+":"+Number(at(-1))/1000+":"+k));
  }
});

async function enroll(db:PGliteDatabase,b:ShepherdBinding) {
  const org=randomUUID(),client="mcpc_"+randomUUID(),keyring={active:{id:"test",key:Buffer.alloc(32,1)}};
  await db.query("INSERT INTO users (id,email,name) VALUES ($1,'worker@example.test','Test')",[b.userId]);
  await db.query("INSERT INTO organizations (id,name) VALUES ($1,'Org')",[org]);
  await db.query("INSERT INTO organization_memberships (organization_id,user_id,role) VALUES ($1,$2,'member')",[org,b.userId]);
  await db.query(`INSERT INTO workspaces (id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Workspace',$3,'unused')`,[b.workspaceId,org,relay]);
  await db.query("INSERT INTO mcp_oauth_clients (client_id,redirect_uris) VALUES ($1,$2)",[client,["https://chatgpt.com/connector_platform_oauth_redirect"]]);
  await db.query(`INSERT INTO mcp_oauth_grants (id,client_id,user_id,organization_id,workspace_id,agent_name,
    scopes,resource,token_family_id,chatgpt_events)
    VALUES ($1,$2,$3,$4,$5,'default',ARRAY['relay:mcp','relay:events'],'https://example.test',$6,true)`,
  [b.grantId,client,b.userId,org,b.workspaceId,randomUUID()]);
  for (const w of [{name:b.agentName,id:b.agentId},...workers]){
    const primary=w.id===b.agentId, participant=primary?b.participantId:randomUUID();
    await db.query(`INSERT INTO hosted_relay_participants (id,workspace_id,user_id,relaycast_workspace_id,
      agent_name,agent_remote_id,token_ciphertext,chat_grant_id)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,[participant,b.workspaceId,b.userId,relay,w.name,w.id,encryptSecret("fake",keyring.active),b.grantId]);
    await db.query(`INSERT INTO mcp_chat_identities (id,grant_id,session_hash,participant_id,created_at,last_seen_at)
      VALUES ($1,$2,$3,$4,$5,$5)`,[primary?b.identityId:randomUUID(),b.grantId,w.id,participant,now]);
  }
  await db.query(`INSERT INTO mcp_chat_event_subscriptions (id,grant_id,chat_identity_id,participant_id,agent_name,
    callback_hash,destination_ciphertext,status,created_at,refresh_before,relay_workspace_id)
    VALUES ($1,$2,$3,$4,$5,'hash','unused','active',$6,$7,$8)`,
    [sub,b.grantId,b.identityId,b.participantId,b.agentName,now,at(150),relay]);
  await db.query("INSERT INTO mcp_chat_reply_preferences VALUES ($1,$2,true,true)",[b.grantId,b.participantId]);
  const root={text:"",sender:b.agentName,id:"1234"};
  const sends:string[]=[];
  const transport={keyring,client:{
    authenticatedAgent:async()=>({id:b.agentId,name:b.agentName,workspaceId:relay,
      metadata:{source:HOSTED_SOURCE,owner_hash:ownerHash(b.userId),cloud_workspace_id:b.workspaceId,chat_grant_id:b.grantId}}),
    getMessage:async()=>({id:root.id,agentId:b.agentId,threadId:null}),
    listConversations:async()=>[{id:"dm"}],
    listMessages:async()=>({messages:[root]}),
    replyToMessage:async({parentId}:{parentId:string})=>{sends.push(parentId);return {conversationId:"dm",message:{id:"2222"}}},
  }};
  const context={oauth:{access:{grantId:b.grantId,principal:{userId:b.userId,workspaceId:b.workspaceId}}},workspace:{id:b.workspaceId,relaycastWorkspaceId:relay},
    relay:{...transport,database:db},relaycast:{listAgents:async()=>workers}} as unknown as McpContext;
  const service={shepherds:[b],withGrant:async(_:unknown,work:(tx:SqlExecutor,grant:string,t:Date)=>Promise<unknown>)=>
    db.transaction(tx=>work(tx,b.grantId,now))} as unknown as ChatEvents;
  type Tool=(arg:object)=>Promise<{structuredContent:Record<string,any>}>;
  const tools:Record<string,Tool>={};
  registerShepherdTools({registerTool:(name:string,_schema:unknown,fn:Tool)=>{tools[name]=fn}} as never,context,service,b.agentId);
  const call=async(arg:object)=> (await tools.shepherd_ledger!(arg)).structuredContent;
  return {call,root,sends,transport};
}

for (const app of [false,true]) test("pilot verifies exact DM roots, fences real work and expires: "+(app?"App":"Control"),async t=>{
  const db=new PGliteDatabase();
  t.after(()=>db.close());
  await migrate(db);
  const b=binding(app), {call,root,sends,transport}=await enroll(db,b);
  const create={action:"create",workKey:pilotKeys(b)[0]!,title:"Synthetic",source:"offline",doneWhen:"verified",nextStep:"wait",owner:workers[0]};
  const ordinary={...b,workerPilot:undefined};
  const real=(await db.transaction(tx=>runLedger(tx,ordinary,{...create,workKey:"real"},now))).task as {id:string};
  const denied=async(arg:object)=>assert.ok((await call(arg)).error);
  await denied({...create,workKey:"real-new"});
  await denied({action:"close",taskId:real.id,revision:0,note:"no",outcome:"dropped"});
  for (const extra of [{parentId:real.id},{dependencies:[real.id]},{links:["url"]},{claims:["path"]},{branch:"main"},
    {pullNumber:1},{project:"real"},{workKey:create.workKey+"x"},{workKey:pilotKeys(binding(!app))[0]},{owner:undefined}])
    await denied({...create,...extra});
  const task=(await call(create)).task;
  assert.equal((await call(create)).created,false);
  for(const patch of [{parentId:task.id},{dependencies:[task.id]}])
    await assert.rejects(db.transaction(tx=>runLedger(tx,ordinary,{...create,workKey:"other",...patch},now)),/worker_pilot_refused/);
  await denied({action:"check",taskId:task.id,revision:0,note:"no",nextStep:"next",ownerRequestId:"real"});
  for(const action of ["reserve_dispatch","reassign"])
    await denied({action,taskId:real.id,revision:0,...(action==="reassign"?{owner:workers[1],note:"no"}:{})});
  const reserve={action:"reserve_dispatch",taskId:task.id,revision:0};
  for(const binding of [{...b,workerPilot:undefined},{...b,workerPilot:{...b.workerPilot!,expiresAt:at(118).toISOString()}}])
    await assert.rejects(db.transaction(tx=>runLedger(tx,binding,reserve,now)),/worker_pilot_refused/);
  await assert.rejects(db.transaction(tx=>prepareLaunch(tx,b,{...reserve,action:"spawn"},now)),/worker_pilot_refused/);
  for(const date of [at(-2),at(119)]) await assert.rejects(db.transaction(tx=>runLedger(tx,b,reserve,date)),/worker_pilot_refused/);
  await db.query("UPDATE hosted_relay_participants SET agent_name='replacement' WHERE agent_remote_id=$1",[workers[0].id]);
  await denied(reserve);
  await db.query("UPDATE hosted_relay_participants SET agent_name=$2 WHERE agent_remote_id=$1",[workers[0].id,workers[0].name]);
  const held=await call(reserve);
  const receipt={action:"receipt",taskId:task.id,revision:1,delivery:"sent",note:"test",messageId:root.id,dispatchId:held.task.details.dispatch.id};
  await denied(receipt);
  const uncertain=await call({...receipt,messageId:undefined,delivery:"uncertain"});
  assert.equal(uncertain.task.details.dispatch.state,"uncertain");
  await denied({...reserve,revision:2});
  await denied({...reserve,revision:2,action:"reassign",owner:workers[1],note:"do not retry"});
  root.text=held.pilotRoot;
  const sent=await call({...receipt,revision:2});
  assert.equal(sent.task.details.dispatch.state,"sent");
  const event={eventId:"event",name:"relay.message",timestamp:now.toISOString(),cursor:"1",data:{
    agent:b.agentName,threadId:root.id,from:workers[0].name,senderAgentId:workers[0].id,messageId:"991",
    text:JSON.stringify({taskId:task.id,generation:1,sequence:1,status:"active",note:"starting"})}};
  const read=async()=> (await call({action:"get",taskId:task.id})).task;
  const report=(e:typeof event,date=now)=>db.transaction(tx=>ingestWorkerReport(tx,b,relay,sub,e,date));
  await report({...event,data:{...event.data,threadId:"wrong"}});
  await report(event,at(120));
  assert.equal((await read()).details.sequence,0);
  await report(event);
  await report(event);
  assert.equal((await read()).details.sequence,1);
  // The first ledger sweep finishes just before the reminder is due. The
  // GitHub pass crosses that boundary and must deliver in this same cycle.
  t.mock.timers.enable({apis:["Date"],now:+at(15)-5000});
  let scanned=false;
  const reconcile=new ShepherdReconciler(db,[b],()=>({
    allowed:true,optionalReads:[],token:async()=>"fixture",
    fetchImpl:async url=>{
      if (String(url)!=="https://api.github.com/graphql")
        return Response.json({id:Number(b.repoId),node_id:"node",full_name:b.repo});
      scanned=true;
      t.mock.timers.setTime(+at(15)+5000);
      return Response.json({data:{node:{id:"node",nameWithOwner:b.repo,newest:{nodes:[]},main:{target:{oid:"a".repeat(40)}},
        changes:{nodes:[],pageInfo:{hasNextPage:false,endCursor:null}}}}});
    },
  }),transport as never);
  await reconcile.runOnce();
  assert.ok(scanned);
  assert.deepEqual(sends,[root.id]);
  await reconcile.runOnce();
  assert.deepEqual(sends,[root.id]);
  const reassigned=await call({action:"reassign",taskId:task.id,revision:(await read()).revision,owner:workers[1],note:"handover"});
  assert.equal(reassigned.task.details.generation,2);
  const reserve2=await call({...reserve,revision:reassigned.task.revision});
  root.id="1235"; root.text=reserve2.pilotRoot;
  await call({...receipt,revision:reserve2.task.revision,messageId:root.id,dispatchId:reserve2.task.details.dispatch.id});
  await assert.rejects(db.transaction(tx=>applyWorkerReport(tx,b,relay,event,now)));
  const done={...event,data:{...event.data,from:workers[1].name,senderAgentId:workers[1].id,messageId:"992",threadId:root.id,
    text:JSON.stringify({taskId:task.id,generation:2,sequence:1,status:"done",note:"ready"})}};
  await db.transaction(tx=>ingestWorkerReport(tx,b,relay,sub,done,now));
  assert.equal((await read()).state,"review");
  const remaining:FollowUp[]=[];
  const sweep=await db.transaction(tx=>sweepLedger(tx,b,at(121),remaining));
  assert.ok(!sweep.items.some(i=>i.taskId===task.id));
  assert.ok(!remaining.length);
});
