import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { migrate } from "../src/migrations.js";
import { parseShepherds } from "../src/shepherd/bindings.js";
import { runLedger } from "../src/shepherd/ledger.js";
import { checkpoint, observations, saveBatch } from "../src/shepherd/watch-state.js";
import { ShepherdReconciler } from "../src/shepherd/reconcile.js";
import { PGliteDatabase } from "./support/harness.js";

async function enroll(db:PGliteDatabase,repo="org/repo",repoId="45",sub="sub",agentName="shepherd") {
  const remote = repoId === "45" ? "remote-workspace" : "remote-workspace-" + repoId;
  const org = randomUUID(), client = "mcpc_" + randomUUID(), now = new Date();
  const b = parseShepherds(JSON.stringify([{ workspaceId:randomUUID(), userId:randomUUID(),
    grantId:randomUUID(), participantId:randomUUID(), identityId:randomUUID(), agentName,
    agentId:"remote", repo, repoId }]))[0]!;
  await db.query("INSERT INTO users (id,email,name) VALUES ($1,$2,'User')",[b.userId,repoId+"@example.test"]);
  await db.query("INSERT INTO organizations (id,name) VALUES ($1,'Org')",[org]);
  await db.query("INSERT INTO organization_memberships (organization_id,user_id,role) VALUES ($1,$2,'member')",[org,b.userId]);
  await db.query(`INSERT INTO workspaces (id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Workspace',$3,'unused')`,[b.workspaceId,org,remote]);
  await db.query("INSERT INTO mcp_oauth_clients (client_id,redirect_uris) VALUES ($1,$2)",[client,["https://chatgpt.com/connector_platform_oauth_redirect"]]);
  await db.query(`INSERT INTO mcp_oauth_grants (id,client_id,user_id,organization_id,workspace_id,agent_name,
      scopes,resource,token_family_id,chatgpt_events)
    VALUES ($1,$2,$3,$4,$5,'default',ARRAY['relay:mcp','relay:events'],'https://example.test',$6,true)`,
  [b.grantId,client,b.userId,org,b.workspaceId,randomUUID()]);
  await db.query(`INSERT INTO hosted_relay_participants (id,workspace_id,user_id,relaycast_workspace_id,
      agent_name,agent_remote_id,token_ciphertext,chat_grant_id)
    VALUES ($1,$2,$3,$7,$4,$5,'unused',$6)`,[b.participantId,b.workspaceId,b.userId,b.agentName,b.agentId,b.grantId,remote]);
  await db.query(`INSERT INTO mcp_chat_identities (id,grant_id,session_hash,participant_id,created_at,last_seen_at)
    VALUES ($1,$2,'session',$3,$4,$4)`,[b.identityId,b.grantId,b.participantId,now]);
  const worker = new ShepherdReconciler(db,[b]);
  const unavailable = [{health:"subscription_unavailable",queued:0}];
  assert.deepEqual(await worker.runOnce(now),unavailable);
  await db.query(`INSERT INTO mcp_chat_event_subscriptions (id,grant_id,chat_identity_id,participant_id,agent_name,
      callback_hash,destination_ciphertext,status,created_at,refresh_before,relay_workspace_id)
    VALUES ($7,$1,$2,$3,$4,$8,'unused','active',$5,$6,$9)`,
  [b.grantId,b.identityId,b.participantId,b.agentName,now,new Date(+now+86400000),sub,"hash-"+repoId,remote]);
  return {b,now,worker,unavailable};
}

test("reconciliation validates subscription, commits a bounded wake atomically, and never impersonates a DM", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const {b,now,worker,unavailable}=await enroll(db);
  await db.transaction(tx => runLedger(tx,b,{action:"create",workKey:"work",title:"private",
    doneWhen:"verified",nextStep:"check",source:"fixture"},now));
  assert.deepEqual(await worker.runOnce(now),[{health:"ok",queued:0}]);
  const later = new Date(+now + 20*60000);
  for (const patch of [{identityId:randomUUID()},{workspaceId:randomUUID()},{agentId:"wrong"},{userId:randomUUID()}]) {
    assert.deepEqual(await new ShepherdReconciler(db,[{...b,...patch}]).runOnce(later),unavailable);
  }
  await db.query("UPDATE mcp_chat_event_subscriptions SET sender_filter='other'");
  assert.deepEqual(await worker.runOnce(later),unavailable);
  await db.query("UPDATE mcp_chat_event_subscriptions SET sender_filter=NULL");
  await db.query("ALTER TABLE mcp_chat_event_deliveries ADD CONSTRAINT test_outage CHECK(false)");
  assert.deepEqual(await worker.runOnce(later),[{health:"sweep_failed",queued:0}]);
  assert.equal((await db.query("SELECT * FROM mcp_chat_events")).rows.length,0);
  await db.query("ALTER TABLE mcp_chat_event_deliveries DROP CONSTRAINT test_outage");
  const scanning=new ShepherdReconciler(db,[{...b,workflow:"pulls"}],{
    token:async()=>null,fetchImpl:async()=>Response.json({id:45,full_name:b.repo}),
  });
  await db.query("ALTER TABLE shepherd_watch ADD CONSTRAINT test_watch_outage CHECK(false)");
  assert.deepEqual(await scanning.runOnce(later),[{health:"sweep_failed",queued:1}]);
  await db.query("ALTER TABLE shepherd_watch DROP CONSTRAINT test_watch_outage");
  // A subscription valid at scan start expired before the result could commit.
  await db.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$1",[new Date(+now+1)]);
  assert.deepEqual(await scanning.runOnce(now),unavailable);
  assert.equal((await db.query("SELECT * FROM shepherd_watch")).rows.length,0);
  await db.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$1",[new Date(+now+86400000)]);
  assert.deepEqual(await worker.runOnce(later),[{health:"ok",queued:0}]);
  const events = await db.query<{payload:{eventId:string;name:string;data:unknown;detail:{items:unknown[]}}}>(`
    SELECT payload FROM mcp_chat_events e JOIN mcp_chat_event_deliveries d ON d.event_id=e.id
    WHERE d.subscription_id='sub' AND d.status='pending'`);
  assert.equal(events.rows.length,1);
  const event = events.rows[0]!.payload;
  assert.equal(event.name,"relay.message");
  assert.deepEqual(event.data,{messageId:event.eventId,agent:b.agentName,from:null,shepherdWake:true,count:1,
    summary:"Repository reconciliation alert. Call get_event and follow its nextSteps. Do not reply."});
  assert.equal(event.detail.items.length,1);
  assert.doesNotMatch(JSON.stringify(event),/private/);
  await db.query("UPDATE mcp_chat_event_deliveries SET status='failed'");
  assert.deepEqual(await worker.runOnce(later),[{health:"delivery_failed",queued:0}]);
  await db.query(`INSERT INTO mcp_chat_event_subscriptions (id,grant_id,chat_identity_id,participant_id,agent_name,
      event_name,callback_hash,destination_ciphertext,status,created_at,refresh_before,relay_workspace_id)
    SELECT 'github',grant_id,chat_identity_id,participant_id,agent_name,'github.pull_request','gh','unused',status,created_at,refresh_before,relay_workspace_id
    FROM mcp_chat_event_subscriptions WHERE id='sub'`);
  await db.query(`INSERT INTO mcp_chat_events (id,grant_id,participant_id,agent_name,created_at,payload,relay_workspace_id)
    VALUES ('missed',$1,$2,$3,$4,'{"data":{"repo":"org/repo"}}','remote-workspace')`,[b.grantId,b.participantId,b.agentName,later]);
  await db.query("INSERT INTO mcp_chat_event_deliveries VALUES ('missed','github','failed',8,$1)",[later]);
  await db.query("UPDATE mcp_chat_event_deliveries SET status='delivered' WHERE event_id<>'missed'");
  await db.query("UPDATE mcp_chat_events SET relay_workspace_id='another-workspace' WHERE id='missed'");
  assert.deepEqual(await worker.runOnce(later),[{health:"ok",queued:0}],"a failed event from another realm cannot produce an alert");
  await db.query("UPDATE mcp_chat_events SET relay_workspace_id='remote-workspace' WHERE id='missed'");
  assert.deepEqual(await worker.runOnce(later),[{health:"delivery_failed",queued:0}]);
  await db.query(`UPDATE mcp_chat_event_subscriptions SET arguments='{"repo":"org/repo"}' WHERE id='github'`);
  assert.deepEqual(await worker.runOnce(later),[{health:"delivery_failed",queued:1}]);
  assert.deepEqual(await worker.runOnce(later),[{health:"delivery_failed",queued:0}]);
  // Operator repoints the subscriptions to a new chat on the same participant.
  // The old alert's immutable identity must not be inferred from its current holder.
  const replacement = {...b,identityId:randomUUID()};
  await db.query(`INSERT INTO mcp_chat_identities (id,grant_id,session_hash,participant_id,created_at,last_seen_at)
    VALUES ($1,$2,'replacement-session',$3,$4,$4)`,[replacement.identityId,b.grantId,b.participantId,later]);
  await db.query("UPDATE mcp_chat_event_subscriptions SET chat_identity_id=$1 WHERE grant_id=$2",[replacement.identityId,b.grantId]);
  const moved = new ShepherdReconciler(db,[replacement]);
  assert.deepEqual(await moved.runOnce(later),[{health:"delivery_failed",queued:1}],"the new chat gets its own missed-event alert");
  assert.deepEqual(await moved.runOnce(later),[{health:"delivery_failed",queued:0}]);
  assert.equal((await db.query(`SELECT id FROM mcp_chat_events WHERE payload->'detail' ? 'failedProviderEventIds'`)).rows.length,2);
  assert.deepEqual(await worker.runOnce(new Date(+now+86400000)),unavailable);
  await db.query("UPDATE mcp_oauth_grants SET revoked_at=now()");
  assert.deepEqual(await worker.runOnce(later),unavailable);
  await worker.stop();
  assert.deepEqual(await worker.runOnce(later),[]);
});

test("ten-minute GitHub cadence survives slow reads, variable repo ordering delays and worker replacement", async t => {
  const db=new PGliteDatabase();
  t.after(()=>db.close());
  await migrate(db);
  const start=Date.now();
  t.mock.timers.enable({apis:["Date"],now:start});
  const first=await enroll(db);
  const second=await enroll(db,"org/other","46","other");
  const bindings=[first.b,second.b].map(b=>({...b,workflow:"pulls" as const}));
  const period=600_000;
  const calls:string[]=[];
  let delay=45_000;
  const worker=()=>new ShepherdReconciler(db,bindings,scope=>({
    allowed:true,optionalReads:[],token:async()=>"synthetic-token",
    fetchImpl:async (url,init)=>{
      if (String(url)!=="https://api.github.com/graphql")
        return Response.json({id:Number(scope.repoId),node_id:"node"+scope.repoId,full_name:scope.repo});
      if (!String(init?.body).includes("CLOSED,MERGED")) {
        calls.push(scope.repoId);
        t.mock.timers.setTime(Date.now()+(scope.repoId==="45"?delay:5_000));
      }
      return Response.json({data:{node:{id:"node"+scope.repoId,nameWithOwner:scope.repo,newest:{nodes:[]},
        changes:{nodes:[],pageInfo:{hasNextPage:false,endCursor:null}}}}});
    },
  }));
  const ok=[{health:"ok",queued:0},{health:"ok",queued:0}];
  assert.deepEqual(await worker().runOnce(),ok);
  const prior=await checkpoint(db,bindings[1]!);
  assert.equal(prior!.cycleStartedAt,start);
  assert.equal(+prior!.checked_at!,start+50_000);
  assert.equal(+prior!.completed_at!,start+50_000);
  assert.deepEqual(prior!.cursor,{});
  t.mock.timers.setTime(start+period-1);
  assert.deepEqual(await worker().runOnce(),ok);
  assert.deepEqual(calls,["45","46"]);
  delay=1_000;
  t.mock.timers.setTime(start+period);
  assert.deepEqual(await worker().runOnce(),ok);
  assert.deepEqual(calls,["45","46","45","46"]);
  await db.transaction(tx=>saveBatch(tx,bindings[1]!,new Date(),{prior,
    scan:{items:[],errors:["timeout"],next:{},wrapped:false}}));
  const current=await checkpoint(db,bindings[1]!);
  assert.equal(current!.generation,"2");
  assert.equal(current!.cycleStartedAt,start+period);
  assert.equal(+current!.completed_at!,start+period+6_000);
  assert.equal(current!.fault,null);
  t.mock.timers.setTime(start+2*period);
  assert.deepEqual(await worker().runOnce(),ok);
  assert.deepEqual(calls,["45","46","45","46","45","46"]);
  // A checkpoint from an older release has no scheduling metadata. Keep
  // its conservative completion-based throttle until the first new commit.
  await db.query("UPDATE shepherd_watch SET cursor=cursor-'cycleStartedAt'");
  t.mock.timers.setTime(start+3*period);
  assert.deepEqual(await worker().runOnce(),ok);
  assert.equal(calls.length,6);
  t.mock.timers.setTime(start+3*period+6_000);
  assert.deepEqual(await worker().runOnce(),ok);
  assert.equal(calls.length,8);
  assert.equal((await checkpoint(db,bindings[1]!))!.cycleStartedAt,start+3*period+6_000);
});

test("an unreported merged PR wakes only its pinned observer once, even across rollback and restart", async t => {
  const db=new PGliteDatabase();
  t.after(()=>db.close());
  await migrate(db);
  const {b,now}=await enroll(db);
  const binding={...b,workflow:"pulls" as const};
  const closedAt=new Date(+now-120_000).toISOString();
  const head="d".repeat(40), merge="a".repeat(40);
  const row={number:661,state:"MERGED",headRefName:"topic",baseRefOid:head,headRefOid:head,mergeCommit:{oid:merge},
    closedAt,mergedAt:closedAt,updatedAt:closedAt,title:"untrusted"};
  const worker=()=>new ShepherdReconciler(db,[binding],{
    token:async()=>"test-installation-token",
    fetchImpl:async (url,init)=>{
      if (String(url)!=="https://api.github.com/graphql")
        return Response.json({id:45,node_id:"node45",full_name:b.repo});
      const nodes=String(init?.body).includes("CLOSED,MERGED") ? [row] : [];
      return Response.json({data:{node:{id:"node45",nameWithOwner:b.repo,newest:{nodes},
        changes:{nodes,pageInfo:{hasNextPage:false,endCursor:null}}}}});
    },
  });
  await db.query("ALTER TABLE mcp_chat_event_deliveries ADD CONSTRAINT outage CHECK(false)");
  assert.equal((await worker().runOnce(now))[0]!.health,"sweep_failed");
  assert.equal(await checkpoint(db,binding),undefined);
  await db.query("ALTER TABLE mcp_chat_event_deliveries DROP CONSTRAINT outage");
  assert.deepEqual(await worker().runOnce(now),[{health:"ok",queued:1}]);
  const expected=[{number:661,head,closedAt,mergeCommit:merge,state:"merged"}];
  const change=await observations(db,binding,{});
  assert.equal(change.closures?.partial,false);
  assert.equal(change.items?.length,1);
  assert.deepEqual((change.items?.[0] as any).evidence.terminal,{closedAt,mergeCommit:merge,state:"merged"});
  assert.equal((await observations(db,{...binding,repoId:"46"},{})).closures,undefined);
  const alerts=await db.query(`SELECT payload#>'{detail,github,closed}' AS receipts FROM mcp_chat_events
    WHERE grant_id=$1 AND participant_id=$2`, [b.grantId,b.participantId]);
  assert.deepEqual(alerts.rows,[{receipts:expected}]);
  row.updatedAt=new Date(+now+120_000).toISOString();
  assert.deepEqual(await worker().runOnce(new Date(+now+660_000)),[{health:"ok",queued:0}]);
  assert.equal((await db.query("SELECT id FROM mcp_chat_events")).rows.length,1);
  assert.deepEqual((await observations(db,binding,{since:new Date(+now+60000).toISOString()})).items,[]);
});

test("a later closure page failure retains earlier evidence without advancing coverage",async t=>{
  const db=new PGliteDatabase();
  t.after(()=>db.close());
  await migrate(db);
  const {b,now}=await enroll(db);
  const binding={...b,workflow:"pulls" as const};
  const closedAt=new Date(+now-120_000).toISOString();
  const row={number:661,state:"CLOSED",headRefName:"topic",baseRefOid:"a".repeat(40),
    headRefOid:"b".repeat(40),mergeCommit:null,closedAt,mergedAt:null,updatedAt:closedAt};
  const worker=new ShepherdReconciler(db,[binding],{
    token:async()=>"test-installation-token",
    fetchImpl:async (url,init)=>{
      if (String(url)!=="https://api.github.com/graphql")
        return Response.json({id:45,node_id:"node45",full_name:b.repo});
      const closed=String(init?.body).includes("CLOSED,MERGED");
      if (closed && JSON.parse(String(init?.body)).variables.after) return Response.json({errors:[{}]});
      const nodes=closed?[row]:[];
      return Response.json({data:{node:{id:"node45",nameWithOwner:b.repo,newest:{nodes},
        changes:{nodes,pageInfo:{hasNextPage:closed,endCursor:closed?"next":null}}}}});
    },
  });
  assert.equal((await worker.runOnce(now))[0]?.queued,1);
  const state=await checkpoint(db,binding);
  assert.equal(state?.closures?.since,+now-600_000);
  assert.equal(state?.closures?.pending,undefined);
  assert.equal(state?.fault,"incomplete_github_read");
  assert.equal((await observations(db,binding,{})).items?.length,1);
  assert.equal((await worker.runOnce(new Date(+now+660_000)))[0]?.queued,0);
});

test("an intake outage preserves both committed wake counts",async t=>{
  const db=new PGliteDatabase();
  t.after(()=>db.close());
  await migrate(db);
  const {b}=await enroll(db,"AgentWorkforce/relay-control","1450141592");
  const binding={...b,mode:"observe" as const,workflow:"pulls" as const,agentName:"gpt-repo-relay-control-shepherd",
    wakeSubscriptionIds:["sub_"+"a".repeat(32)]};
  const worker=new ShepherdReconciler(db,[binding],undefined,undefined,b.workspaceId);
  Object.assign(worker,{sweep:async()=>({health:"ok",queued:1}),poll:async()=>({health:"ok",queued:2})});
  const outage=t.mock.method(db,"transaction",async()=>{throw new Error("intake unavailable");});
  assert.deepEqual(await worker.runOnce(),[{health:"sweep_failed",queued:3}]);
  assert.equal(outage.mock.callCount(),1);
});

test("the staging reconciler materializes one investigation across repeated failing polls",async t=>{
  const db=new PGliteDatabase();
  t.after(()=>db.close());
  await migrate(db);
  const sub="sub_"+"a".repeat(32);
  const {b,now}=await enroll(db,"AgentWorkforce/relay-control","1450141592",sub,"gpt-repo-relay-control-shepherd");
  const binding={...b,mode:"observe" as const,workflow:"pulls" as const,wakeSubscriptionIds:[sub]};
  const head="a".repeat(40);
  const page=(nodes:unknown[])=>({nodes,pageInfo:{hasNextPage:false,endCursor:null}});
  const commit={oid:head,statusCheckRollup:{state:"FAILURE",contexts:page([{context:"lint",state:"FAILURE"}])}};
  const pull={number:11,state:"OPEN",headRefName:"feature",headRefOid:head,baseRefOid:"b".repeat(40),baseRef:{name:"main",target:{oid:"b".repeat(40)}},
    isDraft:false,mergeStateStatus:"CLEAN",mergeable:"MERGEABLE",reviewDecision:null,
    commits:{nodes:[{commit}]},labels:{...page([]),totalCount:0},reviewRequests:page([]),reviewThreads:page([]),latestOpinionatedReviews:page([])};
  let open=false;
  const worker=new ShepherdReconciler(db,[binding],{
    token:async()=>"test-installation-token",
    fetchImpl:async (url,init)=>{
      if(String(url)!=="https://api.github.com/graphql")
        return Response.json({id:Number(b.repoId),node_id:"node",full_name:b.repo});
      const nodes=open && !String(init?.body).includes("CLOSED,MERGED")?[pull]:[];
      return Response.json({data:{node:{id:"node",nameWithOwner:b.repo,newest:{nodes},changes:page(nodes)}}});
    },
  },undefined,b.workspaceId);
  for(const cycle of [0,1,2]){
    open=cycle>0;
    assert.equal((await worker.runOnce(new Date(+now+cycle*660000)))[0]?.health,"ok");
    assert.equal((await db.query("SELECT task_id FROM shepherd_tasks")).rows.length,Number(open));
  }
});

test("switching Control to review branches keeps PR checkpoints separate and never treats missing CI as green",async t=>{
  const db=new PGliteDatabase();
  t.after(()=>db.close());
  await migrate(db);
  const sub="sub_"+"a".repeat(32);
  const {b,now}=await enroll(db,"AgentWorkforce/relay-control","1450141592",sub,"gpt-repo-relay-control-shepherd");
  const pulls={...b,workflow:"pulls" as const,wakeSubscriptionIds:[sub]};
  const branches={...pulls,workflow:"branches" as const};
  await db.transaction(tx=>saveBatch(tx,pulls,now,{scan:{items:[],errors:[],wrapped:true,next:{}}}));
  const prior=await checkpoint(db,pulls);
  assert.ok(prior?.completed_at);
  assert.equal(await checkpoint(db,branches),undefined);
  const head="a".repeat(40), base="b".repeat(40);
  const page=(nodes:unknown[])=>({nodes,pageInfo:{hasNextPage:false,endCursor:null}});
  let failed=false;
  const worker=new ShepherdReconciler(db,[branches],{
    token:async()=>"test-installation-token",
    fetchImpl:async (url,init)=>{
      if (String(url)!=="https://api.github.com/graphql")
        return Response.json({id:Number(b.repoId),node_id:"node",full_name:b.repo});
      assert.doesNotMatch(String(init?.body),/CLOSED,MERGED/);
      const target={oid:head,statusCheckRollup:failed
        ? {state:"FAILURE",contexts:page([{context:"test",state:"FAILURE"}])} : null};
      const compare={baseTarget:{oid:head},headTarget:{oid:base},aheadBy:0,behindBy:1};
      const nodes=["review/candidate","archive/review/candidate"].map(name=>({prefix:"refs/heads/",name,target,compare}));
      return Response.json({data:{node:{id:"node",nameWithOwner:b.repo,main:{target:{oid:base}},changes:page(nodes)}}});
    },
  },undefined,b.workspaceId);
  for (const cycle of [0,1,2]) {
    failed=cycle>0;
    assert.equal((await worker.runOnce(new Date(+now+cycle*660000)))[0]?.health,"ok");
    const watch=await observations(db,branches,{});
    assert.equal(watch.fault,null);
    assert.equal(watch.items?.length,1);
    assert.equal(watch.items?.[0]?.ref_key,"branch:review/candidate");
    assert.deepEqual((await db.query(`SELECT evidence->>'ci' AS ci,evidence->'ready' AS ready
      FROM shepherd_observations WHERE workflow='branches'`)).rows,[{ci:failed?"failing":"unknown",ready:false}]);
    assert.equal((await db.query("SELECT task_id FROM shepherd_tasks")).rows.length,Number(failed));
    assert.deepEqual(await checkpoint(db,pulls),prior);
  }
});
