import assert from "node:assert/strict";
import test from "node:test";
import { ShepherdReconciler } from "../src/shepherd/reconcile.js";
import { priorFailure, retainPriorFailures } from "../src/shepherd/prior-runs.js";
import { checkpoint, saveBatch } from "../src/shepherd/watch-state.js";
import type { WatchItem } from "../src/shepherd/watch.js";
import { pilot } from "./shepherd-wake-evidence.fixture.js";
import { eventEnvelope } from "./chatgpt-events.fixture.js";

const failed="a".repeat(40), replacement="b".repeat(40);
for (const app of [false,true]) test("retain an earlier run without changing the current "+(app?"review branch":"PR"),async t=>{
  const f=await pilot(t,app,process.env.TEST_DATABASE_URL);
  const {b,database:db}=f;
  const repo=b.repo, branch="review/private-fixture";
  const sub=await f.sub(app?"github.branch":"github.pull_request",
    app?{repo,branchPrefix:"review/",actions:["updated"]}:{repo},"github","work");
  b.wakeSubscriptionIds!.push(sub.id);
  const message=app?{name:"github.branch",fields:{repo,branch,action:"updated"}}:
    {fields:{repo,pullNumber:737,event:"pull_request",action:"opened",title:"private",actor:"private"}};
  assert.deepEqual(await f.post(eventEnvelope(b.workspaceId,message)),[202,{queued:1}]);
  await f.worker.deliver();
  const read=await f.get(f.callbacks.at(-1)!.eventId,"pool");
  await f.tool("triage_shepherd_event",{eventId:read.eventId},"pool");
  const tasks=async()=> (await db.query("SELECT * FROM shepherd_tasks")).rows;
  const before=await tasks();
  assert.equal(before.length,1);
  f.advance();
  const repository={id:Number(b.repoId)};
  const association={number:737,head:{ref:branch,repo:repository,sha:replacement},base:{repo:repository}};
  const raw={id:123,run_attempt:1,event:app?"push":"pull_request",status:"completed",conclusion:"failure",
    head_sha:failed,repository,head_repository:repository,head_branch:branch,pull_requests:app?[]:[association],
    run_started_at:f.clock().toISOString(),updated_at:f.clock().toISOString()};
  for (const change of [{repository:{id:1}},{head_repository:{id:1}},{run_attempt:0},{id:"123"},
    {updated_at:new Date(+f.clock()+1).toISOString()},{status:"queued"},{conclusion:"success"},
    {head_sha:"bad"},{head_branch:"main"},{pull_requests:[association,association]},
    ...app?[]:[{pull_requests:[]},{head_sha:replacement},{pull_requests:[{...association,base:{repo:{id:1}}}]}]])
    assert.equal(priorFailure({...raw,...change},b,f.clock()),undefined);
  f.advance();
  const scan=async(head:string,wrapped=true)=>{
    const item:WatchItem={key:app?"branch:"+branch:"pull:737",...(app?{landed:false}:{number:737}),branch,head,
      base:"c".repeat(40),ci:"passing",failedChecks:[],requested:[],unresolved:0,stale:false,ready:false,errors:[]};
    const prior=await checkpoint(db,b);
    await db.transaction(tx=>saveBatch(tx,b,f.clock(),{prior,scan:{items:[item],errors:[],wrapped,next:wrapped?{}:{after:"more"}}}));
  };
  let calls=0;
  const github={allowed:true,optionalReads:["actions"] as const,token:async()=>"fixture-only",
    fetchImpl:async (url:Parameters<typeof fetch>[0],init?:RequestInit)=>{
      calls++;
      assert.equal(init?.redirect,"error");
      const base="https://api.github.com/repositories/"+b.repoId;
      if(String(url)===base)return Response.json({...repository,full_name:repo});
      assert.equal(String(url),base+"/actions/runs?event="+raw.event+"&status=failure&per_page=25");
      return Response.json({workflow_runs:[raw,raw]});
    }};
  const run=()=>retainPriorFailures(db,b,b.workspaceId,github,f.clock,AbortSignal.timeout(5000));
  const history=async()=> (await db.query("SELECT receipt_id,details FROM shepherd_history WHERE action='prior_ci_failure'")).rows;
  await retainPriorFailures(db,b,b.workspaceId,{...github,optionalReads:[]},f.clock,AbortSignal.timeout(5000));
  await retainPriorFailures(db,b,"wrong",github,f.clock,AbortSignal.timeout(5000));
  assert.equal(calls,0);
  await scan(failed);
  await run();
  assert.deepEqual(await history(),[]);
  f.advance();
  await scan(replacement);
  await db.exec("UPDATE shepherd_observations SET verified_at=verified_at-interval '16 minutes'");
  await run();
  assert.deepEqual(await history(),[]);
  f.advance();
  await scan(replacement,!app);
  if (app) {
    await run();
    assert.deepEqual(await history(),[]);
    f.advance(600000);
    const prior=await checkpoint(db,b);
    await db.transaction(tx=>saveBatch(tx,b,f.clock(),{prior,scan:{items:[],errors:[],wrapped:true,next:{}}}));
  }
  const assertPassive=async()=>{
    await Promise.all([run(),run()]);
    assert.deepEqual(await history(),[{receipt_id:"prior-run:123:1",details:{runId:123,attempt:1,head:failed,updatedAt:raw.updated_at}}]);
    assert.deepEqual(await tasks(),before);
    const evidence=await db.query("SELECT evidence->>'ci' ci,evidence->>'head' head FROM shepherd_observations");
    assert.deepEqual(evidence.rows,[{ci:"passing",head:replacement}]);
  };
  if (!app) {
    // Drive the actual poll path with a new passing head and the old failed run.
    f.advance(601000);
    const page=(nodes:unknown[])=>({nodes,pageInfo:{hasNextPage:false,endCursor:null}});
    const commit={oid:replacement,statusCheckRollup:{state:"SUCCESS",contexts:page([])}};
    const pull={number:737,state:"OPEN",headRefName:branch,headRefOid:replacement,baseRefOid:"c".repeat(40),
      baseRef:{name:"main",target:{oid:"c".repeat(40)}},isDraft:false,mergeStateStatus:"CLEAN",mergeable:"MERGEABLE",
      reviewDecision:null,commits:{nodes:[{commit}]},labels:{...page([]),totalCount:0},reviewRequests:page([]),
      reviewThreads:page([]),latestOpinionatedReviews:page([])};
    let mints=0,unavailable=false;
    const fetchImpl:typeof fetch=async (url,init)=>{
      if(String(url).includes("/actions/runs?")) {
        if (unavailable) throw Error("private-provider-detail");
        return github.fetchImpl(url,init);
      }
      if(String(url)!=="https://api.github.com/graphql")return Response.json({...repository,full_name:repo,node_id:"R1"});
      const nodes=String(init?.body).includes("CLOSED,MERGED")?[]:[pull];
      const node={id:"R1",nameWithOwner:repo,newest:{nodes},changes:page(nodes)};
      return Response.json({data:{node}});
    };
    const worker=new ShepherdReconciler(db,[b],()=>({
      ...github,fetchImpl,token:async()=>{mints++;return "fixture-only";},
    }),undefined,b.workspaceId);
    // A stalled callback is reported independently from a healthy GitHub scan.
    await db.exec("UPDATE mcp_chat_events SET wake_stalled_at=now(),wake_read_at=NULL WHERE wake_read_at IS NOT NULL");
    assert.equal((await worker.runOnce(f.clock()))[0]?.health,"wake_stalled");
    assert.equal(mints,1);
    assert.equal((await history()).length,1);
    await assertPassive();

    // Current-head intake must survive a failed supplemental read.
    await db.exec("UPDATE mcp_chat_events SET wake_stalled_at=NULL");
    unavailable=true;
    commit.statusCheckRollup.state="FAILURE";
    commit.statusCheckRollup.contexts=page([{context:"lint",state:"FAILURE"}]);
    f.advance(601000);
    const warnings:unknown[]=[];
    t.mock.method(console,"warn",(msg:unknown)=>warnings.push(msg));
    assert.equal((await worker.runOnce(f.clock()))[0]?.health,"ok");
    assert.ok(warnings.includes("[shepherd] prior_ci_history_unavailable"));
    assert.doesNotMatch(JSON.stringify(warnings),/private-provider-detail/);
    const result=await db.query("SELECT details->>'head' AS head FROM shepherd_history WHERE action='ci_failure'");
    assert.deepEqual(result.rows,[{head:replacement}]);
  } else await assertPassive();
  raw.run_attempt=2;
  await db.query("UPDATE mcp_oauth_grants SET revoked_at=now()");
  await run();
  assert.equal((await history()).length,1);
});
