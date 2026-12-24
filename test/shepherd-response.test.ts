import assert from "node:assert/strict";
import test from "node:test";
import { rotatingWakeFixture, eventEnvelope } from "./chatgpt-events.fixture.js";
import { parseShepherds } from "../src/shepherd/bindings.js";

test("read without reply is visible at 90s, alerts once and never resends", async t => {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  const {alias, reply, canonical} = await f.deliver("status?");
  const read = await f.get(alias, "pool");
  assert.equal(read.ledgerSummary, undefined);
  assert.match(read.nextSteps, /say what is unknown/);
  const pin = async () => (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions[0];
  const watched = async () => (await f.database.query("SELECT warned_at FROM shepherd_reply_watch WHERE event_id=$1", [canonical])).rows[0];
  f.advance(89999);
  await f.worker.recoverUnreadWakes();
  assert.equal((await pin()).readWithoutReply, undefined);
  assert.equal((await watched())?.warned_at, null);
  f.advance(1);
  await f.worker.recoverUnreadWakes();
  const first = await watched();
  assert.ok(first?.warned_at);
  assert.equal((await pin()).readWithoutReply, 1);
  f.advance();
  await f.worker.recoverUnreadWakes();
  assert.deepEqual(await watched(), first);
  assert.equal(f.callbacks.length, 1);
  await f.tool("send_relay_message", {...reply, automatic_event_id: read.eventId}, "pool");
  assert.equal((await pin()).readWithoutReply, undefined);
});

test("ledger summary requires an opted-in observer and a fresh authorized root DM", async t => {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  f.binding.wakeLedgerCounts = true;
  assert.throws(() => parseShepherds(JSON.stringify([{ ...f.binding, mode: "lead" }])));
  const {alias} = await f.deliver("ledger status");
  const event = await f.get(alias,"pool");
  assert.deepEqual(event.ledgerSummary, {open:0,blocked:0,checkpointsDue:0,observedAt:f.clock().toISOString()});
  assert.equal((await f.get(alias,"pool")).ledgerSummary,undefined);
  const foreign = await f.deliver("unknown sender", false);
  assert.equal((await f.get(foreign.alias,"pool")).ledgerSummary,undefined);
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_reply_watch")).rows.length,1);
});

async function prFixture(t: test.TestContext) {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  const b = f.binding;
  const sub = await f.sub("github.pull_request",{repo:b.repo},"activity","work");
  b.wakeSubscriptionIds!.push(sub.id);
  b.workflow = "pulls";
  b.batchPrActivity = true;
  let seq = 0;
  const post = async (pullNumber=7, action="edited", event="issue_comment", body="content") => {
    const id = "pr-"+ ++seq;
    assert.deepEqual(await f.post(eventEnvelope(b.workspaceId, {
      sourceId:id, summary:"Activity", occurredAt:f.clock().toISOString(),
      fields:{repo:b.repo,pullNumber,event,action,actor:"developer"},
      detail:{deliveryId:id,text:body,comment:{id:seq,body}},
    })), [202,{queued:1}]);
  };
  const activity = () => f.callbacks.filter(c=>c.path==="/activity");
  return {...f,b,postPr:post,activity};
}

test("PR grouping preserves journal entries, only settles followers on read, and is replayable", async t => {
  const f = await prFixture(t);
  assert.equal(parseShepherds(JSON.stringify([f.b]))[0]?.batchPrActivity,true);
  for (const change of [{mode:"lead"},{workflow:"branches"},{wakeSubscriptionIds:undefined}])
    assert.throws(()=>parseShepherds(JSON.stringify([{...f.b,...change}])));
  await f.postPr();
  await f.worker.deliver();
  f.advance(1000);
  await f.postPr(7,"created");
  await f.postPr();
  await f.worker.deliver();
  assert.equal(f.activity().length,1);
  const alias=f.activity()[0]!.eventId;
  const read=await f.get(alias,"pool");
  assert.deepEqual(read.relatedPrActivity.map((x:any)=>x.detail.comment.id),[2,3]);
  assert.deepEqual((await f.get(alias,"pool")).relatedPrActivity,read.relatedPrActivity);
  const recent=await f.tool("get_recent_events",{},"work");
  assert.equal(recent.events.filter((e:any)=>e.name==="github.pull_request").length,3);
  await f.postPr();
  await f.worker.deliver();
  assert.equal(f.activity().length,2,"closed group never absorbs a late event");
  f.advance(91000);
  await f.worker.deliver();
  assert.equal(f.activity().length,2);
});

test("missed reads fall back independently, critical actions and other PRs bypass the group", async t=>{
  const f=await prFixture(t);
  await f.postPr();
  await f.postPr();
  await f.postPr(8);
  await f.postPr(7,"synchronize","pull_request");
  await f.worker.deliver();
  assert.equal(f.activity().length,3);
  await f.deliver("ordinary DM");
  f.advance(90000);
  await f.worker.deliver();
  assert.equal(f.activity().length,4);
  assert.equal((await f.get(f.activity()[0]!.eventId,"pool")).relatedPrActivity,undefined);
});

test("groups never slide and are opt-in", async t=>{
  const f=await prFixture(t);
  delete f.b.batchPrActivity;
  await f.postPr();
  await f.postPr();
  await f.worker.deliver();
  assert.equal(f.activity().length,2);
  f.advance(16000);
  f.b.batchPrActivity=true;
  await f.postPr();
  f.advance(14999);
  await f.postPr();
  f.advance(2);
  await f.postPr();
  await f.worker.deliver();
  assert.equal(f.activity().length,4);
});

test("a focused subscription is independent and a broad pin cannot collect another PR", async t=>{
  const f=await prFixture(t);
  const focused=await f.sub("github.pull_request",{repo:f.b.repo,pullNumber:7},"focused","work");
  f.b.wakeSubscriptionIds!.push(focused.id);
  // The same source event matches the broad and focused subscriptions.
  for (const id of ["one","two","three"]) {
    assert.deepEqual(await f.post(eventEnvelope(f.b.workspaceId, {
      sourceId:id, fields:{repo:f.b.repo,pullNumber:7,event:"issue_comment",action:"created",actor:"developer"},
    })),[202,{queued:2}]);
    if (id === "two") continue;
    await f.worker.deliver();
    for (const callback of f.callbacks.filter(c=>c.path==="/focused")) {
      assert.equal((await f.get(callback.eventId,"pool")).relatedPrActivity,undefined);
    }
  }
  await f.postPr(8);
  await f.worker.deliver();
  assert.equal(f.callbacks.filter(c=>c.path==="/focused").length,3);
  assert.equal(f.activity().length,2);
  const groups=await Promise.all(f.activity().map(c=>f.get(c.eventId,"pool")));
  assert.equal(groups.find(g=>g.data.pullNumber===8).relatedPrActivity,undefined);
  assert.deepEqual(groups.find(g=>g.data.pullNumber===7).relatedPrActivity.map((item:any)=>item.data.pullNumber),[7,7]);
});

test("a missed DM with an outstanding reservation is never classified as no attempt",async t=>{
  const f=await rotatingWakeFixture(t,process.env.TEST_DATABASE_URL);
  const {alias,canonical}=await f.deliver("status?");
  await f.get(alias,"pool");
  await f.database.query("UPDATE mcp_chat_events SET wake_reply_reserved_at=$2 WHERE id=$1",[canonical,f.clock()]);
  f.advance(91000);
  await f.worker.recoverUnreadWakes();
  assert.equal((await f.tool("shepherd_status",{},"work")).wakeHealth.subscriptions[0].readWithoutReply,undefined);
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_reply_watch WHERE warned_at IS NOT NULL")).rows.length,0);
});

test("a 62-event same-PR burst has bounded batches with every fact available",async t=>{
  const f=await prFixture(t);
  for(let i=0;i<62;i++) await f.postPr();
  await f.worker.deliver();
  assert.equal(f.activity().length,5);
  const seen=new Set<number>();
  for(const cb of f.activity()){
    const event=await f.get(cb.eventId,"pool");
    assert.ok(event.relatedPrActivity.length<=12);
    for(const item of [event,...event.relatedPrActivity]) seen.add(item.detail.comment.id);
  }
  assert.equal(seen.size,62);
  f.advance(91000);
  await f.worker.deliver();
  assert.equal(f.activity().length,5);
});

test("a fresh pinned direct message makes the first page ahead of a full PR queue",async t=>{
  const f=await prFixture(t);
  // Journal a DM, then simulate the other 30 jobs already due when claiming.
  const {canonical}=await f.deliver("question");
  const now = f.clock();
  for(let pr=1;pr<=30;pr++) await f.postPr(pr);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$1 WHERE status='pending'",[new Date(+now-5000)]);
  // A second DM gets journaled by the ingestion phase of this run, after
  // the first 30 have left the queue. Leave 30 more for the second page.
  for(let pr=31;pr<=60;pr++) await f.postPr(pr);
  const second=await f.deliver("follow up");
  assert.notEqual(second.canonical,canonical);
  assert.equal(f.activity().length,59);
});

test("revoked reply consent prevents both ledger disclosure and reply alarms", async t=>{
  const f=await rotatingWakeFixture(t,process.env.TEST_DATABASE_URL);
  f.binding.wakeLedgerCounts=true;
  const {alias}=await f.deliver("status?");
  await f.consent(false);
  const event=await f.get(alias,"pool");
  assert.equal(event.ledgerSummary,undefined);
  assert.equal(event.replyMode,"notes-only");
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_reply_watch")).rows.length,0);
});

test("a moved follower never crosses the subscription workspace",async t=>{
  const f=await prFixture(t);
  await f.postPr();
  await f.postPr();
  await f.worker.deliver();
  assert.equal(f.activity().length,1);
  await f.database.query("UPDATE mcp_chat_events SET provider_relay_workspace_id='other' WHERE id IN (SELECT event_id FROM shepherd_pr_followers)");
  const read=await f.get(f.activity()[0]!.eventId,"pool");
  assert.equal(read.relatedPrActivity,undefined);
  const pending=await f.database.query("SELECT status FROM mcp_chat_event_deliveries JOIN shepherd_pr_followers USING(event_id,subscription_id)");
  assert.deepEqual(pending.rows,[{status:"pending"}]);
});

test("a batch cannot inherit a previously dispatched proof after enrollment changes",async t=>{
  const f=await prFixture(t);
  delete f.b.batchPrActivity;
  await f.postPr();
  await f.worker.deliver();
  f.b.batchPrActivity=true;
  await f.postPr();
  await f.deny("pool","get_event",{eventId:f.activity()[0]!.eventId});
  f.advance(91000);
  await f.worker.deliver();
  assert.equal(f.activity().length,2);
  assert.equal((await f.get(f.activity()[1]!.eventId,"pool")).relatedPrActivity,undefined);
});

test("PostgreSQL replay includes a settled follower under a competing row lock",
  {skip:!process.env.TEST_DATABASE_URL, timeout:30000},async t=>{
  const f=await prFixture(t);
  await f.postPr();
  await f.postPr();
  await f.worker.deliver();
  const alias=f.activity()[0]!.eventId;
  const read=await f.get(alias,"pool");
  assert.equal(read.relatedPrActivity.length,1);
  await f.database.transaction(async tx=>{
    const locked=await tx.query("SELECT event_id FROM mcp_chat_event_deliveries WHERE disposition='pr_batch_read' FOR UPDATE");
    assert.equal(locked.rows.length,1);
    const replay=await f.get(alias,"pool");
    assert.deepEqual(replay.relatedPrActivity,read.relatedPrActivity);
  });
});

test("truncated comments keep their own evidence and incomplete marker",async t=>{
  const f=await prFixture(t);
  for(const id of ["short-a","short-b"]) {
    assert.deepEqual(await f.post(eventEnvelope(f.b.workspaceId,{
      sourceId:id,truncated:true,recordRef:{id},summary:id,fields:{repo:f.b.repo,pullNumber:7,event:"issue_comment",action:"edited",actor:"developer"},
      detail:{text:id,comment:{id:9,body:id}},
    })),[202,{queued:1}]);
  }
  await f.worker.deliver();
  assert.equal(f.activity().length,1);
  const event=await f.get(f.activity()[0]!.eventId,"pool");
  assert.equal(event.data.truncated,true);
  assert.equal(event.relatedPrActivity[0].data.truncated,true);
  assert.equal(event.relatedPrActivity[0].detail.text,"short-b");
  assert.deepEqual(event.relatedPrActivity[0].recordRef,{id:"short-b"});
  assert.match(event.nextSteps,/Verify truncated/);
});
