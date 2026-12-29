import assert from "node:assert/strict";
import test from "node:test";
import { rotatingWakeFixture, eventEnvelope } from "./chatgpt-events.fixture.js";
import { ShepherdReconciler } from "../src/shepherd/reconcile.js";
import { reviewGapPage } from "../src/shepherd/review-gaps.js";

async function setup(t:test.TestContext) {
  const f=await rotatingWakeFixture(t,process.env.TEST_DATABASE_URL);
  const b=f.binding;
  b.workflow="pulls";
  const sub=await f.sub("github.pull_request",{repo:b.repo},"pr","work");
  b.wakeSubscriptionIds!.push(sub.id);
  let seq=0;
  async function post(kind="issue_comment",id:number|string=123,occurredAt:string|null=null) {
    const review=kind==="pull_request_review";
    const info={id,body:"untrusted-private-body"};
    const sourceId="review-"+ ++seq;
    assert.deepEqual(await f.post(eventEnvelope(b.workspaceId,{
      sourceId,occurredAt,deliveryId:sourceId,summary:"untrusted-private-summary",
      fields:{repo:b.repo,pullNumber:690,event:kind,action:review?"submitted":"created",actor:"reviewer"},
      detail:{deliveryId:sourceId,...(review?{review:info}:{comment:info})},
    })),[202,{queued:1}]);
  }
  async function expire() {
    await f.worker.deliver();
    f.advance(901000);
    await f.worker.recoverUnreadWakes();
  }
  const gaps=async()=> (await f.database.query<{items:{pull:string;kind:string;objectId:string;receipt:string}[]}>(
    "SELECT payload#>'{detail,unreadReviews}' AS items FROM mcp_chat_events WHERE payload->'detail' ? 'unreadReviews'")).rows;
  const read=(page?:Parameters<typeof reviewGapPage>[3],binding=b)=>f.database.transaction(async tx=>{
    await tx.query("SET TRANSACTION READ ONLY");
    return reviewGapPage(tx,binding,f.clock(),page);
  });
  return {f,b,sub,post,expire,gaps,read};
}

test("stalled inline, review and post-merge discussion produce one scoped read-only alert across restart",async t=>{
  const {f,b,post,expire,gaps}=await setup(t);
  await post(); await post("pull_request_review_comment",456); await post("pull_request_review",789);
  await post("pull_request",999);
  await expire();
  const run=()=>new ShepherdReconciler(f.database,[b]).runOnce(f.clock());
  const results=await Promise.all([run(),run()]);
  assert.equal(results.flat().reduce((n,r)=>n+r.queued,0),1,JSON.stringify(results));
  const alerts=await gaps();
  assert.equal(alerts.length,1);
  const items=alerts[0]!.items;
  assert.deepEqual(items.map(i=>i.objectId).sort(),["123","456","789"]);
  assert.ok(items.every(i=>i.pull==="690" && /^[a-f0-9]{64}$/.test(i.receipt)));
  assert.doesNotMatch(JSON.stringify(items),/private|evt_|reviewer/);
  await run();
  assert.equal((await gaps()).length,1);
  await f.worker.deliver();
  const alert=await f.get(f.callbacks.at(-1)!.eventId,"pool");
  assert.equal(alert.replyMode,"never");
  assert.deepEqual(alert.detail.unreadReviews,items);
});

test("claimed, unpinned and moved deliveries are excluded",async t=>{
  const {f,b,post,expire,gaps,sub}=await setup(t);
  await post();
  await f.worker.deliver();
  await f.get(f.callbacks.at(-1)!.eventId,"pool");
  await post("issue_comment",222);
  await expire();
  const run=()=>f.reconciler.runOnce(f.clock());
  b.wakeSubscriptionIds!.pop();
  await run();
  assert.deepEqual(await gaps(),[]);
  b.wakeSubscriptionIds!.push(sub.id);
  await f.database.query("UPDATE mcp_chat_events SET provider_relay_workspace_id='different' WHERE payload#>>'{detail,comment,id}'='222'");
  await run();
  assert.deepEqual(await gaps(),[]);
});

test("a stalled synthetic notification cannot recursively generate another alert",async t=>{
  const {f,post,expire,gaps}=await setup(t);
  await post();
  await expire();
  await f.reconciler.runOnce(f.clock());
  assert.equal((await gaps()).length,1);
  await expire();
  assert.equal((await f.reconciler.runOnce(f.clock()))[0]!.queued,0);
  assert.equal((await gaps()).length,1);
});

test("multiple updates collapse to one latest reference and a new edit is still detectable",async t=>{
  const {f,post,expire,gaps}=await setup(t);
  await post();
  f.advance(1000);
  await post();
  await expire();
  const run=()=>f.reconciler.runOnce(f.clock());
  await run();
  assert.deepEqual((await gaps()).map(a=>a.items.map(i=>i.objectId)),[["123"]]);
  f.advance(601000);
  await run();
  assert.equal((await gaps()).length,1);
  await post();
  await expire();
  await run();
  assert.equal((await gaps()).length,2);
});

test("a full page limits the whole interval without starving later review IDs",async t=>{
  const {f,post,expire,gaps}=await setup(t);
  for(let i=1;i<=41;i++) await post("issue_comment",i);
  // Delivery and stall detection each process 30 rows per pass.
  await f.worker.deliver();
  await expire();
  await f.worker.recoverUnreadWakes();
  const run=()=>f.reconciler.runOnce(f.clock());
  await run();
  await run();
  assert.deepEqual((await gaps()).map(a=>a.items.length),[40]);
  f.advance(600000);
  await run();
  const pages=await gaps();
  assert.deepEqual(pages.map(a=>a.items.length).sort((a,b)=>a-b),[1,40]);
  assert.equal(new Set(pages.flatMap(a=>a.items.map(i=>i.objectId))).size,41);
});

test("a newer read suppresses an older unread version, including tied receive times",async t=>{
  const {f,post,expire,gaps,read}=await setup(t);
  await post();
  await f.worker.deliver();
  await post();
  await f.worker.deliver();
  await f.get(f.callbacks.at(-1)!.eventId,"pool");
  await expire();
  assert.deepEqual(await read(),{items:[],nextPage:null});
  assert.equal((await f.reconciler.runOnce(f.clock()))[0]!.queued,0);
  assert.deepEqual(await gaps(),[]);
});

test("an expired unread alert gets one final summary after 30 minutes, never a third",async t=>{
  const {f,post,expire,gaps}=await setup(t);
  await post(); await expire();
  const run=()=>f.reconciler.runOnce(f.clock());
  await run(); await expire();
  f.advance(900000);
  assert.equal((await run())[0]!.queued,1);
  await expire(); f.advance(3600000);
  assert.equal((await run())[0]!.queued,0);
  assert.deepEqual((await gaps()).map(a=>a.items.map(i=>i.objectId)),[["123"],["123"]]);
});

test("a read alert never receives a follow-up summary",async t=>{
  const {f,post,expire,gaps}=await setup(t);
  await post(); await expire();
  await f.reconciler.runOnce(f.clock());
  await f.worker.deliver();
  await f.get(f.callbacks.at(-1)!.eventId,"pool");
  f.advance(3600000);
  await f.worker.recoverUnreadWakes();
  await f.reconciler.runOnce(f.clock());
  assert.equal((await gaps()).length,1);
});

for(const exclusion of ["live","audience","repository"] as const)
test("stalled review excludes "+exclusion+" mismatch",async t=>{
  const {f,post,expire,gaps}=await setup(t);
  await post(); await expire();
  if(exclusion==="live") await f.database.query("UPDATE shepherd_wake_claims SET expires_at=$1",[new Date(+f.clock()+60000)]);
  if(exclusion==="audience") await f.database.query("UPDATE shepherd_wake_claims SET audience_hash=repeat('1',64)");
  if(exclusion==="repository") await f.database.query("UPDATE mcp_chat_events SET payload=jsonb_set(payload,'{data,repo}',to_jsonb('other/repo'::text)) WHERE payload->>'name'='github.pull_request'");
  assert.equal((await f.reconciler.runOnce(f.clock()))[0]!.health,"wake_stalled");
  assert.deepEqual(await gaps(),[]);
});

test("private review pages retain all 55 tied callbacks including earlier summaries without acknowledging them",async t=>{
  const {f,b,sub,post,expire,gaps,read}=await setup(t);
  const received=+f.clock();
  const kinds=["issue_comment","pull_request_review_comment","pull_request_review"];
  const expected=Array.from({length:55},(_,i)=>({pull:"690",kind:kinds[i%3]!,objectId:String(i+1)}));
  for(const item of expected) await post(item.kind,item.objectId);
  await f.worker.deliver();
  await expire();
  await f.worker.recoverUnreadWakes();
  await f.reconciler.runOnce(f.clock());
  const summaries=await gaps();
  assert.deepEqual(summaries.map(s=>s.items.length),[40]);
  const before=f.callbacks.length;
  const first=await read();
  assert.equal(first.items.length,40);
  assert.ok(first.nextPage);
  const cursor=first.nextPage;
  assert.equal(cursor.offset,40);
  assert.match(cursor.generation,/^[a-f0-9]{64}$/);
  const last=await read(cursor);
  assert.equal(last.items.length,15);
  assert.equal(last.nextPage,null);
  const items=[...first.items,...last.items];
  assert.deepEqual(items.map(({receivedAt,...rest})=>{
    assert.equal(Date.parse(receivedAt),received);
    return rest;
  }).sort((a,b)=>Number(a.objectId)-Number(b.objectId)),expected);
  assert.deepEqual(await read(),first);
  assert.deepEqual(await read(cursor),last);
  assert.equal(f.callbacks.length,before);
  assert.deepEqual(await gaps(),summaries);

  const changed={status:409,code:"review_gaps_changed"};
  for(const binding of [{...b,agentId:"other-actor"},{...b,userId:b.workspaceId},{...b,workspaceId:b.userId}]) {
    await assert.rejects(read(undefined,binding),{status:409,code:"review_gaps_unavailable"});
    await assert.rejects(read(cursor,binding),changed);
  }
  // Another delivery becomes eligible between requests. Reject the old
  // generation even though the offset is still in range.
  await post("issue_comment",56);
  await expire();
  await assert.rejects(read(cursor),changed);
  const fresh=await read();
  assert.ok(fresh.nextPage);
  assert.notEqual(fresh.nextPage.generation,cursor.generation);
  assert.equal((await read(fresh.nextPage)).items.length,16);
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1",[sub.id,f.clock()]);
  await assert.rejects(read(fresh.nextPage),changed);
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1",
    [sub.id,new Date(+f.clock()+60_000)]);
  assert.deepEqual(await read(),fresh);
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=$2 WHERE id=$1",[b.grantId,f.clock()]);
  await assert.rejects(read(fresh.nextPage),changed);
  await assert.rejects(read(),{status:409,code:"review_gaps_unavailable"});
});

test("private review pages use send time, latest edits and expired claims only",async t=>{
  const {f,post,expire,read}=await setup(t);
  await post("issue_comment",1);
  f.advance();
  const latest=+f.clock();
  await post("issue_comment",1);
  await post("issue_comment",2);
  await post("issue_comment",3);
  await post("issue_comment",4);
  await post("pull_request",5);
  await f.worker.deliver();
  assert.deepEqual(await read(),{items:[],nextPage:null});
  await expire();
  const since=+f.clock()-4*86400000;
  for(const [id,ms] of [[2,since-1],[3,since+1],[4,+f.clock()+1]] as const) {
    await f.database.query(`UPDATE mcp_chat_event_deliveries d SET send_started_at=$2
      FROM mcp_chat_events e WHERE d.event_id=e.id AND e.payload#>>'{detail,comment,id}'=$1`,
      [String(id),new Date(ms)]);
  }
  const page=await read();
  assert.equal(page.nextPage,null);
  assert.deepEqual(page.items.map(i=>i.objectId).sort(),["1","3"]);
  assert.equal(Date.parse(page.items.find(i=>i.objectId==="1")!.receivedAt),latest);
});

test("inspection sees expired claims before the stall sweep without triggering an alert",async t=>{
  const {f,post,read,gaps}=await setup(t);
  await post();
  await f.worker.deliver();
  f.advance(901000);
  const page=await read();
  assert.deepEqual(page.items.map(i=>i.objectId),["123"]);
  await f.reconciler.runOnce(f.clock());
  assert.deepEqual(await gaps(),[]);
  await f.worker.recoverUnreadWakes();
  assert.deepEqual(await read(),page);
});

test("a late read of an older edit does not hide the newest missed discussion",async t=>{
  const {f,post,read,expire,gaps}=await setup(t);
  f.advance();
  const older=f.clock().toISOString();
  f.advance();
  const newer=f.clock().toISOString();
  await post("issue_comment",123,newer);
  await f.worker.deliver();
  f.advance();
  await post("issue_comment",123,older);
  await f.worker.deliver();
  await f.get(f.callbacks.at(-1)!.eventId,"pool");
  await expire();
  const page=await read();
  assert.deepEqual(page.items.map(i=>i.objectId),["123"]);
  assert.equal(Date.parse(page.items[0]!.receivedAt),Date.parse(newer));
  await f.reconciler.runOnce(f.clock());
  assert.deepEqual((await gaps()).map(g=>g.items.map(i=>i.objectId)),[["123"]]);
});
