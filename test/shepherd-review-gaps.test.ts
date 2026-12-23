import assert from "node:assert/strict";
import test from "node:test";
import { rotatingWakeFixture, eventEnvelope } from "./chatgpt-events.fixture.js";
import { ShepherdReconciler } from "../src/shepherd/reconcile.js";

async function setup(t:test.TestContext) {
  const f=await rotatingWakeFixture(t,process.env.TEST_DATABASE_URL);
  const b=f.binding;
  b.workflow="pulls";
  const sub=await f.sub("github.pull_request",{repo:b.repo},"pr","work");
  b.wakeSubscriptionIds!.push(sub.id);
  let seq=0;
  async function post(kind="issue_comment",id:number|string=123) {
    const review=kind==="pull_request_review";
    const info={id,body:"untrusted-private-body"};
    const sourceId="review-"+ ++seq;
    assert.deepEqual(await f.post(eventEnvelope(b.workspaceId,{
      sourceId,deliveryId:sourceId,summary:"untrusted-private-summary",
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
  return {f,b,sub,post,expire,gaps};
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
  const {f,post,expire,gaps}=await setup(t);
  await post();
  await f.worker.deliver();
  await post();
  await f.worker.deliver();
  await f.get(f.callbacks.at(-1)!.eventId,"pool");
  await expire();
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
