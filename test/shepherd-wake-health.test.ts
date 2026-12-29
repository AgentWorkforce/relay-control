import assert from "node:assert/strict";
import test from "node:test";
import { wakeHealth } from "../src/shepherd/wake-health.js";
import { rotatingWakeFixture, eventEnvelope } from "./chatgpt-events.fixture.js";

const none = { samples: 0, p50: null, p95: null };
const one = (n: number) => ({ samples: 1, p50: n, p95: n });
const initial = { journalToSend: one(0), sendToRead: one(0), readToReservation: none };
const empty = { journalToSend: none, sendToRead: none, readToReservation: none };

test("shepherd_status separates accepted PR callbacks from successful DMs and workflows for one hour", async t => {
  const f = await rotatingWakeFixture(t);
  const status = async () => (await f.tool("shepherd_status", {}, "work")).wakeHealth;
  const repo = f.binding.repo;
  const pr = await f.sub("github.pull_request", { repo }, "pr", "work");
  const workflow = await f.sub("github.workflow_run", { repo }, "workflow", "work");
  f.binding.wakeSubscriptionIds!.push(pr.id, workflow.id);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId)), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, {
    name: "github.workflow_run", eventType: "workflow_run.completed", sourceId: "workflow-run",
    fields: { repo, action: "completed", runId: "123", runAttempt: 1, conclusion: "failure" },
  })), [202, { queued: 1 }]);
  const start = f.clock();
  await f.worker.deliver();
  const run = f.callbacks.find(c => c.path === "/workflow")!;
  const { alias } = await f.deliver("private dm");
  await f.get(alias, "pool");
  await f.get(run.eventId, "pool");
  const read = f.clock().toISOString();
  f.advance();
  await f.get(run.eventId, "pool");
  assert.equal((await status()).subscriptions[1].stalledUnread, 0);
  f.advance(600_000);
  const health = await status();
  assert.equal(health.through, f.clock().toISOString());
  assert.equal(health.from, new Date(+f.clock() - 3_600_000).toISOString());
  const success = { state: "active", accepted: 1, firstReads: 1, stalledUnread: 0, sharedReadTimes: 0,
    lastStartedAt: start.toISOString(), lastReadAt: read };
  assert.deepEqual(health.subscriptions, [
    { ...success, pin: 1, event: "relay.message", readWithoutReply: 1, lastStartedAt: read, timingMs: initial },
    { ...success, pin: 2, event: "github.pull_request", firstReads: 0, stalledUnread: 1, lastReadAt: null, timingMs: { ...initial, sendToRead: none } },
    { ...success, pin: 3, event: "github.workflow_run", timingMs: { ...initial, sendToRead: one(1000) } },
  ]);
  assert.deepEqual(await status(), health);
  assert.equal(f.callbacks.length, 3);
  const later = await wakeHealth(f.database, f.binding, new Date(+start + 3_600_000));
  assert.deepEqual(later?.subscriptions.map(s => "accepted" in s && s.accepted), [1, 0, 0]);
  await f.deny("peer", "shepherd_status", {});
});

test("overlapping pins cannot credit a sibling's read or misattribute a shared timestamp", async t => {
  const f = await rotatingWakeFixture(t);
  const status = async () => (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions;
  for (const path of ["first", "second"]) {
    const sub = await f.sub("github.pull_request", { repo: f.binding.repo }, path, "work");
    f.binding.wakeSubscriptionIds!.push(sub.id);
  }
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId)), [202, { queued: 2 }]);
  await f.worker.deliver();
  await f.get(f.callbacks.find(c => c.path === "/first")!.eventId, "pool");
  let [, first, second] = await status();
  assert.equal(first.firstReads, 1);
  assert.equal(second.firstReads, 0);
  assert.equal(second.lastReadAt, null);
  f.advance();
  await f.get(f.callbacks.find(c => c.path === "/second")!.eventId, "pool");
  [, first, second] = await status();
  for (const row of [first, second]) {
    assert.equal(row.firstReads, 1);
    assert.equal(row.sharedReadTimes, 1);
    assert.equal(row.lastReadAt, null);
    assert.deepEqual(row.timingMs.sendToRead, none);
  }
});

test("wake health hides foreign or moved pins and excludes stale audiences and event origins", async t => {
  const f = await rotatingWakeFixture(t);
  const { canonical } = await f.deliver("private dm");
  const status = async () => (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions;
  const other = await f.subscribe("foreign", {}, "peer");
  const pr = await f.sub("github.pull_request", { repo: f.binding.repo }, "other", "work");
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET arguments=$2 WHERE id=$1",
    [pr.id, JSON.stringify({ repo: "other/repo" })]);
  const expired = await f.sub("github.issue", { repo: f.binding.repo }, "expired", "work");
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1", [expired.id, f.clock()]);
  f.binding.wakeSubscriptionIds!.push(other.id, pr.id, expired.id, "absent");
  const [dm, ...rest] = await status();
  assert.equal(dm.accepted, 1);
  assert.deepEqual(rest, [
    { pin: 2, state: "missing" }, { pin: 3, state: "missing" },
    { pin: 4, event: "github.issue", state: "inactive" }, { pin: 5, state: "missing" },
  ]);
  const changed = await wakeHealth(f.database, { ...f.binding, repoId: "999" }, f.clock());
  assert.deepEqual(changed?.subscriptions[0], { ...dm, accepted: 0, lastStartedAt: null, timingMs: empty });
  await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id='moved' WHERE id=$1", [canonical]);
  assert.equal((await status())[0].accepted, 0);
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET relay_workspace_id='moved' WHERE id=$1", [f.subscription.id]);
  assert.deepEqual((await status())[0], { pin: 1, state: "missing" });
  assert.equal(await wakeHealth(f.database, { ...f.binding, wakeSubscriptionIds: [] }, f.clock()), null);
});

test("a failed provider callback and its synthetic wake count as neither accepted PRs nor DMs", async t => {
  const f = await rotatingWakeFixture(t);
  const sub = await f.sub("github.pull_request", { repo: f.binding.repo }, "failed", "work");
  f.binding.wakeSubscriptionIds!.push(sub.id);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId)), [202, { queued: 1 }]);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status='failed' WHERE subscription_id=$1", [sub.id]);
  assert.equal((await f.reconciler.runOnce(f.clock()))[0]!.queued, 1);
  await f.worker.deliver();
  await f.get(f.callbacks[0]!.eventId, "pool");
  const [dm, pr] = (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions;
  assert.equal(dm.accepted, 0);
  assert.equal(dm.reconciliation.accepted, 1);
  assert.equal(dm.reconciliation.firstReads, 1);
  assert.equal(pr.accepted, 0);
});

test("a sender-filtered pin receives matching DMs but cannot run general reconciliation", async t => {
  const f = await rotatingWakeFixture(t);
  const filtered = await f.subscribe("shepherd", { from: "test-peer" }, "work");
  f.binding.wakeSubscriptionIds = [filtered.id];
  f.advance();
  await f.dm(f.agent, "unrelated", "other-sender");
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 0);
  const { alias } = await f.deliver("matching dm");
  await f.get(alias, "pool");
  const { wakeHealth } = await f.tool("shepherd_status", {}, "work");
  assert.deepEqual(wakeHealth.subscriptions, [{
    timingMs: initial, pin: 1, event: "relay.message", state: "active", accepted: 1, firstReads: 1,
    stalledUnread: 0, sharedReadTimes: 0, lastStartedAt: f.clock().toISOString(), lastReadAt: f.clock().toISOString(),
  }]);
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{ health: "subscription_unavailable", queued: 0 }]);
  assert.equal(f.callbacks.length, 1);
});

test("wake timing separates first delivery, first claim and reservation without treating a reservation as a receipt", async t => {
  const f = await rotatingWakeFixture(t);
  const timing = async () => (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions[0].timingMs;
  const { alias, reply, canonical } = await f.deliver("private timing fixture");
  await f.database.query("UPDATE mcp_chat_events SET created_at=created_at - interval '250 milliseconds' WHERE id=$1", [canonical]);
  f.advance(34_600);
  reply.automatic_event_id = (await f.get(alias, "timed")).eventId;
  f.advance(31_600);
  await f.tool("send_relay_message", reply, "timed");
  assert.deepEqual(await timing(), {
    journalToSend: one(250), sendToRead: one(34_600), readToReservation: one(31_600),
  });
  const second = await f.deliver("a separate message");
  f.advance(2_000);
  second.reply.automatic_event_id = (await f.get(second.alias, "timed")).eventId;
  f.advance(100);
  await f.get(second.alias, "timed");
  assert.deepEqual(await timing(), {
    journalToSend: { samples: 2, p50: 0, p95: 250 },
    sendToRead: { samples: 2, p50: 2_000, p95: 34_600 },
    readToReservation: one(31_600),
  });
  f.messaging.onRequest = async path => { if (path.endsWith("/replies")) throw Error("unknown outcome"); };
  await f.deny("timed", "send_relay_message", second.reply);
  assert.deepEqual((await timing()).readToReservation, { samples: 2, p50: 100, p95: 31_600 });
});

test("an unread recovery cannot inflate first-attempt timing", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias } = await f.deliver("lost callback");
  f.advance(300_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, 2);
  await f.get(alias, "recovered");
  const [dm] = (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions;
  assert.equal(dm.firstReads, 1);
  assert.deepEqual(dm.timingMs, empty);
});

test("clock skew and retried deliveries do not generate misleading timing samples", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical } = await f.deliver("skew");
  await f.get(alias, "timed");
  const status = async () => (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions[0];
  await f.database.query(`UPDATE mcp_chat_events SET created_at=created_at+interval '1 second',
    wake_read_at=wake_read_at-interval '1 second' WHERE id=$1`, [canonical]);
  assert.deepEqual((await status()).timingMs, empty);
  await f.database.query(`UPDATE mcp_chat_events SET created_at=$2,wake_read_at=$2 WHERE id=$1`, [canonical, f.clock()]);
  assert.deepEqual((await status()).timingMs, initial);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET attempts=2 WHERE event_id=$1", [canonical]);
  await f.database.query("UPDATE shepherd_wake_claims SET attempt=2 WHERE event_id=$1", [canonical]);
  const retried = await status();
  assert.equal(retried.firstReads, 1);
  assert.deepEqual(retried.timingMs, empty);
});

test("a shared DM read cannot anchor a pin's reply reservation latency", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, reply, canonical } = await f.deliver("shared DM");
  reply.automatic_event_id = (await f.get(alias, "timed")).eventId;
  f.advance(300);
  await f.tool("send_relay_message", reply, "timed");
  const current = async () => (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions[0];
  assert.deepEqual((await current()).timingMs.readToReservation, one(300));

  // Simulate a historical subscription with a claim on the same journal event.
  const other = await f.subscribe("prior", {}, "peer");
  await f.database.query(`INSERT INTO mcp_chat_event_deliveries (event_id,subscription_id,status,next_attempt_at)
    VALUES ($1,$2,'delivered',now())`, [canonical, other.id]);
  await f.database.query(`INSERT INTO shepherd_wake_claims
    (token_hash,event_id,subscription_id,attempt,audience_hash,expires_at,session_hash)
    VALUES ('prior',$1,$2,1,'historical',now(),'sibling')`, [canonical, other.id]);
  const pin = await current();
  assert.equal(pin.sharedReadTimes, 1);
  assert.deepEqual(pin.timingMs.readToReservation, none);
});

test("retained gaps recover a missed PR burst without replaying or leaking callbacks",async t=>{
  const f = await rotatingWakeFixture(t,process.env.TEST_DATABASE_URL);
  const repo = f.binding.repo;
  const pr = await f.sub("github.pull_request",{repo},"pr","work");
  f.binding.wakeSubscriptionIds!.push(pr.id);
  const status = async () => (await f.tool("shepherd_status",{includeWakeGaps:true},"work")).wakeHealth;
  for(let i=0;i<53;i++){
    const sourceId="burst-"+i;
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,{
      sourceId,deliveryId:sourceId,fields:{repo,pullNumber:740,event:"pull_request",action:"opened",actor:"private-actor"},
    })),[202,{queued:1}]);
  }
  for(let i=0;i<6;i++) await f.worker.deliver();
  const before=f.callbacks.length;
  assert.equal(before,53);
  f.advance(3_700_000);
  const health=await status();
  assert.equal(health.subscriptions[1].accepted,0);
  assert.equal(health.gaps.truncated,false);
  assert.equal(health.gaps.groups.length,1);
  assert.deepEqual(health.gaps.groups[0],{event:"github.pull_request",kind:"primary",pull:"740",
    reason:"expired_unread",callbacks:53,oldest:health.gaps.groups[0].oldest});
  assert.deepEqual(await status(),health);
  assert.equal(f.callbacks.length,before);
  assert.equal((await f.tool("shepherd_status",{},"work")).wakeHealth.gaps,undefined);
  await f.deny("peer","shepherd_status",{includeWakeGaps:true});
  // Reuse the delivered burst with distinct PRs and staggered initial sends.
  await f.database.query(`WITH numbered AS (
    SELECT id,row_number() OVER (ORDER BY id) AS n FROM mcp_chat_events
    WHERE payload->>'name'='github.pull_request'
  ) UPDATE mcp_chat_events e SET payload=jsonb_set(payload,'{data,pullNumber}',to_jsonb(n))
    FROM numbered WHERE e.id=numbered.id`);
  await f.database.query(`UPDATE mcp_chat_event_deliveries d SET
    send_started_at=d.send_started_at+(e.payload#>>'{data,pullNumber}')::int * interval '1 second'
    FROM mcp_chat_events e WHERE d.event_id=e.id AND d.subscription_id=$1`,[pr.id]);
  const capped=(await status()).gaps;
  assert.equal(capped.truncated,true);
  assert.deepEqual(capped.groups.map((g:{pull:string})=>g.pull),Array.from({length:50},(_,i)=>String(i+1)));
  assert.equal(capped.nextPage.offset,50);
  const request={includeWakeGaps:true,wakeGapPage:capped.nextPage};
  const tail=(await f.tool("shepherd_status",request,"work")).wakeHealth.gaps;
  assert.deepEqual(tail.groups.map((g:{pull:string})=>g.pull),["51","52","53"]);
  assert.equal(tail.truncated,false);
  assert.equal(tail.nextPage,null);
  await f.deny("peer","shepherd_status",request);
  await f.deny("work","shepherd_status",{wakeGapPage:capped.nextPage});
  await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id='moved' WHERE payload#>>'{data,pullNumber}'='1'");
  const changed=await f.rpc("tools/call",{name:"shepherd_status",arguments:request},"work");
  assert.equal(changed.isError,true);
  assert.deepEqual(changed.structuredContent,{error:"wake_gaps_changed"});
  const refreshed=(await status()).gaps;
  assert.notEqual(refreshed.nextPage.generation,capped.nextPage.generation);
  assert.equal(refreshed.groups[0].pull,"2");
  await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id='moved'");
  await f.deny("work","shepherd_status",request);
  assert.deepEqual((await status()).gaps.groups,[]);
  assert.equal(f.callbacks.length,before);
});

test("a watched DM moves from missing reply to uncertainty until a receipt arrives",async t=>{
  const f=await rotatingWakeFixture(t);
  const {alias,canonical}=await f.deliver("private request");
  await f.get(alias,"pool");
  const gaps=async()=> (await f.tool("shepherd_status",{includeWakeGaps:true},"work")).wakeHealth.gaps.groups;
  f.advance(120_000);
  assert.equal((await gaps())[0].reason,"read_without_receipt");
  await f.database.query("UPDATE shepherd_wake_claims SET replied_at=$2 WHERE event_id=$1",[canonical,f.clock()]);
  await f.database.query("UPDATE mcp_chat_events SET wake_reply_reserved_at=$2 WHERE id=$1",[canonical,f.clock()]);
  assert.deepEqual(await gaps(),[]);
  f.advance(91_000);
  assert.equal((await gaps())[0].reason,"uncertain");
  await f.database.query("UPDATE mcp_chat_events SET wake_reply_message_id='123' WHERE id=$1",[canonical]);
  assert.deepEqual(await gaps(),[]);
});

test("only the assigned chat can inspect missed discussion without consuming it", async t => {
  const f = await rotatingWakeFixture(t);
  const b = f.binding;
  b.workflow = "pulls";
  const sub = await f.sub("github.pull_request", {repo:b.repo}, "pr", "work");
  b.wakeSubscriptionIds!.push(sub.id);
  const request = {includeReviewGaps:true};
  assert.deepEqual((await f.tool("shepherd_status",request,"work")).reviewGaps, {items:[],nextPage:null});
  const sourceId = "missed-discussion";
  const fields = {repo:b.repo,pullNumber:781,event:"issue_comment",action:"created",actor:"reviewer"};
  const detail = {deliveryId:sourceId,comment:{id:31337,body:"private discussion"}};
  assert.deepEqual(await f.post(eventEnvelope(b.workspaceId, {sourceId,deliveryId:sourceId,fields,detail})),[202,{queued:1}]);
  await f.worker.deliver();
  f.advance(901000);
  await f.worker.recoverUnreadWakes();
  assert.equal("reviewGaps" in await f.tool("shepherd_status",{},"work"),false);
  await f.deny("peer","shepherd_status",request);
  const inspect = async () => (await f.tool("shepherd_status",request,"work")).reviewGaps;
  const page = await inspect();
  assert.equal(page.nextPage,null);
  assert.equal(page.items.length,1);
  assert.deepEqual(Object.keys(page.items[0]).sort(),["kind","objectId","pull","receivedAt"]);
  assert.equal(page.items[0].objectId,"31337");
  assert.equal((await f.reconciler.runOnce(f.clock()))[0]!.queued,1);
  assert.deepEqual(await inspect(),page);
  f.advance(4*86400000);
  assert.deepEqual(await inspect(),{items:[],nextPage:null});
});
