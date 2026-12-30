import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { ShepherdReconciler } from "../src/shepherd/reconcile.js";
import { pilot } from "./shepherd-wake-evidence.fixture.js";

async function setup(t:test.TestContext,app=false) {
  const f=await pilot(t,app,process.env.TEST_DATABASE_URL);
  f.b.stagingReplyReminder=true;
  const sweep=()=>new ShepherdReconciler(f.database,[f.b]).runOnce(f.clock());
  const alerts=async()=>(await f.database.query<{items:{receipt:string;dueAt:string}[]}>(
    "SELECT payload#>'{detail,missingReplies}' AS items FROM mcp_chat_events WHERE payload->'detail' ? 'missingReplies'")).rows;
  return {...f,sweep,alerts};
}

test("a general DM with a missed reminder becomes a single observation across concurrent sweeps and restart",async t=>{
  const f=await setup(t);
  const dm=await f.read("private question needing a detailed answer?");
  f.advance(46_000);
  await f.worker.recoverUnreadWakes(false);
  assert.equal(f.callbacks.length,2);
  assert.equal(f.callbacks[1]?.eventId,dm.alias);
  f.advance(60_000);
  await f.sweep();
  assert.deepEqual(await f.alerts(),[]);
  f.advance(600_000);
  const results=await Promise.all([f.sweep(),f.sweep()]);
  assert.equal(results.flat().reduce((n,r)=>n+r.queued,0),1,JSON.stringify(results));
  const alerts=await f.alerts();
  assert.equal(alerts.length,1);
  const items=alerts[0]!.items;
  assert.equal(items.length,1);
  assert.deepEqual(Object.keys(items[0]!).sort(),["dueAt","receipt"]);
  // A four-digit fixture message ID can occur by chance inside the digest.
  // Check the entire receipt independently before scanning the other fields.
  const receipt = createHash("sha256").update(dm.canonical).digest("hex");
  assert.equal(items[0]!.receipt, receipt);
  await f.worker.deliver();
  const alert=await f.get(f.callbacks.at(-1)!.eventId,"pool");
  assert.equal(alert.replyMode,"never");
  assert.equal(alert.replyRoute,undefined);
  assert.deepEqual(alert.detail.missingReplies,items);
  const detail = JSON.stringify(alert.detail, (key, value) =>
    key === "receipt" && value === receipt ? undefined : value);
  for(const secret of [dm.alias,dm.canonical,dm.event.data.text,dm.event.data.from,dm.event.data.messageId])
    assert.ok(!detail.includes(secret));
  await f.deny("pool","send_relay_message",{...dm.event.replyRoute,text:"late"});
  f.advance(3_700_000);
  await f.sweep();
  assert.deepEqual(await f.alerts(),alerts);
  assert.deepEqual((await f.database.query("SELECT 1 FROM relay_tasks")).rows,[]);
  assert.deepEqual((await f.database.query("SELECT 1 FROM mcp_chat_events WHERE wake_reply_reserved_at IS NOT NULL")).rows,[]);
});

test("unwatched, unread, moved, already answered and uncertain DMs are excluded after a long outage",async t=>{
  const f=await setup(t,true);
  await f.deliver("unread");
  await f.read("unknown sender",false);
  const moved=await f.read("moved");
  const answered=await f.read("answered");
  await f.tool("send_relay_message",{...answered.event.replyRoute,text:"ack"},"pool");
  const reserved=await f.read("reservation");
  const watched=await f.read("unanswered");
  await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id='moved' WHERE id=$1",[moved.canonical]);
  await f.database.query("UPDATE mcp_chat_events SET wake_reply_reserved_at=$2 WHERE id=$1",[reserved.canonical,f.clock()]);
  f.advance(3_700_000);
  await f.sweep();
  const alerts=await f.alerts();
  assert.equal(alerts.length,1);
  assert.equal(alerts[0]!.items.length,1);
  const {rows}=await f.database.query("SELECT encode(sha256(convert_to(id,'UTF8')),'hex') AS receipt FROM mcp_chat_events WHERE id=$1",[watched.canonical]);
  assert.equal(alerts[0]!.items[0]!.receipt,rows[0]!.receipt);
});

test("disabled reminders, changed audience and revoked consent suppress overdue alerts",async t=>{
  const f=await setup(t);
  await f.read("question");
  f.advance(901_000);
  delete f.b.stagingReplyReminder;
  assert.equal((await f.sweep())[0]?.health,"ok");
  f.b.stagingReplyReminder=true;
  delete f.b.stagingWakeEvidence;
  assert.equal((await f.sweep())[0]?.health,"ok");
  f.b.stagingWakeEvidence=true;
  await f.consent(false);
  assert.equal((await f.sweep())[0]?.health,"ok");
  assert.deepEqual(await f.alerts(),[]);
});

test("a diagnostic outage leaves reconciliation running and a restored watch is still recoverable",async t=>{
  const f=await setup(t);
  await f.read("unanswered");
  f.advance(901_000);
  await f.database.query("ALTER TABLE shepherd_reply_watch RENAME TO offline_reply_watch");
  const warnings:unknown[]=[];
  t.mock.method(console,"warn",(message:unknown)=>warnings.push(message));
  assert.equal((await f.sweep())[0]?.health,"ok");
  assert.ok(warnings.includes("[shepherd-wake] reply_gap_alert_unavailable"));
  assert.deepEqual(await f.alerts(),[]);
  await f.database.query("ALTER TABLE offline_reply_watch RENAME TO shepherd_reply_watch");
  await f.sweep();
  assert.equal((await f.alerts()).length,1);
});

test("the oldest 40 watches take one alert and the remaining watch waits a full interval",async t=>{
  const f=await setup(t);
  for(let n=0;n<41;n++){
    await f.read("request "+n);
    f.advance(1);
  }
  f.advance(901_000);
  await f.sweep();
  f.advance(599_999);
  await f.sweep();
  const first=await f.alerts();
  assert.equal(first.length,1);
  assert.equal(first[0]!.items.length,40);
  f.advance(1);
  await f.sweep();
  const all=await f.alerts();
  assert.equal(all.length,2);
  assert.equal(new Set(all.flatMap(a=>a.items.map(i=>i.receipt))).size,41);
});

test("blocked reply diagnostics cannot roll back a due ledger wake or suppress the GitHub poll",
  {skip:!process.env.TEST_DATABASE_URL},async t=>{
    const f=await setup(t);
    const {event}=await f.read("pending follow-up");
    await f.tool("triage_shepherd_event",{eventId:event.eventId},"pool");
    f.advance(3_700_000);
    const warnings:unknown[]=[];
    t.mock.method(console,"warn",(message:unknown)=>warnings.push(message));
    let polled=false;
    const runner=new ShepherdReconciler(f.database,[f.b],{
      token:async()=>"test-installation-token",
      fetchImpl:async url=>{
        polled=true;
        if(String(url)!=="https://api.github.com/graphql")
          return Response.json({id:Number(f.b.repoId),node_id:"node",full_name:f.b.repo});
        return Response.json({data:{node:{id:"node",nameWithOwner:f.b.repo,newest:{nodes:[]},
          changes:{nodes:[],pageInfo:{hasNextPage:false,endCursor:null}}}}});
      },
    });
    await f.database.transaction(async blocker=>{
      await blocker.query("LOCK TABLE shepherd_reply_watch IN ACCESS EXCLUSIVE MODE");
      const results=await runner.runOnce(f.clock());
      assert.ok(warnings.includes("[shepherd-wake] reply_gap_alert_unavailable"));
      assert.deepEqual(results,[{health:"ok",queued:1}]);
      assert.ok(polled);
      const wakes=await blocker.query("SELECT 1 FROM shepherd_history WHERE action='wake'");
      assert.equal(wakes.rows.length,1);
      const tasks=await blocker.query("SELECT 1 FROM shepherd_tasks WHERE next_wake_at>$1",[f.clock()]);
      assert.equal(tasks.rows.length,1);
    },AbortSignal.timeout(8_000));
    assert.deepEqual(await f.alerts(),[]);
    await f.sweep();
    assert.equal((await f.alerts()).length,1);
  });

test("the minute check waits for expiry and runs independently of a slow provider", async t => {
  const f = await setup(t, true);
  const reserved = await f.read("unknown send outcome");
  await f.database.query("UPDATE mcp_chat_events SET wake_reply_reserved_at=$2 WHERE id=$1", [reserved.canonical, f.clock()]);
  const watched = await f.read("unanswered");
  const expiry = async () => new Date((await f.database.query<{expires_at: Date}>(
    "SELECT expires_at FROM shepherd_wake_claims WHERE event_id=$1", [watched.canonical])).rows[0]!.expires_at).getTime();
  const expires = await expiry();
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: expires - 30_001 });
  let release!: () => void, polling!: () => void;
  const blocked = new Promise<void>(resolve => { release = resolve; });
  const started = new Promise<void>(resolve => { polling = resolve; });
  let polls = 0;
  const runner = new ShepherdReconciler(f.database, [f.b], {
    token: async () => { polls++; polling(); await blocked; return null; },
    fetchImpl: async () => { throw Error("unexpected request"); },
  });
  runner.start();
  runner.start();
  try {
    await Promise.race([started, runner["active"]]);
    assert.equal(polls, 1);
    t.mock.timers.tick(30_000);
    await runner["replyActive"];
    assert.deepEqual(await f.alerts(), []);
    t.mock.timers.tick(59_999);
    assert.deepEqual(await f.alerts(), []);
    t.mock.timers.tick(1);
    await runner["replyActive"];
    const alerts = await f.alerts();
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0]!.items.length, 1);
    assert.equal(alerts[0]!.items[0]!.receipt, createHash("sha256").update(watched.canonical).digest("hex"));
    t.mock.timers.tick(60_000);
    await runner["replyActive"];
    assert.deepEqual(await f.alerts(), alerts);
    assert.equal(await expiry(), expires);
    assert.equal(polls, 1);
    assert.deepEqual((await f.database.query("SELECT 1 FROM relay_tasks")).rows, []);
    assert.equal(f.callbacks.length, 2);
  } finally {
    release();
    await runner.stop();
  }
});

test("the minute check revalidates consent and the live grant after a diagnostic outage", async t => {
  const f = await setup(t);
  await f.read("a direct question");
  f.advance(901_000);
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: +f.clock() });
  const warnings: unknown[] = [];
  t.mock.method(console, "warn", (warning: unknown) => warnings.push(warning));
  await f.database.query("ALTER TABLE shepherd_reply_watch RENAME TO offline_reply_watch");
  const runner = new ShepherdReconciler(f.database, [f.b]);
  runner.start();
  try {
    await runner["active"];
    t.mock.timers.tick(30_000);
    await runner["replyActive"];
    assert.equal(warnings.filter(w => w === "[shepherd-wake] reply_gap_alert_unavailable").length, 2);
    await f.database.query("ALTER TABLE offline_reply_watch RENAME TO shepherd_reply_watch");
    await f.consent(false);
    t.mock.timers.tick(60_000);
    await runner["replyActive"];
    assert.deepEqual(await f.alerts(), []);
    await f.consent(true);
    await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=$2 WHERE id=$1", [f.b.grantId, f.clock()]);
    t.mock.timers.tick(60_000);
    await runner["replyActive"];
    assert.deepEqual(await f.alerts(), []);
    await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=NULL WHERE id=$1", [f.b.grantId]);
    t.mock.timers.tick(60_000);
    await runner["replyActive"];
    assert.equal((await f.alerts()).length, 1);
  } finally {
    await runner.stop();
  }
});

test("a blocked minute check cannot overlap, survive shutdown or restart", { skip: !process.env.TEST_DATABASE_URL }, async t => {
  const f = await setup(t);
  await f.read("expires during the blocked check");
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: +f.clock() });
  const runner = new ShepherdReconciler(f.database, [f.b]);
  runner.start();
  await runner["active"];
  const transactions = t.mock.method(f.database, "transaction");
  await f.database.transaction(async tx => {
    await tx.query("LOCK TABLE shepherd_reply_watch IN ACCESS EXCLUSIVE MODE");
    t.mock.timers.tick(30_000);
    const pending = runner["replyActive"];
    assert.ok(pending);
    assert.equal(transactions.mock.callCount(), 2);
    // Establish real contention before exercising timer coalescing and
    // cancellation. A pending pool checkout alone would not prove either.
    let blocked = false;
    for (let attempt = 0; attempt < 100 && !blocked; attempt++) {
      blocked = (await tx.query("SELECT 1 FROM pg_locks WHERE relation='shepherd_reply_watch'::regclass AND NOT granted")).rows.length > 0;
      if (!blocked) await tx.query("SELECT pg_sleep(0.005)");
    }
    assert.ok(blocked);
    t.mock.timers.tick(120_000);
    assert.equal(runner["replyActive"], pending);
    // Same diagnostic entry point used by the normal ten-minute cycle.
    assert.equal(await runner["alertMissingReplies"](f.b, new Date()), 0);
    assert.equal(transactions.mock.callCount(), 2);
    await runner.stop();
    assert.equal(runner["replyActive"], undefined);
    runner.start();
    t.mock.timers.tick(600_000);
    assert.equal(transactions.mock.callCount(), 2);
  }, AbortSignal.timeout(8_000));
  assert.deepEqual(await f.alerts(), []);
});

test("only pinned staging observers with reminders enabled get a minute timer", async t => {
  const f = await setup(t);
  t.mock.method(console, "warn", () => {});
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: +f.clock() });
  for (const change of [
    { stagingReplyReminder: undefined }, { stagingEventTriageWorkspace: undefined },
    { wakeSubscriptionIds: [] }, { repoId: "42" }, { mode: "lead" }, { writerEpoch: "1" },
    { stagingWriterReplies: true }, { assignmentWorkers: [] }, { assignmentTrial: {} }, { workerPilot: {} },
  ]) {
    const binding = { ...f.b, ...change } as typeof f.b;
    const runner = new ShepherdReconciler(f.database, [binding]);
    runner.start();
    try {
      assert.equal(runner["replyTimer"], undefined);
    } finally {
      await runner.stop();
    }
  }
});
