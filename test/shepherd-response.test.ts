import assert from "node:assert/strict";
import test from "node:test";
import { rotatingWakeFixture, eventEnvelope } from "./chatgpt-events.fixture.js";
import { loadMcpOAuthConfig } from "../src/mcp/oauth/config.js";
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
  const opted = { ...f.binding, wakeStatusBrief: true, workflow: "branches" };
  assert.throws(() => parseShepherds(JSON.stringify([opted])));
  assert.throws(() => parseShepherds(JSON.stringify([{ ...opted, wakeLedgerCounts: true, workflow: undefined }])));
  assert.equal(parseShepherds(JSON.stringify([{ ...opted, wakeLedgerCounts: true }]))[0]?.wakeStatusBrief, true);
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
  assert.equal(event.replyRoute,undefined);
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_reply_watch")).rows.length,0);
});

test("thread replies from a verified member do not start a root reply timer", async t => {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  const root = await f.deliver("initial");
  const follow = await f.deliver("thread reply", true, root.reply.reply_to!);
  const read = await f.get(follow.alias, "pool");
  assert.equal(read.replyMode, "notes-only");
  assert.ok(read.data.threadId);
  f.advance(91_000);
  await f.worker.recoverUnreadWakes();
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_reply_watch")).rows.length, 0);
  assert.equal((await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions[0].readWithoutReply, undefined);
});

test("an unavailable reply diagnostic does not prevent unread recovery", async t => {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  await f.deliver("unread");
  await f.database.query("ALTER TABLE shepherd_reply_watch RENAME TO unavailable_reply_watch");
  f.advance(301_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, 2);
  f.advance(301_000);
  await f.worker.recoverUnreadWakes();
  assert.equal((await f.database.query("SELECT 1 FROM mcp_chat_events WHERE wake_stalled_at IS NOT NULL")).rows.length, 1);
});

test("a long outage does not emit stale reply warnings", async t => {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  const { alias } = await f.deliver("status?");
  await f.get(alias, "pool");
  f.advance(3_690_001);
  await f.worker.recoverUnreadWakes();
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_reply_watch WHERE warned_at IS NOT NULL")).rows.length, 0);
});

test("pinned root DM previews direct the first read without exposing sender text", async t => {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  const { alias } = await f.deliver("private latency fixture");
  const first = f.callbacks.at(-1)!;
  assert.match(JSON.stringify(first.data), /Call get_event now/);
  assert.doesNotMatch(JSON.stringify(first.data), /private latency fixture/);
  f.advance(90_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, 2);
  assert.deepEqual(f.callbacks.at(-1)!.data, first.data);
  const read = await f.get(alias, "pool");
  assert.equal(read.data.text, "private latency fixture");
  assert.equal(read.data.summary, "private latency fixture");
  f.advance(300_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, 2);
});

test("a thread keeps the original preview and five-minute recovery", async t => {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  const root = await f.deliver("question");
  await f.get(root.alias, "pool");
  const thread = await f.deliver("follow-up", true, root.reply.reply_to!);
  assert.match(JSON.stringify(f.callbacks.at(-1)!.data), /follow-up/);
  f.advance(299_999);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, 2);
  f.advance(1);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.at(-1)!.eventId, thread.alias);
  assert.equal(f.callbacks.length, 3);
});

test("a PR burst cannot consume the DM retry slot or create new proofs", async t => {
  const f = await prFixture(t);
  for (let pr = 1; pr <= 9; pr++) await f.postPr(pr);
  await f.worker.deliver();
  const originals = f.activity().map(c => c.eventId);
  assert.equal(originals.length, 9);
  f.advance(59_000); // deliver advances another second
  const dm = await f.deliver("urgent");
  const sent = f.callbacks.length;
  f.advance(59_999);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, sent);
  f.advance(1);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, sent + 6);
  assert.ok(f.callbacks.slice(sent).some(c => c.eventId === dm.alias));
  assert.equal(f.activity().length, 14);
  f.advance(15_000);
  await f.worker.recoverUnreadWakes();
  assert.deepEqual(f.activity().slice(9).map(c => c.eventId).sort(), originals.sort());
  f.advance(300_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, 2 * sent);
});

test("the running pump recovers a missed first DM before the next minute sweep", async t => {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  const { alias } = await f.deliver("missed");
  f.advance(45_000);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1);
  f.advance(15_000);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 2);
  assert.equal(f.callbacks.at(-1)!.eventId, alias);
});

test("an earlier journal timestamp and retried transport cannot accelerate a fresh pin", async t => {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  f.callback.status = 503;
  const { canonical } = await f.deliver("retry");
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE event_id=$1", [canonical, f.clock()]);
  f.callback.status = 202;
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 2);
  await f.database.query("UPDATE mcp_chat_events SET wake_started_at=$2 WHERE id=$1", [canonical, new Date(+f.clock() - 240_000)]);
  f.advance(90_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, 2);
  f.advance(210_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length, 3);
});

test("a failed diagnostic waits a minute without delaying unread DM recovery", async t => {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  const { alias } = await f.deliver("unread");
  const query = f.database.query.bind(f.database);
  let scans = 0;
  t.mock.method(f.database, "query", async (sql: string, params: unknown[] = []) => {
    if (sql.includes("SET wake_stalled_at=")) {
      scans++;
      throw new Error("diagnostic unavailable");
    }
    return query(sql, params);
  });
  f.advance(60_000);
  await assert.rejects(f.worker.deliver(), /diagnostic unavailable/);
  f.advance(30_000);
  await f.worker.deliver();
  assert.equal(scans, 1);
  assert.equal(f.callbacks.length, 2);
  assert.equal(f.callbacks.at(-1)!.eventId, alias);
  f.advance(30_000);
  await assert.rejects(f.worker.deliver(), /diagnostic unavailable/);
  assert.equal(scans, 2);
});

async function reminderFixture(t: test.TestContext) {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL, "gpt-repo-relay-control-shepherd");
  const raw = JSON.stringify([{...f.binding, repo:"AgentWorkforce/relay-control",repoId:"1450141592",workflow:"pulls"}]);
  const config = (environment: string, enabled?: string) => loadMcpOAuthConfig({
    SELFHOST_ENVIRONMENT: environment, SELFHOST_MCP_EVENTS: "on", SELFHOST_SHEPHERD_EVENT_TRIAGE: "on",
    SELFHOST_SHEPHERD_CI_INTAKE_WORKSPACE: f.binding.workspaceId, SELFHOST_REPO_SHEPHERDS: raw,
    SELFHOST_SHEPHERD_REPLY_REMINDER: enabled,
  }, () => undefined).shepherds![0]!;
  assert.equal(config("production","on").stagingReplyReminder,undefined);
  assert.equal(config("staging").stagingReplyReminder,undefined);
  Object.assign(f.binding, config("staging","on"));
  return f;
}

test("an opted-in observer can resume one missed reply only in its original session", async t => {
  const f = await reminderFixture(t);
  const {alias,reply} = await f.deliver("private reply fixture");
  const first = await f.get(alias,"pool");
  f.advance(44_999);
  await f.worker.recoverUnreadWakes(false);
  assert.equal(f.callbacks.length,1);
  f.advance(1);
  await Promise.all([f.worker.recoverUnreadWakes(false),f.worker.recoverUnreadWakes(false)]);
  assert.equal(f.callbacks.length,2);
  const callback = f.callbacks[1]!;
  assert.equal(callback.eventId,alias);
  assert.match(JSON.stringify(callback.data),/Previously read DM/);
  assert.doesNotMatch(JSON.stringify(callback.data),/private reply fixture/);
  await f.deny("other","get_event",{eventId:alias});
  const resumed = await f.get(alias,"pool");
  assert.equal(resumed.eventId,first.eventId);
  assert.deepEqual(resumed.replyRoute,first.replyRoute);
  const args = {...resumed.replyRoute,text:reply.text};
  assert.deepEqual(args,{...reply,automatic_event_id:resumed.eventId});
  await f.tool("send_relay_message",args,"pool");
  await f.deny("pool","send_relay_message",args);
  const timing = (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions[0].timingMs;
  assert.equal(timing.sendToRead.samples,1);
  assert.equal(timing.readToReservation.samples,0);
  f.advance(60_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length,2);
});

test("reminders never follow a reservation, revoked consent, or an unread recovery", async t => {
  const f = await reminderFixture(t);
  const a = await f.deliver("reserved");
  await f.get(a.alias,"pool");
  await f.database.query("UPDATE mcp_chat_events SET wake_reply_reserved_at=$2 WHERE id=$1",[a.canonical,f.clock()]);
  const b = await f.deliver("late read");
  f.advance(60_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length,3);
  assert.equal(f.callbacks[2]!.eventId,b.alias);
  await f.get(b.alias,"pool");
  f.advance(46_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length,3);
  const c = await f.deliver("withdrawn");
  await f.get(c.alias,"pool");
  await f.consent(false);
  f.advance(46_000);
  await f.worker.recoverUnreadWakes();
  assert.equal(f.callbacks.length,4);
});

test("a full page of no-longer-trusted senders cannot consume the eligible reminder budget", async t => {
  const f = await reminderFixture(t);
  const roots = [];
  for (let n = 0; n < 36; n++) {
    const dm = await f.deliver("pending " + n);
    await f.get(dm.alias, "pool");
    roots.push(dm);
  }
  // Simulate the first 30 watches now pointing at senders without membership.
  for (const dm of roots.slice(0,30)) {
    await f.database.query(`UPDATE mcp_chat_events SET payload=jsonb_set(payload,
      '{data,senderAgentId}', '"former-member"'::jsonb) WHERE id=$1`,[dm.canonical]);
  }
  f.advance(45_000);
  await f.worker.recoverUnreadWakes(false);
  assert.equal(f.callbacks.length,41);
  const valid = roots.slice(30).map(dm => dm.alias);
  assert.ok(f.callbacks.slice(36).every(c => valid.includes(c.eventId)));
  await f.worker.recoverUnreadWakes(false);
  assert.deepEqual(f.callbacks.slice(36).map(c => c.eventId).sort(),valid.sort());
});

test("reminders require a current audience and an active reply watch", async t => {
  const f = await reminderFixture(t);
  // A pre-triage proof remains readable after opt-in but cannot prompt a reminder.
  delete f.binding.stagingEventTriageWorkspace;
  const legacy = await f.deliver("before opt-in");
  await f.get(legacy.alias, "pool");
  f.binding.stagingEventTriageWorkspace = f.binding.workspaceId;
  const unwatched = await f.deliver("watch removed");
  await f.get(unwatched.alias, "pool");
  const current = await f.deliver("current");
  await f.get(current.alias, "pool");
  const watches = await f.database.query("SELECT event_id FROM shepherd_reply_watch");
  assert.deepEqual(watches.rows.map(row => row.event_id).sort(),
    [legacy.canonical, unwatched.canonical, current.canonical].sort());
  await f.database.query("DELETE FROM shepherd_reply_watch WHERE event_id=$1", [unwatched.canonical]);
  f.advance(46_000);
  await f.worker.recoverUnreadWakes(false);
  assert.deepEqual(f.callbacks.slice(3).map(c => c.eventId), [current.alias]);
});

test("narrowing consent to own agents before reservation suppresses a workspace reminder", async t => {
  const f = await reminderFixture(t);
  const dm = await f.deliver("workspace sender");
  await f.get(dm.alias, "pool");
  const query = f.database.query.bind(f.database);
  await query(`INSERT INTO person_identities (id,workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,token_ciphertext)
    SELECT gen_random_uuid(),id,$2,relaycast_workspace_id,'member','member-id','unused'
    FROM workspaces WHERE id=$1`, [f.binding.workspaceId, f.binding.userId]);
  await query(`UPDATE mcp_chat_events SET payload=jsonb_set(payload,
    '{data,senderAgentId}', '"member-id"'::jsonb) WHERE id=$1`, [dm.canonical]);
  let narrowed = false;
  t.mock.method(f.database, "query", async (sql: string, params: unknown[] = []) => {
    if (!narrowed && sql.includes("UPDATE shepherd_wake_claims claim SET recovery_attempted_at")) {
      narrowed = true;
      await query("UPDATE mcp_chat_reply_preferences SET workspace_senders=false WHERE participant_id=$1",
        [f.binding.participantId]);
    }
    return query(sql, params);
  });
  f.advance(46_000);
  await f.worker.recoverUnreadWakes(false);
  assert.equal(narrowed, true);
  assert.equal(f.callbacks.length, 1);
  await f.consent(true);
  await f.worker.recoverUnreadWakes(false);
  assert.equal(f.callbacks.length, 2);
  assert.equal(f.callbacks[1]!.eventId, dm.alias);
});

test("own consent still permits a reminder for a verified owned agent", async t => {
  const f = await reminderFixture(t);
  await f.tool("answer_reply_question", {
    inboxId: f.binding.participantId, reply: true, audience: "own",
  }, "work");
  const dm = await f.deliver("own agent");
  await f.get(dm.alias, "pool");
  f.advance(45_000);
  await f.worker.recoverUnreadWakes(false);
  assert.deepEqual(f.callbacks.map(c => c.eventId), [dm.alias, dm.alias]);
});
