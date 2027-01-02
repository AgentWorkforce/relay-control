import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { answerQuestion } from "../src/human-inbox/questions.js";
import { createTaskLoop, nudgeDelayMs, TASK_LOOP_DEFAULTS, TASK_LOOP_FILER, taskLoopConfig, type TaskLoopDeps,
  type TaskLoopSendInput } from "../src/mcp/relay-task-loop.js";
import { RelaycastCallError } from "../src/messaging/relaycast.js";
import { taskLedgerFixture } from "./support/task-ledger-fixture.js";

const MINUTE = 60_000;
const config = TASK_LOOP_DEFAULTS;

type Sent = TaskLoopSendInput & { workspace: string };

/** The default roster: every agent exists as id `agent-<name>` on machine `desk`. */
const deskRoster: NonNullable<TaskLoopDeps["roster"]> = async (_workspace, name) => ({ id: `agent-${name}`, name, address: `${name}@desk` });

async function setup(t: test.TestContext, options: { send?: (input: TaskLoopSendInput) => Promise<void>; github?: TaskLoopDeps["github"];
  binding?: boolean; roster?: TaskLoopDeps["roster"] | null } = {}) {
  const f = await taskLedgerFixture(t);
  const sent: Sent[] = [];
  const loop = createTaskLoop({
    database: f.db,
    now: f.clock,
    binding: async () => (options.binding === false ? null : { relaycastApiKey: "rk_test" }),
    inbox: f.service,
    ...(options.roster === null ? {} : { roster: options.roster ?? deskRoster }),
    send: async (workspace, input, authorized) => {
      if (!(await f.db.transaction(tx => authorized(tx)))) return null;
      await options.send?.(input);
      sent.push({ ...input, workspace: workspace.id });
      return { from: "agent-relay-tasks" };
    },
    ...(options.github ? { github: options.github } : {}),
    log: () => {},
  });
  const ws = f.owner.workspaceId;
  /** A task whose last write was `quietFor` ago. */
  const task = async (fields: Record<string, unknown> = {}, quietFor = 2 * config.quietMs) => {
    const id = randomUUID();
    const at = new Date(f.clock().getTime() - quietFor);
    const row: Record<string, unknown> = { title: "Ship the widget", status: "in_progress", owner_kind: "agent", owner_agent_name: "worker-1",
      owner_agent_id: "agent-worker-1", owner_relay_address: "worker-1@desk", ...fields };
    // A renamed owner keeps a matching recorded id unless the test sets one.
    if (typeof fields.owner_agent_name === "string" && !("owner_agent_id" in fields)) row.owner_agent_id = `agent-${fields.owner_agent_name}`;
    const columns = Object.keys(row);
    await f.db.query(`INSERT INTO relay_tasks (id, workspace_id, created_by_user_id, created_at, last_update_at, ${columns.join(",")})
      VALUES ($1,$2,$3,$4,$4,${columns.map((_, i) => `$${i + 5}`).join(",")})`, [id, ws, f.owner.ownerUserId, at, ...Object.values(row)]);
    return id;
  };
  const read = async (id: string) => (await f.db.query<{ status: string; reconcile_state: string | null; revision: number;
    pr_state: string | null; ci_state: string | null }>(
    "SELECT status, reconcile_state, revision, pr_state, ci_state FROM relay_tasks WHERE id=$1", [id])).rows[0]!;
  const state = async (id: string) => (await f.db.query<{ nudge_count: number; stalled_at: Date | null; escalated_at: Date | null;
    escalation_request_id: string | null; activity_at: Date | null }>("SELECT * FROM relay_task_loop_state WHERE task_id=$1", [id])).rows[0];
  const touch = (id: string) => f.db.query("UPDATE relay_tasks SET last_update_at=$2, revision=revision+1 WHERE id=$1", [id, f.clock()]);
  const card = async (id: string) => (await f.db.query<{ cancelled_at: Date | null; answered_at: Date | null }>(
    "SELECT cancelled_at, answered_at FROM human_inbox_questions WHERE id=$1", [id])).rows[0]!;
  const cards = async () => (await f.db.query<{ id: string; question: string; requester_agent_id: string; severity: string }>(
    "SELECT id, question, requester_agent_id, severity FROM human_inbox_questions ORDER BY created_at")).rows;
  return { f, loop, sent, task, read, state, touch, cards, card, ws };
}

test("a quiet agent-owned task is marked stalled, nudged with backoff up to the cap, then escalated once", async t => {
  const { f, loop, sent, task, read, state, cards } = await setup(t);
  const id = await task({ orchestrator_agent_name: "lead", orchestrator_relay_address: "lead@desk", orchestrator_agent_id: "agent-lead",
    session_source: "claude", session_id: "sess-1" });
  const before = await read(id);

  let result = await loop.sweep();
  assert.equal(result.nudges, 1);
  assert.equal((await read(id)).reconcile_state, "stalled");
  assert.equal((await read(id)).revision, before.revision + 1);
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.to, "worker-1");
  assert.equal(sent[0]!.address, "worker-1@desk");
  assert.match(sent[0]!.text, /check-in 1\/3/);
  assert.match(sent[0]!.text, new RegExp(id));

  // Backoff: nothing more until the first wait has passed.
  result = await loop.sweep();
  assert.equal(result.nudges, 0);
  assert.equal(sent.length, 1);

  for (const nudge of [1, 2]) {
    f.advance(nudgeDelayMs(config, nudge));
    await loop.sweep();
    assert.equal(sent.length, nudge + 1);
    assert.match(sent.at(-1)!.text, new RegExp(`check-in ${nudge + 1}/3`));
  }
  assert.equal((await state(id))!.nudge_count, 3);
  assert.deepEqual(await cards(), []);

  f.advance(nudgeDelayMs(config, 3));
  result = await loop.sweep();
  assert.equal(result.escalations, 1);
  const filed = await cards();
  assert.equal(filed.length, 1);
  assert.equal(filed[0]!.requester_agent_id, TASK_LOOP_FILER.agentId);
  assert.equal(filed[0]!.severity, "urgent");
  // One plain yes/no question and a concise Why, rendered as a swipe card, tied to the task's session.
  assert.match(filed[0]!.question, /^Reassign the stalled task "Ship the widget"\?\nWhy: no activity since .* UTC; .*did not respond to 3 check-ins\.$/);
  const shape = (await f.db.query<{ choices: unknown; source: unknown; multi_select: boolean; allow_other: boolean }>(
    "SELECT choices, source, multi_select, allow_other FROM human_inbox_questions WHERE id=$1", [filed[0]!.id])).rows[0]!;
  assert.deepEqual(shape.choices, [{ id: "yes", label: "Yes" }, { id: "no", label: "No" }]);
  assert.deepEqual(shape.source, { harness: "claude", session_id: "sess-1" });
  assert.equal(shape.multi_select, false);
  assert.equal(shape.allow_other, false);
  const link = (await f.db.query<{ escalation_kind: string; dedupe_key: string; task_id: string; orchestrator_id: string }>(
    "SELECT escalation_kind, dedupe_key, task_id::text AS task_id, orchestrator_id FROM human_inbox_task_links WHERE request_id=$1",
    [filed[0]!.id])).rows[0]!;
  assert.deepEqual(link, { escalation_kind: "stalled_task", dedupe_key: `stalled_task:${id}`, task_id: id, orchestrator_id: "agent-lead" });
  assert.equal((await state(id))!.escalation_request_id, filed[0]!.id);
  const orchestrator = sent.filter(message => message.to === "lead");
  assert.equal(orchestrator.length, 1);
  assert.equal(orchestrator[0]!.address, "lead@desk");

  // Bounded: no more nudges or escalations for this stall, however long it stays quiet.
  const total = sent.length;
  for (let i = 0; i < 5; i++) { f.advance(6 * 60 * MINUTE); await loop.sweep(); }
  assert.equal(sent.length, total);
  assert.equal((await cards()).length, 1);
  assert.equal(sent.filter(message => message.to === "worker-1").length, 3);
});

test("activity after a stall starts a new epoch and clears the loop's stalled state", async t => {
  const { f, loop, sent, task, read, state, touch } = await setup(t);
  const id = await task();
  await loop.sweep();
  assert.equal((await read(id)).reconcile_state, "stalled");
  f.advance(MINUTE);
  await touch(id);
  const result = await loop.sweep();
  assert.equal(result.resumed, 1);
  assert.equal((await read(id)).reconcile_state, null);
  const after = (await state(id))!;
  assert.equal(after.stalled_at, null);
  assert.equal(after.nudge_count, 0);
  // Quiet again: a fresh epoch nudges from 1 again, with its own idempotency key.
  f.advance(config.quietMs + MINUTE);
  await loop.sweep();
  assert.equal(sent.length, 2);
  assert.match(sent[1]!.text, /check-in 1\/3/);
  assert.notEqual(sent[0]!.idempotencyKey, sent[1]!.idempotencyKey);
});

test("only watched work is swept: unowned in-progress escalates at once; backlog, person-owned, blocked and done tasks are left alone", async t => {
  const { f, loop, sent, task, read, cards } = await setup(t);
  const unowned = await task({ owner_kind: null, owner_agent_name: null, owner_agent_id: null, owner_relay_address: null });
  const backlog = await task({ status: "todo", owner_kind: null, owner_agent_name: null, owner_agent_id: null, owner_relay_address: null });
  const person = await task({ owner_kind: "person", owner_agent_name: null, owner_agent_id: null, owner_relay_address: null,
    owner_user_id: f.owner.ownerUserId });
  const blocked = await task({ reconcile_state: "blocked_on_decision" });
  const done = await task({ status: "done" });
  const archived = await task({ archived_at: new Date() });
  const fresh = await task({}, MINUTE);
  const result = await loop.sweep();
  assert.equal(result.escalations, 1);
  assert.equal(result.nudges, 0);
  assert.equal(sent.length, 0);
  const filed = await cards();
  assert.equal(filed.length, 1);
  assert.match(filed[0]!.question, /no owner to nudge/);
  assert.equal((await f.db.query<{ task_id: string }>("SELECT task_id::text AS task_id FROM human_inbox_task_links WHERE request_id=$1",
    [filed[0]!.id])).rows[0]!.task_id, unowned);
  for (const id of [backlog, person, blocked, done, archived, fresh]) assert.notEqual((await read(id)).reconcile_state, "stalled");
});

test("the storm guard caps actions per workspace per sweep; the rest follow on later sweeps", async t => {
  const { loop, sent, task } = await setup(t);
  for (let i = 0; i < 15; i++) await task({ owner_agent_name: `worker-${i}`, owner_relay_address: `worker-${i}@desk` });
  await loop.sweep();
  assert.equal(sent.length, config.workspaceActionLimit);
  await loop.sweep();
  assert.equal(sent.length, 15);
  assert.equal(new Set(sent.map(message => message.to)).size, 15);
});

test("a failed send is retried with the same idempotency key; an unknown recipient skips to escalation", async t => {
  let fail: "transient" | "gone" | null = "transient";
  const { f, loop, sent, task, cards } = await setup(t, { send: async () => {
    if (fail === "transient") { fail = null; throw new RelaycastCallError(503, "unavailable", true); }
    if (fail === "gone") throw new RelaycastCallError(404, "agent_not_found", false);
  } });
  const id = await task();
  await loop.sweep();
  assert.equal(sent.length, 0);
  const [planned] = (await f.db.query<{ id: string; attempts: number }>("SELECT id, attempts FROM relay_task_loop_actions")).rows;
  assert.equal(planned!.attempts, 1);
  await loop.sweep();
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.idempotencyKey, planned!.id);

  fail = "gone";
  f.advance(nudgeDelayMs(config, 1));
  await loop.sweep();
  assert.equal((await f.db.query<{ outcome: string }>("SELECT outcome FROM relay_task_loop_actions ORDER BY created_at DESC LIMIT 1"))
    .rows[0]!.outcome, "undeliverable");
  assert.deepEqual(await cards(), []);
  await loop.sweep();
  assert.equal((await cards()).length, 1, "an unreachable agent is escalated without waiting out the remaining nudges");
  void id;
});

test("a superseded nudge is never sent: the task finished before dispatch", async t => {
  const { f, loop, sent, task } = await setup(t, { binding: false });
  const id = await task();
  await loop.sweep();
  assert.equal(sent.length, 0);
  assert.equal((await f.db.query<{ outcome: string }>("SELECT outcome FROM relay_task_loop_actions")).rows[0]!.outcome, "no_binding");
  void id;
});

test("the outbox consumer turns an answered escalation into activity and resume notices, exactly once", async t => {
  const { f, loop, sent, task, state, cards } = await setup(t);
  const id = await task({ orchestrator_agent_name: "lead", orchestrator_relay_address: "lead@desk" });
  await loop.sweep();
  for (let n = 1; n <= 3; n++) { f.advance(nudgeDelayMs(config, n)); await loop.sweep(); }
  const [card] = await cards();
  assert.ok(card);
  const before = sent.length;
  f.advance(MINUTE);
  await answerQuestion(f.db, f.owner, card.id, { choice_ids: ["yes"] }, "test", f.clock);
  const result = await loop.sweep();
  assert.equal(result.events, 1);
  const notices = sent.slice(before);
  assert.deepEqual(notices.map(message => message.to).sort(), ["lead", "worker-1"]);
  assert.ok(notices.every(message => /the owner answered Yes: reassign it/.test(message.text)));
  assert.ok((await state(id))!.activity_at);
  // The answer counts as activity: the stall is cleared on this or the next pass, and nothing is consumed twice.
  await loop.sweep();
  assert.equal((await state(id))!.stalled_at, null);
  assert.equal((await loop.consumeOutbox()), 0);
  assert.equal(sent.length, before + 2);
});

test("a dismissed escalation is not activity: the stall stays filed and is not refiled", async t => {
  const { f, loop, sent, task, state, cards } = await setup(t);
  const id = await task({ owner_kind: null, owner_agent_name: null, owner_agent_id: null, owner_relay_address: null });
  await loop.sweep();
  const [card] = await cards();
  await f.dismiss(card!.id, { idempotency_key: "dismiss-1" });
  const result = await loop.sweep();
  assert.equal(result.events, 1);
  assert.equal(sent.length, 0);
  assert.notEqual((await state(id))!.stalled_at, null);
  f.advance(24 * 60 * MINUTE);
  await loop.sweep();
  assert.equal((await cards()).length, 1);
});

test("background PR/CI sync records real changes as activity, and an unreadable read changes nothing", async t => {
  let mode: "passing" | "down" = "passing";
  const github = {
    token: async () => null,
    fetchImpl: (async (url: string) => {
      if (mode === "down") return new Response("{}", { status: 502 });
      if (url.endsWith("/pulls/7")) return Response.json({ state: "open", draft: false, merged: false, head: { sha: "abc123" } });
      if (url.includes("/check-runs")) return Response.json({ total_count: 1, check_runs: [{ status: "completed", conclusion: "success" }] });
      if (url.includes("/status")) return Response.json({ state: "success", statuses: [] });
      return new Response("{}", { status: 404 });
    }) as typeof fetch,
  };
  const { f, loop, task, read, state } = await setup(t, { github });
  const id = await task({ pr_url: "https://github.com/acme/web/pull/7", pr_state: "open", ci_state: "pending" }, MINUTE);
  const before = await read(id);
  let result = await loop.syncPullRequests(Date.now() + 5_000);
  assert.deepEqual(result, { synced: 1, changed: 1 });
  const after = await read(id);
  assert.equal(after.ci_state, "passing");
  assert.equal(after.revision, before.revision + 1);
  assert.ok((await state(id))!.activity_at);
  // Not re-read until it is stale.
  result = await loop.syncPullRequests(Date.now() + 5_000);
  assert.equal(result.synced, 0);
  mode = "down";
  f.advance(config.prSyncStaleMs + MINUTE);
  await f.db.query("UPDATE relay_tasks SET pr_checked_at=$2 WHERE id=$1", [id, new Date(f.clock().getTime() - config.prSyncStaleMs - MINUTE)]);
  result = await loop.syncPullRequests(Date.now() + 5_000);
  assert.deepEqual(result, { synced: 1, changed: 0 });
  assert.equal((await read(id)).ci_state, "passing");
  assert.equal((await read(id)).revision, after.revision);
});

test("configuration: opt-in, with positive numeric overrides only", () => {
  assert.equal(taskLoopConfig({}).enabled, false);
  const parsed = taskLoopConfig({ RELAY_TASK_LOOP_ENABLED: "true", RELAY_TASK_LOOP_QUIET_MINUTES: "30", RELAY_TASK_LOOP_NUDGE_MAX: "0",
    RELAY_TASK_LOOP_NUDGE_BACKOFF_MINUTES: "nope" });
  assert.equal(parsed.enabled, true);
  assert.equal(parsed.config.quietMs, 30 * MINUTE);
  assert.equal(parsed.config.nudgeMax, TASK_LOOP_DEFAULTS.nudgeMax);
  assert.equal(parsed.config.nudgeBackoffMs, TASK_LOOP_DEFAULTS.nudgeBackoffMs);
  assert.deepEqual([1, 2, 3].map(n => nudgeDelayMs(TASK_LOOP_DEFAULTS, n) / MINUTE), [15, 30, 60]);
});

test("a planned nudge is dropped when the task moves before dispatch, without waiting for the next stall pass", async t => {
  let fail = true;
  const { f, loop, sent, task, touch } = await setup(t, { send: async () => {
    if (fail) { fail = false; throw new RelaycastCallError(503, "unavailable", true); }
  } });
  const id = await task();
  await loop.sweep();
  assert.equal(sent.length, 0);
  f.advance(MINUTE);
  await touch(id);
  await loop.dispatch(Date.now() + 5_000);
  assert.equal(sent.length, 0);
  assert.equal((await f.db.query<{ outcome: string }>("SELECT outcome FROM relay_task_loop_actions")).rows[0]!.outcome, "superseded");
});

test("a reassigned task never sends the previous owner's queued nudge", async t => {
  let fail = true;
  const { f, loop, sent, task } = await setup(t, { send: async () => {
    if (fail) { fail = false; throw new RelaycastCallError(503, "unavailable", true); }
  } });
  const id = await task();
  await loop.sweep();
  // A direct reassignment that leaves the activity clock alone, as a launch sync would.
  await f.db.query("UPDATE relay_tasks SET owner_agent_name='worker-2', owner_relay_address='worker-2@desk' WHERE id=$1", [id]);
  await loop.dispatch(Date.now() + 5_000);
  assert.equal(sent.length, 0);
});

test("dispatch runs before background PR sync, so GitHub never holds back nudges", async t => {
  const order: string[] = [];
  const github = { token: async () => null, fetchImpl: (async () => {
    order.push("github");
    return new Response("{}", { status: 502 });
  }) as typeof fetch };
  const { loop, task } = await setup(t, { github, send: async () => { order.push("dm"); } });
  await task();
  await task({ pr_url: "https://github.com/acme/web/pull/9", pr_state: "open", ci_state: "pending" }, MINUTE);
  await loop.sweep();
  assert.equal(order[0], "dm");
  assert.ok(order.includes("github"));
});

test("Shepherd-managed tasks are left to Shepherd: no stall marking, nudges or PR sync", async t => {
  let reads = 0;
  const github = { token: async () => null, fetchImpl: (async () => { reads += 1; return new Response("{}", { status: 502 }); }) as typeof fetch };
  const { f, loop, sent, task, read } = await setup(t, { github });
  const id = await task({ pr_url: "https://github.com/acme/web/pull/3", pr_state: "open", ci_state: "pending" });
  await f.db.query(`INSERT INTO shepherd_tasks (task_id, repo_id, work_key, state, details) VALUES ($1,'acme/web','pr:3','active','{}'::jsonb)`, [id]);
  await loop.sweep();
  assert.equal(sent.length, 0);
  assert.equal(reads, 0);
  assert.notEqual((await read(id)).reconcile_state, "stalled");
});

test("a newly launched worker on an old task gets a full quiet period before its first check-in", async t => {
  const { f, loop, sent, task, ws } = await setup(t);
  const id = await task({}, 3 * config.quietMs);
  const spawn = randomUUID();
  await f.db.query(`INSERT INTO relay_spawns (id, workspace_id, user_id, authority_hash, relaycast_workspace_id, actor_id, idempotency_hash,
      request_hash, agent_name, cli, node_id, state, audit, created_at)
    VALUES ($1,$2,$3,'a','ledger','actor','i','r','worker-1','codex','node','ready','[]'::jsonb,$4)`, [spawn, ws, f.owner.ownerUserId, f.clock()]);
  await f.db.query("UPDATE relay_tasks SET spawn_id=$2, owner_spawn_id=$2 WHERE id=$1", [id, spawn]);
  await loop.sweep();
  assert.equal(sent.length, 0);
  f.advance(config.quietMs + MINUTE);
  await loop.sweep();
  assert.equal(sent.length, 1);
});

test("a full inbox defers the escalation card without spending its attempts; it is filed once there is room", async t => {
  const { f, loop, task, cards } = await setup(t);
  const none = { owner_kind: null, owner_agent_name: null, owner_agent_id: null, owner_relay_address: null };
  for (let i = 0; i < 21; i++) await task(none);
  for (let i = 0; i < 3; i++) await loop.sweep();
  assert.equal((await cards()).length, 20);
  const [waiting] = (await f.db.query<{ attempts: number; outcome: string | null }>(
    "SELECT attempts, outcome FROM relay_task_loop_actions WHERE sent_at IS NULL")).rows;
  assert.deepEqual(waiting, { attempts: 0, outcome: null });
  for (let i = 0; i < 6; i++) await loop.sweep();
  assert.equal((await f.db.query<{ attempts: number }>("SELECT attempts FROM relay_task_loop_actions WHERE sent_at IS NULL")).rows[0]!.attempts, 0);
  const [first] = await cards();
  await answerQuestion(f.db, f.owner, first!.id, { choice_ids: ["no"] }, "test", f.clock);
  await loop.sweep();
  assert.equal((await cards()).length, 21);
});

test("when a stalled task recovers, its pending card is retired, and the next stall files a fresh card", async t => {
  const { f, loop, task, touch, cards, card } = await setup(t);
  const id = await task({ owner_kind: null, owner_agent_name: null, owner_agent_id: null, owner_relay_address: null });
  await loop.sweep();
  const [old] = await cards();
  assert.equal((await card(old!.id)).cancelled_at, null);
  f.advance(MINUTE);
  await touch(id);
  await loop.sweep();
  assert.notEqual((await card(old!.id)).cancelled_at, null, "the recovered task's card leaves the owner's inbox");
  f.advance(config.quietMs + MINUTE);
  await loop.sweep();
  const all = await cards();
  assert.equal(all.length, 2);
  assert.equal((await card(all[1]!.id)).cancelled_at, null);
});

test("a stall restores the reconcile state it replaced, and never overwrites one an editor set since", async t => {
  const { f, loop, task, touch, read } = await setup(t);
  for (const prior of ["on_track", "due_soon", "overdue"]) {
    const id = await task({ reconcile_state: prior, owner_agent_name: `worker-${prior}` });
    await loop.sweep();
    assert.equal((await read(id)).reconcile_state, "stalled");
    f.advance(MINUTE);
    await touch(id);
    await loop.sweep();
    assert.equal((await read(id)).reconcile_state, prior, `recovery puts back ${prior}`);
  }
  const edited = await task({ reconcile_state: "on_track", owner_agent_name: "worker-edited" });
  await loop.sweep();
  f.advance(MINUTE);
  await f.db.query("UPDATE relay_tasks SET reconcile_state='blocked_on_decision', last_update_at=$2, revision=revision+1 WHERE id=$1",
    [edited, f.clock()]);
  await loop.sweep();
  assert.equal((await read(edited)).reconcile_state, "blocked_on_decision");
});

test("another filer's open stalled_task card is never adopted, retired or read as the loop's own", async t => {
  const { f, loop, task, touch, state, cards, card } = await setup(t);
  const id = await task({ owner_kind: null, owner_agent_name: null, owner_agent_id: null, owner_relay_address: null });
  await f.grant("lead", "orchestrator", null);
  const foreign = await f.file("lead", { escalation_kind: "stalled_task", question: "Is this task stuck?", severity: "urgent",
    idempotency_key: "lead-1", task: { task_id: id } }) as { request_id: string };
  await loop.sweep();
  assert.equal((await cards()).length, 1, "the loop's filing deduplicated onto the orchestrator's open card");
  assert.equal((await state(id))!.escalation_request_id, null);
  assert.equal((await f.db.query<{ outcome: string }>(
    "SELECT outcome FROM relay_task_loop_actions WHERE kind='escalation'")).rows[0]!.outcome, "held_by_other");
  f.advance(MINUTE);
  await touch(id);
  await loop.sweep();
  assert.equal((await card(foreign.request_id)).cancelled_at, null, "recovery never cancels someone else's card");
  assert.equal((await f.db.query("SELECT 1 FROM relay_task_loop_actions WHERE kind='retire_card'")).rows.length, 0);
});

test("DMs go only to roster agents, pinned to their id, at the roster's own address", async t => {
  const roster: NonNullable<TaskLoopDeps["roster"]> = async (_workspace, name) =>
    name === "ghost" ? null : { id: name === "usurped" ? "agent-someone-else" : `agent-${name}`, name, address: `${name}@desk` };
  const { f, loop, sent, task, cards } = await setup(t, { roster });
  // A member-edited address that disagrees with the roster is replaced by the roster's own address.
  await task({ owner_agent_name: "worker-1", owner_relay_address: "worker-1@elsewhere" });
  await loop.sweep();
  assert.equal(sent.length, 1);
  assert.deepEqual([sent[0]!.to, sent[0]!.address, sent[0]!.recipientId], ["worker-1", "worker-1@desk", "agent-worker-1"]);
  // A name not on this workspace's roster, or now held by a different agent than the task records, is never sent,
  // and the stall escalates without waiting out the remaining nudges.
  await task({ owner_agent_name: "ghost" });
  await task({ owner_agent_name: "usurped" });
  await loop.sweep();
  assert.ok(!sent.some(message => message.to === "ghost" || message.to === "usurped"));
  const outcomes = (await f.db.query<{ recipient: string; outcome: string }>(
    "SELECT recipient, outcome FROM relay_task_loop_actions WHERE recipient IN ('ghost','usurped') ORDER BY recipient")).rows;
  assert.deepEqual(outcomes, [{ recipient: "ghost", outcome: "undeliverable" }, { recipient: "usurped", outcome: "recipient_replaced" }]);
  await loop.sweep();
  assert.equal((await cards()).length, 2);
});

test("a recipient with no recorded id is pinned at its first send attempt, so a retry never reaches a new holder of the name", async t => {
  let holder = "agent-first";
  let fail = true;
  const roster: NonNullable<TaskLoopDeps["roster"]> = async (_workspace, name) => ({ id: holder, name, address: `${name}@desk` });
  const { f, loop, sent, task } = await setup(t, { roster, send: async () => {
    if (fail) { fail = false; throw new RelaycastCallError(503, "unavailable", true); }
  } });
  await task({ owner_agent_name: "worker-9", owner_agent_id: null });
  await loop.sweep();
  assert.equal(sent.length, 0);
  assert.equal((await f.db.query<{ agent_id: string }>("SELECT detail->>'agent_id' AS agent_id FROM relay_task_loop_actions")).rows[0]!.agent_id,
    "agent-first");
  holder = "agent-second";
  await loop.dispatch(Date.now() + 5_000);
  assert.equal(sent.length, 0);
  assert.equal((await f.db.query<{ outcome: string }>("SELECT outcome FROM relay_task_loop_actions")).rows[0]!.outcome, "recipient_replaced");
});

test("without a roster nothing is sent", async t => {
  const { f, loop, sent, task } = await setup(t, { roster: null });
  await task();
  await loop.sweep();
  assert.equal(sent.length, 0);
  assert.equal((await f.db.query<{ outcome: string }>("SELECT outcome FROM relay_task_loop_actions")).rows[0]!.outcome, "no_roster");
});
