import test from "node:test";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { openQuestion, answerQuestion } from "../src/human-inbox/questions.js";
import { linkTaskRequest } from "../src/human-inbox/task-ledger.js";
import { migrate } from "../src/migrations.js";
import { PGliteDatabase } from "./support/harness.js";
import type { McpContext } from "../src/mcp/context.js";
import { taskService } from "../src/mcp/relay-tasks.js";
import { dispatchReceipt, runShepherdDispatch } from "../src/shepherd/dispatch.js";
import {
  runLedger,
  ledgerInput,
  sweepLedger,
  recordLedgerReport,
  reserveFollowUp,
  type FollowUp,
  prepareLaunch,
  settleLaunch,
  type LedgerScope,
} from "../src/shepherd/ledger.js";

test("ledger transactions, dispatch, review and recovery", async (t) => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const s: LedgerScope = {
    workspaceId: randomUUID(),
    userId: randomUUID(),
    agentId: "leader",
    repo: "acme/app",
    repoId: "11",
    agentName: "lead",
    grantId: randomUUID(),
    participantId: randomUUID(),
  };
  const org = randomUUID();
  await db.query("INSERT INTO users (id,email,name) VALUES ($1,'user@example.test','User')", [s.userId]);
  await db.query("INSERT INTO organizations(id,name) VALUES($1,'test')", [org]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner')", [
    org,
    s.userId,
  ]);
  await db.query(
    "INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES($1,$2,'test','rw','dummy')",
    [s.workspaceId, org],
  );
  const now = new Date();
  const later = (minutes: number) => new Date(+now + minutes * 60000);
  const run = (raw: unknown, scope = s) => db.transaction((tx) => runLedger(tx, scope, ledgerInput.parse(raw), now));
  const task = async (raw: unknown) =>
    (await run(raw)).task as {
      id: string;
      revision: number;
      state: string;
      details: { dispatch: { id: string; receipt?: string }; generation: number; approvalRef?: string };
      ci_state: string | null;
    };
  const sweep = (minutes: number) => db.transaction((tx) => sweepLedger(tx, s, later(minutes)));
  const create = {
    action: "create",
    workKey: "parent",
    source: "issue 42",
    title: "track",
    nextStep: "review",
    doneWhen: "tests pass",
  };
  const preflight = readFileSync(new URL("../scripts/preflight-shepherd-ledger.sql", import.meta.url), "utf8");
  assert.deepEqual((await db.query(preflight)).rows, []);
  const parent = await task(create);
  assert.equal((await run(create)).created, false);
  assert.equal((await run({ action: "list" })).nextOffset, null);
  const taskId = parent.id;
  const get = { action: "get", taskId };
  for (const field of ["repoId", "agentId", "userId", "workspaceId"])
    await assert.rejects(run(get, { ...s, [field]: randomUUID() }), /task_not_found/);
  const finish = { action: "close", outcome: "done", note: "verified", evidence: ["run 442"], revision: 0, taskId };
  const owner = { name: "worker", id: "a1" };
  const head = "a".repeat(40);
  const child = await task({
    ...create,
    workKey: "child",
    parentId: taskId,
    owner,
    branch: "dev",
    claims: ["db"],
    pullNumber: 12,
    head,
  });
  await assert.rejects(run(finish), /unresolved_children/);
  for (const fields of [{ branch: "dev" }, { claims: ["db"] }, { pullNumber: 12 }])
    await assert.rejects(run({ ...create, workKey: "other", ...fields }), /resource_claimed/);
  const reserve = { action: "reserve_dispatch", taskId: child.id, revision: 0 };
  const held = await task(reserve);
  await assert.rejects(run(reserve), /revision_conflict/);
  const receipt = {
    action: "receipt",
    taskId: child.id,
    revision: 1,
    dispatchId: held.details.dispatch.id,
    delivery: "uncertain",
    note: "timeout",
  };
  await run(receipt);
  await assert.rejects(run({ ...reserve, revision: 2 }), /dispatch_refused/);
  await assert.rejects(run({ ...finish, taskId: child.id, revision: 2 }), /unresolved_dispatch/);
  await run({ ...receipt, revision: 2, delivery: "sent", messageId: "ack" });
  const message = {
    taskId: child.id,
    generation: 1,
    senderId: owner.id,
    messageId: "report",
    sequence: 2,
    status: "done",
    note: "ready",
  };
  const report = (fields: object) => db.transaction((tx) => recordLedgerReport(tx, s, { ...message, ...fields }, now));
  for (const fields of [{ senderId: "unknown" }, { generation: 2 }])
    await assert.rejects(report(fields), /invalid_report/);
  assert.equal((await report({})).state, "review");
  await assert.rejects(report({ sequence: 1 }), /invalid_report/);
  await assert.rejects(report({ sequence: 3 }), /duplicate_receipt/);
  assert.deepEqual((await sweep(0)).items, [{ taskId: child.id, reason: "verify_completion", revision: 4 }]);
  assert.deepEqual((await sweep(1)).items, []);
  const accept = { ...finish, taskId: child.id, revision: 4, head };
  await assert.rejects(run({ ...accept, evidence: undefined }), /verification_required/);
  await assert.rejects(run({ ...accept, head: "b".repeat(40) }), /verification_required/);
  await run(accept);
  await run(finish);
  assert.equal((await run(create)).created, false, "redelivery must not reopen closed work");
  const reopen = { action: "reopen", note: "regression", taskId: child.id, revision: 5 };
  await assert.rejects(run(reopen), /parent_closed/);
  await run({ ...reopen, taskId, revision: 1 });
  assert.equal((await task(reopen)).details.generation, 2);
  await assert.rejects(report({ sequence: 3 }), /invalid_report/);
  const check = { action: "check", note: "silent", nextStep: "follow up", taskId: child.id };
  await run({ ...check, revision: 6, followedUp: "ping1" });
  await run({ ...check, revision: 7, followedUp: "ping2" });
  await assert.rejects(run({ ...check, revision: 8, followedUp: "ping3" }), /follow_up_refused/);
  assert.ok((await sweep(16)).items.some((item) => item.reason === "escalate"));
  const inboxOwner = { workspaceId: s.workspaceId, ownerUserId: s.userId };
  const ask = (id: string, agentId: string) => openQuestion(db, inboxOwner, { agentId, name: s.agentName },
    { question: "private question", severity: "normal", idempotency_key: randomUUID() },
    () => now, { task: { task_id: id } });
  const foreign = await ask(child.id, "other-agent");
  const otherTask = await ask(taskId, s.agentId);
  for (const ownerRequestId of [foreign.request_id, otherTask.request_id, "huq_unknown1", "decision"])
    await assert.rejects(run({ ...check, revision: 8, ownerRequestId }), /owner_request_unverified/);
  const question = await ask(child.id, s.agentId);
  const current = () => run({ action: "get", taskId: child.id }).then(r => r.task as {
    ownerInbox: {status?: string; pendingCount: number; pendingRequestId?: string} });
  assert.deepEqual((await current()).ownerInbox, { status: undefined, pendingCount: 1, pendingRequestId: question.request_id });
  await assert.rejects(run({ ...finish, taskId: child.id, revision: 8, outcome: "failed" }), /owner_request_pending/);
  await run({ ...check, revision: 8, ownerRequestId: question.request_id });
  assert.equal((await current()).ownerInbox.status, "pending");
  await assert.rejects(run({ ...check, revision: 9, ownerRequestId: null, approvalRef: "claimed-go" }), /owner_request_pending/);
  await answerQuestion(db, inboxOwner, question.request_id, "private response", "session", () => now);
  assert.equal((await current()).ownerInbox.status, "answered");
  assert.doesNotMatch(JSON.stringify(await run({ action: "list" })), /private question|private response/);
  await answerQuestion(db, inboxOwner, otherTask.request_id, "another response", "session", () => now);
  await assert.rejects(run({ ...check, revision: 9, ownerRequestId: "another" }), /owner_request_pending/);
  await assert.rejects(run({ ...check, revision: 9, followedUp: "ping3" }), /follow_up_refused/);
  const ctx = {
    workspace: { id: s.workspaceId, relaycastWorkspaceId: "rw" },
    principal: { userId: s.userId, scopes: ["relay:mcp"] },
    launch: {},
    relay: { database: db },
    oauth: {
      access: { grantId: s.grantId },
      lock: async () => {},
      chatIdentity: {
        agent_name: s.agentName,
        agent_remote_id: s.agentId,
        participant_id: s.participantId,
        relaycast_workspace_id: "rw",
      },
    },
  } as unknown as McpContext;
  await assert.rejects(taskService(ctx).update(taskId, { revision: 2, status: "done" }), /managed_task/);
  const spawn = {
    action: "spawn" as const,
    taskId,
    revision: 2,
    target_node: "node",
    cli: "codex",
    worker_cwd: "/workspace",
  };
  await t.test("expired launch retains the decision hold, including in ordinary Relay Tasks", async () => {
    const candidate = await task({ ...create, workKey: "held-spawn" });
    const attempt = { ...spawn, taskId: candidate.id, revision: 0 };
    await db.transaction(tx => prepareLaunch(tx, s, attempt, now));
    const q = await ask(candidate.id, s.agentId);
    const update = { ...check, taskId: candidate.id, ownerRequestId: q.request_id, revision: 1 };
    await run(update);
    await answerQuestion(db, inboxOwner, q.request_id, "declined", "session", () => now);
    await run({ ...update, revision: 2, ownerRequestId: null });
    const expired = await db.transaction(tx => prepareLaunch(tx, s,
      { action: "status", taskId: candidate.id, revision: 3 }, later(11)));
    assert.equal(expired.task?.details.dispatch?.state, "failed");
    assert.equal(expired.task?.details.hold, true);
    assert.equal(expired.task?.state, "blocked");
    assert.deepEqual((await db.query("SELECT status,reconcile_state FROM relay_tasks WHERE id=$1", [candidate.id])).rows,
      [{ status: "in_progress", reconcile_state: "stalled" }]);
    await assert.rejects(db.transaction(tx => prepareLaunch(tx, s, { ...attempt, revision: 4 }, later(12))),
      /dispatch_refused/);
    await run({ ...finish, taskId: candidate.id, outcome: "failed", revision: 4 });
  });
  await assert.rejects(runShepherdDispatch(ctx, s, spawn, now), /spawn_target_denied/);
  await assert.rejects(
    runShepherdDispatch(ctx, { ...s, grantId: "wrong" }, { action: "status", taskId, revision: 2 }, now),
    /forbidden/,
  );
  await db.transaction((tx) => prepareLaunch(tx, s, spawn, now));
  const status = { action: "status", taskId, revision: 3 };
  await assert.rejects(runShepherdDispatch(ctx, s, status, now), /spawn_not_started/);
  assert.equal((await runShepherdDispatch(ctx, s, status, later(11))).task.details.dispatch?.state, "failed");
  await assert.rejects(run({ ...finish, taskId: child.id, revision: 9, outcome: "failed" }), /unresolved_dispatch/);
  const cleared = await task({ ...check, revision: 9, ownerRequestId: null, approvalRef: "decision-result", state: "active" });
  assert.equal(cleared.state, "blocked");
  const history = await run({ action: "history", taskId: child.id });
  assert.match(JSON.stringify(history.items), /"status":"answered"/);
  await run({ ...finish, taskId: child.id, revision: 10, outcome: "failed" });
  const guarded = await task({ ...create, workKey: "approval", owner });
  const approval = "apq_guarded123";
  await db.query(`INSERT INTO delegation_approval_requests
    (id,workspace_id,owner_user_id,requester_agent_id,requester_agent_name,actions,note,expires_at)
    VALUES ($1,$2,$3,$4,$5,'[]','private approval note',$6)`,
    [approval, s.workspaceId, s.userId, s.agentId, s.agentName, later(30)]);
  const guardCheck = { ...check, taskId: guarded.id, ownerRequestId: approval, revision: 0 };
  await assert.rejects(run(guardCheck), /owner_request_unverified/);
  await db.transaction(tx => linkTaskRequest(tx, inboxOwner, { requestId: approval, task: {task_id: guarded.id},
    createdByAgentId: s.agentId, now }));
  await assert.rejects(run({ ...reserve, taskId: guarded.id }), /owner_request_pending/);
  const followUps: FollowUp[] = [];
  const reminders = await db.transaction(tx => sweepLedger(tx, s, later(16), followUps));
  assert.equal(reminders.items.find(item => item.taskId === guarded.id)?.reason, "check_owner_inbox");
  assert.equal(followUps.length, 0);
  await run(guardCheck);
  await assert.rejects(run({ ...guardCheck, revision: 1, ownerRequestId: null }), /owner_request_pending/);
  const expired = await db.transaction(tx => runLedger(tx, s, { action: "get", taskId: guarded.id }, later(31)));
  assert.match(JSON.stringify(expired), /"status":"expired"/);
  assert.doesNotMatch(JSON.stringify(expired), /private approval note/);
  assert.equal((await db.query("SELECT status FROM delegation_approval_requests WHERE id=$1", [approval])).rows[0]?.status, "pending");
  await db.query("UPDATE delegation_approval_requests SET status='denied',decided_at=$2 WHERE id=$1", [approval, now]);
  assert.equal((await task({ ...guardCheck, revision: 1, ownerRequestId: null })).state, "blocked");
  await assert.rejects(run({ ...reserve, taskId: guarded.id, revision: 2 }), /dispatch_refused/);
  const replacement = await task({ action:"reassign", owner:{id:"replacement",name:"second"},
    taskId:guarded.id, note:"new assignment", revision:2 });
  assert.equal(replacement.state,"blocked");
  assert.equal(replacement.details.generation,2);
  await assert.rejects(run({ ...reserve, taskId: guarded.id, revision: 3 }), /dispatch_refused/);
  await assert.rejects(run({ ...finish, taskId: guarded.id, revision: 3 }), /verification_blocked/);
  await run({ ...finish, taskId: guarded.id, outcome: "failed", revision: 3 });
  assert.equal((await task({ ...reopen, taskId: guarded.id, revision: 4 })).state,"blocked");
  await assert.rejects(run({ ...reserve, taskId: guarded.id, revision: 5 }), /dispatch_refused/);
  await run({ ...check, taskId: guarded.id, revision: 5, state:"active", note:"Reviewed decision independently" });
  await run({ ...finish, taskId: guarded.id, outcome: "failed", revision: 6 });
  await t.test("a requester question during follow-up preparation blocks settlement, automation and stale-link clearing", async () => {
    const candidate = await task({ ...create, workKey: "follow-up", owner });
    const lead = { ...s, mode: "lead" as const };
    const { task: attempt, manualRoot } = await run({ ...reserve, taskId: candidate.id }, lead) as
      { task: Awaited<ReturnType<typeof task>>; manualRoot: string };
    const sent = { ...receipt, taskId: candidate.id, dispatchId: attempt.details.dispatch.id, delivery: "sent", messageId: "117" };
    await assert.rejects(run(sent, lead), /unverified_dispatch_receipt/);
    await db.transaction(tx => runLedger(tx, lead, sent, now, undefined, {
      taskId: candidate.id, revision: attempt.revision, recipient: owner.id, name: owner.name, parent:"117",
      manualRoot, manualProof:"server-verified",
    }));
    const targets: FollowUp[] = [];
    await db.transaction(tx => sweepLedger(tx, s, later(16), targets));
    const target = targets.find(item => item.taskId === candidate.id);
    assert.ok(target);
    const waiting = await ask(candidate.id, s.agentId);
    assert.equal(await db.transaction(tx => reserveFollowUp(tx, s, target, later(16))), undefined);
    await assert.rejects(report({ taskId: candidate.id, messageId: "118" }), /owner_request_pending/);
    const update = { ...check, taskId: candidate.id, revision: 2, ownerRequestId: waiting.request_id };
    await run(update);
    await db.query("DELETE FROM human_inbox_task_links WHERE request_id=$1", [waiting.request_id]);
    await assert.rejects(run({ ...update, revision: 3, ownerRequestId: null }), /owner_request_unverified/);
    assert.match(JSON.stringify(await run({action:"get",taskId:candidate.id})), /"status":"unverified"/);
    await db.transaction(tx => linkTaskRequest(tx, inboxOwner, { requestId: waiting.request_id,
      task: {task_id: candidate.id}, createdByAgentId: s.agentId, now }));
    await answerQuestion(db, inboxOwner, waiting.request_id, "decline", "session", () => now);
    await run({ ...update, revision: 3, ownerRequestId: null });
    await run({ ...finish, taskId: candidate.id, revision: 4, outcome: "failed" });
  });
  const patch = await task({
    ...create,
    workKey: "patch",
    dependencies: [child.id],
    slow: true,
    dueAt: later(10).toISOString(),
  });
  const checked = { action: "check", taskId: patch.id, note: "checked", nextStep: "fix" };
  const review = { source: "checks", head, pullNumber: 12, ciState: "failing", prState: "open", unresolvedFeedback: 1 };
  await run({ ...checked, revision: 0, review });
  assert.ok((await sweep(11)).items.some((x) => x.taskId === patch.id && x.reason === "ci_failed"));
  await assert.rejects(run({ ...finish, taskId: patch.id, revision: 1, head }), /unresolved_dependency/);
  await assert.rejects(run({ ...reopen, revision: 11 }), /resource_claimed/);
  await run({ ...finish, taskId: patch.id, revision: 1, outcome: "dropped" });
  await run({ ...reopen, revision: 11 });
  await run({ ...check, revision: 12, review });
  await assert.rejects(run({ ...accept, revision: 13 }), /verification_blocked/);
  await run({ ...check, revision: 13, state:"active", review: { ...review, ciState: "passing", unresolvedFeedback: 0 } });
  await run({ ...accept, revision: 14 });
  await run({ ...reopen, taskId: patch.id, revision: 2 });
  await db.query("DELETE FROM shepherd_claims WHERE task_id=$1 AND resource='pr:12'", [patch.id]);
  assert.ok((await sweep(2)).items.some((x) => x.taskId === patch.id && x.reason === "integrity"));
  assert.equal((await sweep(2)).items.length, 0);

  // A gate-only OAuth participant cannot send even a valid launch.
  const gated = { ...ctx, relay: { ...ctx.relay, gateClient: {} } } as McpContext;
  await assert.rejects(runShepherdDispatch(gated, s, status, now), /gate_oauth_launch_refused/);

  // Exercise the actual journal trigger at every externally visible state.
  // Accepted launches have a worker name before the remote ID is verified.
  const worker = await task({ ...create, workKey: "worker" });
  const request = { ...spawn, taskId: worker.id, revision: 0 };
  const reservation = await db.transaction((tx) => prepareLaunch(tx, s, request, now));
  const dispatchId = reservation.binding!.dispatchId;
  const intermediary = await task({ ...create, workKey: "intermediary", dependencies: [worker.id] });
  await assert.rejects(
    run({ ...create, workKey: "cycle", parentId: worker.id, dependencies: [intermediary.id] }),
    /dependency_cycle/,
  );
  const launchId = randomUUID();
  await db.query(
    `INSERT INTO relay_spawns(id,workspace_id,user_id,authority_hash,relaycast_workspace_id,
      actor_id,idempotency_hash,request_hash,agent_name,cli,node_id,state,audit)
      VALUES ($1,$2,$3,'test','rw','leader','once','request','worker','codex','node','reserved','[]')`,
    [launchId, s.workspaceId, s.userId],
  );
  await db.query("UPDATE relay_tasks SET spawn_id=$1,owner_spawn_id=$1,revision=revision+1 WHERE id=$2", [
    launchId,
    worker.id,
  ]);
  const settle = () => db.transaction((tx) => settleLaunch(tx, s, worker.id, dispatchId, "status", now));
  await db.query("UPDATE relay_spawns SET state='accepted' WHERE id=$1", [launchId]);
  const accepted = (await settle()).task;
  assert.equal(accepted.details.dispatch?.state, "uncertain");
  assert.equal(accepted.owner_agent_id, null);
  await assert.rejects(taskService(ctx).lifecycle(worker.id, "release"), /managed_task/);
  await db.query("UPDATE relay_spawns SET state='ready',worker_id='a1' WHERE id=$1", [launchId]);
  const ready = (await settle()).task;
  assert.equal(ready.owner_agent_id, "a1");
  assert.equal(ready.details.dispatch?.state, "sent");
  await assert.rejects(run({ ...finish, taskId: worker.id, revision: ready.revision }), /unresolved_dispatch/);
  await report({ taskId: worker.id });
  await db.query("UPDATE relay_spawns SET state='released' WHERE id=$1", [launchId]);
  const released = (await settle()).task;
  assert.equal(released.state, "review");
  assert.equal(released.owner_agent_id, null);
  await run({ ...finish, taskId: worker.id, revision: released.revision });

  await t.test("the same dispatch can confirm an uncertain receipt, even when a report arrived first", async () => {
    const work = await task({ ...create, workKey: "early", owner });
    const reserved = await task({ ...reserve, taskId: work.id });
    const send = { ...receipt, taskId: work.id, dispatchId: reserved.details.dispatch.id, messageId: "send-1" };
    await run(send);
    await assert.rejects(report({ taskId: work.id, messageId: "send-1" }), /duplicate_receipt/);
    await report({ taskId: work.id, messageId: "reply-1" });
    await assert.rejects(run({ ...send, revision: 3, delivery: "failed" }), /worker_already_reported/);
    await assert.rejects(run({ ...send, revision: 3, delivery: "sent", messageId: "other" }), /receipt_mismatch/);
    const confirmed = await task({ ...send, revision: 3, delivery: "sent" });
    assert.equal(confirmed.state, "review");
    assert.equal(confirmed.details.dispatch.receipt, "send-1");
    const events = (await run({ action: "history", taskId: work.id })).items as {
      action: string;
      receipt_id: string | null;
    }[];
    assert.equal(events.filter((e) => e.action === "receipt").length, 2);
    assert.equal(events.filter((e) => e.receipt_id === "send-1").length, 1);
    await run({ ...finish, taskId: work.id, revision: 4 });
  });

  await t.test("proven non-delivery allows a fresh dispatch without recycling the old message", async () => {
    const work = await task({ ...create, workKey: "retry", owner });
    const initial = await task({ ...reserve, taskId: work.id });
    const send = { ...receipt, taskId: work.id, dispatchId: initial.details.dispatch.id, messageId: "first-attempt" };
    await run(send);
    const failed = await task({ ...send, delivery: "failed", revision: 2, note: "confirmed non-delivery" });
    assert.equal(failed.state, "open");
    await assert.rejects(report({ taskId: work.id }), /invalid_report/);
    const retry = await task({ ...reserve, taskId: work.id, revision: 3 });
    assert.notEqual(retry.details.dispatch.id, initial.details.dispatch.id);
    assert.equal(retry.details.generation, 2);
    await assert.rejects(report({ taskId: work.id }), /invalid_report/);
    const confirm = { ...send, dispatchId: retry.details.dispatch.id, revision: 4, delivery: "sent" };
    await assert.rejects(run(confirm), /duplicate_receipt/);
    await run({ ...confirm, messageId: "second-attempt" });
  });

  await t.test("preflight identifies opaque legacy references without exposing them or releasing holds", async () => {
    const legacy = await task({ ...create, workKey:"legacy" });
    const opaque = "legacy-private-reference";
    await db.query("UPDATE shepherd_tasks SET details=jsonb_set(details,'{ownerRequestId}',to_jsonb($2::text)) WHERE task_id=$1",
      [legacy.id, opaque]);
    const rows = (await db.query(preflight)).rows;
    assert.equal(rows.find(r => r.task_id === legacy.id)?.stored_reference, true);
    assert.doesNotMatch(JSON.stringify(rows), /legacy-private-reference/);
    const input = { ...check, taskId:legacy.id, revision:0, ownerRequestId:null };
    await assert.rejects(run(input), /owner_request_unverified/);
    await assert.rejects(run({ ...input, ownerRequestId:"huq_replacement" }), /owner_request_pending/);
    assert.equal((await task({action:"get",taskId:legacy.id})).revision,0);
  });

  await t.test("a new PR head invalidates old readiness without erasing a hold", async () => {
    const work = await task({ ...create, workKey: "hold", owner });
    const refresh = { ...check, taskId: work.id, revision: 0 };
    const passing = { ...review, pullNumber: 100, ciState: "passing", unresolvedFeedback: 0 };
    await run({ ...refresh, review: passing, approvalRef: "approved", state: "review" });
    const next = "b".repeat(40);
    const held = await task({ ...refresh, head: next, revision: 1, state: "blocked" });
    assert.equal(held.state, "blocked");
    assert.equal(held.ci_state, null);
    assert.equal(held.details.approvalRef, undefined);
    assert.equal((await report({ taskId: work.id, status: "active" })).state, "blocked");
    await assert.rejects(run({ ...reserve, taskId: work.id, revision: 3 }), /dispatch_refused/);
    const newest = "c".repeat(40);
    assert.equal((await task({ ...refresh, head: newest, revision: 3 })).state, "blocked");
    await run({ ...refresh, state: "active", revision: 4 });
    const complete = { ...finish, taskId: work.id, head: newest };
    await assert.rejects(run({ ...complete, revision: 5 }), /verification_blocked/);
    await run({ ...refresh, review: { ...passing, head: newest }, revision: 5 });
    await run({ ...complete, revision: 6 });
  });
});

test("dispatch exposes the redacted receipt and marks only definitive failures as errors", () => {
  const error = { code: "capacity", message: "no capacity" };
  const failed = { status: "failed", spawn_id: "id", owner: null, error };
  assert.deepEqual(dispatchReceipt(failed, "failed"), { spawn: failed, error });
  const unknown = { status: "unknown", note: "unconfirmed", owner: null };
  assert.deepEqual(dispatchReceipt(unknown, "uncertain"), { spawn: unknown });
  assert.deepEqual(dispatchReceipt(unknown, "failed"), { spawn: unknown, error: "spawn_failed" });
});
