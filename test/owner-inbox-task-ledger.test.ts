import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { runOwnerInboxTaskLedgerContract } from "../contracts/owner-inbox/v1/suite.mjs";
import { InboxKeyConflict } from "../src/human-inbox/questions.js";
import { dedupeReplay, dedupeReplays, recordDedupeReplay } from "../src/human-inbox/task-ledger.js";
import { taskLedgerFixture } from "./support/task-ledger-fixture.js";

test("owner-inbox v1 Task Ledger contract, Control adapter and production stores", async t => {
  const f = await taskLedgerFixture(t);
  const checked = await runOwnerInboxTaskLedgerContract(f);
  t.diagnostic(checked.join("; "));
  assert.ok(checked.length >= 26);
});

test("lineage never changes the legacy creation or read shapes", async t => {
  const f = await taskLedgerFixture(t);
  const legacy = await f.requestApproval("legacy-agent", { idempotency_key: "legacy" }) as Record<string, unknown>;
  assert.equal(Object.hasOwn(legacy, "kind"), false);
  assert.equal(Object.hasOwn(legacy, "task"), false);
  const linked = await f.requestApproval("legacy-agent", { idempotency_key: "linked", task: { task_id: randomUUID() } }) as Record<string, unknown>;
  assert.equal(linked.kind, "approval");
  assert.ok(linked.task);
});

test("the open-dedupe index refuses a second open holder even without the quota lock", async t => {
  const f = await taskLedgerFixture(t);
  const lineage = { task_id: randomUUID(), dedupe_key: "index-backstop" };
  const first = await f.ask("agent", { idempotency_key: "a", task: lineage });
  await assert.rejects(f.query(`INSERT INTO human_inbox_task_links (request_id,workspace_id,owner_user_id,item_kind,task_id,dedupe_key,
    created_by_agent_id,created_at) VALUES ('huq_indexbackstop',$1,$2,'question',$3,'index-backstop','agent',now())`,
  [f.owner.workspaceId, f.owner.ownerUserId, lineage.task_id]), /duplicate key/u);
  assert.equal((await f.ask("agent", { idempotency_key: "b", task: lineage })).request_id, first.request_id);
});

test("a dedupe replay retention failure is logged and never fails the expiry sweep", async t => {
  const { PGliteDatabase } = await import("./support/harness.js");
  const { migrate } = await import("../src/migrations.js");
  const { ownerInbox } = await import("../src/human-inbox/requests.js");
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  // Only the retention statement fails, as a lock or statement timeout would.
  const failing = Object.assign(Object.create(db) as typeof db, {
    transaction: <T>(run: (tx: typeof db) => Promise<T>) => db.transaction(tx => {
      const query = tx.query.bind(tx) as (sql: string, params?: unknown[]) => Promise<unknown>;
      return run({ query: (sql: string, params?: unknown[]) => /DELETE FROM human_inbox_dedupe_replays/u.test(sql)
        ? Promise.reject(new Error("canceling statement due to lock timeout")) : query(sql, params) } as unknown as typeof db);
    }),
  });
  const logged: unknown[] = [];
  t.mock.method(console, "error", (...args: unknown[]) => { logged.push(args); });
  const swept = await ownerInbox(failing, "https://inbox.example.test").sweep();
  assert.deepEqual(swept, { expired: 0, dedupe_replays_pruned: null });
  assert.deepEqual(logged, [["[owner-inbox] dedupe replay retention unavailable"]]);
});

test("dedupe replay retention runs under the sweep's abort signal, and an aborted sweep prunes nothing", async t => {
  const { PGliteDatabase } = await import("./support/harness.js");
  const { migrate } = await import("../src/migrations.js");
  const { ownerInbox } = await import("../src/human-inbox/requests.js");
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const signals: (AbortSignal | undefined)[] = [];
  const watched = Object.assign(Object.create(db) as typeof db, {
    transaction: <T>(run: (tx: typeof db) => Promise<T>, signal?: AbortSignal) => db.transaction(tx => {
      const query = tx.query.bind(tx) as (sql: string, params?: unknown[]) => Promise<unknown>;
      return run({ query: (sql: string, params?: unknown[]) => {
        if (/DELETE FROM human_inbox_dedupe_replays/u.test(sql)) signals.push(signal);
        return query(sql, params);
      } } as unknown as typeof db);
    }),
  });
  const inbox = ownerInbox(watched, "https://inbox.example.test");
  const live = new AbortController();
  assert.deepEqual(await inbox.sweep(100, live.signal), { expired: 0, dedupe_replays_pruned: 0 });
  assert.deepEqual(signals, [live.signal]);
  const stopped = new AbortController(); stopped.abort();
  assert.equal((await inbox.sweep(100, stopped.signal)).dedupe_replays_pruned, 0);
  assert.equal(signals.length, 1, "an aborted sweep starts no retention transaction");
});

test("a dedupe replay never shows another agent the owner's dismissal note", async t => {
  const f = await taskLedgerFixture(t);
  for (const file of [f.ask, f.requestApproval]) {
    const task = { task_id: randomUUID(), dedupe_key: randomUUID() }, own = randomUUID(), alias = randomUUID(), hit = randomUUID();
    const held = await file("holder", { idempotency_key: own, task });
    for (const [agent, idempotency_key] of [["holder", alias], ["other", hit]] as const) {
      assert.equal((await file(agent, { idempotency_key, task })).request_id, held.request_id);
    }
    await f.dismiss(held.request_id, { idempotency_key: randomUUID(), reason_detail: "private owner note" });
    const other = await file("other", { idempotency_key: hit, task });
    assert.equal(other.request_id, held.request_id);
    assert.equal(JSON.stringify(other).includes("private owner note"), false);
    const resolution = (other as { task?: { resolution: Record<string, unknown> | null } }).task?.resolution;
    assert.equal(resolution?.resolution, "dismissed");
    assert.equal(resolution?.reason_detail, null);
    // The holder's own identity still reads its full item.
    assert.equal(JSON.stringify(await file("holder", { idempotency_key: alias, task })).includes("private owner note"), true);
  }
});

test("a deduplicated question retry compares the lifetime inbox_version sets, not the flag", async t => {
  const { openQuestion } = await import("../src/human-inbox/questions.js");
  const f = await taskLedgerFixture(t), task = { task_id: randomUUID(), dedupe_key: "version-retry" };
  const ask = (terms: { inbox_version?: 1; expires_in_minutes?: number }) => openQuestion(f.db, f.owner, { agentId: "other", name: "Other" },
    { question: "Which branch?", severity: "normal", idempotency_key: "retry", ...terms }, f.clock, { task });
  const held = await f.ask("holder", { idempotency_key: "holder", task });
  assert.equal((await ask({ expires_in_minutes: 60 })).request_id, held.request_id);
  assert.equal((await ask({ inbox_version: 1 })).request_id, held.request_id);
  // Without either, the question would never expire: other terms.
  await assert.rejects(ask({}), { constructor: InboxKeyConflict });
});

test("Task Ledger owner calls lock membership before the caller's credential (cloud#7177 review)", async t => {
  // Workspace departure locks membership, then revokes the credential; the reverse order here could deadlock.
  const { PGliteDatabase } = await import("./support/harness.js");
  const { migrate } = await import("../src/migrations.js");
  const { ownerInbox } = await import("../src/human-inbox/requests.js");
  const { listTaskControllers } = await import("../src/human-inbox/task-ledger.js");
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const order: string[] = [];
  const deps = { ...ownerInbox(db, "https://inbox.example.test").deps, member: async () => { order.push("membership"); return true; } };
  const actor = { kind: "owner" as const, authMethod: "test", client: "test", authorize: async () => { order.push("credential"); return true; } };
  await listTaskControllers(deps, { workspaceId: randomUUID(), ownerUserId: randomUUID() }, actor);
  assert.deepEqual(order, ["membership", "credential"]);
});

test("claiming task events locks membership before the agent's credential (cloud#7180 review)", async t => {
  const { claimTaskEvents } = await import("../src/human-inbox/task-ledger.js");
  const f = await taskLedgerFixture(t);
  await f.grant("controller", "reconciler", null, true);
  // Settling a request is what emits an event.
  const asked = await f.ask("agent", { idempotency_key: "claim-order", task: { task_id: randomUUID() } });
  await f.cancel(asked.request_id, "agent");
  f.advance(60_000);
  const order: string[] = [];
  const deps = { ...f.service.deps, member: async (...args: Parameters<typeof f.service.deps.member>) => {
    order.push("membership"); return f.service.deps.member(...args); } };
  const actor = (allowed: boolean) => ({ kind: "agent" as const, agentId: "controller", authMethod: "test", client: "test",
    authorize: async () => { order.push("credential"); return allowed; } });
  // Refused after the membership lock: the same not-found, and nothing is leased.
  await assert.rejects(claimTaskEvents(deps, f.owner.workspaceId, actor(false)), { code: "not_found", status: 404 });
  assert.deepEqual(order.splice(0), ["membership", "credential"]);
  const { claimWithTiming, ackWithTiming } = await import("../src/human-inbox/task-delivery-timing.js");
  const claimed = await claimWithTiming(deps, f.owner.workspaceId, actor(true));
  assert.ok(!("timing" in claimed.deliveries[0]!));
  assert.deepEqual(order.splice(0), ["membership", "credential"]);
  assert.equal(claimed.deliveries.length, 1);
  assert.equal(claimed.deliveries[0]!.attempt, 1);
  f.advance(1_000);
  const ack = await ackWithTiming(deps, f.owner.workspaceId, actor(true), { lease_id: claimed.lease_id!,
    delivery_ids: [claimed.deliveries[0]!.delivery_id], outcome: "delivered", includeTiming: true });
  const timing = ack.deliveries?.[0]?.timing;
  assert.ok(timing?.fetchedAt && timing.acceptedAt && timing.fetchedAt < timing.acceptedAt);
  assert.deepEqual(order.splice(0), ["credential"]);
  // Nothing due: the credential is still checked.
  await assert.rejects(claimTaskEvents(deps, f.owner.workspaceId, actor(false)), { code: "not_found", status: 404 });
  assert.deepEqual(order, ["credential"]);
});

test("a claim locks a bounded number of owners in id order and leaves the rest for the next claim", async t => {
  const { claimTaskEvents } = await import("../src/human-inbox/task-ledger.js");
  const { dueOwner } = await import("./support/claim-owners.js");
  const f = await taskLedgerFixture(t), seeded: Array<{ id: string; delivery: string }> = [];
  for (let i = 0; i < 103; i++) seeded.push(await dueOwner(f, "controller", true));
  const locked: string[] = [];
  const deps = { ...f.service.deps, member: async (...args: Parameters<typeof f.service.deps.member>) => {
    locked.push(args[1].ownerUserId); return f.service.deps.member(...args); } };
  const actor = { kind: "agent" as const, agentId: "controller", authMethod: "test", client: "test", authorize: async () => true };
  const oldest = seeded.slice(0, 100), rest = seeded.slice(100);
  const first = await claimTaskEvents(deps, f.owner.workspaceId, actor, { limit: 100 });
  assert.deepEqual(locked.splice(0), oldest.map(owner => owner.id).sort());
  assert.deepEqual(first.deliveries.map(row => row.delivery_id), oldest.map(owner => owner.delivery));
  const { claimWithTiming } = await import("../src/human-inbox/task-delivery-timing.js");
  const second = await claimWithTiming(deps, f.owner.workspaceId, actor, { limit: 100, includeTiming: true });
  assert.ok(second.deliveries.every(row => row.timing?.fetchedAt && row.timing.acceptedAt === null));
  assert.deepEqual(locked, rest.map(owner => owner.id).sort());
  assert.deepEqual(second.deliveries.map(row => row.delivery_id), rest.map(owner => owner.delivery));
});

test("an owner whose delivery falls due after the membership locks waits for the next claim", async t => {
  const { claimTaskEvents } = await import("../src/human-inbox/task-ledger.js");
  const { dueOwner, leaseOf, UNLEASED } = await import("./support/claim-owners.js");
  const f = await taskLedgerFixture(t), early = await dueOwner(f, "controller", true);
  let late: Awaited<ReturnType<typeof dueOwner>> | undefined;
  const actor = { kind: "agent" as const, agentId: "controller", authMethod: "test", client: "test",
    authorize: async (tx: { query: (sql: string, params?: unknown[]) => Promise<unknown> }) => {
      late ??= await dueOwner(f, "controller", true, (sql, params) => tx.query(sql, params)); return true; } };
  const first = await claimTaskEvents(f.service.deps, f.owner.workspaceId, actor);
  assert.deepEqual(first.deliveries.map(row => row.delivery_id), [early.delivery]);
  assert.deepEqual(first.dead_lettered, []);
  assert.deepEqual(await leaseOf(f, late!.delivery), UNLEASED);
  const second = await claimTaskEvents(f.service.deps, f.owner.workspaceId, actor);
  assert.deepEqual(second.deliveries.map(row => row.delivery_id), [late!.delivery]);
});

test("a claim that is refused or fails leaves no lease behind", async t => {
  const { claimTaskEvents } = await import("../src/human-inbox/task-ledger.js");
  const { dueOwner, leaseOf, UNLEASED } = await import("./support/claim-owners.js");
  const f = await taskLedgerFixture(t);
  const live = await dueOwner(f, "controller", true), gone = await dueOwner(f, "controller", false);
  const actor = (allowed: boolean) => ({ kind: "agent" as const, agentId: "controller", authMethod: "test", client: "test",
    authorize: async () => allowed });
  await assert.rejects(claimTaskEvents(f.service.deps, f.owner.workspaceId, actor(false)), { code: "not_found", status: 404 });
  // The live owner's delivery is leased first; dead-lettering the departed owner's then fails.
  const failing = { ...f.service.deps, audit: async () => { throw new Error("audit unavailable"); } };
  await assert.rejects(claimTaskEvents(failing, f.owner.workspaceId, actor(true)), /audit unavailable/u);
  for (const { delivery } of [live, gone]) assert.deepEqual(await leaseOf(f, delivery), UNLEASED);
  const claimed = await claimTaskEvents(f.service.deps, f.owner.workspaceId, actor(true));
  assert.deepEqual(claimed.deliveries.map(row => [row.delivery_id, row.attempt]), [[live.delivery, 1]]);
  assert.deepEqual(claimed.dead_lettered, [gone.delivery]);
});

test("dedupe replays across identities: an answered holder with the same terms outranks identity order (cloud#7172 518af498)", async t => {
  const f = await taskLedgerFixture(t);
  const task = (key: string) => ({ task_id: randomUUID(), dedupe_key: key });
  const first = await f.ask("holder-1", { idempotency_key: randomUUID(), task: task(randomUUID()) });
  const second = await f.ask("holder-2", { idempotency_key: randomUUID(), task: task(randomUUID()) });
  const fingerprint = "a".repeat(64), other = "b".repeat(64);
  await f.db.transaction(async tx => {
    await recordDedupeReplay(tx, f.owner, { requesterAgentId: "registration", itemKind: "question", idempotencyRef: "retry",
      fingerprint, requestId: second.request_id, now: f.clock() });
    await recordDedupeReplay(tx, f.owner, { requesterAgentId: "alias", itemKind: "question", idempotencyRef: "retry",
      fingerprint, requestId: first.request_id, now: f.clock() });
  });
  await f.decide(first.request_id, "answer", "main");
  const input = { requesterAgentIds: ["registration", "alias"], itemKind: "question" as const, idempotencyRef: "retry", fingerprint };
  const all = await f.db.transaction(tx => dedupeReplays(tx, f.owner, input));
  assert.deepEqual(all.map(row => [row.requesterAgentId, row.answered, row.sameTerms]), [["registration", false, true], ["alias", true, true]]);
  assert.equal((await f.db.transaction(tx => dedupeReplay(tx, f.owner, input)))!.requestId, first.request_id);
  // Other terms never win on being answered: the caller's first identity decides, as a conflict.
  const conflicting = await f.db.transaction(tx => dedupeReplay(tx, f.owner, { ...input, fingerprint: other }));
  assert.deepEqual([conflicting!.requestId, conflicting!.sameTerms], [second.request_id, false]);
  // One identity, as Control's callers pass: unchanged.
  assert.equal((await f.db.transaction(tx => dedupeReplay(tx, f.owner, { ...input, requesterAgentIds: ["registration"] })))!.requestId,
    second.request_id);
});
