import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { runOwnerInboxTaskLedgerContract } from "../contracts/owner-inbox/v1/suite.mjs";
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
