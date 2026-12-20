import assert from "node:assert/strict";
import test from "node:test";
import { ciFromCheckRuns, ciFromCombinedStatus, parsePrUrl, prStateFrom, readPullRequest } from "../src/mcp/relay-task-github.js";
import { reconcileState, taskForest, TASK_STALL_MS } from "../src/mcp/relay-tasks.js";
import { agentRefFrom, spawnOrchestratorFrom } from "../src/messaging/relaycast.js";

test("CI state: Check Runs first (failing, then pending), combined status only without check runs", () => {
  assert.equal(ciFromCheckRuns([]), null);
  assert.equal(ciFromCheckRuns([{ status: "in_progress" }, { status: "completed", conclusion: "timed_out" }]), "failing");
  assert.equal(ciFromCheckRuns([{ status: "queued" }, { status: "completed", conclusion: "success" }]), "pending");
  assert.equal(ciFromCheckRuns([{ status: "completed", conclusion: "skipped" }, { status: "completed", conclusion: "neutral" }]), "passing");
  assert.equal(ciFromCombinedStatus({ state: "pending", total_count: 0, statuses: [] }), "unknown");
  assert.equal(ciFromCombinedStatus({ state: "error", total_count: 1 }), "failing");
  assert.equal(ciFromCombinedStatus({ state: "pending", total_count: 2 }), "pending");
});

test("PR state and URL parsing", async () => {
  assert.deepEqual(parsePrUrl("https://github.com/acme/app/pull/12/files"), { owner: "acme", repo: "app", number: "12" });
  assert.equal(parsePrUrl("https://github.com/acme/app/issues/12"), null);
  assert.equal(prStateFrom({ state: "open", draft: true }), "draft");
  assert.equal(prStateFrom({ state: "closed", merged: false }), "closed");
  assert.equal(prStateFrom({ state: "closed", merged_at: "2026-12-01T00:00:00Z" }), "merged");
  assert.deepEqual(await readPullRequest(undefined, "ws", null), { pr_state: null, ci_state: null });
  const offline = { fetchImpl: (async () => { throw new Error("offline"); }) as typeof fetch, token: async () => "t" };
  assert.deepEqual(await readPullRequest(offline, "ws", "https://github.com/acme/app/pull/1"), { pr_state: null, ci_state: "unknown" });
});

test("reconcile_state: facts, then reports, then ownership", () => {
  const now = new Date("2026-12-20T12:00:00Z");
  const base = { status: "todo", reported: null, pr_state: null, due_at: null, due_date_only: false, last_update_at: now, owner_kind: null };
  const flags = { overdue: false, due_today: false };
  assert.equal(reconcileState({ ...base, status: "done", reported: "stalled" }, flags, now), "completed");
  assert.equal(reconcileState({ ...base, pr_state: "closed" }, flags, now), "dropped");
  assert.equal(reconcileState({ ...base, reported: "blocked_on_decision", due_at: new Date("2026-01-01T00:00:00Z") }, flags, now), "blocked_on_decision");
  assert.equal(reconcileState({ ...base, due_at: new Date("2026-12-20T11:00:00Z") }, flags, now), "overdue");
  assert.equal(reconcileState({ ...base, status: "in_progress", last_update_at: new Date(now.getTime() - TASK_STALL_MS - 1) }, flags, now), "stalled");
  assert.equal(reconcileState({ ...base, due_at: new Date("2026-12-21T06:00:00Z") }, flags, now), "due_soon");
  assert.equal(reconcileState({ ...base, due_at: new Date("2026-12-20T00:00:00Z"), due_date_only: true }, { overdue: false, due_today: true }, now), "due_soon");
  assert.equal(reconcileState({ ...base, reported: "completed", owner_kind: "agent" }, flags, now), "on_track");
  assert.equal(reconcileState(base, flags, now), "unknown");
});

test("task forest: missing parents and cycles become roots", () => {
  const task = (id: string, parent: string | null, extra: Record<string, unknown> = {}) =>
    ({ id, parent_task_id: parent, status: "todo", archived: false, ...extra }) as any;
  const forest = taskForest([task("a", null), task("b", "a"), task("c", "missing"), task("x", "y"), task("y", "x"),
    task("d", "a", { status: "done" }), task("e", null, { archived: true, status: "done" })]);
  assert.deepEqual(forest.map(node => node.id), ["a", "c", "x", "y", "e"]);
  assert.deepEqual(forest[0]!.children.map(node => [node.id, node.status]), [["b", "active"], ["d", "settled"]]);
  assert.equal(forest[4]!.status, "archived");
  assert.equal(forest[4]!.task_status, "done");
});

test("relay#2499 spawn owner: snake_case aliases, other shapes ignored", () => {
  assert.equal(spawnOrchestratorFrom({ userID: "u", workspaceID: "w" }), null);
  assert.deepEqual(spawnOrchestratorFrom({ agent_name: "lead", agent_id: "ag_1",
    agent_ref: { session: { source: "codex", session_id: "s1" }, registration_ref: "ag_1", relay_address: "lead@h" } }),
  { name: "lead", agent_id: "ag_1", verified: null,
    agent_ref: { session: { source: "codex", sessionId: "s1" }, registrationRef: "ag_1", relayAddress: "lead@h" } });
  assert.equal(agentRefFrom({ session: null }), null);
});
