import assert from "node:assert/strict";
import test from "node:test";
import { ciState, pullRequestState, readTaskPullRequest } from "../src/mcp/relay-task-github.js";
import { derivedReconcileState, parsePullRequestUrl, TASK_DUE_SOON_MS } from "../src/mcp/relay-task-input.js";
import { taskForest } from "../src/mcp/relay-tasks.js";
import { agentRefFrom, spawnOrchestratorFrom, spawnTaskIdFrom } from "../src/messaging/relaycast.js";

test("CI state as Cloud: Check Runs primary, commit statuses (latest per context) as fallback and hold", () => {
  const run = (status: string, conclusion: string | null = null) => ({ status, conclusion });
  const status = (context: string, state: string, updatedAt?: string, id?: number) => ({ context, state, updatedAt, id });
  assert.equal(ciState([], []), "unknown");
  assert.equal(ciState([run("in_progress"), run("completed", "timed_out")], []), "failing");
  assert.equal(ciState([run("queued"), run("completed", "success")], []), "pending");
  assert.equal(ciState([run("completed", "stale")], []), "failing");
  assert.equal(ciState([run("completed", "skipped"), run("completed", "neutral")], []), "passing");
  assert.equal(ciState([run("completed", "success")], [status("deploy", "error")]), "failing");
  assert.equal(ciState([run("completed", "success")], [status("deploy", "pending")]), "pending");
  assert.equal(ciState([], [status("ci", "failure", "2026-01-01", 1), status("ci", "success", "2026-01-02", 2)]), "passing");
  assert.equal(ciState([], [status("ci", "success", "2026-01-01", 2), status("ci", "failure", "2026-01-01", 1)]), "passing");
});

test("PR state and URL parsing as Cloud", async () => {
  assert.deepEqual(parsePullRequestUrl("https://github.com/acme/app/pull/12/"), { owner: "acme", repo: "app", number: 12 });
  assert.equal(parsePullRequestUrl("https://github.com/acme/app/pull/12/files"), null);
  assert.equal(parsePullRequestUrl("https://github.com/acme/app/issues/12"), null);
  assert.equal(pullRequestState({ state: "open", draft: true }), "draft");
  assert.equal(pullRequestState({ state: "closed", merged: false }), "closed");
  assert.equal(pullRequestState({ state: "closed", merged: true }), "merged");
  assert.equal(pullRequestState({ state: "weird" }), null);
  const offline = { fetchImpl: (async () => { throw new Error("offline"); }) as typeof fetch, token: async () => "t" };
  assert.deepEqual(await readTaskPullRequest(offline, "ws", "https://github.com/acme/app/pull/1"), { prState: null, ciState: "unknown" });
  assert.deepEqual(await readTaskPullRequest(undefined, "ws", "https://github.com/acme/app/pull/1"), { prState: null, ciState: "unknown" });
});

test("reconcile_state as Cloud: completed, then a stored state, then the due date (provisional 24h window)", () => {
  const now = new Date("2026-12-20T12:00:00Z");
  const derive = (input: Partial<Parameters<typeof derivedReconcileState>[0]>) =>
    derivedReconcileState({ status: "todo", dueAt: null, overdue: false, stored: null, ...input }, now);
  assert.equal(TASK_DUE_SOON_MS, 24 * 60 * 60 * 1000);
  assert.equal(derive({ status: "done", stored: "stalled" }), "completed");
  assert.equal(derive({ stored: "stalled", overdue: true }), "stalled");
  assert.equal(derive({ overdue: true, dueAt: new Date("2026-12-19T00:00:00Z") }), "overdue");
  assert.equal(derive({ dueAt: new Date(now.getTime() + TASK_DUE_SOON_MS) }), "due_soon");
  assert.equal(derive({ dueAt: new Date(now.getTime() + TASK_DUE_SOON_MS + 1) }), "on_track");
  assert.equal(derive({}), "unknown");
});

test("task forest as Cloud: missing parents are roots and a cycle is placed once", () => {
  const task = (id: string, parent: string | null, status = "todo") => ({ id, parent_task_id: parent, status }) as any;
  const forest = taskForest([task("a", null), task("b", "a"), task("c", "missing"), task("x", "y"), task("y", "x"), task("d", "a", "done")]);
  assert.deepEqual(forest.map(node => node.id), ["a", "c", "x"]);
  assert.deepEqual(forest[0]!.children.map(node => [node.id, node.status, node.task_status]), [["b", "active", "todo"], ["d", "settled", "done"]]);
  assert.deepEqual(forest[2]!.children.map(node => node.id), ["y"]);
  assert.deepEqual(forest[2]!.children[0]!.children, []);
});

test("relay#2499 spawn owner and task_id as Cloud: aliases, other shapes ignored", () => {
  assert.equal(spawnOrchestratorFrom({ userID: "u", workspaceID: "w" }), null);
  assert.deepEqual(spawnOrchestratorFrom({ agent_name: "lead", agentId: "ag_1",
    agent_ref: { session: { source: "codex", session_id: "s1" }, registration_ref: "ag_1", relay_address: "lead@h" } }),
  { name: "lead", agentId: "ag_1", verified: false,
    agentRef: { session: { source: "codex", sessionId: "s1" }, registrationRef: "ag_1", relayAddress: "lead@h" } });
  assert.equal(agentRefFrom({ session: null }), null);
  assert.equal(spawnTaskIdFrom("task:00000000-0000-4000-8000-000000000001"), "task:00000000-0000-4000-8000-000000000001");
  assert.equal(spawnTaskIdFrom("has space"), null);
});
