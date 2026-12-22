import assert from "node:assert/strict";
import test from "node:test";
import type { TaskGithub } from "../src/mcp/relay-task-github.js";
import { scanGithub } from "../src/shepherd/watch.js";

const scope = { workspaceId: "ws", repo: "acme/ctrl", repoId: "12", workflow: "pulls" as const };
const app = { ...scope, workflow: "branches" as const };
const repo = { id: 12, full_name: scope.repo, node_id: "R_12" };
const head = "a".repeat(40), base = "b".repeat(40);
const page = (nodes: unknown[], hasNextPage = false, endCursor: string | null = null) =>
  ({ nodes, pageInfo: { hasNextPage, endCursor } });
const good = { oid: head, statusCheckRollup: { state: "SUCCESS", contexts: page([
  { name: "unit", status: "COMPLETED", conclusion: "SUCCESS" },
]) } };
const pull = {
  number: 11, state: "OPEN", headRefName: "feature", headRefOid: head, baseRefOid: base,
  isDraft: false, mergeStateStatus: "CLEAN", mergeable: "MERGEABLE", reviewDecision: null,
  commits: { nodes: [{ commit: good }] }, reviewRequests: page([]),
  latestOpinionatedReviews: page([{ state: "APPROVED", commit: { oid: head } }]), reviewThreads: page([]),
};
const branch = {
  name: "review/one", prefix: "refs/heads/", target: good,
  compare: { headTarget: { oid: base }, baseTarget: { oid: head }, aheadBy: 0, behindBy: 1 },
};
const response = (changes: unknown, errors?: unknown[]) => ({
  data: { node: { id: repo.node_id, nameWithOwner: scope.repo, main: { target: { oid: base } }, changes } }, errors,
});

function fixture(replies: unknown[], token: string | null = "private-credential") {
  const calls: string[] = [];
  const queries: { query: string; variables: { id: string; after?: string } }[] = [];
  const github: TaskGithub = {
    token: async workspace => {
      assert.equal(workspace, scope.workspaceId);
      return token;
    },
    fetchImpl: async (url, init) => {
      assert.equal(init?.redirect, "error");
      calls.push(String(url));
      if (init?.body) queries.push(JSON.parse(String(init.body)));
      const data = replies.shift();
      return data instanceof Response ? data : Response.json(data);
    },
  };
  return { calls, queries, github };
}

test("two fixed requests per page, cursor fairness and stable PR signals", async () => {
  const failing = { oid: head, statusCheckRollup: { state: "FAILURE", contexts: page([
    { context: "lint", state: "FAILURE" }, { name: "build", status: "COMPLETED", conclusion: "FAILURE" },
    { context: "lint", state: "ERROR" },
  ]) } };
  const requests = [{ slug: "infra" }, { login: "b" }, { login: "a" }].map(requestedReviewer => ({ requestedReviewer }));
  const blocked = { ...pull, number: 10, mergeStateStatus: "BEHIND", reviewRequests: page(requests),
    reviewThreads: page([{ isResolved: true }, { isResolved: false }]), commits: { nodes: [{ commit: failing }] } };
  const f = fixture([repo, response(page([pull, blocked], true, "cursor1")), repo, response(page([pull]))]);
  const first = await scanGithub(f.github, scope);
  assert.deepEqual(f.calls, ["https://api.github.com/repositories/12", "https://api.github.com/graphql"]);
  assert.equal(first.wrapped, false);
  assert.equal(first.items[0]?.ready, true);
  assert.deepEqual(first.items[1], { key: "pull:10", number: 10, branch: "feature", head, base,
    ci: "failing", failedChecks: ["build", "lint"], requested: ["a", "b", "team:infra"],
    reviewDecision: null, verdicts: ["APPROVED@" + head], stale: true, unresolved: 1, ready: false, errors: [] });
  const last = await scanGithub(f.github, scope, first.next);
  assert.deepEqual(f.queries[1]?.variables, { id: repo.node_id, after: "cursor1" });
  assert.match(f.queries[1]!.query, /pullRequests\(states:\[OPEN\],first:25/);
  assert.equal(last.wrapped, true);
  assert.deepEqual(last.next, {});
});

test("branch comparison is against exact main and head, never assumes pull requests", async () => {
  const f = fixture([repo, response(page([branch, { ...branch, name: "old/review/other" },
    { ...branch, name: "review/stale", compare: { ...branch.compare, aheadBy: 2 } },
    { ...branch, name: "review/done", compare: { ...branch.compare, behindBy: 0 } },
    { ...branch, name: "review/raced", compare: { ...branch.compare, headTarget: { oid: head } } },
  ]))]);
  const scan = await scanGithub(f.github, app);
  assert.doesNotMatch(f.queries[0]!.query, /pullRequests/);
  assert.equal(scan.items.length, 4);
  assert.equal(scan.items[0]?.ready, true);
  assert.equal(scan.items[1]?.stale, true);
  assert.equal(scan.items[2]?.landed, true);
  assert.equal(scan.items[3]?.stale, null);
  assert.deepEqual(scan.items[3]?.errors, ["comparison_mismatch_or_missing"]);
  assert.deepEqual(scan.items.filter(item => item.ready).map(item => item.key), ["branch:review/one"]);
});

test("partial, mismatched, stale-review and paginated evidence never clear a blocker", async () => {
  const f = fixture([repo, response(page([
    pull, { ...pull, number: 12, reviewThreads: page([], true) },
    { ...pull, number: 13, commits: { nodes: [{ commit: { ...good, oid: base } }] } },
    { ...pull, number: 14, latestOpinionatedReviews: page([{ state: "APPROVED", commit: { oid: base } }]) },
    { ...pull, number: 15 }, null,
  ]), [{ message: "private message", path: ["node", "changes", "nodes", 0, "commits"] }])]);
  const scan = await scanGithub(f.github, scope);
  assert.deepEqual(scan.errors, ["graphql_partial", "invalid_change"]);
  assert.deepEqual(scan.items.map(i => i.ready), [false, false, false, false, true]);
  assert.equal(scan.items[1]?.unresolved, null);
  assert.deepEqual(scan.items[1]?.errors, ["threads_truncated"]);
  assert.equal(scan.items[2]?.ci, "unknown");
  assert.doesNotMatch(JSON.stringify(scan), /private/);
});

test("credential, binding, provider and cursor failures return no replacement facts", async () => {
  const cursor = { after: "save" };
  for (const replies of [
    [{ ...repo, id: 13 }], [repo, { data: { node: { id: "other" } } }],
    [repo, new Response("sensitive", { status: 403 })], [repo, Response.redirect("https://example.test")],
    [repo, { errors: [{ message: "sensitive" }] }],
  ]) {
    const scan = await scanGithub(fixture(replies).github, scope, cursor);
    assert.equal(scan.errors.length, 1);
    assert.deepEqual(scan.items, []);
    assert.equal(scan.wrapped, false);
    assert.deepEqual(scan.next, cursor);
    assert.doesNotMatch(JSON.stringify(scan), /sensitive/);
  }
  const publicOnly = fixture([repo], null);
  assert.deepEqual((await scanGithub(publicOnly.github, app)).errors, ["github_connection_required"]);
  assert.equal(publicOnly.calls.length, 1);
  const stuck = fixture([repo, response(page([], true, cursor.after))]);
  assert.deepEqual((await scanGithub(stuck.github, app, cursor)).errors, ["invalid_next_cursor"]);
});

test("observed provider refs allow plus and Unicode independently of request paths",async()=>{
  const f=fixture([repo,response(page([{...pull,headRefName:"feature/foo+bar"}])),
    repo,response(page([{...branch,name:"review/fix+test-α"}]))]);
  const pr=await scanGithub(f.github,scope);
  const ref=await scanGithub(f.github,app);
  assert.equal(pr.items[0]?.branch,"feature/foo+bar");
  assert.equal(ref.items[0]?.branch,"review/fix+test-α");
  assert.deepEqual([...pr.errors,...ref.errors],[]);
});
