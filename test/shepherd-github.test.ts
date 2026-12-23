import assert from "node:assert/strict";
import test from "node:test";
import type { McpContext } from "../src/mcp/context.js";
import { readLedgerPull, runShepherdGithub } from "../src/shepherd/github.js";

const scope = { repo: "sample/repo", repoId: "123", grantId: "not-for-output" };
const repo = { id: 123, node_id: "R_123", full_name: "Sample/Repo", private: true };
const sha = "a".repeat(40);
const base = "https://api.github.com/repositories/123";
const token = "private-connection-token";

function fixture(responses: unknown[], credential: string | null = token) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const lookups: string[] = [];
  const taskGithub = {
    token: async (workspace: string) => {
      lookups.push(workspace);
      return credential;
    },
    fetchImpl: async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      const data = responses.shift();
      return data instanceof Response ? data : Response.json(data);
    },
  };
  const context = { workspace: { id: "current" }, taskGithub } as unknown as McpContext;
  return { context, calls, lookups, run: (input: unknown) => runShepherdGithub(context, scope, input) };
}

test("route validation happens before credential access", async () => {
  const f = fixture([]);
  for (const input of [
    { action: "repo", repo: "other/repo" }, { action: "branch", branch: "../other" },
    { action: "branch", branch: "x?token=1" }, { action: "pull", number: 0 },
    { action: "thread", cursor: "abc" }, { action: "pull", number: 1, cursor: "abc" },
    { action: "run", number: 3, attempt: 1 }, { action: "runs", attempt: 1 },
    { action: "jobs", attempt: 1 }, { action: "pull", number: 3, attempt: 1 },
    ...[0, -1, 1.5, "1", null, Number.MAX_SAFE_INTEGER + 1].map(attempt => ({ action: "jobs", number: 3, attempt })),
    { action: "checks", sha: "main" }, { action: "jobs" }, { action: "repo", url: base },
  ]) assert.deepEqual(await f.run(input), { error: "invalid_github_request" });
  assert.deepEqual(f.lookups, []);
});

test("fixed repository, workspace token, projected fields and scrubbed patches", async () => {
  const f = fixture([repo, [{ filename: "test.ts", patch: "+" + token, raw_url: token, payload: { token } }]]);
  const result = await f.run({ action: "files", number: 3, page: 2 });
  assert.deepEqual(f.lookups, ["current"]);
  assert.deepEqual(f.calls.map(c => c.url), [base, base + "/pulls/3/files?per_page=20&page=2"]);
  for (const { init } of f.calls) {
    assert.equal(init?.redirect, "error");
    assert.equal(new Headers(init?.headers).get("authorization"), "Bearer " + token);
  }
  assert.deepEqual(result.evidence, [{ filename: "test.ts", patch: "+[credential]" }]);
  assert.doesNotMatch(JSON.stringify(result), /private-connection-token|not-for-output/);
});

test("stale identity, malformed results, oversize and errors fail closed", async () => {
  for (const changed of [{ ...repo, id: 321 }, { ...repo, full_name: "Sample/other" }]) {
    const f = fixture([changed]);
    assert.deepEqual(await f.run({ action: "issues" }), { error: "github_repo_mismatch" });
    assert.equal(f.calls.length, 1);
  }
  for (const data of [{}, Response.redirect("https://example.org"), new Response(token, { status: 403 }),
    ["x".repeat(2_000_000)]]) {
    const f = fixture([repo, data]);
    assert.deepEqual(await f.run({ action: "issues" }), { error: "github_unavailable" });
    assert.equal(f.calls.length, 2);
  }
});

test("public access omits auth and encodes branch as one path segment", async () => {
  const f = fixture([repo, { name: "review/x", commit: { sha } }], null);
  const result = await f.run({ action: "branch", branch: "review/x" });
  assert.equal(f.calls[1]?.url, base + "/branches/review%2Fx");
  assert.equal(new Headers(f.calls[1]?.init?.headers).has("authorization"), false);
  assert.deepEqual(result.evidence, { name: "review/x", commit: { sha } });
});

test("workflow and deployment evidence includes pagination and canonical log link", async () => {
  for (const [input, path, data] of [
    [{ action: "checks", sha }, "commits/" + sha + "/check-runs", "check_runs"],
    [{ action: "runs" }, "actions/runs", "workflow_runs"],
    [{ action: "jobs", number: 3 }, "actions/runs/3/jobs", "jobs"],
    [{ action: "annotations", number: 3 }, "check-runs/3/annotations", ""],
    [{ action: "deployment_statuses", number: 3 }, "deployments/3/statuses", ""],
  ] as const) {
    const rows = Array(20).fill({ id: 1, conclusion: "failure" });
    const f = fixture([repo, data ? { [data]: rows } : rows]);
    const result = await f.run(input);
    assert.equal(f.calls[1]?.url, base + "/" + path + "?per_page=20&page=1");
    assert.deepEqual(result.evidence, rows);
    assert.equal(result.nextPage, 2);
    if (data === "jobs") assert.equal(result.logs, "https://github.com/sample/repo/actions/runs/3");
  }
});

test("attempt jobs use the pinned Actions reader and project only the selected rerun", async () => {
  for (const [attempt, conclusion] of [[1, "failure"], [2, "success"]] as const) {
    const job = { id: 40 + attempt, run_id: 3, run_attempt: attempt, conclusion };
    const f = fixture([repo, { jobs: [{ ...job, logs_url: token, steps: [{ name: token }] }] }]);
    const scoped = f.context.taskGithub!;
    f.context.shepherdGithub = () => ({ ...scoped, allowed: true, optionalReads: ["actions"] });
    f.context.taskGithub = { ...scoped, token: async () => assert.fail("unexpected fallback") };
    const result = await f.run({ action: "jobs", number: 3, attempt, page: 2 });
    assert.deepEqual(f.lookups, ["current"]);
    assert.deepEqual(f.calls.map(c => c.url), [base, base + "/actions/runs/3/attempts/" + attempt + "/jobs?per_page=20&page=2"]);
    assert.equal(result.logs, "https://github.com/sample/repo/actions/runs/3/attempts/" + attempt);
    assert.deepEqual(result.evidence, [{ ...job, steps: [{ name: "[credential]" }] }]);
    assert.equal(result.nextPage, null);
  }
});

test("attempt jobs reject mixed or unbound evidence without falling back to the latest run", async () => {
  const valid = { run_id: 3, run_attempt: 1 };
  for (const other of [{ ...valid, run_id: 4 }, { ...valid, run_attempt: 2 }, { run_id: 3 },
    { run_attempt: 1 }, { ...valid, run_attempt: "1" }, null]) {
    const f = fixture([repo, { jobs: [valid, other] }]);
    assert.deepEqual(await f.run({ action: "jobs", number: 3, attempt: 1 }), { error: "github_unavailable" });
    assert.equal(f.calls.length, 2);
  }
});

test("attempt jobs honor the repository and Actions gates before token access", async () => {
  const f = fixture([]);
  for (const allowed of [false, true]) {
    f.context.shepherdGithub = () => ({ ...f.context.taskGithub!, allowed, optionalReads: [] });
    assert.deepEqual(await f.run({ action: "jobs", number: 3, attempt: 1 }),
      { error: allowed ? "github_actions_unavailable" : "shepherd_repo_denied" });
  }
  assert.deepEqual(f.lookups, []);
  assert.deepEqual(f.calls, []);
});

test("thread evidence pins GraphQL node, pull, head and opaque cursor", async () => {
  const nodes = [{ id: "T", isResolved: false }];
  const pullRequest = { number: 7, headRefOid: sha, reviewThreads: { nodes, pageInfo: { hasNextPage: true, endCursor: "next" } } };
  const node = { id: repo.node_id, nameWithOwner: repo.full_name, pullRequest };
  const req = { action: "threads", number: 7, cursor: "prior" };
  const f = fixture([repo, { data: { node } }]);
  const result = await f.run(req);
  assert.equal(f.calls[1]?.url, "https://api.github.com/graphql");
  assert.deepEqual(JSON.parse(String(f.calls[1]?.init?.body)).variables, { id: "R_123", number: 7, cursor: "prior" });
  assert.equal(result.headSha, sha);
  assert.deepEqual(result.evidence, nodes);
  assert.equal(result.nextCursor, "next");
  assert.deepEqual(await fixture([repo, { data: { node: { ...node, id: "other" } } }]).run(req),
    { error: "github_repo_mismatch" });
  assert.deepEqual(await fixture([repo, { data: { node }, errors: [token] }]).run(req), { error: "github_unavailable" });
});

test("ledger snapshots pin the exact PR, base repository and source head across merges", async () => {
  const pin = {workspaceId:"current",repo:scope.repo,repoId:scope.repoId};
  const merged = {number:4,state:"closed",merged:true,draft:false,head:{sha,ref:"feature"},
    merge_commit_sha:"c".repeat(40),base:{repo}};
  const f = fixture([repo,merged]);
  assert.deepEqual(await readLedgerPull(f.context,pin,4),
    {proof:{...pin,pullNumber:4,head:sha,branch:"feature",prState:"merged"}});
  assert.deepEqual(f.calls.map(c=>c.url),[base,base+"/pulls/4"]);
  for (const patch of [{number:5},{base:{repo:{...repo,id:99}}},{state:"open"},{head:{sha:"bad",ref:"feature"}}]) {
    const invalid = fixture([repo,{...merged,...patch}]);
    assert.ok("error" in await readLedgerPull(invalid.context,pin,4));
  }
  const missing = fixture([repo,new Response(token,{status:404})]);
  assert.deepEqual(await readLedgerPull(missing.context,pin,4),{error:"github_unavailable"});
  const denied = fixture([]);
  denied.context.shepherdGithub = () => ({...denied.context.taskGithub!,allowed:false,optionalReads:[]});
  assert.deepEqual(await readLedgerPull(denied.context,pin,4),{error:"shepherd_repo_denied"});
  assert.deepEqual(denied.lookups,[]);
});
