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

const batch = { action: "pull_evidence", numbers: [681, 682] };
function pullNode(number: number) {
  const page = <T>(nodes:T[]) => ({ nodes, totalCount:nodes.length, pageInfo:{hasNextPage:false} });
  return {
    number, state:"MERGED", isDraft:false, headRefOid:sha, mergeCommit:{oid:"b".repeat(40),statusCheckRollup:{state:"FAILURE"}},
    reviewDecision:null, labels:page([{name:"hold"}]), reviewThreads:page([{isResolved:false}]),
    commits:{nodes:[{commit:{oid:sha,statusCheckRollup:{state:"SUCCESS",contexts:page([
      {__typename:"CheckRun", name:"build", status:"COMPLETED", conclusion:"SUCCESS", url:token},
      {__typename:"StatusContext",context:"review",state:"SUCCESS"},
    ])}}}]},
  };
}
function pullResponse() {
  return {data:{node:{id:repo.node_id,nameWithOwner:repo.full_name,p0:pullNode(681),p1:pullNode(682)}}};
}
test("pull evidence reads multiple final heads in one pinned query and omits unrelated data", async () => {
  const response = pullResponse();
  response.data.node.p1.labels.nodes[0]!.name = token;
  const f = fixture([repo,response]);
  const result = await f.run(batch);
  assert.deepEqual(f.calls.map(c=>c.url),[base,"https://api.github.com/graphql"]);
  const body = JSON.parse(String(f.calls[1]!.init!.body));
  assert.deepEqual(body.variables,{id:repo.node_id,n0:681,n1:682});
  assert.match(body.query,/mergeCommit\s*\{\s*oid\s+statusCheckRollup\s*\{\s*state\s*\}/);
  assert.equal(result.truncated,false);
  const rows = result.evidence as Record<string,unknown>[];
  assert.deepEqual(rows.map(r=>r.number), batch.numbers);
  assert.deepEqual(rows[0],{number:681,state:"MERGED",draft:false,head:sha,mergeCommit:"b".repeat(40),mergeRollup:"FAILURE",
    reviewDecision:null,labels:["hold"],unresolvedThreads:1,rollup:"SUCCESS",checks:[
      {name:"build",status:"COMPLETED",conclusion:"SUCCESS"},{context:"review",state:"SUCCESS"}],gaps:[]});
  assert.doesNotMatch(JSON.stringify(result),/private-connection-token|not-for-output|url/);
});

test("pull evidence validates the whole request and repo pin before reading PRs", async () => {
  const f = fixture([]);
  for (const numbers of [[],[1,1],[1,2,3,4,5],[0],[-1],[1.2],[2147483648],["1"],undefined]) {
    assert.deepEqual(await f.run({action:"pull_evidence",numbers}),{error:"invalid_github_request"});
  }
  for (const extra of [{number:1},{attempt:1},{page:1},{sha},{action:"issues"},{branch:"main"}]) {
    assert.deepEqual(await f.run({...batch,...extra}),{error:"invalid_github_request"});
  }
  f.context.shepherdGithub = () => ({...f.context.taskGithub!,allowed:false,optionalReads:[]});
  assert.deepEqual(await f.run(batch),{error:"shepherd_repo_denied"});
  assert.deepEqual(f.lookups,[]);
  assert.deepEqual(f.calls,[]);
  const noToken = fixture([repo],null);
  assert.deepEqual(await noToken.run(batch),{error:"github_unavailable"});
  assert.equal(noToken.calls.length,1);
});

test("pull evidence refuses partial GraphQL errors, wrong scope and mismatched final commits", async () => {
  for (const key of ["id","nameWithOwner"] as const) {
    const r = pullResponse();
    r.data.node[key] = "elsewhere";
    assert.deepEqual(await fixture([repo,r]).run(batch),{error:"github_repo_mismatch"});
  }
  for (const change of [{number:681},{headRefOid:"c".repeat(40)},{commits:{nodes:[]}},{reviewThreads:null}]) {
    const r = pullResponse();
    Object.assign(r.data.node.p1,change);
    assert.deepEqual(await fixture([repo,r]).run(batch),{error:"github_unavailable"});
  }
  assert.deepEqual(await fixture([repo,{...pullResponse(),errors:[{message:token}]}]).run(batch),
    {error:"github_unavailable"});
});

test("pull evidence reports unknown checks, incomplete pages and absent merge receipts", async () => {
  const r = pullResponse();
  const {p0,p1} = r.data.node;
  p0.labels.totalCount++;
  p0.reviewThreads.pageInfo.hasNextPage = true;
  p0.commits.nodes[0]!.commit.statusCheckRollup.contexts.pageInfo.hasNextPage = true;
  Object.assign(p0,{mergeCommit:null});
  Object.assign(p1.commits.nodes[0]!.commit,{statusCheckRollup:null});
  p1.state = "OPEN"; // GitHub can return a simulated merge for an open PR.
  const result = await fixture([repo,r]).run(batch);
  assert.equal(result.truncated,true);
  const rows = result.evidence as Record<string,unknown>[];
  assert.deepEqual(rows[0]!.gaps,["labels","threads","checks","merge_commit"]);
  assert.equal(rows[0]!.unresolvedThreads,null);
  assert.deepEqual(rows[1]!.gaps,["checks"]);
  assert.equal(rows[1]!.rollup,null);
  assert.equal(rows[1]!.mergeCommit,null);
  assert.equal(rows[1]!.mergeRollup,null);
});

test("pull evidence separates missing merge CI from pending CI and ignores closed simulations", async () => {
  const r = pullResponse();
  const {p0,p1} = r.data.node;
  Object.assign(p0.mergeCommit,{statusCheckRollup:null});
  p1.mergeCommit.statusCheckRollup.state="PENDING";
  const result = await fixture([repo,r]).run(batch);
  const rows = result.evidence as Record<string,unknown>[];
  assert.equal(result.truncated,true);
  assert.equal(rows[0]!.mergeRollup,null);
  assert.deepEqual(rows[0]!.gaps,["merge_checks"]);
  assert.equal(rows[1]!.mergeRollup,"PENDING");
  assert.deepEqual(rows[1]!.gaps,[]);
  p0.state="CLOSED";
  const closed = await fixture([repo,r]).run(batch);
  assert.equal(closed.truncated,false);
  const first = (closed.evidence as Record<string,unknown>[])[0]!;
  assert.equal(first.mergeRollup,null);
  assert.equal(first.mergeCommit,null);
  p1.mergeCommit.statusCheckRollup.state="invalid";
  assert.deepEqual(await fixture([repo,r]).run(batch),{error:"github_unavailable"});
});

const review = { action: "review_snapshot", number: 100, branch: "review/app", baseBranch: "alpha", sha };
const appScope = { ...scope, workflow: "branches" as const };
function snapshotData() {
  const tip = "b".repeat(40), tree = "c".repeat(40), baseOid = "d".repeat(40);
  const run = {
    id: 100, head_sha: tip, head_commit: { id: tip, tree_id: tree, message: "CI snapshot (flows/ci.flow.ts)" },
    head_branch: "ci/" + tip.slice(0, 12), repository: repo, head_repository: repo, event: "workflow_dispatch",
    name: "Desktop CI", path: ".github/workflows/desktop-ci.yml", workflow_id: 1200,
    run_attempt: 2, status: "completed", conclusion: "success", logs_url: token,
  };
  const node = {
    id: repo.node_id, nameWithOwner: repo.full_name,
    source: { prefix: "refs/heads/", name: review.branch, target: { oid: sha, tree: { oid: tree } },
      compare: { aheadBy: 3, behindBy: 1, headTarget: { oid: baseOid }, baseTarget: { oid: sha } } },
    base: { prefix: "refs/heads/", name: "alpha", target: { oid: baseOid } },
    snapshot: { oid: tip, tree: { oid: tree }, parents: { totalCount: 1, nodes: [{ oid: sha }] } },
  };
  return { tip, tree, baseOid, node, run };
}

test("review snapshot links a dispatch to a single exact source and reports base drift separately", async () => {
  const { run, node, tip, tree, baseOid } = snapshotData();
  const f = fixture([repo, run, { data: { node } }]);
  const result = await runShepherdGithub(f.context, appScope, review);
  assert.deepEqual(f.calls.map(c => c.url), [base, base+"/actions/runs/100", "https://api.github.com/graphql"]);
  assert.deepEqual(JSON.parse(String(f.calls[2]!.init!.body)).variables,
    { id: repo.node_id, branch: "refs/heads/review/app", base: "refs/heads/alpha", snapshot: tip });
  assert.deepEqual(result.evidence, { head: sha, snapshot: tip, tree, baseBranch: "alpha", base: baseOid,
    commitsBehind: 3, commitsAhead: 1, workflowId: 1200, workflow: "Desktop CI", run: 100, attempt: 2,
    status: "completed", conclusion: "success" });
  assert.doesNotMatch(JSON.stringify(result), /private-connection-token|logs_url|ready":true/);
});

test("review snapshot rejects absent pins, incorrect scope and inputs before requesting a token", async () => {
  const f = fixture([]);
  for (const input of [{...review, baseBranch: undefined}, {...review, number: undefined}, {...review, branch: "main"},
    {...review, sha: undefined}, {...review, baseBranch:"other"}, {...review, page:1}, {...review, attempt:1},
    {action:"branch",branch:"review/app",baseBranch:"main"}]) {
    assert.deepEqual(await runShepherdGithub(f.context, appScope, input), {error:"invalid_github_request"});
  }
  assert.deepEqual(await f.run(review), {error:"invalid_github_request"});
  const context = {...f.context, shepherdGithub: () => ({allowed:true, optionalReads:[], ...f.context.taskGithub!})} as McpContext;
  assert.deepEqual(await runShepherdGithub(context, appScope, review), {error:"github_actions_unavailable"});
  assert.deepEqual(f.lookups, []);
});

test("review snapshot rejects a moved head, fork, unrelated run, shared or changed tree and incomplete comparison", async () => {
  const mutations: ((f:ReturnType<typeof snapshotData>)=>void)[] = [
    f=>f.run.head_repository={...repo,id:321}, f=>f.run.head_branch="main", f=>f.run.id++,
    f=>f.run.head_commit.tree_id=sha, f=>f.node.snapshot.tree.oid=sha, f=>f.run.event="push",
    f=>f.node.id="other", f=>f.node.snapshot.parents.totalCount++, f=>f.node.snapshot.parents.nodes[0]!.oid=f.tip,
    f=>f.node.source.target.oid=f.tip, f=>f.node.source.compare.headTarget.oid=sha, f=>f.node.base.name="main",
    f=>f.run.path=".github/workflows/other.yml", f=>f.node.source.name="review/elsewhere",
  ];
  for(const mutate of mutations) {
    const data=snapshotData();
    mutate(data);
    const f=fixture([repo,data.run,{data:{node:data.node}}]);
    assert.deepEqual(await runShepherdGithub(f.context,appScope,review),{error:"github_unavailable"});
  }
});

test("snapshot discovery accepts watched Unicode and plus refs only as GraphQL variables", async () => {
  const branch = "review/naïve+修正";
  const { run, node, tip } = snapshotData();
  node.source.name = branch;
  const f = fixture([repo, run, { data: { node } }]);
  const result = await runShepherdGithub(f.context, appScope, { ...review, branch });
  assert.equal((result.evidence as {snapshot?:string})?.snapshot, tip);
  const request = JSON.parse(String(f.calls[2]!.init!.body));
  assert.equal(request.variables.branch, "refs/heads/" + branch);
  assert.ok(!request.query.includes(branch));
  const denied = fixture([]);
  for (const action of ["branch", "commits", "runs"])
    assert.deepEqual(await denied.run({action,branch}), {error:"invalid_github_request"});
  for (const name of ["review/../bad", "review/.hide", "review/bad.lock", "review/a?b", "review//bad"])
    assert.deepEqual(await runShepherdGithub(denied.context,appScope,{...review,branch:name}),{error:"invalid_github_request"});
  assert.deepEqual(denied.lookups, []);
});

test("compare review and squash trees without exposing tree payloads or inferring landing", async () => {
  const source = "c".repeat(40);
  const target = "d".repeat(40);
  const tree = { sha: "e".repeat(40), url: "hidden", message: "hidden", nodes: [{ name: "hidden" }] };
  const item = (id: string) => ({ sha: id, commit: { tree }, treeSha: sha });
  const f = fixture([repo, item(source), repo, [item(target)]]);
  const tip = await f.run({ action: "commit", sha: source });
  const history = await f.run({ action: "commits", branch: "main" });
  assert.deepEqual(tip.evidence, { sha: source, commit: {}, treeSha: tree.sha });
  assert.deepEqual(history.evidence, [{ sha: target, commit: {}, treeSha: tree.sha }]);
  assert.equal(history.nextPage, null);
  assert.match(String(history.guidance), /content only/);
  assert.deepEqual(f.calls.map(c => c.url), [base, base + "/commits/" + source,
    base, base + "/commits?per_page=20&page=1&sha=main"]);
});

test("reject mismatched commit identities and malformed tree evidence", async () => {
  for (const item of [{ sha, commit: {} }, { sha, commit: { tree: { sha: "short" } } },
    { sha, commit: { tree: { sha: [sha] } } }, { sha: "short", commit: { tree: { sha } } }]) {
    assert.deepEqual(await fixture([repo, [item]]).run({ action: "commits" }), { error: "github_unavailable" });
  }
  const other = { sha: "b".repeat(40), commit: { tree: { sha } } };
  assert.deepEqual(await fixture([repo, other]).run({ action: "commit", sha }), { error: "github_unavailable" });
  assert.deepEqual(await fixture([repo, other], "a".repeat(20)).run({ action: "commit", sha: other.sha }),
    { error: "github_unavailable" });
});

test("tree evidence preserves page boundaries, truncation and the existing projection elsewhere", async () => {
  const entry = { sha, commit: { message: "x".repeat(2000), tree: { sha } } };
  const f = fixture([repo, Array(20).fill(entry), repo, [], repo, { commit: { tree: { sha } }, treeSha: sha }]);
  const page = await f.run({ action: "commits", branch: "alpha", page: 2 });
  assert.equal(page.nextPage, 3);
  assert.equal(page.truncated, true);
  assert.equal((page.evidence as unknown[]).length, 20);
  const end = await f.run({ action: "commits", branch: "alpha", page: 3 });
  assert.deepEqual(end.evidence, []);
  assert.equal(end.nextPage, null);
  assert.deepEqual((await f.run({ action: "branch", branch: "review/x" })).evidence, { commit: {} });
});
