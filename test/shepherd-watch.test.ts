import { scanClosures } from "../src/shepherd/closures.js";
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
  number: 11, state: "OPEN", headRefName: "feature", headRefOid: head, baseRefOid: base, baseRef: { name: "main", target: { oid: base } },
  isDraft: false, mergeStateStatus: "CLEAN", mergeable: "MERGEABLE", reviewDecision: null,
  labels: { ...page([]), totalCount: 0 }, commits: { nodes: [{ commit: good }] }, reviewRequests: page([]),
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

test("open pulls use the current target branch tip even when the saved base OID lags", async () => {
  const current = "c".repeat(40);
  const stacked = { ...pull, baseRef: { name: "feature/parent", target: { oid: current } } };
  const f = fixture([repo, response(page([stacked, { ...pull, number: 12, baseRef: null }]))]);
  const scan = await scanGithub(f.github, scope);
  assert.deepEqual(scan.items.map(item => [item.number, item.base]), [[11, current]]);
  assert.deepEqual(scan.errors, ["invalid_change"]);
  assert.match(f.queries[0]!.query, /baseRef\s*\{\s*name\s+target\s*\{\s*oid/);
});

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
    mergeHold: false, isDraft: false, reviewDecision: null, verdicts: ["APPROVED@" + head], stale: true, unresolved: 1, ready: false, errors: [] });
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

const approval = { state: "APPROVED", commit: { oid: head } };
const resolved = { isResolved: true };
const largePull = {
  ...pull, updatedAt: "2026-12-22T00:00:00Z",
  latestOpinionatedReviews: page(Array(20).fill(approval), true, "R1"),
  reviewThreads: page(Array(50).fill(resolved), true, "T1"),
};
function continuation(patch = {}, nodePatch = {}) {
  return { data: { node: { id: repo.node_id, nameWithOwner: repo.full_name, pullRequest: {
    number: pull.number, state: "OPEN", updatedAt: largePull.updatedAt, headRefOid: head, baseRefOid: base, baseRef: { name: "main", target: { oid: base } },
    latestOpinionatedReviews: page([approval]), reviewThreads: page([resolved]), ...patch,
  }, ...nodePatch } } };
}

test("nested verdict and thread cursors advance independently before evaluating the exact head", async () => {
  const f = fixture([repo, response(page([largePull], true, "outer")),
    continuation({
      latestOpinionatedReviews: page([{ ...approval, state: "CHANGES_REQUESTED" }]),
      reviewThreads: page(Array(100).fill(resolved), true, "T2"),
    }),
    continuation({ latestOpinionatedReviews: undefined, reviewThreads: page([{ isResolved: false }]) }),
  ]);
  const scan = await scanGithub(f.github, scope);
  assert.deepEqual(scan.errors, []);
  assert.deepEqual(scan.next, { after: "outer" });
  const item = scan.items[0]!;
  assert.deepEqual(item.errors, []);
  assert.equal(item.ready, false);
  assert.equal(item.unresolved, 1);
  assert.equal(item.verdicts?.length, 21);
  assert.ok(item.verdicts?.includes("CHANGES_REQUESTED@" + head));
  assert.match(f.queries[1]!.query, /baseRef\s*\{\s*name\s+target\s*\{\s*oid/);
  assert.deepEqual(f.queries[1]?.variables, { id: repo.node_id, number: 11, reviews: true, threads: true,
    reviewCursor: "R1", threadCursor: "T1" });
  assert.deepEqual(f.queries[2]?.variables, { id: repo.node_id, number: 11, reviews: false, threads: true,
    reviewCursor: null, threadCursor: "T2" });
  const completed = fixture([repo, response(page([largePull])), continuation({
    latestOpinionatedReviews: page(Array(100).fill(approval)), reviewThreads: page([resolved]),
  })]);
  const goodScan = await scanGithub(completed.github, scope);
  assert.equal(goodScan.items[0]?.verdicts?.length, 120);
  assert.equal(goodScan.items[0]?.ready, true);
});

test("reject stale, mixed, errored or looping review pages and preserve other pull observations", async () => {
  for (const reply of [
    continuation({}, { id: "different" }), continuation({}, { nameWithOwner: "acme/other" }),
    continuation({ headRefOid: base }), continuation({ baseRefOid: head }), continuation({ number: 12 }),
    continuation({ baseRef: null }),
    continuation({ baseRef: { name: "other", target: { oid: base } } }),
    continuation({ baseRef: { name: "main", target: { oid: "c".repeat(40) } } }),
    continuation({ state: "CLOSED" }), continuation({ updatedAt: "2026-12-22T00:00:10Z" }),
    continuation({ reviewThreads: page([], false) }), continuation({ reviewThreads: page([resolved], true, "T1") }),
    { ...continuation(), errors: [{ message: "secret" }] }, new Response("secret", { status: 503 }),
  ]) {
    const f = fixture([repo, response(page([largePull, { ...pull, number: 12 }])), reply]);
    const scan = await scanGithub(f.github, scope);
    assert.deepEqual(scan.items[0]?.errors, ["reviews_truncated", "threads_truncated"]);
    assert.equal(scan.items[0]?.unresolved, null);
    assert.equal(scan.items[0]?.ready, false);
    assert.equal(scan.items[1]?.ready, true);
    assert.doesNotMatch(JSON.stringify(scan), /secret/);
    assert.equal(f.calls.length, 3);
  }
});

test("bounded review continuations retain truncation instead of accepting partial approval", async () => {
  const replies = Array.from({ length: 5 }, (_, n) => continuation({
    latestOpinionatedReviews: page([approval], true, "R" + (n + 2)),
  }));
  const f = fixture([repo, response(page([largePull])), ...replies]);
  const scan = await scanGithub(f.github, scope);
  assert.equal(f.calls.length, 6);
  assert.ok(scan.items[0]?.errors.includes("reviews_truncated"));
  assert.equal(scan.items[0]?.ready, false);
});

test("a discovery page has a shared continuation budget", async () => {
  const pulls = Array.from({ length: 15 }, (_, n) => ({ ...largePull, number: n + 1 }));
  const f = fixture([repo, response(page(pulls)), ...pulls.map(p => continuation({ number: p.number }))]);
  const scan = await scanGithub(f.github, scope);
  assert.equal(f.calls.length, 14);
  assert.equal(scan.items.filter(i => i.ready).length, 12);
  assert.ok(scan.items.slice(12).every(i => i.errors.includes("reviews_truncated") && i.unresolved === null));
});

test("closed PR pagination freezes the window and restarts on reorder or partial data",async()=>{
  const now=new Date("2026-12-23T04:00:00Z");
  const closedAt="2026-12-23T03:58:00Z";
  const row={number:7,state:"CLOSED",headRefName:"branch",headRefOid:head,baseRefOid:base,
    closedAt,updatedAt:closedAt,mergedAt:null,mergeCommit:{oid:base}};
  const closedPage=(changes:unknown, latest=row, errors?:unknown[])=>{
    const result=response(changes,errors);
    return { ...result,data:{node:{...result.data.node,newest:{nodes:[latest]}}} };
  };
  const f=fixture([repo,closedPage(page([row],true,"next")),
    repo,closedPage(page([{...row,number:8},{...row,number:9,closedAt:"2026-12-23T03:49:00Z"}]))]);
  const first=await scanClosures(f.github,scope,now);
  assert.deepEqual(first.items[0]?.terminal,{state:"closed",closedAt,mergeCommit:null});
  assert.equal(first.checkpoint.pending?.after,"next");
  const later=new Date(+now+600_000);
  const next=await scanClosures(f.github,scope,later,first.checkpoint);
  assert.equal(next.checkpoint.since,+now-60_000);
  assert.equal(next.checkpoint.lagging,true);
  const shifted=fixture([repo,closedPage(page([{...row,number:10}]),{...row,number:99})]);
  const drift=await scanClosures(shifted.github,scope,later,first.checkpoint);
  assert.equal(drift.checkpoint.lagging,true);
  assert.equal(drift.checkpoint.since,first.checkpoint.since);
  assert.equal(drift.checkpoint.pending,undefined);
  assert.deepEqual(drift.items.map(i=>i.number),[10]);
  assert.deepEqual(next.items.map(r=>r.number),[8]);
  assert.deepEqual(f.queries.map(q=>q.variables.after),[undefined,"next"]);
  assert.match(f.queries[0]!.query,/states:\[CLOSED,MERGED\]/);
  for (const replies of [
    [{...repo,id:13}], [repo,closedPage(page([{...row,state:"MERGED",mergedAt:closedAt,mergeCommit:null}]))],
    [repo,closedPage(page([{...row,headRefOid:"bad"}]))],[repo,closedPage(page([],true,"next"))],
    [repo,closedPage(page([row]),row,[{path:["node","changes","nodes",0]}])],
    [repo,closedPage(page([row]))], [repo,closedPage(page([{...row,number:8,updatedAt:"2026-12-23T03:59:00Z"}]))], [repo,closedPage(page([row,row]))],
  ]) {
    const invalid=await scanClosures(fixture(replies).github,scope,later,first.checkpoint);
    assert.ok(invalid.error);
    assert.deepEqual(invalid.items,[]);
    assert.equal(invalid.checkpoint.since,first.checkpoint.since);
    assert.equal(invalid.checkpoint.pending,undefined);
  }
});

test("held and incomplete label evidence never produces a candidate or exposes arbitrary names", async () => {
  const names = (values: string[], totalCount = values.length) => ({
    ...page(values.map(name => ({name})), totalCount > values.length), totalCount,
  });
  const labels = [names(["MERGE-TRAIN:HOLD"], 99), names(["untrusted text"]), names(["other"], 100),
    null, { ...names([]), totalCount: 1 }, { ...names([]), nodes: [null], totalCount: 1 }];
  const f = fixture([repo, response(page(labels.map((labels, i) => ({ ...pull, number: 1+i, labels }))))]);
  const result = await scanGithub(f.github, scope);
  assert.match(f.queries[0]!.query, /labels\(first:50\)/);
  assert.deepEqual(result.items.map(row => [row.mergeHold, row.ready]),
    [[true,false],[false,true],[null,false],[null,false],[null,false],[null,false]]);
  assert.ok(result.items.slice(2).every(item => item.errors.includes("labels_unverified")));
  assert.doesNotMatch(JSON.stringify(result), /untrusted text/);
});

test("retains draft changes even if the same commit is already blocked", async () => {
  const blocked = { ...pull, mergeStateStatus: "BEHIND" };
  const f = fixture([repo, response(page([blocked])), repo, response(page([{ ...blocked, isDraft: true }]))]);
  const before = await scanGithub(f.github, scope);
  const after = await scanGithub(f.github, scope);
  assert.deepEqual([before.items[0]?.isDraft, after.items[0]?.isDraft], [false, true]);
  assert.deepEqual([before.items[0]?.ready, after.items[0]?.ready], [false, false]);
});

test("review branch Actions suites fill negative evidence only when rollup is null", async () => {
  const suite = {status:"COMPLETED", conclusion:"FAILURE", branch:{name:branch.name}, commit:{oid:head}};
  async function observe(suites:unknown[], options:{truncated?:boolean, count?:number, partial?:boolean, target?:object}={}) {
    const target = {oid:head, statusCheckRollup:null, ...options.target,
      checkSuites:{totalCount:options.count ?? suites.length, nodes:suites, pageInfo:{hasNextPage:!!options.truncated}}};
    const f = fixture([repo,response(page([{...branch,target}]),options.partial ? [{path:["node","changes","nodes",0,"target","checkSuites"]}] : undefined)]);
    const scan = await scanGithub(f.github,app);
    assert.equal(scan.items.length,1);
    return scan.items[0]!;
  }
  const failed = await observe([suite]);
  assert.equal(failed.ci,"failing");
  assert.equal(failed.ready,false);
  assert.deepEqual(failed.failedChecks,["GitHub Actions"]);
  const running = {...suite,status:"IN_PROGRESS",conclusion:null};
  const pending = await observe([running]);
  assert.equal(pending.ci,"pending");
  assert.equal(pending.ready,false);
  for(const conclusion of ["SUCCESS","CANCELLED"]) {
    const newer = {...suite,conclusion};
    for(const history of [[suite,newer],[newer,suite]]) {
      const item=await observe(history);
      assert.deepEqual([item.ci,item.ready,item.failedChecks],["unknown",false,[]]);
    }
  }
  for(const values of [[suite,running],[running,suite]]) {
    const item=await observe(values);
    assert.deepEqual([item.ci,item.ready,item.failedChecks],["pending",false,[]]);
  }
  assert.equal((await observe([suite,{...suite,conclusion:"TIMED_OUT"}])).ci,"failing");
  for(const rows of [[],[null],[{...suite,branch:null}],[{...suite,branch:{name:"review/other"}}],
    [{...suite,commit:{oid:base}}],[{...suite,conclusion:"SUCCESS"}],[{...suite,conclusion:"SKIPPED"}],
    [{...suite,conclusion:"CANCELLED"}],[suite,{...suite,branch:null,conclusion:"SUCCESS"}]]) {
    const item=await observe(rows);
    assert.equal(item.ci,"unknown");
    assert.equal(item.ready,false);
  }
  assert.equal((await observe([suite],{truncated:true})).ci,"unknown");
  assert.equal((await observe([suite],{count:2})).ci,"unknown");
  assert.equal((await observe([suite],{partial:true})).ci,"unknown");
  assert.equal((await observe([{...suite,conclusion:"TIMED_OUT"}])).ci,"failing");
  assert.equal((await observe([suite],{target:good})).ci,"passing");
});

test("a suite field error cannot hide an independent rollup or mask other errors", async () => {
  const suite = ["target","checkSuites","nodes",0,"branch"];
  const failing = {oid:head,statusCheckRollup:{state:"FAILURE",contexts:page([])}};
  async function observe(target:unknown, ...paths:(string|number)[][]) {
    const errors = paths.map(path=>({path:["node","changes","nodes",0,...path]}));
    const f = fixture([repo,response(page([{...branch,target}]),errors)]);
    return scanGithub(f.github,app);
  }
  const scan = await observe(failing,suite);
  assert.equal(scan.items[0]?.ci,"failing");
  assert.deepEqual(scan.items[0]?.errors,[]);
  assert.deepEqual(scan.errors,[]);
  for (const path of [["compare"],["target","statusCheckRollup"]]) {
    assert.deepEqual((await observe(failing,suite,path)).items[0]?.errors,["graphql_partial"]);
  }
  assert.deepEqual((await observe({oid:head,statusCheckRollup:null},suite)).items[0]?.errors,["graphql_partial"]);
});

test("review branches read a full check page and refuse incomplete evidence", async () => {
  const passing = { name: "unit", status: "COMPLETED", conclusion: "SUCCESS" };
  const failing = { ...passing, name: "late", conclusion: "FAILURE" };
  function item(n: number, more = false, last = passing) {
    const contexts = page([...Array(n - 1).fill(passing), last], more);
    return { ...branch, name: "review/checks-" + n, target: { oid: head, statusCheckRollup: { state: "SUCCESS", contexts } } };
  }
  const f = fixture([repo, response(page([item(61), item(62, false, failing), item(100), item(100, true), item(101)]))]);
  const scan = await scanGithub(f.github, app);
  assert.match(f.queries[0]!.query, /contexts\(first:100\)/);
  assert.deepEqual(scan.items.map(i => i.ready), [true, false, true, false, false]);
  assert.deepEqual(scan.items[1]!.failedChecks, ["late"]);
  assert.deepEqual(scan.items.map(i => i.errors), [[], [], [], ["checks_truncated"], ["checks_unavailable"]]);
});
