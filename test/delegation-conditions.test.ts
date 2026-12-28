import assert from "node:assert/strict";
import test, { afterEach, beforeEach } from "node:test";
import { ciGreen, evaluateConditions, latestStatuses, reviewsApproved } from "../src/delegation/conditions.js";
import { createGithubReader } from "../src/delegation/github.js";
import { gateRedeemStatus } from "../src/delegation/gates.js";
import { setDelegationLogSinkForTesting } from "../src/delegation/observe.js";
import type { Condition } from "../src/delegation/scope.js";
import { githubPull, HEAD } from "./support/github-pull.js";

const MERGE = { class: "merge" as const, target: "acme/web#7" };
const ALL: Condition[] = [{ type: "ci_green" }, { type: "head_sha", sha: HEAD }, { type: "mergeable" }, { type: "reviews_approved", min: 1 }];
const lines: string[] = [];
beforeEach(() => { lines.length = 0; setDelegationLogSinkForTesting((_level, line) => { lines.push(line); }); });
afterEach(() => setDelegationLogSinkForTesting(null));

function judge(github: ReturnType<typeof githubPull>, conditions: Condition[] = ALL,
  token: () => Promise<string | null> = async () => "ghs_test", action: Parameters<typeof evaluateConditions>[0] = MERGE) {
  return evaluateConditions(action, conditions, () => createGithubReader({ fetchImpl: github.fetchImpl, token }), new Date());
}

test("every PR condition is met when GitHub reports it, on one head, for merge and pr_ops targets", async () => {
  const github = githubPull();
  assert.deepEqual(await judge(github), { kind: "met", headSha: HEAD });
  assert.ok(github.state.calls.every(call => call.authorization === "Bearer ghs_test"));
  assert.equal(github.state.calls.filter(call => call.path.endsWith("/pulls/7")).length, 2);
  assert.deepEqual(await judge(github, ALL, async () => "t", { class: "pr_ops", target: "acme/web#7:close" }), { kind: "met", headSha: HEAD });
});

test("each condition GitHub does not report true is named as unmet", async () => {
  const cases: Array<[Condition, (github: ReturnType<typeof githubPull>) => void]> = [
    [{ type: "ci_green" }, github => { github.state.runs[0]!.conclusion = "failure"; }],
    [{ type: "ci_green" }, github => { github.state.runs[0]!.app.id = 1; }],
    [{ type: "ci_green" }, github => { github.state.mergeRuns = [{ name: "build", status: "completed", conclusion: "failure", app: { id: 15368 } }]; }],
    [{ type: "head_sha", sha: HEAD }, github => { github.state.pull.head.sha = "d".repeat(40); }],
    [{ type: "mergeable" }, github => { github.state.pull.mergeable = null; }],
    [{ type: "reviews_approved", min: 1 }, github => { github.state.reviews[0]!.author_association = "CONTRIBUTOR"; }],
    [{ type: "reviews_approved", min: 1 }, github => { github.state.reviews[0]!.commit_id = "d".repeat(40); }],
  ];
  for (const [condition, change] of cases) {
    const github = githubPull();
    change(github);
    assert.deepEqual(await judge(github, [condition]), { kind: "unmet", unmet: [condition] }, JSON.stringify(condition));
  }
});

test("a read GitHub refuses, and one it cannot answer, are told apart and never condition_unavailable", async () => {
  const expect = async (reason: string, change: (github: ReturnType<typeof githubPull>) => void, token?: () => Promise<string | null>) => {
    const github = githubPull();
    change(github);
    const result = await judge(github, ALL, token);
    assert.equal(result.kind, "unavailable");
    assert.equal(result.reason, reason);
    assert.equal(result.diagnostic?.stage, "github_pull");
    assert.equal(result.diagnostic.code, github.state.status === 404 || github.state.privateToken ? "pull_not_found" : "unavailable");
    assert.doesNotMatch(JSON.stringify(result), /ghs_|acme/);
  };
  for (const status of [401, 403, 404]) await expect("github_no_access", github => { github.state.status = status; });
  for (const status of [301, 429, 500, 503]) await expect("github_unavailable", github => { github.state.status = status; });
  // A rate limit can be a 403: retry, do not send anyone to fix a connection.
  await expect("github_unavailable", github => { github.state.status = 403; github.state.headers = { "x-ratelimit-remaining": "0" }; });
  await expect("github_unavailable", github => { github.state.status = 403; github.state.headers = { "retry-after": "60" }; });
  // A private repository with no connection; a connection that cannot give a token.
  await expect("github_no_access", github => { github.state.privateToken = "ghs_other"; }, async () => null);
  const broken = githubPull();
  const unresolved = await judge(broken, ALL, async () => { throw new Error("ghs_secret"); });
  assert.equal(unresolved.kind, "unavailable");
  assert.equal(unresolved.reason, "github_unavailable");
  assert.equal(unresolved.diagnostic?.code, "installation_unresolved");
  assert.doesNotMatch(JSON.stringify(unresolved), /ghs_secret/);
  assert.equal(broken.state.calls.length, 0, "never falls back to the public API");
  assert.doesNotMatch(lines.join("\n"), /ghs_|acme/);
  assert.match(lines.at(-1)!, /"step":"connection_token"/);
  // How a release gate answers them: retry an outage, stop on a refusal.
  assert.equal(gateRedeemStatus({ ok: false, reason: "github_unavailable" }), 503);
  assert.equal(gateRedeemStatus({ ok: false, reason: "github_no_access" }), 403);
});

test("an incomplete answer is never read as an empty list", async () => {
  const pages = (path: string) => (github: ReturnType<typeof githubPull>) => { github.state.answers.set(path, () => ({})); };
  for (const path of ["/rules/branches/main", `/commits/${HEAD}/check-runs`, `/commits/${HEAD}/status`, "/pulls/7/reviews", "/pulls/7", "/branches/main"]) {
    const github = githubPull();
    pages(path)(github);
    const result = await judge(github);
    assert.equal(result.kind, "unavailable");
    assert.equal(result.reason, "github_unavailable");
    assert.equal(result.diagnostic?.code, path === "/pulls/7" ? "unavailable" : undefined, path);
  }
  const hidden = githubPull();
  hidden.state.answers.set("/branches/main", () => ({ protected: true, protection: { enabled: true } }));
  assert.deepEqual(await judge(hidden), { kind: "unavailable", reason: "github_unavailable" });
  const endless = githubPull();
  endless.state.answers.set("/pulls/7/reviews", () => Array.from({ length: 100 }, () => endless.state.reviews[0]));
  assert.deepEqual(await judge(endless), { kind: "unavailable", reason: "github_unavailable" });
  // A plan without rulesets has no rules; any other 403 there is a refused read.
  const free = githubPull();
  free.state.answers.set("/rules/branches/main", () => Response.json(
    { message: "Upgrade to GitHub Pro or make this repository public to enable this feature." }, { status: 403 }));
  assert.equal((await judge(free)).kind, "met");
  free.state.answers.set("/rules/branches/main", () => Response.json({ message: "Resource not accessible by integration" }, { status: 403 }));
  assert.deepEqual(await judge(free), { kind: "unavailable", reason: "github_no_access" });
});

test("a ruleset's required check counts like classic protection's", async () => {
  const github = githubPull();
  github.state.answers.set("/rules/branches/main", () => [{ type: "required_status_checks",
    parameters: { required_status_checks: [{ context: "e2e", integration_id: 15368 }] } }]);
  assert.equal((await judge(github, [{ type: "ci_green" }])).kind, "unmet");
  github.state.runs.push({ name: "e2e", status: "completed", conclusion: "success", app: { id: 15368 } });
  assert.equal((await judge(github, [{ type: "ci_green" }])).kind, "met");
});

test("without a connection a public PR is judged, but a hidden membership is not called a missing approval", async () => {
  const github = githubPull();
  assert.deepEqual(await judge(github, ALL, async () => null), { kind: "met", headSha: HEAD });
  assert.ok(github.state.calls.every(call => call.authorization === null));
  github.state.reviews[0]!.author_association = "CONTRIBUTOR";
  assert.deepEqual(await judge(github, ALL, async () => null), { kind: "unavailable", reason: "github_no_access" });
  github.state.reviews = [];
  assert.deepEqual(await judge(github, ALL, async () => null), { kind: "unmet", unmet: [{ type: "reviews_approved", min: 1 }] });
});

test("a PR that moves while it is read is not authorized", async () => {
  for (const moved of [{ head: { sha: "d".repeat(40) } }, { base: { ref: "main", sha: "e".repeat(40) } }, { merge_commit_sha: "f".repeat(40) }]) {
    const github = githubPull();
    let reads = 0;
    github.state.answers.set("/pulls/7", () => ++reads === 1 ? github.state.pull : { ...github.state.pull, ...moved });
    assert.deepEqual(await judge(github), { kind: "unavailable", reason: "condition_unavailable" });
  }
});

test("GitHub is not asked without a PR condition, before not_before, or for a target that is no PR", async () => {
  const github = githubPull();
  const early: Condition = { type: "not_before", at: new Date(Date.now() + 60_000).toISOString() };
  assert.deepEqual(await judge(github, []), { kind: "met" });
  assert.deepEqual(await judge(github, [...ALL, early]), { kind: "unmet", unmet: [early] });
  assert.deepEqual(await judge(github, ALL, async () => null, { class: "deploy", target: "web:staging" }),
    { kind: "unavailable", reason: "condition_unavailable" });
  assert.deepEqual(await evaluateConditions(MERGE, ALL, undefined, new Date()), { kind: "unavailable", reason: "condition_unavailable" });
  assert.equal(github.state.calls.length, 0);
});

test("one deadline covers a GitHub that never answers", async () => {
  const hang = ((_url: unknown, init?: RequestInit) => new Promise((_resolve, reject) => {
    init!.signal!.addEventListener("abort", () => reject(init!.signal!.reason));
  })) as typeof fetch;
  // Keeps the process alive: the abort timer alone does not.
  const alive = setTimeout(() => undefined, 5_000);
  try {
    const result = await evaluateConditions(MERGE, ALL, () => createGithubReader({ fetchImpl: hang, token: async () => null, timeoutMs: 20 }), new Date());
    assert.equal(result.kind, "unavailable");
    assert.equal(result.reason, "github_unavailable");
    assert.equal(result.diagnostic?.code, "unavailable");
  } finally { clearTimeout(alive); }
});

test("ci_green and reviews_approved, as Cloud", () => {
  const run = (name: string, conclusion: string | null, appId: number | null = null) =>
    ({ name, status: conclusion ? "completed" : "in_progress", conclusion, appId });
  const status = (context: string, state: string, id = 1) => ({ context, state, updatedAt: null, id });
  const build = [{ context: "build", appId: null }];
  assert.equal(ciGreen({ required: [], runs: [], statuses: [] }), false, "nothing reported yet");
  assert.equal(ciGreen({ required: [], runs: [run("x", "skipped"), run("y", "neutral")], statuses: [] }), true);
  assert.equal(ciGreen({ required: [], runs: [run("x", "success")], statuses: [status("old", "failure")] }), false);
  assert.equal(ciGreen({ required: build, runs: [], statuses: [status("build", "success")] }), true);
  assert.equal(ciGreen({ required: build, runs: [run("build", "success"), run("build", null)], statuses: [] }), false);
  assert.equal(ciGreen({ required: build, runs: [run("other", "success")], statuses: [] }), false);
  assert.equal(ciGreen({ required: [{ context: "build", appId: 5 }], runs: [], statuses: [status("build", "success")] }), false);
  assert.deepEqual(latestStatuses([status("a", "failure", 1), status("a", "success", 2)]).map(item => item.state), ["success"]);

  const review = (login: string, state: string, extra: object = {}) => ({ login, state, commitId: HEAD, association: "MEMBER", bot: false, ...extra });
  assert.equal(reviewsApproved([review("a", "APPROVED")], HEAD, 1), "yes");
  assert.equal(reviewsApproved([review("a", "APPROVED"), review("a", "COMMENTED")], HEAD, 1), "yes");
  assert.equal(reviewsApproved([review("a", "APPROVED")], HEAD, 2), "no");
  assert.equal(reviewsApproved([review("a", "APPROVED"), review("b", "CHANGES_REQUESTED", { association: "NONE" })], HEAD, 1), "no");
  assert.equal(reviewsApproved([review("a", "CHANGES_REQUESTED"), review("a", "APPROVED")], HEAD, 1), "yes");
  assert.equal(reviewsApproved([review("a", "APPROVED", { bot: true })], HEAD, 1), "no");
  assert.equal(reviewsApproved([review("a", "APPROVED", { association: "CONTRIBUTOR" })], HEAD, 1), "unknown");
});
