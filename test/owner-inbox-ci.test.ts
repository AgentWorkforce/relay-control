import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { parse } from "yaml";

const workflow = parse(readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8"));
const trusted = "github.event_name != 'pull_request' || !github.event.pull_request.head.repo.fork";

test("only a newer PR run can supersede CI for the same PR", () => {
  assert.equal(workflow.concurrency.group, "control-ci-${{ github.event.pull_request.number || github.run_id }}");
  assert.equal(workflow.concurrency["cancel-in-progress"], "${{ github.event_name == 'pull_request' }}");
});

test("required verification fails closed for every dependency except fork parity", () => {
  const job = workflow.jobs.verify;
  assert.equal(job.name, "Typecheck and test");
  assert.equal(job.if, "always()");
  assert.equal(workflow.jobs["owner-inbox-parity"].if, trusted);
  const guard = job.steps[0];
  assert.equal(guard.env.REQUIRE_PARITY, "${{ " + trusted + " }}");
  const dependencies = {
    PARITY_RESULT: "owner-inbox-parity",
    TEST_RESULT: "tests",
    POSTGRES_RESULT: "postgres-suites",
    IMPORT_RESULT: "cloud-import-harness",
  };
  assert.deepEqual([...job.needs].sort(), Object.values(dependencies).sort());
  const green = Object.fromEntries(Object.keys(dependencies).map(key => [key, "success"]));
  function check(overrides: Record<string, string>) {
    return spawnSync("/bin/sh", ["-c", guard.run], {
      env: { ...green, REQUIRE_PARITY: "true", ...overrides },
    }).status;
  }
  assert.equal(check({}), 0);
  const fork = { REQUIRE_PARITY: "false", PARITY_RESULT: "skipped" };
  assert.equal(check(fork), 0);
  for (const [key, id] of Object.entries(dependencies)) {
    assert.equal(guard.env[key], "${{ needs." + id + ".result }}");
    for (const result of ["failure", "cancelled", "skipped", ""]) {
      assert.equal(check({ [key]: result }), 1, key + " " + result);
      if (key !== "PARITY_RESULT") assert.equal(check({ ...fork, [key]: result }), 1);
    }
  }
  const commands = job.steps.map((step: { run?: string }) => step.run);
  assert.ok(commands.includes("npm run typecheck"));
  assert.ok(commands.includes("node --test --test-concurrency=1 test/response-policy-synthetic.test.mjs"));
});

test("parallel Node shards cover the full npm test command exactly once", () => {
  const job = workflow.jobs.tests;
  const shards: string[] = job.strategy.matrix.shard;
  assert.ok(shards.length > 1);
  assert.deepEqual(shards, shards.map((_, i) => (i + 1) + "/" + shards.length));
  assert.equal(job.strategy["fail-fast"], false);
  assert.equal(job["runs-on"], workflow.jobs.verify["runs-on"]);
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const command = job.steps.find((step: { name: string }) => step.name === "Test").run;
  assert.ok(command.includes("--test-shard=${{ matrix.shard }} test/*.test.ts"));
  assert.equal(command.replace("--test-shard=${{ matrix.shard }} ", ""), pkg.scripts.test);
});

test("Control parity checks out the Cloud adapter by full commit hash", () => {
  const workflow = parse(readFileSync(new URL("../.github/workflows/owner-inbox-parity.yml", import.meta.url), "utf8"));
  const peer = workflow.jobs.parity.steps.find((step: { with?: { path?: string } }) => step.with?.path === "peer");
  assert.equal(peer.with.repository, "AgentWorkforce/cloud");
  assert.match(peer.with.ref, /^[0-9a-f]{40}$/u);
});

test("cloud import scope survives deleted base refs and runs on missing history", () => {
  const scope = workflow.jobs["cloud-import-harness"].steps.find((step: {id?:string}) => step.id === "scope");
  assert.equal(scope.env.BASE_SHA, "${{ github.event.pull_request.base.sha }}");
  const sha = "a".repeat(40);
  function decide(base: string, path: string) {
    const probe = spawnSync("bash", ["-ec", [
      'git() { [[ "$*" == "diff --name-only $expected...HEAD" ]] || return 128; echo "$changed_path"; }',
      'GITHUB_OUTPUT=$(mktemp)',
      'trap \'cat "$GITHUB_OUTPUT"; rm -f "$GITHUB_OUTPUT"\' EXIT',
      scope.run,
    ].join("\n")], { env: { EVENT:"pull_request", BASE_SHA:base, expected:sha, changed_path:path } });
    assert.equal(probe.status, 0);
    return probe.stdout.toString().trim().split("\n").at(-1);
  }
  assert.equal(decide(sha, "docs/guide.md"), "run=false");
  assert.equal(decide(sha, "src/config.ts"), "run=true");
  assert.equal(decide("b".repeat(40), "docs/guide.md"), "run=true");
  assert.equal(decide("", "docs/guide.md"), "run=true");
});
