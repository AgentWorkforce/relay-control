import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { parse } from "yaml";
import { shardArgs } from "../scripts/node-test-shard.js";

const workflow = parse(readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8"));
const trusted = "github.event_name != 'pull_request' || !github.event.pull_request.head.repo.fork";

test("only a newer PR run can supersede CI for the same PR", () => {
  assert.equal(workflow.concurrency.group, "control-ci-${{ github.event.pull_request.number || github.run_id }}");
  assert.equal(workflow.concurrency["cancel-in-progress"], "${{ github.event_name == 'pull_request' }}");
});

const heavyJobs = ["tests", "postgres-suites", "cloud-import-harness"];

test("first attempts share only per-lane main queues, never interrupting a running job", () => {
  assert.equal(workflow.jobs.changes.outputs.main_queue, "${{ steps.tip.outputs.main_queue }}");
  assert.equal(workflow.jobs.changes.concurrency, undefined);
  assert.equal(workflow.jobs.verify.concurrency, undefined);
  const lanes = { "owner-inbox-parity": "parity", tests: "node-${{ matrix.shard }}",
    "postgres-suites": "pg", "cloud-import-harness": "import" };
  for (const [id, lane] of Object.entries(lanes)) {
    assert.deepEqual(workflow.jobs[id].concurrency, {
      group: "control-ci-" + lane + "-${{ github.run_attempt == '1' && needs.changes.outputs.main_queue == 'true' && 'main' || github.run_id }}",
      "cancel-in-progress": false,
    });
  }
});

test("late main pushes fail before queue admission, unknown tips run in isolation", (t) => {
  const step = workflow.jobs.changes.steps.at(-1);
  assert.equal(step.id, "tip");
  assert.equal(step.if, "github.event_name == 'push' && github.ref == 'refs/heads/main' && github.run_attempt == '1'");
  assert.equal(step.env.SHA, "${{ github.sha }}");
  const root = mkdtempSync(join(tmpdir(), "ci-tip-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const output = join(root, "output");
  const sha = "a".repeat(40);
  function admit(tip: string, code = 0) {
    writeFileSync(output, "");
    const probe = spawnSync("bash", ["-ec", [
      'gh() { [[ "$*" == "api repos/o/r/git/ref/heads/main --jq .object.sha" ]] || return 1; echo "$tip"; return "$code"; }',
      step.run,
    ].join("\n")], { env: { SHA: sha, REPOSITORY: "o/r", GITHUB_OUTPUT: output, tip, code: String(code) } });
    return [probe.status, readFileSync(output, "utf8").trim()];
  }
  assert.deepEqual(admit(sha), [0, "main_queue=true"]);
  assert.deepEqual(admit("b".repeat(40)), [1, ""]);
  assert.deepEqual(admit(""), [0, ""]);
  assert.deepEqual(admit(sha, 1), [0, ""]);
});

test("only the Node shards and PostgreSQL jobs skip for a docs-only change", () => {
  for (const id of heavyJobs) {
    assert.equal(workflow.jobs[id].needs, "changes", id);
    assert.equal(workflow.jobs[id].if, "needs.changes.outputs.docs_only != 'true'", id);
  }
  assert.equal(workflow.jobs.changes.outputs.docs_only, "${{ steps.scope.outputs.docs_only }}");
  assert.equal(workflow.jobs.changes["runs-on"], workflow.jobs.verify["runs-on"]);
  assert.equal(workflow.jobs["owner-inbox-parity"].needs, "changes");
});

test("required verification fails closed for every dependency except fork parity and docs-only skips", () => {
  const job = workflow.jobs.verify;
  assert.equal(job.name, "Typecheck and test");
  assert.equal(job.if, "always()");
  assert.equal(workflow.jobs["owner-inbox-parity"].if, trusted);
  const guard = job.steps[0];
  assert.equal(guard.env.REQUIRE_PARITY, "${{ " + trusted + " }}");
  assert.equal(guard.env.DOCS_ONLY, "${{ needs.changes.outputs.docs_only == 'true' }}");
  const dependencies = {
    CHANGES_RESULT: "changes",
    PARITY_RESULT: "owner-inbox-parity",
    TEST_RESULT: "tests",
    POSTGRES_RESULT: "postgres-suites",
    IMPORT_RESULT: "cloud-import-harness",
  };
  const skippable = new Set(["TEST_RESULT", "POSTGRES_RESULT", "IMPORT_RESULT"]);
  assert.deepEqual([...job.needs].sort(), Object.values(dependencies).sort());
  const green = Object.fromEntries(Object.keys(dependencies).map(key => [key, "success"]));
  function check(overrides: Record<string, string>) {
    return spawnSync("/bin/sh", ["-c", guard.run], {
      env: { ...green, REQUIRE_PARITY: "true", DOCS_ONLY: "false", ...overrides },
    }).status;
  }
  assert.equal(check({}), 0);
  const fork = { REQUIRE_PARITY: "false", PARITY_RESULT: "skipped" };
  assert.equal(check(fork), 0);
  const docs = { DOCS_ONLY: "true", TEST_RESULT: "skipped", POSTGRES_RESULT: "skipped", IMPORT_RESULT: "skipped" };
  assert.equal(check(docs), 0);
  assert.equal(check({ ...docs, ...fork }), 0);
  assert.equal(check({ DOCS_ONLY: "true" }), 0);
  for (const [key, id] of Object.entries(dependencies)) {
    assert.equal(guard.env[key], "${{ needs." + id + ".result }}");
    for (const result of ["failure", "cancelled", "skipped", ""]) {
      assert.equal(check({ [key]: result }), 1, key + " " + result);
      if (key !== "PARITY_RESULT") assert.equal(check({ ...fork, [key]: result }), 1);
      const allowed = skippable.has(key) && result === "skipped";
      assert.equal(check({ ...docs, [key]: result }), allowed ? 0 : 1, "docs-only " + key + " " + result);
    }
  }
  const commands = job.steps.map((step: { run?: string }) => step.run);
  assert.ok(commands.includes("npm run typecheck"));
  assert.ok(commands.includes("node --test --test-concurrency=1 test/response-policy-synthetic.test.mjs"));
  assert.ok(commands.includes("node --test --test-concurrency=1 test/core-observation-enrollment.test.mjs"));
});

// Runs the real classifier step in a scratch repository, the way the runner's bash does.
function classifier(t: TestContext) {
  const step = workflow.jobs.changes.steps.find((s: { id?: string }) => s.id === "scope");
  const root = mkdtempSync(join(tmpdir(), "ci-docs-only-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const repo = join(root, "repo");
  const bin = join(root, "bin");
  mkdirSync(repo);
  mkdirSync(bin);
  const gitEnv = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
  const git = (...args: string[]) => {
    const r = spawnSync("git", ["-c", "user.name=ci", "-c", "user.email=ci@example.com", ...args],
      { cwd: repo, env: gitEnv, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  git("init", "-q", "-b", "main");
  const commit = (files: Record<string, string | null>) => {
    for (const [file, text] of Object.entries(files)) {
      if (text === null) git("rm", "-q", file);
      else {
        mkdirSync(dirname(join(repo, file)), { recursive: true });
        writeFileSync(join(repo, file), text);
        git("add", file);
      }
    }
    git("commit", "-q", "-m", "c");
    return git("rev-parse", "HEAD");
  };
  const base = commit({ "src/a.ts": "export {};\n", "README.md": "x\n", "docs/old.md": "x\n" });
  function run(env: Record<string, string>, gh?: string) {
    const output = join(root, "output");
    writeFileSync(output, "");
    writeFileSync(join(bin, "gh"), gh ?? "#!/bin/sh\nexit 1\n", { mode: 0o755 });
    const r = spawnSync("bash", ["--noprofile", "--norc", "-eo", "pipefail", "-c", step.run], {
      cwd: repo, encoding: "utf8",
      env: { ...gitEnv, PATH: bin + ":" + process.env.PATH, GITHUB_OUTPUT: output, REPOSITORY: "o/r", ...env },
    });
    assert.equal(r.status, 0, r.stderr + r.stdout);
    return readFileSync(output, "utf8").trim();
  }
  return { git, commit, base, run };
}

test("docs-only classification of a pull request", (t) => {
  const { git, commit, base, run } = classifier(t);
  assert.equal(workflow.jobs.changes.steps[1].env.BASE_SHA, "${{ github.event.pull_request.base.sha }}");
  const pr = (files: Record<string, string | null>) => {
    git("checkout", "-q", "--detach", base);
    commit(files);
    return run({ EVENT: "pull_request", BASE_SHA: base });
  };
  const docsOnly = "docs_only=true";
  const full = "docs_only=false";
  assert.equal(pr({ "docs/name.md\nother.md": "z" }), full);
  assert.equal(pr({ "CHANGELOG.md": "y\n" }), docsOnly);
  assert.equal(pr({ "docs/guide.md": "y\n", "docs/specs/plan.md": "y\n", "AGENTS.md": "y\n" }), docsOnly);
  assert.equal(pr({ "scripts/cloud-import/README.md": "y\n" }), docsOnly);
  assert.equal(pr({ "docs/old.md": null }), docsOnly);
  // README.md ships in the npm package and the image.
  assert.equal(pr({ "README.md": "y\n" }), full);
  assert.equal(pr({ "README.md": null }), full);
  assert.equal(pr({ "docs/guide.md": "y\n", "README.md": "y\n" }), full);
  for (const file of ["src/a.ts", "docs/specs/x.schema.json", "docs/openapi.yaml", "agent-rules/sections/s.md",
    "agent/lead-prompt.md", "examples/demo/README.md", "test/fixtures/x/README.md", ".github/x.md", "src/identity/NOTE.md", "package.json"]) {
    assert.equal(pr({ "docs/guide.md": "y\n", [file]: "z\n" }), full, file);
  }
  // A rename out of code must not look like a new Markdown file.
  git("checkout", "-q", "--detach", base);
  mkdirSync(join(git("rev-parse", "--show-toplevel"), "docs"), { recursive: true });
  git("mv", "src/a.ts", "docs/a.md");
  git("commit", "-q", "-m", "mv");
  assert.equal(run({ EVENT: "pull_request", BASE_SHA: base }), full);
  // No change at all, or a base that cannot be found, takes the full run.
  git("checkout", "-q", "--detach", base);
  assert.equal(run({ EVENT: "pull_request", BASE_SHA: base }), full);
  commit({ "docs/guide.md": "z" });
  assert.equal(run({ EVENT: "pull_request", BASE_SHA: "0".repeat(40) }), full);
  assert.equal(run({ EVENT: "pull_request", BASE_SHA: "" }), full);
});

test("docs-only classification of a main push compares with the newest successful ancestor", (t) => {
  const { commit, base, run } = classifier(t);
  const code = commit({ "src/a.ts": "export const a = 1;\n" });
  const docs = commit({ "docs/guide.md": "y\n" });
  const push = (...shas: string[]) =>
    run({ EVENT: "push" }, "#!/bin/sh\nprintf '%s\\n' " + shas.join(" ") + "\n");
  const unrelated = "0".repeat(40);
  // The code commit's own run was cancelled: diffing from base still sees src/.
  assert.equal(push(unrelated, base), "docs_only=false");
  assert.equal(push(code), "docs_only=true");
  assert.equal(push(unrelated, code, base), "docs_only=true");
  assert.equal(push(docs), "docs_only=false");
  assert.equal(push(unrelated), "docs_only=false");
  assert.equal(push(), "docs_only=false");
  assert.equal(run({ EVENT: "push" }), "docs_only=false");
});

test("parallel Node shards cover the full npm test command exactly once", () => {
  const job = workflow.jobs.tests;
  const shards: string[] = job.strategy.matrix.shard;
  assert.equal(shards.length, 11);
  assert.deepEqual(shards, shards.map((_, i) => (i + 1) + "/" + shards.length));
  assert.equal(job.strategy["fail-fast"], false);
  assert.equal(job["runs-on"], workflow.jobs.verify["runs-on"]);
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const command = job.steps.find((step: { name: string }) => step.name === "Test").run;
  assert.equal(command, "node --import tsx scripts/node-test-shard.ts ${{ matrix.shard }} test/*.test.ts");
  const files = readdirSync(new URL("./", import.meta.url))
    .filter(name => !name.startsWith(".") && name.endsWith(".test.ts")).map(name => "test/" + name);
  for (const input of [files, [...files, "test/new suite.test.ts"]]) {
    const all = shards.flatMap(shard => {
      const args = shardArgs(shard, input);
      assert.deepEqual(args, shardArgs(shard, [...input].reverse()));
      const first = args.findIndex(arg => arg.startsWith("test/"));
      assert.ok(first > 0);
      assert.equal(args[0], "--liftoff-only");
      assert.equal(["node", ...args.slice(1, first), "test/*.test.ts"].join(" "), pkg.scripts.test);
      return args.slice(first);
    });
    assert.deepEqual(all.sort(), [...input].sort());
  }
});

test("mixed PostgreSQL and PGlite suites use the same baseline Wasm compiler as Node shards", () => {
  const runner = readFileSync(new URL("../scripts/test-postgres-suites.sh", import.meta.url), "utf8");
  assert.ok(runner.includes('if ! TEST_DATABASE_URL="$base/$db" node --liftoff-only --import tsx --test --test-concurrency=1 "$file"; then'));
});

test("weighted shards separate expensive suites and reject invalid ranges", () => {
  const files = ["test/connect.test.ts", "test/new.test.ts", "test/owner-delegates.test.ts"];
  for (const shard of ["1/2", "2/2"]) {
    assert.equal(shardArgs(shard, files).filter(file => file === files[0] || file === files[2]).length, 1);
  }
  assert.throws(() => shardArgs("1/2", [...files, files[0]!]), /unique/);
  assert.throws(() => shardArgs("1/2", [...files, "--test-only"]), /unique/);
  for (const shard of ["", "1/0", "0/2", "3/2", "1/4", "1/2-extra"]) {
    assert.throws(() => shardArgs(shard, files), /nonempty Node test shard/);
  }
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

test("parity uses the committed Control engine and restores Node 22 for Cloud", t => {
  const { steps } = parse(readFileSync(new URL("../.github/workflows/owner-inbox-parity.yml", import.meta.url), "utf8")).jobs.parity;
  const i = steps.findIndex((step: { id?: string }) => step.id === "control_runtime");
  assert.ok(i > 0);
  const change = (version: number | string) => ({
    uses: "actions/setup-node@v4", if: "steps.control_runtime.outputs.use24 == 'true'", with: { "node-version": version },
  });
  assert.deepEqual(steps[i + 1], change(">=24.5.0 <25"));
  assert.match(steps[i + 2].run, /cd "\$CONTROL_DIR"/);
  assert.deepEqual(steps[i + 3], change(22));
  assert.match(steps[i + 4].run, /cd "\$CLOUD_DIR"/);
  const dir = mkdtempSync(join(tmpdir(), "control-runtime-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const output = join(dir, "result");
  function select(engine: string, locked = engine) {
    writeFileSync(output, "");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ engines: { node: engine } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ packages: { "": { engines: { node: locked } } } }));
    const result = spawnSync("bash", ["-ec", steps[i].run], {
      env: { PATH: process.env.PATH, CONTROL_DIR: dir, GITHUB_OUTPUT: output },
    });
    return [result.status, readFileSync(output, "utf8").trim()];
  }
  assert.deepEqual(select(">=22"), [0, "use24=false"]);
  assert.deepEqual(select(">=24.5.0"), [0, "use24=true"]);
  assert.deepEqual(select(">=24.5.0", ">=22"), [1, ""]);
  assert.deepEqual(select(">=24"), [1, ""]);
});
