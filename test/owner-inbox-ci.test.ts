import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { parse } from "yaml";

const workflow = parse(readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8"));
const trusted = "github.event_name != 'pull_request' || !github.event.pull_request.head.repo.fork";

test("a newer run supersedes an older one per PR, and on main in one shared group", () => {
  assert.equal(workflow.concurrency.group,
    "control-ci-${{ github.event.pull_request.number || (github.event_name == 'push' && github.ref == 'refs/heads/main' && 'main') || github.run_id }}");
  assert.equal(workflow.concurrency["cancel-in-progress"],
    "${{ github.event_name == 'pull_request' || (github.event_name == 'push' && github.ref == 'refs/heads/main') }}");
  assert.deepEqual(workflow.on.push.branches, ["main"]);
});

const heavyJobs = ["tests", "postgres-suites", "cloud-import-harness"];

test("only the Node shards and PostgreSQL jobs skip for a docs-only change", () => {
  for (const id of heavyJobs) {
    assert.equal(workflow.jobs[id].needs, "changes", id);
    assert.equal(workflow.jobs[id].if, "needs.changes.outputs.docs_only != 'true'", id);
  }
  assert.equal(workflow.jobs.changes.outputs.docs_only, "${{ steps.scope.outputs.docs_only }}");
  assert.equal(workflow.jobs.changes["runs-on"], workflow.jobs.verify["runs-on"]);
  assert.equal(workflow.jobs["owner-inbox-parity"].needs, undefined);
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
  git("update-ref", "refs/remotes/origin/main", base);
  const pr = (files: Record<string, string | null>) => {
    git("checkout", "-q", "--detach", base);
    commit(files);
    return run({ EVENT: "pull_request", BASE_REF: "main" });
  };
  const docsOnly = "docs_only=true";
  const full = "docs_only=false";
  assert.equal(pr({ "CHANGELOG.md": "y\n" }), docsOnly);
  assert.equal(pr({ "docs/guide.md": "y\n", "docs/specs/plan.md": "y\n", "AGENTS.md": "y\n" }), docsOnly);
  assert.equal(pr({ "examples/demo/README.md": "y\n", "scripts/cloud-import/README.md": "y\n" }), docsOnly);
  assert.equal(pr({ "docs/old.md": null }), docsOnly);
  // README.md ships in the npm package and the image.
  assert.equal(pr({ "README.md": "y\n" }), full);
  assert.equal(pr({ "README.md": null }), full);
  assert.equal(pr({ "docs/guide.md": "y\n", "README.md": "y\n" }), full);
  for (const file of ["src/a.ts", "docs/specs/x.schema.json", "docs/openapi.yaml", "agent-rules/sections/s.md",
    "agent/lead-prompt.md", "test/fixtures/x/README.md", ".github/x.md", "src/identity/NOTE.md", "package.json"]) {
    assert.equal(pr({ "docs/guide.md": "y\n", [file]: "z\n" }), full, file);
  }
  // A rename out of code must not look like a new Markdown file.
  git("checkout", "-q", "--detach", base);
  mkdirSync(join(git("rev-parse", "--show-toplevel"), "docs"), { recursive: true });
  git("mv", "src/a.ts", "docs/a.md");
  git("commit", "-q", "-m", "mv");
  assert.equal(run({ EVENT: "pull_request", BASE_REF: "main" }), full);
  // No change at all, or a base that cannot be found, takes the full run.
  git("checkout", "-q", "--detach", base);
  assert.equal(run({ EVENT: "pull_request", BASE_REF: "main" }), full);
  assert.equal(run({ EVENT: "pull_request", BASE_REF: "missing" }), full);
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

test("a stale main run re-runs the main tip's run when it superseded it", (t) => {
  const job = workflow.jobs["requeue-tip"];
  assert.equal(job.if, "github.event_name == 'push' && github.ref == 'refs/heads/main'");
  assert.deepEqual(job.permissions, { contents: "read", actions: "write" });
  assert.ok(!workflow.jobs.verify.needs.includes("requeue-tip"));
  const root = mkdtempSync(join(tmpdir(), "ci-requeue-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const sha = "a".repeat(40);
  const tip = "b".repeat(40);
  // gh stub: answers from files and logs every call; sleep is a no-op.
  writeFileSync(join(root, "gh"), `#!/bin/sh
echo "$*" >> "${root}/calls"
case "$*" in
  "api repos/o/r/commits/main "*) cat "${root}/tip" ;;
  "api repos/o/r/compare/"*) cat "${root}/relation" ;;
  "api repos/o/r/actions/workflows/ci.yml/runs?"*)
    n=$(grep -c workflows "${root}/calls"); line=$(sed -n "\${n}p" "${root}/runs"); [ -n "$line" ] || line=$(tail -n 1 "${root}/runs"); echo "$line" ;;
  "run rerun "*) ;;
  *) echo "unexpected gh $*" >&2; exit 1 ;;
esac
`, { mode: 0o755 });
  writeFileSync(join(root, "sleep"), "#!/bin/sh\n", { mode: 0o755 });
  function run(head: string, relation: string, runs: string[]) {
    writeFileSync(join(root, "calls"), "");
    writeFileSync(join(root, "tip"), head + "\n");
    writeFileSync(join(root, "relation"), relation + "\n");
    writeFileSync(join(root, "runs"), runs.join("\n") + "\n");
    const r = spawnSync("bash", ["--noprofile", "--norc", "-eo", "pipefail", "-c", job.steps[0].run], {
      encoding: "utf8", env: { ...process.env, PATH: root + ":" + process.env.PATH, REPOSITORY: "o/r", SHA: sha },
    });
    assert.equal(r.status, 0, r.stderr + r.stdout);
    return readFileSync(join(root, "calls"), "utf8").split("\n").filter(Boolean);
  }
  const reruns = (calls: string[]) => calls.filter((call) => call.startsWith("run rerun"));
  assert.deepEqual(run(sha, "identical", []).length, 1);
  assert.deepEqual(reruns(run(tip, "diverged", ["9 completed cancelled"])), []);
  assert.deepEqual(reruns(run(tip, "behind", ["9 completed cancelled"])), []);
  assert.deepEqual(reruns(run(tip, "ahead", ["  "])), []);
  assert.deepEqual(reruns(run(tip, "ahead", ["9 completed success"])), []);
  assert.deepEqual(reruns(run(tip, "ahead", ["9 completed failure"])), []);
  assert.deepEqual(reruns(run(tip, "ahead", ["9 completed cancelled"])), ["run rerun 9 --repo o/r"]);
  assert.deepEqual(reruns(run(tip, "ahead", ["9 in_progress ", "9 in_progress ", "9 completed cancelled"])),
    ["run rerun 9 --repo o/r"]);
  assert.deepEqual(reruns(run(tip, "ahead", ["9 in_progress "])), []);
  const query = run(tip, "ahead", ["9 completed success"]).find((call) => call.includes("workflows"))!;
  assert.match(query, new RegExp("branch=main&event=push&head_sha=" + tip + "&per_page=1"));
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
