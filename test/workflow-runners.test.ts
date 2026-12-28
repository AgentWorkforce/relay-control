import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { parse } from "yaml";

// Releases, deploys and anything holding a secret or a write token run on GitHub-hosted
// runners. vars.CI_LINUX_RUNNER (which may name a self-hosted runner) selects the runner
// only for secret-free, read-only test jobs that fall back to GitHub-hosted for forks.
const directory = new URL("../.github/workflows/", import.meta.url);
const workflows = Object.fromEntries(readdirSync(directory)
  .filter((name) => name.endsWith(".yml"))
  .map((name) => [name, parse(readFileSync(new URL(name, directory), "utf8"))]));
const forkGuard = "(github.event_name == 'pull_request' && github.event.pull_request.head.repo.fork) && 'ubuntu-latest' || ";

test("CI_LINUX_RUNNER selects only secret-free, read-only, fork-guarded test jobs", () => {
  const selected: string[] = [];
  for (const [name, workflow] of Object.entries(workflows)) {
    const triggers = typeof workflow.on === "string" ? [workflow.on] : Object.keys(workflow.on);
    for (const [id, job] of Object.entries(workflow.jobs as Record<string, Record<string, unknown>>)) {
      if (!JSON.stringify(job["runs-on"] ?? "").includes("CI_LINUX_RUNNER")) continue;
      const where = name + " " + id;
      selected.push(where);
      assert.ok(triggers.includes("pull_request"), where + " is not a test job");
      assert.equal(job["runs-on"], "${{ " + forkGuard + "vars.CI_LINUX_RUNNER || 'ubuntu-latest' }}", where);
      assert.equal(job.environment, undefined, where);
      assert.doesNotMatch(JSON.stringify(job), /secrets\./u, where + " reads a secret");
      const permissions = { ...(workflow.permissions ?? {}), ...((job.permissions as object) ?? {}) };
      for (const [scope, level] of Object.entries(permissions)) assert.notEqual(level, "write", where + " " + scope);
    }
  }
  assert.ok(selected.length > 0);
});

test("release and deploy jobs run on GitHub-hosted runners", () => {
  const release = workflows["release-relay-control-image.yml"].jobs;
  assert.equal(release.validate["runs-on"], "ubuntu-latest");
  assert.equal(release["notify-release-candidate"]["runs-on"], "ubuntu-latest");
  assert.equal(release.publish["runs-on"], "${{ vars.DEPLOY_LINUX_RUNNER || 'ubuntu-latest' }}");
  assert.equal(workflows["agent-deploy.yml"].jobs.deploy["runs-on"], "ubuntu-latest");
});

test("Agent Deploy rejects a moved dispatch ref before deployment", async () => {
  const { spawnSync } = await import("node:child_process");
  const workflow = workflows["agent-deploy.yml"];
  assert.equal(workflow.on.workflow_dispatch.inputs.source_sha.required, true);
  assert.equal(workflow.jobs.deploy.needs, "validate");
  const guard = workflow.jobs.validate.steps[0];
  assert.equal(guard.if, "github.event_name == 'workflow_dispatch'");
  assert.equal(guard.env.SOURCE_SHA, "${{ inputs.source_sha }}");
  const check = (source: string, head: string) => spawnSync("bash", ["-c", guard.run], {
    env: { SOURCE_SHA: source, GITHUB_SHA: head },
  }).status;
  const sha = "a".repeat(40);
  assert.equal(check(sha, sha), 0);
  assert.equal(check(sha, "b".repeat(40)), 1);
  assert.equal(check("", ""), 1);
});
