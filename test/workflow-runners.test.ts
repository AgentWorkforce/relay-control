import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { parse } from "yaml";

const directory = new URL("../.github/workflows/", import.meta.url);
const workflows = Object.fromEntries(readdirSync(directory)
  .filter((name) => name.endsWith(".yml"))
  .map((name) => [name, parse(readFileSync(new URL(name, directory), "utf8"))]));

// vars.CI_TEST_RUNNER overrides the Blacksmith runner of the PostgreSQL jobs. It may only
// select secret-free, read-only test jobs that fall back to GitHub-hosted for forks.
test("CI_TEST_RUNNER selects only the secret-free, read-only, fork-guarded PostgreSQL jobs", () => {
  const selected: string[] = [];
  for (const [name, workflow] of Object.entries(workflows)) {
    const triggers = typeof workflow.on === "string" ? [workflow.on] : Object.keys(workflow.on);
    for (const [id, job] of Object.entries(workflow.jobs as Record<string, Record<string, unknown>>)) {
      if (!JSON.stringify(job["runs-on"] ?? "").includes("CI_TEST_RUNNER")) continue;
      const where = name + " " + id;
      selected.push(where);
      assert.ok(triggers.includes("pull_request"), where + " is not a test job");
      assert.equal(job["runs-on"], "${{ (github.event_name == 'pull_request' && github.event.pull_request.head.repo.fork)"
        + " && 'ubuntu-24.04' || vars.CI_TEST_RUNNER || 'blacksmith-4vcpu-ubuntu-2404' }}", where);
      assert.equal(job.environment, undefined, where);
      assert.doesNotMatch(JSON.stringify([workflow.env ?? {}, job]), /\bsecrets\b/u, where + " reads a secret");
      for (const permissions of [workflow.permissions, job.permissions ?? {}]) {
        assert.equal(typeof permissions, "object", where + " needs an explicit permissions map");
        for (const [scope, level] of Object.entries(permissions)) assert.notEqual(level, "write", where + " " + scope);
      }
    }
  }
  assert.deepEqual(selected.sort(), ["ci.yml cloud-import-harness", "ci.yml postgres-suites"]);
});
