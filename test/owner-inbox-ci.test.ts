import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { parse } from "yaml";

test("trusted Control verification requires parity and fork verification stays secret-free", () => {
  const workflow = parse(readFileSync(new URL("../.github/workflows/ci.yml",import.meta.url),"utf8"));
  const job = workflow.jobs.verify;
  assert.equal(job.if,"always()");
  assert.ok([job.needs].flat().includes("owner-inbox-parity"));
  const guard = job.steps[0];
  assert.equal(guard.env.REQUIRE_PARITY, "${{ github.event_name != 'pull_request' || !github.event.pull_request.head.repo.fork }}");
  assert.equal(workflow.jobs["owner-inbox-parity"].if, "github.event_name != 'pull_request' || !github.event.pull_request.head.repo.fork");
  assert.equal(guard.env.PARITY_RESULT,"${{ needs.owner-inbox-parity.result }}");
  for (const result of ["success","failure","cancelled","skipped",""]) {
    const run = spawnSync("/bin/sh",["-c",guard.run],{env:{...process.env,REQUIRE_PARITY:"true",PARITY_RESULT:result}});
    assert.equal(run.status,result === "success" ? 0 : 1,result);
  }
  const fork = spawnSync("/bin/sh",["-c",guard.run],{env:{...process.env,REQUIRE_PARITY:"false",PARITY_RESULT:"skipped"}});
  assert.equal(fork.status, 0);
  assert.ok(job.steps.some((step: { run?: string }) => step.run === "npm test"));
});

test("Control parity checks out the Cloud adapter by full commit hash", () => {
  const workflow = parse(readFileSync(new URL("../.github/workflows/owner-inbox-parity.yml", import.meta.url), "utf8"));
  const peer = workflow.jobs.parity.steps.find((step: { with?: { path?: string } }) => step.with?.path === "peer");
  assert.equal(peer.with.repository, "AgentWorkforce/cloud");
  assert.match(peer.with.ref, /^[0-9a-f]{40}$/u);
});
