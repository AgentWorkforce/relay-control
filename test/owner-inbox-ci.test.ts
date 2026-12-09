import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { parse } from "yaml";

test("the required verification cannot report skipped/success when paired validation failed", () => {
  const workflow = parse(readFileSync(new URL("../.github/workflows/ci.yml",import.meta.url),"utf8"));
  const job = workflow.jobs.verify;
  assert.equal(job.if,"always()");
  assert.ok([job.needs].flat().includes("owner-inbox-parity"));
  const guard = job.steps[0];
  assert.equal(guard.env.PARITY_RESULT,"${{ needs.owner-inbox-parity.result }}");
  for (const result of ["success","failure","cancelled","skipped",""]) {
    const run = spawnSync("/bin/sh",["-c",guard.run],{env:{...process.env,PARITY_RESULT:result}});
    assert.equal(run.status,result === "success" ? 0 : 1,result);
  }
});
