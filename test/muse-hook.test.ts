import assert from "node:assert/strict";
import test from "node:test";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { readFile } from "node:fs/promises";
import { museWorkerPrompt } from "../src/mcp/muse-worker-prompt.js";

test("Muse credential-free hook mocks, shell syntax and installed worker contract", async () => {
  const run = promisify(execFile);
  await run("bash", ["-n", "scripts/muse-hint-hook/agent-relay-hint.sh"]);
  await run("python3", ["-m", "unittest", "discover", "-s", "scripts/muse-hint-hook", "-p", "test_*.py", "-v"]);
  const definition = JSON.parse(await readFile("scripts/muse-hint-hook/hook-definition.json", "utf8"));
  assert.equal(definition.prompt, museWorkerPrompt("my-muse", { mode: "hint", canReply: true }));
  assert.equal(definition.poll_interval_secs, 5);
  assert.equal(definition.script_timeout_secs, 4);
});
