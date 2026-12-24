import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import test from "node:test";

const exec = promisify(execFile);
for (const entry of ["./src/mcp/relay-task-input.ts", "./src/mcp/relay-spawn.ts"]) {
  test(`MCP entry point loads in a fresh process: ${entry}`, async () => {
    const result = await exec(process.execPath, ["--import", "tsx", "--input-type=module", "-e", `await import(${JSON.stringify(entry)});`]);
    assert.equal(result.stderr, "");
  });
}
