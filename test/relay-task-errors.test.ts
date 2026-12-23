import assert from "node:assert/strict";
import test from "node:test";
import { RelayToolError } from "../src/mcp/relay-participants.js";
import { taskFailure } from "../src/mcp/relay-tasks.js";

test("task lifecycle distinguishes missing context, key conflicts and launcher refusals", () => {
  for (const [message, status, code] of [
    ["Initialize MCP and retain Mcp-Session-Id before starting agents.", 400, "invalid_spawn_context"],
    ["This idempotency key already describes a different launch.", 409, "spawn_conflict"],
    ["Release provenance could not be verified.", 403, "spawn_refused"],
  ] as const) {
    assert.deepEqual(taskFailure(new RelayToolError(message)), { status, error: { code, message } });
  }
  assert.deepEqual(taskFailure(new Error("private")), { status: 500, error: { code: "task_operation_failed" } });
});
