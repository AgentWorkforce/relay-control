import assert from "node:assert/strict";
import test from "node:test";
import { workspaceLeaderSelfEnabled } from "../src/mcp/workspace-leader-rollout.js";
import { planToolGroups } from "../src/mcp/catalog.js";

test("leader rollout defaults off for person and agent catalogs and requires explicit true", () => {
  for (const value of ["", "false", "1", "TRUE", "yes"]) assert.equal(workspaceLeaderSelfEnabled(value), false);
  assert.equal(workspaceLeaderSelfEnabled("true"), true);
  for (const agentIdentity of [true, false]) {
    const names = planToolGroups({ agentIdentity }).flatMap(group => group.tools);
    assert.ok(!names.includes("become_workspace_leader") && !names.includes("leave_workspace_leader"));
  }
});
