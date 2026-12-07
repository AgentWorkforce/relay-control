import assert from "node:assert/strict";
import test from "node:test";
import { workspaceLeaderSelfEnabled } from "../src/mcp/workspace-leader-rollout.js";
import { planToolGroups } from "../src/mcp/catalog.js";

test("leader rollout defaults off for person and agent catalogs and requires explicit true", t => {
  const previous = process.env.MCP_WORKSPACE_LEADER_SELF_ENABLED;
  t.after(() => {
    if (previous === undefined) delete process.env.MCP_WORKSPACE_LEADER_SELF_ENABLED;
    else process.env.MCP_WORKSPACE_LEADER_SELF_ENABLED = previous;
  });
  delete process.env.MCP_WORKSPACE_LEADER_SELF_ENABLED;
  assert.equal(workspaceLeaderSelfEnabled(), false);
  for (const value of ["", "false", "1", "TRUE", "yes"]) assert.equal(workspaceLeaderSelfEnabled(value), false);
  assert.equal(workspaceLeaderSelfEnabled("true"), true);
  for (const agentIdentity of [true, false]) {
    const names = planToolGroups({ agentIdentity }).flatMap(group => group.tools);
    assert.ok(!names.includes("become_workspace_leader") && !names.includes("leave_workspace_leader"));
  }
  process.env.MCP_WORKSPACE_LEADER_SELF_ENABLED = "true";
  for (const agentIdentity of [true, false]) {
    const names = planToolGroups({ agentIdentity }).flatMap(group => group.tools);
    assert.ok(names.includes("become_workspace_leader") && names.includes("leave_workspace_leader"));
  }
});
