import type { TestContext } from "node:test";

export function enableWorkspaceLeaderSelf(t: TestContext): void {
  const previous = process.env.MCP_WORKSPACE_LEADER_SELF_ENABLED;
  process.env.MCP_WORKSPACE_LEADER_SELF_ENABLED = "true";
  t.after(() => {
    if (previous === undefined) delete process.env.MCP_WORKSPACE_LEADER_SELF_ENABLED;
    else process.env.MCP_WORKSPACE_LEADER_SELF_ENABLED = previous;
  });
}
