/** Enable only after the engine self endpoints are live and rollout is authorized. */
export function workspaceLeaderSelfEnabled(value = process.env.MCP_WORKSPACE_LEADER_SELF_ENABLED): boolean {
  return value === "true";
}
