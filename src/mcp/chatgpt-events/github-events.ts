import { MCP_EVENT_REGISTRY } from "@relayfile/mcp-events";

// The existing pull-request parser stays on its compatibility path. These new
// public subscriptions use the same declarations as verified ingress and replay.
export const additionalGitHubEvents = (["github.issue", "github.branch", "github.workflow_run"] as const).map(name => {
  const entry = MCP_EVENT_REGISTRY.get(name);
  if (!entry) throw new Error(`Published MCP event is missing: ${name}`);
  return entry;
});

export function additionalGitHubEvent(name: string) {
  return additionalGitHubEvents.find(event => event.name === name);
}

export const additionalGitHubEventDefinitions = additionalGitHubEvents.map(
  ({ name, description, delivery, inputSchema, payloadSchema }) => ({ name, description, delivery, inputSchema, payloadSchema }));
