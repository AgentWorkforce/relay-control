/**
 * The request key pins the transport even across config changes. The node's
 * machine address and immutable ID must BOTH still match at admission. Only
 * list runtimes verified to support attestations on live and replayed DMs.
 * A channel's subscribers can change before commit, so this rollout is DM-only.
 */
export function requestsApprovalEvidence(key?: string): boolean {
  return key?.startsWith("arpe1_") === true;
}

export function approvalEvidenceReady(input: {
  key?: string; workspaceId: string; relayWorkspaceId: string;
  agentId: string; address: string | null; to: string;
}): boolean {
  if (!input.key || !input.address || input.address !== input.to || !input.address.includes("@")) return false;
  const match = /^arpe1_([A-Za-z0-9_-]{1,41})_[A-Za-z0-9_-]{16}$/.exec(input.key);
  if (!match || match[1] !== input.agentId) return false;
  const raw = process.env.RELAY_APPROVAL_EVIDENCE_TARGETS;
  if (!raw) return false;
  try {
    const ready: unknown = JSON.parse(raw);
    return Array.isArray(ready) && ready.some(target =>
      target?.workspace_id === input.workspaceId && target.relay_workspace_id === input.relayWorkspaceId &&
      target.agent_id === input.agentId && target.address === input.address);
  } catch {
    return false;
  }
}
