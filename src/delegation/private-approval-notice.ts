import { z } from "zod";

const routes = z.array(z.object({
  workspace_id: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/),
  cutover_at: z.string().datetime({ offset: true }),
  secret: z.string().regex(/^pns_live_[A-Za-z0-9_-]{32,128}$/).nullable(),
}).strict()).max(4096);

type Transport = { path: "notices" | "owner-approval-decisions"; secret: string };

/**
 * Use the immutable request creation time, never the decision time or the
 * wall clock. Roll out a future cutoff to every replica and keep it fixed.
 * A null secret pauses post-cutover sends without redirecting retries to v1.
 */
export function approvalNoticeTransport(
  raw: string | undefined, workspaceId: string, createdAt: Date, legacySecret: string | null | undefined,
): Transport | null {
  if (raw !== undefined) {
    try {
      const entries = routes.parse(JSON.parse(raw));
      const keys = entries.flatMap(entry => entry.secret === null ? [] : [entry.secret]);
      if (new Set(keys).size !== keys.length || new Set(entries.map(entry => entry.workspace_id)).size !== entries.length
        || !Number.isFinite(createdAt.getTime())) return null;
      const entry = entries.find(row => row.workspace_id === workspaceId);
      if (entry && createdAt.getTime() >= Date.parse(entry.cutover_at)) {
        return entry.secret && entry.secret !== legacySecret ? { path: "notices", secret: entry.secret } : null;
      }
    } catch {
      // Never log parser errors containing credentials or downgrade to v1.
      return null;
    }
  }
  return legacySecret ? { path: "owner-approval-decisions", secret: legacySecret } : null;
}

export type ApprovalDecisionFields = {
  recipient_agent_id: string;
  request_id: string;
  decision: string;
  decided_at: string | null;
  approval_id?: string;
  approval_expires_at?: string | null;
};

/** Keep this rendering stable throughout the retry window. Only immutable decision fields can appear. */
export function privateApprovalNotice(input: ApprovalDecisionFields) {
  const { request_id: id, decision, decided_at: decided } = input;
  const lead = decision === "expired"
    ? `Agent Relay notification: owner approval request ${id} expired${decided ? ` at ${decided}` : ""}.`
    : `Agent Relay notification: owner approval request ${id} was ${decision}.`;
  const parts = [lead];
  if (decided && decision !== "expired") parts.push(`Decided at ${decided}.`);
  if (decision === "approved" && input.approval_id) {
    parts.push(input.approval_expires_at
      ? `Approval ${input.approval_id} expires at ${input.approval_expires_at}.`
      : `Approval ${input.approval_id}.`);
  }
  parts.push(`Use get_owner_approval_request with request_id "${id}" to read the exact decision. This notice grants no authority.`);
  return { recipient_agent_id: input.recipient_agent_id, text: parts.join(" ") };
}
