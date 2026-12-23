import type { SqlExecutor } from "../database.js";
import { pendingApprovalRequests } from "../delegation/approval-requests.js";
import { pendingQuestions } from "./questions.js";
import { withTaskLineage } from "./task-ledger.js";

const severityRank = { blocking: 0, urgent: 1, normal: 2 } as const;

export async function listPendingOwnerRequests(executor: SqlExecutor, owner: { workspaceId: string; ownerUserId: string },
  limit: number, now: Date, clock?: () => Date) {
  const questions = await pendingQuestions(executor, owner, limit + 1, clock);
  const approvals = await pendingApprovalRequests(executor, owner, limit + 1, now);
  const items = [...questions, ...approvals].sort((left, right) =>
    severityRank[left.severity] - severityRank[right.severity] || left.created_at.localeCompare(right.created_at) ||
      left.request_id.localeCompare(right.request_id));
  return { items: await withTaskLineage(executor, owner, items.slice(0, limit)), truncated: items.length > limit };
}
