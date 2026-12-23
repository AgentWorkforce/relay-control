import type { SqlExecutor } from "../database.js";
import { INBOX_REQUEST_ID, inboxRequestStatus, type InboxRow } from "../human-inbox/engine.js";
import type { LedgerScope } from "./ledger.js";

type Task = { id: string; details: { ownerRequestId?: string | null } };
type Evidence = Pick<InboxRow, "expires_at" | "cancelled_at"> & {
  task_id: string;
  request_id: string;
  status: string | null;
  answer: true | null;
};

/** Requester-only projection for tasks already loaded under the pinned ledger
 * scope. Lineage is a claim, so also bind the authoritative request itself.
 * No question text, answers, requested actions or approval credentials leave
 * the database. Never perform the inbox poller's lazy expiry writes here. */
export async function ownerEvidence(tx: SqlExecutor, s: LedgerScope, tasks: Task[], now: Date, requested?: string) {
  const results = new Map<string, Map<string, string>>();
  if (tasks.length) {
    const rows = await tx.query<Evidence>(`
      SELECT l.task_id,l.request_id,
        CASE WHEN l.item_kind='question' THEN q.expires_at ELSE a.expires_at END AS expires_at,
        COALESCE(q.cancelled_at,a.cancelled_at) AS cancelled_at,
        CASE WHEN q.answer IS NOT NULL THEN TRUE END AS answer, a.status
      FROM human_inbox_task_links l
      LEFT JOIN human_inbox_questions q ON l.item_kind='question' AND q.id=l.request_id
        AND q.workspace_id=l.workspace_id AND q.owner_user_id=l.owner_user_id AND q.requester_agent_id=$3
      LEFT JOIN delegation_approval_requests a ON l.item_kind='approval' AND a.id=l.request_id
        AND a.workspace_id=l.workspace_id AND a.owner_user_id=l.owner_user_id AND a.requester_agent_id=$3
      WHERE l.workspace_id=$1 AND l.owner_user_id=$2 AND l.created_by_agent_id=$3
        AND l.task_id=ANY($4::uuid[]) AND (q.id IS NOT NULL OR a.id IS NOT NULL)
        AND (l.request_id=ANY($5::text[]) OR
          (q.cancelled_at IS NULL AND a.cancelled_at IS NULL AND q.answer IS NULL
           AND (a.status IS NULL OR a.status='pending') AND COALESCE(q.expires_at,a.expires_at,'infinity')>$6))
      ORDER BY l.created_at,l.request_id`,
      [s.workspaceId, s.userId, s.agentId, tasks.map(t => t.id),
       [requested, ...tasks.map(t => t.details.ownerRequestId)].filter(Boolean), now]);
    for (const row of rows.rows) {
      if (!INBOX_REQUEST_ID.test(row.request_id)) continue;
      const statuses = results.get(row.task_id) ?? new Map<string, string>();
      statuses.set(row.request_id, inboxRequestStatus(row, now));
      results.set(row.task_id, statuses);
    }
  }
  return (task: Task) => {
    const statuses = results.get(task.id);
    const id = task.details.ownerRequestId;
    const pending = [...(statuses ?? [])].filter(([,status]) => status === "pending");
    const status = id ? statuses?.get(id) ?? "unverified" : undefined;
    const pendingRequestId = pending[0]?.[0];
    return {
      status, requestedStatus: requested ? statuses?.get(requested) : undefined,
      pending: pending.length > 0,
      view: id || pendingRequestId ? { status, pendingCount: pending.length, pendingRequestId } : undefined,
    };
  };
}
