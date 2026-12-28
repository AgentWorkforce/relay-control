import { z } from "zod";
import { approvalNoticeTransport, privateApprovalNotice, type ApprovalDecisionFields } from "./private-approval-notice.js";
import type { Database } from "../database.js";
import { expireDueApprovalRequests, mintedApprovalExpiry, owedApprovalDecisions, type ApprovalRequestRecord } from "./approval-requests.js";
import { logUnavailable } from "./observe.js";
import { APPROVAL_DEFAULT_MS } from "./scope.js";
import { memberRole } from "./service.js";
import { onApprovalDecision } from "./approval-decision-wake.js";

/**
 * Approval decision notices, the self-hosted twin of Cloud's
 * lib/delegation/approval-decision-notice.ts (cloud#7111).
 *
 * When the owner approves or denies a request (the dashboard route or the
 * "Needs your input" inbox), or it expires, its requester (always subscribed)
 * and each `notify` subscriber get one private DM in their running session
 * through Relaycast's private notices route. Existing requests keep their
 * original approval endpoint and secret. The requester's approved notice names
 * approval_id and approval_expires_at so it can redeem at once; a
 * subscriber's notice names neither. No notice carries the note, the actions
 * or any secret, and a notice grants nothing: get_owner_approval_request
 * stays the authenticated read, and polling it the fallback.
 *
 * Delivery is durable: one notifier sweeps every few seconds and is woken as
 * soon as a decision commits. It expires due requests, then sends every
 * notice still owed for a decision made within the last hour, least recently
 * tried first, inside the 24-hour Relaycast DM retry window.
 */
const APPROVAL_NOTICE_RETRY_MS = APPROVAL_DEFAULT_MS;
const APPROVAL_NOTICE_INTERVAL_MS = 15_000;
const NOTICE_ATTEMPT_TIMEOUT_MS = 3_000;
const NOTICE_SWEEP_BUDGET_MS = 8_000;
const NOTICE_SWEEP_LIMIT = 100;

type NoticeStatus = "approved" | "denied" | "expired";
type Recipient = { agentId: string; requester: boolean };

const receiptSchema = z.object({
  ok: z.literal(true),
  data: z.object({ message_id: z.string().min(1), delivery_id: z.string().min(1).nullable() }),
});

/** The requester first, then each subscriber other than the requester. Empty for a request that is not decided. */
function approvalNoticeRecipients(request: ApprovalRequestRecord): Recipient[] {
  const { status } = request;
  if (status !== "approved" && status !== "denied" && status !== "expired") return [];
  const recipients: Recipient[] = [{ agentId: request.requesterAgentId, requester: true }];
  for (const subscriber of request.subscribers) {
    if (subscriber.agentId !== request.requesterAgentId) recipients.push({ agentId: subscriber.agentId, requester: false });
  }
  return recipients;
}

/** The notice body: the requester's approved notice adds the approval id and its expiry; nothing else names either. */
function approvalNoticeBody(request: ApprovalRequestRecord, recipient: Recipient): ApprovalDecisionFields {
  const body: ApprovalDecisionFields = {
    recipient_agent_id: recipient.agentId, request_id: request.id, decision: request.status,
    decided_at: request.decidedAt?.toISOString() ?? null };
  if (recipient.requester && request.status === "approved" && request.approvalId) {
    body.approval_id = request.approvalId;
    body.approval_expires_at = mintedApprovalExpiry(request);
  }
  return body;
}

/**
 * A definite refusal of this one notice. 408 and 429 can still succeed later.
 * 401 and 403 (RELAYCAST_INTERNAL_SECRET out of sync) and a 404 for a missing
 * route (Relaycast older than relaycast#773) are deployment faults: they stay
 * owed, so a later pass sends once the fault clears.
 */
function terminalRefusal(status: number, routeMissing: boolean): boolean {
  if (status === 401 || status === 403 || routeMissing) return false;
  return status >= 400 && status < 500 && status !== 408 && status !== 429;
}

function routeMissing(envelope: unknown): boolean {
  const error = (envelope as { error?: { code?: unknown; message?: unknown } } | null)?.error;
  return error?.code === "not_found" && error.message === "Route not found";
}

export type ApprovalDecisionNotifierDeps = {
  database: Database;
  relaycastUrl: string;
  privateNotices?: string;
  /** Only used by the legacy route. */
  internalSecret: string | null;
  relaycastBinding: (workspaceId: string) => Promise<{ relaycastWorkspaceId: string } | null>;
  fetchImpl?: typeof fetch;
  now?: () => Date;
  intervalMs?: number;
};

export function createApprovalDecisionNotifier(deps: ApprovalDecisionNotifierDeps) {
  const fetchImpl = deps.fetchImpl ?? globalThis.fetch;
  const now = deps.now ?? (() => new Date());
  const base = deps.relaycastUrl.replace(/\/+$/u, "");
  let timer: NodeJS.Timeout | null = null;
  let unlisten: (() => void) | null = null;
  let running: Promise<unknown> | null = null;
  let again = false;

  /**
   * `send` still owes a try (claimed_at moves to now); `sent` already has a
   * definite receipt. Not a lease: two replicas can both send, and the
   * per-recipient, per-status idempotency key makes that one DM.
   */
  async function claim(requestId: string, recipientAgentId: string, status: NoticeStatus): Promise<"send" | "sent"> {
    const row = (await deps.database.query<{ request_id: string }>(
      `INSERT INTO delegation_approval_decision_notices (request_id, recipient_agent_id, status) VALUES ($1, $2, $3)
       ON CONFLICT (request_id, recipient_agent_id, status) DO UPDATE SET claimed_at = now()
         WHERE delegation_approval_decision_notices.sent_at IS NULL
       RETURNING request_id`, [requestId, recipientAgentId, status])).rows[0];
    return row ? "send" : "sent";
  }

  async function complete(requestId: string, recipientAgentId: string, status: NoticeStatus): Promise<void> {
    await deps.database.query(`UPDATE delegation_approval_decision_notices SET sent_at = now()
      WHERE request_id = $1 AND recipient_agent_id = $2 AND status = $3`, [requestId, recipientAgentId, status]);
  }

  /** Sends one decided request's owed notices until `deadlineAt`. Recipients not reached stay owed. */
  async function notify(request: ApprovalRequestRecord, deadlineAt = Number.POSITIVE_INFINITY): Promise<void> {
    const recipients = approvalNoticeRecipients(request);
    if (!recipients.length || (!deps.internalSecret && !deps.privateNotices)) return;
    const status = request.status as NoticeStatus;
    // No binding, or an owner who left the workspace: nobody can be woken. Recorded as done, so it is not selected again.
    const binding = await deps.relaycastBinding(request.workspaceId);
    if (!binding || !await memberRole(deps.database, request.workspaceId, request.ownerUserId)) {
      for (const recipient of recipients) {
        if (await claim(request.id, recipient.agentId, status) === "send") await complete(request.id, recipient.agentId, status);
      }
      return;
    }
    const transport = approvalNoticeTransport(deps.privateNotices, binding.relaycastWorkspaceId, request.createdAt, deps.internalSecret);
    if (!transport) {
      // A paused workspace must rotate behind other requests in the global
      // least-recently-tried sweep. A claim advances claimed_at only.
      for (const recipient of recipients) {
        if (Date.now() >= deadlineAt) break;
        await claim(request.id, recipient.agentId, status);
      }
      return;
    }
    const url = `${base}/internal/workspaces/${encodeURIComponent(binding.relaycastWorkspaceId)}/${transport.path}`;
    // Never-tried recipients first, then the least recently tried, so one that keeps timing out cannot spend
    // every pass's budget ahead of the others.
    const tried = new Map((await deps.database.query<{ recipient_agent_id: string; claimed_at: Date | string }>(
      `SELECT recipient_agent_id, claimed_at FROM delegation_approval_decision_notices WHERE request_id = $1 AND status = $2`,
      [request.id, status])).rows.map(row => [row.recipient_agent_id, new Date(row.claimed_at).getTime()]));
    const ordered = recipients.map((recipient, index) => ({ recipient, index }))
      .sort((left, right) => (tried.get(left.recipient.agentId) ?? -1) - (tried.get(right.recipient.agentId) ?? -1) || left.index - right.index)
      .map(item => item.recipient);
    for (const recipient of ordered) {
      if (Date.now() >= deadlineAt) return;
      if (await claim(request.id, recipient.agentId, status) === "sent") continue;
      const body = approvalNoticeBody(request, recipient);
      const init: RequestInit = { method: "POST", redirect: "manual",
        headers: { authorization: `Bearer ${transport.secret}`, "content-type": "application/json",
          "idempotency-key": `owner-approval-decision:${request.id}:${recipient.agentId}:${status}` },
        body: JSON.stringify(transport.path === "notices" ? privateApprovalNotice(body) : body) };
      // A lost response can follow a committed send; the same key replays the same receipt.
      const send = () => fetchImpl(url, { ...init, signal: AbortSignal.timeout(NOTICE_ATTEMPT_TIMEOUT_MS) }).catch(() => null);
      const response = await send() ?? (Date.now() < deadlineAt ? await send() : null);
      if (!response) continue;
      const envelope: unknown = await response.json().catch(() => null);
      if (!response.ok) {
        if (terminalRefusal(response.status, response.status === 404 && routeMissing(envelope))) {
          await complete(request.id, recipient.agentId, status);
        }
        continue;
      }
      if (receiptSchema.safeParse(envelope).success) await complete(request.id, recipient.agentId, status);
    }
  }

  /** One pass: expire due requests, then send owed notices within the budget. Returns how many requests it worked. */
  async function sweep(): Promise<{ expired: number; notified: number }> {
    const at = now();
    const expired = await expireDueApprovalRequests(deps.database, at, NOTICE_SWEEP_LIMIT);
    if (!deps.internalSecret && !deps.privateNotices) return { expired, notified: 0 };
    const owed = await owedApprovalDecisions(deps.database, new Date(at.getTime() - APPROVAL_NOTICE_RETRY_MS), NOTICE_SWEEP_LIMIT);
    const deadlineAt = Date.now() + NOTICE_SWEEP_BUDGET_MS;
    let notified = 0;
    for (const request of owed) {
      if (Date.now() >= deadlineAt) break;
      await notify(request, deadlineAt).catch((error: unknown) =>
        logUnavailable("approval_request", error, { workspaceId: request.workspaceId }));
      notified += 1;
    }
    return { expired, notified };
  }

  /** Runs a pass now, or once more right after the running one. Never throws. */
  function run(): void {
    if (running) { again = true; return; }
    running = sweep().catch((error: unknown) => logUnavailable("approval_request", error)).finally(() => {
      running = null;
      if (again) { again = false; run(); }
    });
  }

  return {
    notify,
    sweep,
    /** Starts the periodic pass (runs once now) and listens for decisions; stop() ends both. */
    start() {
      if (timer) return;
      unlisten = onApprovalDecision(run);
      run();
      timer = setInterval(run, deps.intervalMs ?? APPROVAL_NOTICE_INTERVAL_MS);
      timer.unref();
    },
    async stop() {
      if (timer) clearInterval(timer);
      timer = null;
      unlisten?.();
      unlisten = null;
      await running;
    },
  };
}
