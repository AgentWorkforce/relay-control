import { pilotOpen } from "./worker-pilot.js";
import { ZodError } from "zod";
import type { SqlExecutor } from "../database.js";
import type { RelayEvent } from "../mcp/chatgpt-events/service.js";
import { verifiedMember } from "../mcp/chatgpt-events/replies.js";
import { RelayTaskError } from "../mcp/relay-task-input.js";
import type { ShepherdBinding } from "./bindings.js";
import { matchesManualThread, recordLedgerReport, workerProgress } from "./ledger.js";

// The sender, receipt, workspace and task scope always come from Relay.
// The interactive importer may reconcile an early report against a manual
// assignment. Unattended intake requires an already settled dispatch.
export async function applyWorkerReport(
  tx: SqlExecutor, b: ShepherdBinding, relay: string, event: RelayEvent | undefined, now: Date, automatic = false,
) {
  const data = event?.data;
  if (event?.name !== "relay.message" || !data || data.agent !== b.agentName ||
      data.identityCheck || data.shepherdWake || typeof data.senderAgentId !== "string" ||
      typeof data.messageId !== "string" || typeof data.text !== "string" || data.text.length > 4096)
    throw new RelayTaskError(403, "unverified_report");
  const report = workerProgress.parse(JSON.parse(data.text));
  const sender = data.senderAgentId;
  // A fenced lead may retry a journaled report after a hold clears, but
  // interactive replay cannot substitute for a verified assignment thread.
  const verifiedDispatchRequired = automatic || b.writerEpoch !== undefined;
  return recordLedgerReport(tx, b, { ...report, senderId: sender, messageId: data.messageId }, now, async task => {
    const dispatch = task.details.dispatch;
    if (task.details.pilotStamp) {
      return !!dispatch?.receipt && data.threadId===dispatch.receipt && data.from===task.owner_agent_name &&
        await verifiedMember(tx,b.workspaceId,relay,sender);
    }
    // A worker-authored thread may predate this assignment. Its older
    // messages cannot acknowledge it, including on explicit journal replay.
    if (dispatch?.assignmentThread && (!b.writerEpoch || !dispatch.receipt ||
        typeof data.messageId !== "string" || !/^[1-9]\d{0,19}$/.test(data.messageId) ||
        !/^[1-9]\d{0,19}$/.test(dispatch.receipt) || BigInt(data.messageId) <= BigInt(dispatch.receipt))) return false;
    if (verifiedDispatchRequired) {
      if (b.mode !== "lead" || dispatch?.state !== "sent" || !dispatch.receipt || task.state === "review" ||
          task.details.ownerRequestId || task.details.hold || task.details.blocker) return false;
      if (dispatch.kind !== "spawn" && dispatch.kind !== "manual") return false;
      if (dispatch.kind === "manual" && (sender !== task.owner_agent_id || data.from !== task.owner_agent_name ||
          !matchesManualThread(b, task, relay, data.conversationId, data.threadId))) return false;
      if (dispatch.kind === "spawn" && dispatch.receipt !== task.spawn_id) return false;
    }
    if ((!verifiedDispatchRequired || dispatch?.kind === "manual") && await verifiedMember(tx, b.workspaceId, relay, sender)) return true;
    if (dispatch?.kind !== "spawn" || !task.spawn_id) return false;
    // A launch's ready journal authorizes this task only. Even an otherwise
    // verified sender cannot use a released or replaced launch for automation.
    const ready = await tx.query(`SELECT 1 FROM relay_tasks t
      JOIN relay_spawns sp ON sp.id=t.spawn_id AND sp.workspace_id=t.workspace_id AND sp.user_id=t.created_by_user_id
      WHERE t.id=$1 AND sp.relaycast_workspace_id=$2 AND sp.worker_id=$3
        AND t.owner_agent_id=sp.worker_id AND t.owner_spawn_id=sp.id AND sp.state='ready'
        AND (NOT $4::boolean OR NOT sp.task_unconfirmed) FOR SHARE OF sp`,
    [task.id, relay, sender, verifiedDispatchRequired]);
    return ready.rows.length === 1;
  });
}

/** Only called on a new, eligible DM in the grant-locked journal transaction.
 * A bad report or duplicate audit receipt must not poison delivery of any DM.
 * Keep the original event for explicit reconciliation after a transient error. */
export async function ingestWorkerReport(
  tx: SqlExecutor, b: ShepherdBinding, relay: string, subscription: string, event: RelayEvent, now: Date,
) {
  const pilot=pilotOpen(b,now) && b.workerPilot?.workers.some(w=>w.id===event.data.senderAgentId && w.name===event.data.from);
  if ((!pilot && b.mode !== "lead") || !b.wakeSubscriptionIds?.includes(subscription) ||
      typeof event.data.text !== "string" || !event.data.text.trimStart().startsWith("{")) return;
  await tx.query("SAVEPOINT shepherd_report");
  try {
    await applyWorkerReport(tx, b, relay, event, now, true);
  } catch (error) {
    await tx.query("ROLLBACK TO SAVEPOINT shepherd_report");
    if (!(error instanceof RelayTaskError || error instanceof SyntaxError || error instanceof ZodError))
      console.warn("[shepherd] report unavailable; reconcile original event");
  }
  await tx.query("RELEASE SAVEPOINT shepherd_report");
}
