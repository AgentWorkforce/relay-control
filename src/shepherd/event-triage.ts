import { hashSecret } from "../crypto.js";
import type { SqlExecutor } from "../database.js";
import type { RelayEvent } from "../mcp/chatgpt-events/service.js";
import { reportLike } from "../mcp/chatgpt-events/replies.js";
import type { ShepherdBinding } from "./bindings.js";
import { eligibleIntake, intakeClaim, triagePrefix } from "./ci-intake.js";
import { lockLedger, runLedger } from "./ledger.js";

export const TRIAGE_TOOL = "triage_shepherd_event";
export const triageEnabled = (b: ShepherdBinding) => eligibleIntake(b, b.stagingEventTriageWorkspace);

type Subject = { label: string; ref: string; resource?: string; handoff?: true };

// Only server-chosen labels and opaque identifiers may reach the ledger.
// Keep workflow_run exclusively on the verified CI intake path.
export function triageSubject(b: ShepherdBinding, event: RelayEvent & { trustedSender: boolean; replyMode: string }): Subject | undefined {
  const { name, data } = event;
  if (!triageEnabled(b) || data.agent !== b.agentName) return;
  if (name === "relay.message") {
    if (event.trustedSender && event.replyMode === "answer" && !("draftRequestId" in event) &&
        data.threadId == null && !data.shepherdWake && !data.identityCheck && !reportLike(data.text) &&
        typeof data.messageId === "string" && /^\d{1,30}$/.test(data.messageId) &&
        typeof data.senderAgentId === "string" && data.senderAgentId !== b.agentId) {
      const ref = "dm:" + data.messageId;
      // Only a literal command can select a fixed review checklist. Never
      // copy DM text or accept owner, routing or action fields from it.
      if (data.text === "shepherd handoff") return { label: "observer handoff review", ref, handoff: true };
      return { label: "verified Relay DM", ref };
    }
    return;
  }
  if (typeof data.repo !== "string" || data.repo.toLowerCase() !== b.repo.toLowerCase()) return;
  if (name === "github.pull_request" && Number.isSafeInteger(data.pullNumber) && Number(data.pullNumber) > 0)
    return { label: "PR #" + data.pullNumber, ref: "pull:" + data.pullNumber, resource: "pr:" + data.pullNumber };
  if (name === "github.issue" && Number.isSafeInteger(data.issueNumber) && Number(data.issueNumber) > 0)
    return { label: "issue #" + data.issueNumber, ref: "issue:" + data.issueNumber };
  if (name === "github.branch" && typeof data.branch === "string" && data.branch.startsWith("review/"))
    return { label: "review branch", ref: "branch:" + data.branch, resource: "branch:" + data.branch };
}

// Called only inside the authenticated claim transaction. Never return task
// data, steal an incumbent claim, or mutate the assignment or task lifecycle.
export async function triageEvent(tx: SqlExecutor, b: ShepherdBinding, subject: Subject, canonical: string, cursor: string, now: Date) {
  if (!triageEnabled(b) || !/^\d+$/.test(cursor)) throw Error();
  await lockLedger(tx, b);
  const ref = hashSecret(subject.ref);
  const prefix = triagePrefix(b,ref);
  const receipt = "wake:" + hashSecret(canonical);
  const scope = [b.workspaceId, b.repoId, b.userId, b.agentId, prefix];
  // A closed occurrence still consumes its receipt. Multiple subscriptions
  // and retries can name the same event through different private aliases.
  const prior = await tx.query(`SELECT 1 FROM shepherd_tasks s JOIN relay_tasks t ON t.id=s.task_id
    JOIN shepherd_history h ON h.task_id=t.id WHERE t.workspace_id=$1 AND s.repo_id=$2
    AND t.created_by_user_id=$3 AND t.orchestrator_agent_id=$4 AND starts_with(s.work_key,$5)
    AND h.action='wake_triage' AND h.receipt_id=$6`, [...scope,receipt]);
  if (prior.rows.length) return;
  const held = await intakeClaim(tx,b,ref,subject.resource);
  if (held === "occupied") throw Error();
  let id = held?.triageId;
  if (!id) {
    const result = await runLedger(tx, b, {
      action: "create", workKey: prefix + receipt,
      title: "Triage " + subject.label + " " + ref.slice(0,12),
      source: "Verified wake at inbox cursor " + cursor,
      nextStep: subject.handoff
        ? "In the assigned chat inspect shepherd_status with includeWakeGaps, ledger assignments, receipts and evidence. Verify routes, timers, holds, pending approvals and closure independently."
        : "Review the original event in the assigned inbox and check existing ownership.",
      doneWhen: subject.handoff
        ? "Record a private assessment with the observation time, verified scope, unresolved gaps and next check. Acknowledgment alone is insufficient. Do not transfer or dispatch."
        : "Record the verified disposition or link the existing work.",
    }, now);
    if (!result.created) throw Error();
    id = (result.task as { id: string }).id;
  }
  await tx.query(`INSERT INTO shepherd_history(task_id,actor_id,action,recorded_at,receipt_id,details)
    VALUES ($1,$2,'wake_triage',$3,$4,$5)`, [id, b.agentId, now, receipt, {cursor}]);
}
