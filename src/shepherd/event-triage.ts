import { hashSecret } from "../crypto.js";
import type { SqlExecutor } from "../database.js";
import type { RelayEvent } from "../mcp/chatgpt-events/service.js";
import { reportLike } from "../mcp/chatgpt-events/replies.js";
import type { ShepherdBinding } from "./bindings.js";
import { eligibleIntake } from "./ci-intake.js";
import { lockLedger, runLedger } from "./ledger.js";

export const TRIAGE_TOOL = "triage_shepherd_event";
export const triageEnabled = (b: ShepherdBinding) => eligibleIntake(b, b.stagingEventTriageWorkspace);

type Subject = { label: string; ref: string; resource?: string };

// Only server-chosen labels and opaque identifiers may reach the ledger.
// Keep workflow_run exclusively on the verified CI intake path.
export function triageSubject(b: ShepherdBinding, event: RelayEvent & { trustedSender: boolean; replyMode: string }): Subject | undefined {
  const { name, data } = event;
  if (!triageEnabled(b) || data.agent !== b.agentName) return;
  if (name === "relay.message") {
    if (event.trustedSender && event.replyMode === "answer" && !("draftRequestId" in event) &&
        data.threadId == null && !data.shepherdWake && !data.identityCheck && !reportLike(data.text) &&
        typeof data.messageId === "string" && /^\d{1,30}$/.test(data.messageId) &&
        typeof data.senderAgentId === "string" && data.senderAgentId !== b.agentId)
      return { label: "verified Relay DM", ref: "dm:" + data.messageId };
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
  const prefix = "wake-triage:" + b.repoId + ":" + ref + ":";
  const receipt = "wake:" + hashSecret(canonical);
  const scope = [b.workspaceId, b.repoId, b.userId, b.agentId, prefix];
  // A closed occurrence still consumes its receipt. Multiple subscriptions
  // and retries can name the same event through different private aliases.
  const prior = await tx.query(`SELECT 1 FROM shepherd_tasks s JOIN relay_tasks t ON t.id=s.task_id
    JOIN shepherd_history h ON h.task_id=t.id WHERE t.workspace_id=$1 AND s.repo_id=$2
    AND t.created_by_user_id=$3 AND t.orchestrator_agent_id=$4 AND starts_with(s.work_key,$5)
    AND h.action='wake_triage' AND h.receipt_id=$6`, [...scope,receipt]);
  if (prior.rows.length) return;
  const held = await tx.query<{ id: string; eligible: boolean }>(`SELECT t.id,
    (t.created_by_user_id=$3 AND t.orchestrator_agent_id=$4 AND starts_with(s.work_key,$5)
     AND s.state='open' AND s.next_check_at IS NOT NULL AND t.owner_kind IS NULL AND t.spawn_id IS NULL
     AND EXISTS (SELECT 1 FROM shepherd_history h WHERE h.task_id=t.id AND h.action='wake_triage')) AS eligible
    FROM shepherd_claims c JOIN shepherd_tasks s ON s.task_id=c.task_id JOIN relay_tasks t ON t.id=s.task_id
    WHERE c.workspace_id=$1 AND c.repo_id=$2 AND (starts_with(c.resource,'work:'||$5)
      OR c.resource=$6 OR starts_with(c.resource,$7)) FOR UPDATE OF s,t`,
    [...scope, subject.resource ?? null, "work:ci-failure:" + b.repoId + ":" + ref + ":"]);
  if (held.rows.length > 1 || (held.rows.length && !held.rows[0]?.eligible)) throw Error();
  let id = held.rows[0]?.id;
  if (!id) {
    const result = await runLedger(tx, b, {
      action: "create", workKey: prefix + receipt,
      title: "Triage " + subject.label + " " + ref.slice(0,12),
      source: "Verified wake at inbox cursor " + cursor,
      nextStep: "Review the original event in the assigned inbox and check existing ownership.",
      doneWhen: "Record the verified disposition or link the existing work.",
    }, now);
    if (!result.created) throw Error();
    id = (result.task as { id: string }).id;
  }
  await tx.query(`INSERT INTO shepherd_history(task_id,actor_id,action,recorded_at,receipt_id,details)
    VALUES ($1,$2,'wake_triage',$3,$4,$5)`, [id, b.agentId, now, receipt, {cursor}]);
}
