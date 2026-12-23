import type { SqlExecutor } from "../database.js";
import { hashSecret } from "../crypto.js";
import type { ShepherdBinding } from "./bindings.js";
import { lockLedger, recordTriageFailure, runLedger } from "./ledger.js";
import type { WatchItem } from "./watch.js";

export const controlIntakeRepo = Object.freeze({ repoId: "1450141592", repo: "AgentWorkforce/relay-control" });
export const appIntakeRepo = Object.freeze({ repoId: "1455893451", repo: "AgentWorkforce/relay-app" });

export function eligibleIntake(b:ShepherdBinding, workspace?:string) {
  return workspace===b.workspaceId && b.mode==="observe" && !b.workerPilot &&
    !!b.wakeSubscriptionIds?.length && b.agentName==="gpt-repo-"+b.repo.split("/")[1]+"-shepherd" &&
    ((b.repoId===controlIntakeRepo.repoId && b.repo===controlIntakeRepo.repo &&
      (b.workflow==="pulls" || b.workflow==="branches")) ||
     (b.repoId===appIntakeRepo.repoId && b.repo===appIntakeRepo.repo && b.workflow==="branches"));
}

export function actionable(i:WatchItem,b:ShepherdBinding){
  return !i.terminal && !i.errors.length && i.ci==="failing" && /^[a-f0-9]{40}$/.test(i.head) &&
    (b.workflow==="pulls" ? !!i.number && Number.isSafeInteger(i.number) && i.number>0 && i.key==="pull:"+i.number
    : i.landed===false && i.branch.startsWith("review/") && i.key==="branch:"+i.branch);
}

export const triagePrefix = (b: ShepherdBinding, ref: string) => "wake-triage:" + b.repoId + ":" + ref + ":";

// Both producers hold the workspace ledger lock. Match the hashed ref in
// occurrence keys without acquiring an assignment or persisting branch text.
export async function intakeClaim(tx: SqlExecutor, b: ShepherdBinding, ref: string, resource?: string) {
  const held = await tx.query<{ id: string; eligible: boolean }>(`SELECT t.id,
    (t.created_by_user_id=$3 AND t.orchestrator_agent_id=$4 AND starts_with(s.work_key,$5)
     AND s.next_check_at IS NOT NULL AND t.owner_kind IS NULL AND t.spawn_id IS NULL
     AND EXISTS (SELECT 1 FROM shepherd_history h WHERE h.task_id=t.id AND h.action='wake_triage')) AS eligible
    FROM shepherd_claims c JOIN shepherd_tasks s ON s.task_id=c.task_id JOIN relay_tasks t ON t.id=s.task_id
    WHERE c.workspace_id=$1 AND c.repo_id=$2 AND (starts_with(c.resource,'work:'||$5)
      OR c.resource=$6 OR starts_with(c.resource,$7)) FOR UPDATE OF s,t`,
    [b.workspaceId,b.repoId,b.userId,b.agentId,triagePrefix(b,ref),resource ?? null,"work:ci-failure:"+b.repoId+":"+ref+":"]);
  if (!held.rows.length) return;
  if (!held.rows[0]?.eligible || held.rows.some(r => r.id !== held.rows[0]!.id)) return "occupied" as const;
  return { triageId: held.rows[0].id };
}

// Separate transaction after the checkpoint commits. The observation itself
// retains the pending marker until settlement or superseding evidence.
export async function drainCiFailures(tx:SqlExecutor,b:ShepherdBinding,now:Date,workspace?:string) {
  if(!eligibleIntake(b,workspace))return;
  const scope=[b.workspaceId,b.userId,b.repoId,b.workflow];
  const rows=await tx.query<{ref_key:string;evidence:WatchItem & {ciPending:string}}>(`
    SELECT o.ref_key,o.evidence FROM shepherd_observations o JOIN shepherd_watch w
      USING(workspace_id,user_id,repo_id,workflow)
    WHERE o.workspace_id=$1 AND o.user_id=$2 AND o.repo_id=$3 AND o.workflow=$4
      AND o.evidence ? 'ciPending' AND w.fault IS NULL
      AND (o.verified_at=w.checked_at OR (w.completed_at=w.checked_at AND
        o.verified_at>=to_timestamp(coalesce(w.cursor->>'firstOpenVerifiedAt',w.cursor->>'firstVerifiedAt')::double precision/1000)))
      AND o.verified_at BETWEEN $5::timestamptz-interval '15 minutes' AND $5
    ORDER BY o.evidence->>'ciPending',o.ref_key LIMIT 8 FOR UPDATE OF o`,[...scope,now]);
  if(rows.rows.length)await lockLedger(tx,b);
  for(const {ref_key,evidence:item} of rows.rows){
    if(item.key!==ref_key || !actionable(item,b))continue;
    const ref=hashSecret(item.key);
    const label=b.workflow==="pulls"?"PR #"+item.number:"review branch "+ref.slice(0,12);
    const prefix="ci-failure:"+b.repoId+":"+ref+":";
    const resource=b.workflow==="pulls"?"pr:"+item.number:item.key;
    // Never steal a claim from an earlier owner or create a second active
    // task for another failing head on this ref. Closed incidents get a new occurrence key.
    const held=await intakeClaim(tx,b,ref,resource);
    if(held && held!=="occupied")await recordTriageFailure(tx,b,held.triageId,item.head,item.ciPending,now);
    if(!held)await runLedger(tx,b,{
      action:"create",workKey:prefix+item.head+":"+item.ciPending,
      title:"Investigate failed CI on "+label,
      source:"GitHub watch "+b.repo+" "+label+" "+item.head+" "+item.ciPending,
      doneWhen:"Verify the current head, the failing checks and their resolution independently.",
      nextStep:"Recheck the live ref and exact GitHub run before assigning work. Preserve incumbent ownership.",
    },now);
    await tx.query(`UPDATE shepherd_observations SET evidence=evidence-'ciPending'
      WHERE workspace_id=$1 AND user_id=$2 AND repo_id=$3 AND workflow=$4 AND ref_key=$5`,[...scope,item.key]);
  }
}
