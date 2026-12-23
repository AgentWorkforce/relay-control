import type { SqlExecutor } from "../database.js";
import { hashSecret } from "../crypto.js";
import type { ShepherdBinding } from "./bindings.js";
import { lockLedger, runLedger } from "./ledger.js";
import type { WatchItem } from "./watch.js";

export function eligibleIntake(b:ShepherdBinding, workspace?:string) {
  return workspace===b.workspaceId && b.mode==="observe" && !b.workerPilot &&
    !!b.wakeSubscriptionIds?.length && b.agentName==="gpt-repo-"+b.repo.split("/")[1]+"-shepherd" &&
    ((b.repoId==="1450141592" && b.repo==="AgentWorkforce/relay-control" && b.workflow==="pulls") ||
     (b.repoId==="1455893451" && b.repo==="AgentWorkforce/relay-app" && b.workflow==="branches"));
}

export function actionable(i:WatchItem,b:ShepherdBinding){
  return !i.terminal && !i.errors.length && i.ci==="failing" && /^[a-f0-9]{40}$/.test(i.head) &&
    (b.workflow==="pulls" ? !!i.number && Number.isSafeInteger(i.number) && i.number>0 && i.key==="pull:"+i.number
    : i.landed===false && i.branch.startsWith("review/") && i.key==="branch:"+i.branch);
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
    const held=await tx.query(`SELECT 1 FROM shepherd_claims WHERE workspace_id=$1 AND repo_id=$2
      AND (resource=$4 OR starts_with(resource,$3)) LIMIT 1`,[b.workspaceId,b.repoId,"work:"+prefix,resource]);
    if(!held.rows.length)await runLedger(tx,b,{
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
