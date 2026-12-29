// A workflow can fail and its ref advance between two ten-minute snapshots.
// Retain the run as historical evidence only. Current CI still comes solely
// from the watch, and a webhook never supplies a task, ref or verdict here.
import { z } from "zod";
import { hashSecret } from "../crypto.js";
import type { Database } from "../database.js";
import type { ShepherdGithub } from "./read-app.js";
import type { ShepherdBinding } from "./bindings.js";
import { eligibleIntake, intakeClaim } from "./ci-intake.js";
import { graphRef, pinnedReader } from "./github.js";
import { lockLedger } from "./ledger.js";
import { checkpoint } from "./watch-state.js";
import { pinnedSubscription } from "./subscription.js";

const id = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const sha = z.string().regex(/^[a-f0-9]{40}$/);
const repo = z.object({id});
const run = z.object({
  id, run_attempt:id, status:z.literal("completed"), conclusion:z.literal("failure"),
  event:z.enum(["pull_request","push"]), repository:repo, head_repository:repo,
  head_sha:sha, head_branch:graphRef, run_started_at:z.string().datetime(), updated_at:z.string().datetime(),
  pull_requests:z.array(z.unknown()).max(1),
});
const association = z.object({number:id,base:z.object({repo}),head:z.object({repo,ref:graphRef,sha})});

export function priorFailure(raw:unknown, b:ShepherdBinding, at:Date) {
  const result=run.safeParse(raw);
  if (!result.success) return;
  const r=result.data;
  const started=Date.parse(r.run_started_at), updated=Date.parse(r.updated_at);
  if (String(r.repository.id)!==b.repoId || String(r.head_repository.id)!==b.repoId ||
      started>updated || updated>+at || updated<+at-3600000) return;
  let key:string, current:string|undefined, resource:string;
  if (b.workflow==="pulls" && r.event==="pull_request") {
    const link=association.safeParse(r.pull_requests[0]);
    if (!link.success || String(link.data.base.repo.id)!==b.repoId ||
        String(link.data.head.repo.id)!==b.repoId || link.data.head.ref!==r.head_branch) return;
    // GitHub updates this nested SHA as the PR moves. It is NOT the run SHA.
    current=link.data.head.sha;
    if (current===r.head_sha) return;
    key="pull:"+link.data.number;
    resource="pr:"+link.data.number;
  } else if (b.workflow==="branches" && r.event==="push" && r.head_branch.startsWith("review/")) {
    key=resource="branch:"+r.head_branch;
  } else return;
  return {key,current,resource,branch:r.head_branch,started:new Date(started),
    receipt:"prior-run:"+r.id+":"+r.run_attempt,
    details:{runId:r.id,attempt:r.run_attempt,head:r.head_sha,updatedAt:r.updated_at}};
}

export async function retainPriorFailures(db:Database,b:ShepherdBinding,workspace:string|undefined,
  github:ReturnType<ShepherdGithub>,clock:()=>Date,signal:AbortSignal) {
  if (!github.allowed || !github.optionalReads.includes("actions") || !eligibleIntake(b,workspace) ||
      b.stagingEventTriageWorkspace!==workspace || b.assignmentTrial || b.writerEpoch!==undefined) return;
  const reader=await pinnedReader(github,b,{signal,requireToken:true});
  if (!reader) throw Error();
  const event=b.workflow==="pulls"?"pull_request":"push";
  const page=z.object({workflow_runs:z.array(z.unknown()).max(25)}).parse(
    await reader.read("/actions/runs?event="+event+"&status=failure&per_page=25"));
  const at=clock();
  const candidates=page.workflow_runs.map(row=>priorFailure(row,b,at)).filter(x=>x!==undefined);
  if (!candidates.length) return;
  await db.transaction(async tx=>{
    await tx.exec("SET LOCAL lock_timeout='500ms'");
    if (!await pinnedSubscription(tx,b,clock())) return;
    // The grant lock serializes checkpoint writers. Require a complete
    // rotation and a valid lower bound, including earlier pages in it.
    const state=await checkpoint(tx,b);
    const first=state?.firstVerifiedAt;
    if (!state?.completed_at || !state.checked_at || state.fault || state.cursor.after ||
        state.cursor.partial || state.closures?.pending || state.closures?.lagging ||
        +state.completed_at!==+state.checked_at || +state.checked_at>+at ||
        typeof first!=="number" || !Number.isSafeInteger(first) || first<0 || first>+state.checked_at) return;
    await lockLedger(tx,b);
    for(const item of candidates) {
      const held=await intakeClaim(tx,b,hashSecret(item.key),item.resource);
      if (!held || held==="occupied") continue;
      // Require the same active occurrence, a clean verified replacement
      // observation and an earlier triage. No changes to readiness or custody.
      await tx.query(`INSERT INTO shepherd_history(task_id,actor_id,action,recorded_at,receipt_id,details)
        SELECT $1,$2,'prior_ci_failure',$3,$4,$5::jsonb
        FROM shepherd_observations o
        WHERE o.workspace_id=$6 AND o.user_id=$7 AND o.repo_id=$8 AND o.workflow=$9 AND o.ref_key=$10
          AND o.verified_at BETWEEN $15 AND $16
          AND o.verified_at>=($5::jsonb->>'updatedAt')::timestamptz
          AND o.verified_at BETWEEN $3::timestamptz-interval '15 minutes' AND $3
          AND o.evidence->>'key'=$10 AND o.evidence->>'branch'=$11 AND o.evidence->'errors'='[]'::jsonb
          AND NOT (o.evidence ? 'terminal')
          AND CASE WHEN o.workflow='pulls' THEN o.ref_key='pull:'||(o.evidence->>'number')
                   ELSE o.evidence->'landed'='false'::jsonb END
          AND o.evidence->>'head' ~ '^[0-9a-f]{40}$' AND o.evidence->>'head'<>$12
          AND ($13::text IS NULL OR o.evidence->>'head'=$13)
          AND EXISTS (SELECT 1 FROM shepherd_history h WHERE h.task_id=$1 AND h.action='wake_triage'
            AND h.actor_id=$2 AND h.recorded_at<=$14)
        ON CONFLICT DO NOTHING`,[held.triageId,b.agentId,at,item.receipt,JSON.stringify(item.details),
          b.workspaceId,b.userId,b.repoId,b.workflow,item.key,item.branch,item.details.head,item.current??null,item.started,
          new Date(first),state.checked_at]);
    }
  },signal);
}
