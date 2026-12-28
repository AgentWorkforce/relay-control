import { eligibleIntake, actionable } from "./ci-intake.js";
import { closureStart, type ClosureBatch, type ClosureCheckpoint } from "./closures.js";
import { z } from "zod";
import { hashSecret } from "../crypto.js";
import type { SqlExecutor } from "../database.js";
import type { ShepherdBinding } from "./bindings.js";
import { requireDispatchWriter } from "./effect-fence.js";
import { invalidateWatchedHeads, lockLedger, watchReasons } from "./ledger.js";
import type { WatchCursor, WatchItem, WatchScan } from "./watch.js";

export const watchInput = z.strictObject({
  expectedGeneration: z.string().regex(/^(0|[1-9][0-9]{0,18})$/).optional(),
  offset: z.number().int().min(0).max(1000000).optional(),
  since: z.string().datetime({offset:true}).optional(),
});
const scope = (b:ShepherdBinding) => [b.workspaceId,b.userId,b.repoId,b.workflow];
export type Checkpoint = { closures?:ClosureCheckpoint|null;generation:string;cycleStartedAt?:number|null;firstVerifiedAt?:number|null;cursor:WatchCursor & {partial?:boolean};fault:string|null;checked_at:Date|null;completed_at:Date|null };

export async function checkpoint(tx:SqlExecutor,b:ShepherdBinding) {
  // Keep local scheduling metadata out of pagination and the GitHub cursor.
  return (await tx.query<Checkpoint>(`SELECT generation::text,
    cursor - 'cycleStartedAt' - 'firstVerifiedAt' - 'firstOpenVerifiedAt' AS cursor,
    CASE WHEN $4='pulls' THEN (SELECT c.cursor || CASE WHEN c.generation<>w.generation
      THEN '{"lagging":true}'::jsonb ELSE '{}'::jsonb END FROM shepherd_watch c
      WHERE c.workspace_id=$1 AND c.user_id=$2 AND c.repo_id=$3 AND c.workflow='closures') END AS closures,
    coalesce(cursor->'firstOpenVerifiedAt',cursor->'firstVerifiedAt') AS "firstVerifiedAt",
    cursor->'cycleStartedAt' AS "cycleStartedAt",checked_at,completed_at,fault
    FROM shepherd_watch w WHERE workspace_id=$1 AND user_id=$2 AND repo_id=$3 AND workflow=$4`,scope(b))).rows[0];
}

export async function observations(tx:SqlExecutor,b:ShepherdBinding,input:unknown) {
  if (!b.workflow) return {error:"watch_disabled"};
  const {since,offset=0,expectedGeneration}=watchInput.parse(input);
  // Bound reads and reconciliation commits hold the grant lock. A later
  // page must start over if an intervening batch changed the order.
  const state=await checkpoint(tx,b);
  const generation=state?.generation??null;
  if (expectedGeneration !== undefined && expectedGeneration !== generation)
    return {error:"watch_generation_changed",guidance:"Discard earlier pages and restart from shepherd_status."};
  const rows=(await tx.query(`SELECT ref_key,verified_at,changed_at,
      CASE WHEN $4='pulls' AND NOT (evidence ? 'terminal') AND (
        (evidence->'mergeHold') IS DISTINCT FROM 'false'::jsonb OR (evidence->'isDraft') IS DISTINCT FROM 'false'::jsonb)
        THEN evidence || '{"ready":false}'::jsonb ELSE evidence END AS evidence
    FROM shepherd_observations WHERE workspace_id=$1 AND user_id=$2 AND repo_id=$3 AND workflow=$4
      AND ($5::timestamptz IS NULL OR changed_at >= $5)
    ORDER BY changed_at DESC,ref_key LIMIT 21 OFFSET $6`,[...scope(b),since??null,offset])).rows;
  return { workflow:b.workflow,generation,lastAttempt:state?.checked_at??null,lastComplete:state?.completed_at??null,
    fault:state?.fault??null,items:rows.slice(0,20),nextOffset:rows.length>20?offset+20:null,
    closures:b.workflow==="pulls" && state?.closures ? {
      checkedFrom:new Date(state.closures.from), checkedBefore:new Date(state.closures.since),
      partial:!!state.closures.pending || !!state.closures.lagging || !!state.fault,
    } : undefined,
    guidance:"Historical observations only. An absent ref is not a closure. Missing or null isDraft or mergeHold means unknown. mergeHold=false excludes only the merge-train:hold label. Recheck all holds and live evidence. A candidate never grants approval." };
}

export type WatchBatch = { stagingCiIntake?:string; closures?:ClosureBatch;prior?:Checkpoint;scan:WatchScan;startedAt?:Date;cycleStartedAt?:Date };
// Must be called under the current grant and subscription lock. Compare the
// persisted generation to discard late results from competing replicas.
export async function saveBatch(tx:SqlExecutor,b:ShepherdBinding,now:Date,{prior,scan,closures,stagingCiIntake,startedAt=now,cycleStartedAt=startedAt}:WatchBatch) {
  if (b.writerEpoch !== undefined) {
    await lockLedger(tx,b);
    await requireDispatchWriter(tx,b);
  }
  const keys=scope(b);
  await tx.query(`INSERT INTO shepherd_watch(workspace_id,user_id,repo_id,workflow)
    VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,keys);
  const denied=scan.errors.includes("shepherd_repo_denied");
  const failed=scan.errors.length>0 || scan.items.some(i=>i.errors.length);
  // Item errors must not starve subsequent pages. Carry partial coverage
  // through the end of that rotation, and clear only on a clean full pass.
  const incomplete=failed || Boolean(prior?.cursor.after && prior.cursor.partial);
  const retainDenial=prior?.fault==="shepherd_repo_denied" && (incomplete || !scan.wrapped);
  const fault=denied || retainDenial?"shepherd_repo_denied":incomplete?"incomplete_github_read":(!scan.wrapped?prior?.fault??null:null);
  // Discard any pre-denial cursor. Restoring access starts a fresh pass
  // and retains the policy fault through the last successful page.
  const cursor=!denied && scan.next.after ? {after:scan.next.after,partial:incomplete} : {};
  // One rotation can span multiple scheduler cycles. Preserve its first
  // verified_at, never backfill a guessed boundary for legacy partial scans.
  const firstVerifiedAt = prior?.checked_at && +now <= +prior.checked_at ? null
    : prior?.cursor.after ? prior.firstVerifiedAt ?? null : +now;
  // A rolled-back checkpoint can precede retained observations. Invalidate
  // the entire new rotation before its first upsert if timestamps overlap,
  // even if the clock catches up by the time its last page arrives.
  const boundary=prior?.closures ?? closureStart(startedAt,prior?.checked_at);
  const closureState=b.workflow!=="pulls" || (!closures && !prior?.closures) ? undefined : fault==="shepherd_repo_denied"
    ? {from:boundary.from,since:boundary.since} : closures?.checkpoint ?? prior?.closures;
  // Legacy readers must not classify terminal records as verified open
  // PRs. Without their original boundary key they return unknown coverage.
  const window=closureState ? {firstOpenVerifiedAt:firstVerifiedAt} : {firstVerifiedAt};
  const complete=!incomplete && scan.wrapped && !closureState?.pending && !closureState?.lagging;
  const advance=await tx.query(`UPDATE shepherd_watch SET generation=generation+1, checked_at=$5,
    cursor=CASE WHEN $10::boolean AND EXISTS (
      SELECT 1 FROM shepherd_observations WHERE workspace_id=$1 AND user_id=$2 AND repo_id=$3
        AND workflow=$4 AND verified_at >= $5
    ) THEN $6::jsonb - 'firstVerifiedAt' - 'firstOpenVerifiedAt' ELSE $6::jsonb END,
    fault=$7, completed_at=CASE WHEN $8 THEN $5 ELSE completed_at END
    WHERE workspace_id=$1 AND user_id=$2 AND repo_id=$3 AND workflow=$4 AND generation=$9 RETURNING generation`,
    [...keys,now,JSON.stringify({...cursor,cycleStartedAt:+cycleStartedAt,...window}),fault,complete,prior?.generation??"0",!prior?.cursor.after]);
  if(!advance.rows.length) return;
  // Older workers rebuild the open cursor. Keep the closure lower bound
  // in its own workflow row, written only after winning the parent CAS.
  if (closureState) await tx.query(`INSERT INTO shepherd_watch
    (workspace_id,user_id,repo_id,workflow,generation,cursor,checked_at)
    SELECT workspace_id,user_id,repo_id,'closures',generation,$5::jsonb,checked_at
    FROM shepherd_watch WHERE workspace_id=$1 AND user_id=$2 AND repo_id=$3 AND workflow=$4
    ON CONFLICT(workspace_id,user_id,repo_id,workflow) DO UPDATE SET
      generation=EXCLUDED.generation,cursor=EXCLUDED.cursor,checked_at=EXCLUDED.checked_at`,
    [...keys,JSON.stringify(closureState)]);
  const changed:string[]=[];
  const reopened=new Map<string,string>();
  const valid=denied?[]:scan.items.filter(i=>!i.errors.length);
  // A confirmed reopen supersedes the closure but still invalidates prior
  // verification. A partial open read cannot cancel a verified closure.
  if (closures && fault!=="shepherd_repo_denied" && b.workflow==="pulls") {
    const open=new Set(valid.map(item=>item.key));
    for (const item of closures.items) if (open.has(item.key) && item.terminal) reopened.set(item.key,item.terminal.closedAt);
    valid.push(...closures.items.filter(item=>!open.has(item.key)));
    if (reopened.size) {
      const priorReopens=await tx.query<{ref_key:string;marker:string}>(`SELECT ref_key,evidence->>'reopenedAfter' AS marker
        FROM shepherd_observations WHERE workspace_id=$1 AND user_id=$2 AND repo_id=$3 AND workflow=$4
          AND ref_key=ANY($5::text[])`,[...keys,[...reopened.keys()]]);
      for (const row of priorReopens.rows) if (reopened.get(row.ref_key)===row.marker) reopened.delete(row.ref_key);
    }
  }
  if(valid.length){
    // A scan racing a task edit may only update the observation. Keep the
    // latest regression across green scans, outside the change fingerprint.
    const intake=eligibleIntake(b,stagingCiIntake) && prior?.completed_at &&
      !denied && firstVerifiedAt!==null;
    const records=valid.map(item=>{
      const {base,...facts}=item;
      const blocked=!item.terminal && b.workflow && watchReasons(item,b.workflow).length;
      const reopenedAfter=reopened.get(item.key);
      return {ref_key:facts.key, fingerprint:hashSecret(JSON.stringify(facts)),
        evidence:{...item,reopenedAfter,...(intake && actionable(item,b) ? {ciPending:now.toISOString()} : {}),...(item.terminal
          ? {lastBlockedAt:Date.parse(item.terminal.closedAt)}
          : blocked || reopenedAfter ? {lastBlockedAt:+now} : {})}};
    });
    const rows=await tx.query<{ref_key:string;changed:boolean}>(`INSERT INTO shepherd_observations AS o
      (workspace_id,user_id,repo_id,workflow,ref_key,verified_at,changed_at,fingerprint,evidence)
      SELECT $1,$2,$3,$4,r.ref_key,$5,$5,r.fingerprint,r.evidence
      FROM jsonb_to_recordset($6::jsonb) AS r(ref_key text,fingerprint text,evidence jsonb)
      ON CONFLICT(workspace_id,user_id,repo_id,workflow,ref_key) DO UPDATE SET
        verified_at=EXCLUDED.verified_at, changed_at=CASE WHEN o.fingerprint<>EXCLUDED.fingerprint
          OR EXCLUDED.evidence ? 'reopenedAfter'
        THEN EXCLUDED.verified_at ELSE o.changed_at END, fingerprint=EXCLUDED.fingerprint,
        evidence=(CASE WHEN (EXCLUDED.evidence ? 'ciPending' OR o.evidence ? 'ciPending')
          AND EXCLUDED.evidence->>'ci'='failing' AND NOT (EXCLUDED.evidence ? 'terminal')
          AND EXCLUDED.evidence->>'landed' IS DISTINCT FROM 'true' AND NOT (o.evidence ? 'terminal')
          AND NOT (EXCLUDED.evidence ? 'reopenedAfter') AND o.evidence->>'ci'='failing'
          AND o.evidence->>'head'=EXCLUDED.evidence->>'head' AND o.evidence->>'landed' IS DISTINCT FROM 'true'
        THEN (EXCLUDED.evidence-'ciPending') || CASE WHEN o.evidence ? 'ciPending'
          THEN jsonb_build_object('ciPending',o.evidence->'ciPending') ELSE '{}'::jsonb END
        ELSE EXCLUDED.evidence END) || CASE
          WHEN o.evidence ? 'reopenedAfter' AND NOT (EXCLUDED.evidence ? 'reopenedAfter')
            THEN jsonb_build_object('reopenedAfter',o.evidence->'reopenedAfter')
          ELSE '{}'::jsonb END || CASE
          WHEN EXCLUDED.evidence ? 'lastBlockedAt'
            OR (o.evidence ? 'terminal' AND o.evidence->'terminal' IS DISTINCT FROM EXCLUDED.evidence->'terminal')
            OR o.evidence->>'head' IS DISTINCT FROM EXCLUDED.evidence->>'head'
            OR ($4='branches' AND o.evidence->>'base' IS DISTINCT FROM EXCLUDED.evidence->>'base')
            THEN jsonb_build_object('lastBlockedAt', GREATEST(
              COALESCE((EXCLUDED.evidence->>'lastBlockedAt')::bigint,$7::bigint),
              (o.evidence->>'lastBlockedAt')::bigint))
          WHEN o.evidence ? 'lastBlockedAt' THEN jsonb_build_object('lastBlockedAt',o.evidence->'lastBlockedAt')
          ELSE '{}'::jsonb END || CASE
          WHEN EXCLUDED.evidence->>'ci'='unknown' AND o.evidence->>'head'=EXCLUDED.evidence->>'head'
            AND (o.evidence->>'ci' IN ('pending','failing') OR o.evidence ? 'requiresPassingCi')
            THEN '{"requiresPassingCi":true}'::jsonb
          ELSE '{}'::jsonb END
      WHERE NOT (EXCLUDED.evidence ? 'terminal') OR o.fingerprint<>EXCLUDED.fingerprint
      RETURNING ref_key,changed_at=$5 AS changed`,[...keys,now,JSON.stringify(records),+now]);
    for(const row of rows.rows) if(row.changed) changed.push(row.ref_key);
    if (b.workflow && fault !== "shepherd_repo_denied")
      await invalidateWatchedHeads(tx,b,b.workflow,valid,startedAt,now);
  }
  const closed=valid.filter(item=>item.terminal && changed.includes(item.key))
    .map(({number,head,terminal})=>({number,head,...terminal}));
  // An unrelated partial connection cannot lift or hide a PR label hold.
  // Carry only negative evidence forward. Never refresh the prior head, CI
  // or verification timestamp, and never supersede a terminal observation.
  if (b.workflow==="pulls" && fault!=="shepherd_repo_denied") {
    const partial = scan.items.filter(i=>i.errors.length && i.mergeHold!==false &&
      i.number && i.key==="pull:"+i.number && !valid.some(v=>!v.terminal && v.key===i.key));
    if (partial.length) {
      const records=partial.map(item=>{
        const block:WatchItem={key:item.key,number:item.number,branch:item.branch,head:item.head,base:item.base,
          ci:"unknown",failedChecks:[],requested:[],unresolved:null,stale:null,ready:false,
          mergeHold:item.mergeHold??null,errors:["partial_label_observation"]};
        return {ref_key:item.key,fingerprint:hashSecret(JSON.stringify(block)),evidence:{...block,lastBlockedAt:+now}};
      });
      const rows=await tx.query<{evidence:WatchItem;changed:boolean}>(`INSERT INTO shepherd_observations AS o
          (workspace_id,user_id,repo_id,workflow,ref_key,verified_at,changed_at,fingerprint,evidence)
        SELECT $1,$2,$3,$4,r.ref_key,$5,$5,r.fingerprint,r.evidence
        FROM jsonb_to_recordset($6::jsonb) AS r(ref_key text,fingerprint text,evidence jsonb)
        ON CONFLICT(workspace_id,user_id,repo_id,workflow,ref_key) DO UPDATE SET
          changed_at=CASE WHEN o.evidence ? 'terminal' AND
            (o.evidence->'mergeHold'='true' OR o.evidence->'mergeHold'=EXCLUDED.evidence->'mergeHold')
            THEN o.changed_at WHEN o.fingerprint<>EXCLUDED.fingerprint THEN EXCLUDED.changed_at ELSE o.changed_at END,
          fingerprint=CASE WHEN o.evidence ? 'terminal' THEN o.fingerprint ELSE EXCLUDED.fingerprint END,
          evidence=o.evidence || jsonb_build_object(
            'mergeHold',CASE WHEN o.evidence->'mergeHold'='true' THEN 'true'::jsonb ELSE EXCLUDED.evidence->'mergeHold' END,
            'ready',false,'lastBlockedAt',EXCLUDED.evidence->'lastBlockedAt') ||
            CASE WHEN o.evidence ? 'terminal' THEN '{}'::jsonb
              ELSE jsonb_build_object('errors',EXCLUDED.evidence->'errors') END
        RETURNING evidence, changed_at=$5 AS changed`,
        [...keys,now,JSON.stringify(records)]);
      for (const row of rows.rows) if (row.changed && !changed.includes(row.evidence.key)) changed.push(row.evidence.key);
      // Only invalidate. Preserve the task head and never take approval,
      // CI or closure evidence from an incomplete observation.
      await invalidateWatchedHeads(tx,b,"pulls",rows.rows.map(({evidence})=>({...evidence,errors:[]})),startedAt,now,"labels_only");
    }
  }
  if (closed.length) return {fault,changed:changed.slice(0,20),closed:closed.slice(0,20),count:changed.length,wrapped:scan.wrapped};
  // Do not page the user for each old review branch during initial inventory.
  if(!prior?.completed_at && !fault && !scan.wrapped) return;
  if((prior?.fault??null)===fault && (!changed.length || (!prior?.completed_at && fault))) return;
  return {fault,changed:changed.slice(0,20),count:changed.length,wrapped:scan.wrapped};
}
