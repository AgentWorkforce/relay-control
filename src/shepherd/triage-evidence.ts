import type { SqlExecutor } from "../database.js";
import type { LedgerScope } from "./ledger.js";

// Work keys identify the watched ref across repeated callbacks. Only return
// bounded facts, never raw provider text, names, approval or completion claims.
type Item = {id:string;work_key:string;next_check_at:Date|null};
type Observation = { digest:string; observedAt:Date; head:string; pull:string|null;
  ci:string; disposition:string|null; mergeCommit:string|null };

export async function triageEvidence(tx:SqlExecutor, b:LedgerScope, items:Item[], now:Date) {
  const result = new Map<string,object>();
  if (!b.workflow) return result;
  const keys = new Map<string,string>();
  for (const item of items) {
    if (!item.next_check_at) continue;
    const match = /^(wake-triage|ci-failure):([0-9]+):([a-f0-9]{64}):(.+)$/.exec(item.work_key);
    if (match && match[2]===b.repoId &&
        (match[1]==="wake-triage" ? /^wake:[a-f0-9]{64}$/.test(match[4]!) :
          /^[a-f0-9]{40}:[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/.test(match[4]!)))
      keys.set(item.id,match[3]!);
  }
  if (!keys.size) return result;
  const {rows} = await tx.query<Observation>(`
    SELECT encode(sha256(convert_to(ref_key,'UTF8')),'hex') AS digest, verified_at AS "observedAt",
      evidence->>'head' AS head, evidence->>'ci' AS ci,
      CASE WHEN workflow='pulls' THEN evidence->>'number' END AS pull,
      CASE WHEN workflow='pulls' THEN evidence#>>'{terminal,state}'
           WHEN evidence->'landed'='true'::jsonb THEN 'landed' END AS disposition,
      CASE WHEN workflow='pulls' THEN evidence#>>'{terminal,mergeCommit}' END AS "mergeCommit"
    FROM shepherd_observations o JOIN shepherd_watch w USING(workspace_id,user_id,repo_id,workflow)
    WHERE w.fault IS DISTINCT FROM 'shepherd_repo_denied' AND workspace_id=$1 AND user_id=$2 AND repo_id=$3 AND workflow=$4 AND verified_at <= $5
      AND evidence->>'key'=ref_key AND evidence->'errors'='[]'::jsonb
      AND evidence->>'head' ~ '^[0-9a-f]{40}$'
      AND (NOT (evidence ? 'terminal') OR (workflow='pulls' AND
        ((evidence#>>'{terminal,state}'='closed' AND evidence#>'{terminal,mergeCommit}'='null'::jsonb)
          OR (evidence#>>'{terminal,state}'='merged' AND evidence#>>'{terminal,mergeCommit}' ~ '^[0-9a-f]{40}$'))))
      AND CASE WHEN workflow='pulls' THEN ref_key ~ '^pull:[1-9][0-9]{0,14}$' AND ref_key='pull:'||(evidence->>'number')
           ELSE ref_key LIKE 'branch:review/%' AND ref_key='branch:'||(evidence->>'branch') END
      AND encode(sha256(convert_to(ref_key,'UTF8')),'hex')=ANY($6::text[])`,
    [b.workspaceId,b.userId,b.repoId,b.workflow,now,[...keys.values()]]);
  for (const row of rows) {
    const fact = {
      observedAt:row.observedAt, head:row.head,
      ...(row.pull ? {pullNumber:Number(row.pull)} : {}),
      ci:["passing","failing","pending"].includes(row.ci) ? row.ci : "unknown",
      ...(row.disposition ? { disposition:row.disposition } : {}),
      ...(row.disposition==="merged" ? {mergeCommit:row.mergeCommit} : {}),
      guidance:"Historical observation only. Check the live ref, exact head, outstanding work and acceptance evidence before closing.",
    };
    for (const [id,digest] of keys) if (digest===row.digest) result.set(id,fact);
  }
  return result;
}
