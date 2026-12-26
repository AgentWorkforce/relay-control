import type { SqlExecutor } from "../database.js";
import type { ShepherdBinding } from "./bindings.js";
import { checkpoint } from "./watch-state.js";

// Same scope and open predicate as runLedger(list). Count a hidden assignment
// exactly like projectTasks' null owner. Never aggregate by individual worker.
export async function ledgerCounts(tx: SqlExecutor, b: ShepherdBinding, now: Date) {
  const [counts] = (await tx.query(`
    SELECT count(*)::int AS open,
      count(*) FILTER (WHERE s.state='blocked')::int AS blocked,
      count(*) FILTER (WHERE s.details->'dispatch'->>'state'='sending')::int AS sending,
      count(*) FILTER (WHERE s.details->'dispatch'->>'state'='uncertain')::int AS uncertain,
      count(*) FILTER (WHERE s.next_check_at <= $5)::int AS "checkpointsDue",
      count(*) FILTER (WHERE t.owner_agent_id IS NULL OR t.session_id IS NOT NULL OR EXISTS (
        SELECT 1 FROM relay_spawns sp JOIN desktop_relay_identities d
          ON d.workspace_id=sp.workspace_id AND d.relaycast_workspace_id=sp.relaycast_workspace_id
          AND d.agent_remote_id=sp.worker_id AND d.native_session_id IS NOT NULL
        WHERE sp.workspace_id=t.workspace_id AND sp.id=t.spawn_id
      ))::int AS "withoutVisibleAssignee"
    FROM relay_tasks t JOIN shepherd_tasks s ON s.task_id=t.id
    WHERE t.workspace_id=$1 AND t.created_by_user_id=$2 AND t.orchestrator_agent_id=$3
      AND s.repo_id=$4 AND s.next_check_at IS NOT NULL`,
    [b.workspaceId, b.userId, b.agentId, b.repoId, now])).rows;
  if (!counts) throw Error();
  return counts;
}

// Called inside the same grant lock used to commit a reconciliation batch.
// Never page raw evidence into the chat or return ref, worker or task names.
async function githubCounts(tx: SqlExecutor, b: ShepherdBinding, now: Date) {
  const state = b.workflow && await checkpoint(tx, b);
  const attempt = state?.checked_at ?? null;
  const complete = state?.completed_at ?? null;
  const first = state?.firstVerifiedAt;
  const metadata = {
    workflow: b.workflow ?? null, generation: state?.generation ?? null, lastAttempt: attempt, lastComplete: complete,
    ageSeconds: complete && +complete <= +now ? Math.floor((+now - +complete) / 1000) : null,
    historicalRefs: null, verified: null,
  };
  if (!b.workflow) return { ...metadata, coverage: "disabled" };
  if (!state || !attempt) return { ...metadata, coverage: "unknown" };
  if (state.fault || state.cursor.after || state.cursor.partial || state.closures?.pending || state.closures?.lagging || !complete || +attempt !== +complete)
    return { ...metadata, coverage: state.fault === "shepherd_repo_denied" ? "denied" : "partial" };
  if (typeof first !== "number" || !Number.isSafeInteger(first) || first < 0 || first > +complete || +complete > +now)
    return { ...metadata, coverage: "unknown" };

  // verified_at advances even when a ref's fingerprint stays unchanged.
  // Exclude retained refs absent from this pass. Null dimensions stay unknown.
  type Counts = Record<"historical" | "invalid" | "refs" | "passing" | "failing" | "pending" |
    "stale" | "fresh" | "landed" | "unlanded" | "unresolved" | "resolved" | "candidates" | "drafts" | "published" | "held" | "unheld", number>;
  const [row] = (await tx.query<Counts>(`
    WITH refs AS (
      SELECT (verified_at < $5 OR ($4='pulls' AND evidence ? 'terminal')) AS historical, verified_at > $6 AS future,
        (evidence->>'key'=ref_key AND evidence->>'head' ~ '^[0-9a-f]{40}$'
          AND evidence->>'base' ~ '^[0-9a-f]{40}$' AND evidence->'errors'='[]'::jsonb
          AND CASE WHEN $4='pulls' THEN ref_key ~ '^pull:[1-9][0-9]*$' AND ref_key='pull:'||(evidence->>'number')
            ELSE ref_key LIKE 'branch:review/%' AND ref_key='branch:'||(evidence->>'branch') END) IS TRUE AS valid,
        evidence->>'ci' AS ci, evidence->'stale' AS stale, evidence->'landed' AS landed,
        evidence->'isDraft' AS draft, evidence->'mergeHold' AS merge_hold, evidence->'unresolved' AS unresolved, evidence->'ready' AS ready, evidence->'requested' AS requested
      FROM shepherd_observations WHERE workspace_id=$1 AND user_id=$2 AND repo_id=$3 AND workflow=$4
    )
    SELECT count(*) FILTER (WHERE historical)::int AS historical,
      count(*) FILTER (WHERE future OR (NOT historical AND NOT valid))::int AS invalid,
      count(*) FILTER (WHERE NOT historical)::int AS refs,
      count(*) FILTER (WHERE NOT historical AND ci='passing')::int AS passing,
      count(*) FILTER (WHERE NOT historical AND ci='failing')::int AS failing,
      count(*) FILTER (WHERE NOT historical AND ci='pending')::int AS pending,
      count(*) FILTER (WHERE NOT historical AND stale='true')::int AS stale,
      count(*) FILTER (WHERE NOT historical AND stale='false')::int AS fresh,
      count(*) FILTER (WHERE NOT historical AND landed='true')::int AS landed,
      count(*) FILTER (WHERE NOT historical AND landed='false')::int AS unlanded,
      count(*) FILTER (WHERE NOT historical AND unresolved::text ~ '^[1-9][0-9]*$')::int AS unresolved,
      count(*) FILTER (WHERE NOT historical AND unresolved='0')::int AS resolved,
      count(*) FILTER (WHERE NOT historical AND draft='true')::int AS drafts,
      count(*) FILTER (WHERE NOT historical AND draft='false')::int AS published,
      count(*) FILTER (WHERE NOT historical AND merge_hold='true')::int AS held,
      count(*) FILTER (WHERE NOT historical AND merge_hold='false')::int AS unheld,
      count(*) FILTER (WHERE NOT historical AND ready='true' AND stale='false' AND ci='passing'
        AND CASE WHEN $4='branches' THEN landed='false' ELSE draft='false' AND merge_hold='false' AND unresolved='0' AND requested='[]' END)::int AS candidates
    FROM refs`, [b.workspaceId, b.userId, b.repoId, b.workflow, new Date(first), complete])).rows;
  if (!row || row.invalid) return { ...metadata, coverage: "unknown" };
  const { refs, passing, failing, pending, stale, fresh, landed, unlanded, unresolved, resolved, candidates } = row;
  return {
    ...metadata, coverage: "complete", historicalRefs: row.historical,
    verified: {
      refs, ci: { passing, failing, pending, unknown: refs - passing - failing - pending },
      readyCandidates: candidates,
      ...(b.workflow === "branches"
        ? { staleBranches: stale, unknownStaleness: refs - stale - fresh, landedBranches: landed, unknownLanding: refs - landed - unlanded }
        : { draftPRs: row.drafts, unknownDraft: refs - row.drafts - row.published,
            heldPRs: row.held, unknownHold: refs - row.held - row.unheld,
            stalePRs: stale, unknownStaleness: refs - stale - fresh, unresolvedPRs: unresolved, unknownResolution: refs - unresolved - resolved }),
    },
  };
}

// Fixed metadata only. Never include ref names, private evidence or stale totals.
export async function wakeScanSummary(tx: SqlExecutor, b: ShepherdBinding, now: Date) {
  const scan = await githubCounts(tx, b, now);
  return {
    workflow: scan.workflow, coverage: scan.coverage, lastComplete: scan.lastComplete,
    refs: scan.verified?.refs ?? null,
  };
}

export async function readinessBrief(tx: SqlExecutor, b: ShepherdBinding, now: Date) {
  return {
    ledger: await ledgerCounts(tx, b, now),
    github: await githubCounts(tx, b, now),
    summaryGuidance: "Counts reflect stored evidence only. Hidden owners count as withoutVisibleAssignee. Null means unknown. heldPRs counts only merge-train:hold labels. " +
      "No inference of silence, closure, live readiness or approval. Recheck exact heads and review gates.",
  };
}
