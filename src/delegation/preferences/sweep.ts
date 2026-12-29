import type { Database, SqlExecutor } from "../../database.js";
import { actionSchema, approvalEnvironment } from "../scope.js";
import { PREFERENCE_MODEL_VERSION, preferenceThresholds, thresholdsHash, type PreferenceThresholds } from "./config.js";
import { actionFeatures, patternKeys } from "./features.js";
import { floorReason, patternCaveats } from "./floors.js";
import { applyObservation, emptyStats, predictAction, predictRequest, type PreferenceOutcome } from "./model.js";

// Port of cloud#7407 at 46e1a4fc to Control's owned SQL seam. No request,
// approval, grant, policy or audit row is written by this module.
export const PREFERENCE_SETTLE_MS = 120_000;
export const PREFERENCE_SWEEP_MAX_LIMIT = 250;
// Stay below the adapter's five-second HTTP deadline. Cancellation destroys
// the checked-out connection, rolling back the complete batch, not just one query.
export const PREFERENCE_SWEEP_TIMEOUT_MS = 4000;
export class PreferenceWorkspaceMismatch extends Error {
  constructor() { super("preference_workspace_mismatch"); }
}
export const HUMAN_DECIDE_METHODS = ["session", "desktop_bearer", "ios_native_bearer"];
const HISTORY_LIMIT = 5000;
export function preferenceCursorName(hash: string, workspaceId: string): string {
  return `shadow:v${PREFERENCE_MODEL_VERSION}:${hash}:${workspaceId.toLowerCase()}`;
}
type Source = {
  id: string; workspace_id: string; owner_user_id: string; actions: unknown;
  requester_agent_id: string; requester_agent_name: string; environment: string | null;
  status: string; decided_auth_method: string | null; cancelled_at: unknown;
  created_at: string; decided_at: string;
};
type History = { request_id: string; key_l0: string; key_l1: string; key_l2: string;
  outcome: PreferenceOutcome; decided_at: Date | string };

/** One bounded workspace batch. The organization/workspace pair is verified before any derived write.
 * A cursor-row lock serializes overlapping completions and manual retries. Both inserts and cursor
 * commit together. Source timestamps remain PostgreSQL text, preserving microseconds.
 * Settling uses the database clock: decide transactions must commit within two minutes. This is
 * shadow-only; reconciliation and a late-commit strategy remain rollout gates before live use.
 */
export async function runPreferenceSweep(db: Database, input: { orgId: string; workspaceId: string;
  limit?: number; thresholds?: PreferenceThresholds }) {
  const thresholds = input.thresholds ?? preferenceThresholds();
  const hash = thresholdsHash(thresholds);
  const limit = Math.min(PREFERENCE_SWEEP_MAX_LIMIT, Math.max(1, Math.floor(input.limit ?? 200)));
  if (!Number.isFinite(limit)) throw new Error("invalid_preference_limit");
  return db.transaction(async tx => {
    await tx.exec("SET LOCAL lock_timeout = '1s'; SET LOCAL statement_timeout = '3500ms'");
    const bound = await tx.query("SELECT id FROM workspaces WHERE id=$1 AND organization_id=$2 FOR KEY SHARE", [input.workspaceId, input.orgId]);
    if (!bound.rows.length) throw new PreferenceWorkspaceMismatch();
    const name = preferenceCursorName(hash, input.workspaceId);
    await tx.query(`INSERT INTO approval_preference_cursors(name,workspace_id,decided_at,request_id)
      VALUES ($1,$2,'epoch','') ON CONFLICT DO NOTHING`, [name,input.workspaceId]);
    const cursor = (await tx.query<{ decided_at: string; request_id: string }>(
      "SELECT decided_at::text,request_id FROM approval_preference_cursors WHERE name=$1 FOR UPDATE", [name])).rows[0]!;
    const rows = (await tx.query<Source>(`SELECT id,workspace_id,owner_user_id,actions,requester_agent_id,
      requester_agent_name,environment,status,decided_auth_method,cancelled_at,created_at::text,decided_at::text
      FROM delegation_approval_requests WHERE workspace_id=$1 AND status IN ('approved','denied','expired')
      AND decided_at <= clock_timestamp() - interval '2 minutes'
      AND (decided_at,id) > ($2::timestamptz,$3) ORDER BY delegation_approval_requests.decided_at,id LIMIT $4`,
    [input.workspaceId,cursor.decided_at,cursor.request_id,limit])).rows;
    const result = { active: false, config_hash: hash, ingested: 0, skipped: 0, malformed: 0, caught_up: rows.length < limit };
    for (const row of rows) {
      if (row.cancelled_at || (row.status !== "expired" && !HUMAN_DECIDE_METHODS.includes(row.decided_auth_method ?? ""))) {
        result.skipped++; continue;
      }
      const parsed = actionSchema.array().min(1).max(20).safeParse(row.actions);
      if (!parsed.success) { result.malformed++; continue; }
      await processRow(tx, row, parsed.data, hash, thresholds);
      result.ingested++;
    }
    const last = rows.at(-1);
    if (last) await tx.query(`UPDATE approval_preference_cursors SET decided_at=$2::timestamptz,request_id=$3,
      updated_at=clock_timestamp() WHERE name=$1 AND (decided_at,request_id) < ($2::timestamptz,$3)`, [name,last.decided_at,last.id]);
    return result;
  }, AbortSignal.timeout(PREFERENCE_SWEEP_TIMEOUT_MS));
}

async function processRow(tx: SqlExecutor, row: Source, actions: Parameters<typeof actionFeatures>[0][],
  hash: string, thresholds: PreferenceThresholds) {
  const outcome: PreferenceOutcome = row.status === "expired" ? "ignored" : row.status as "approved" | "denied";
  const judged = actions.map(action => {
    const features = actionFeatures(action, { requesterAgentId: row.requester_agent_id,
      requesterAgentName: row.requester_agent_name, requesterOauthGrantId: null, environment: approvalEnvironment(row.environment) });
    return { features, keys: patternKeys(features), floor: floorReason(features), caveats: patternCaveats(features) };
  });
  // Floored approvals never train; floored denials still veto. Read only this
  // owner's prior decisions, strictly before creation, never the current outcome.
  const history = (await tx.query<History>(`SELECT request_id,key_l0,key_l1,key_l2,outcome,decided_at
    FROM approval_preference_observations WHERE workspace_id=$1 AND owner_user_id=$2 AND model_version=$3
    AND (floor_reason IS NULL OR outcome='denied') AND key_l2=ANY($4::text[]) AND decided_at < $5::timestamptz
    ORDER BY decided_at DESC,request_id DESC,action_index DESC LIMIT $6`,
  [row.workspace_id,row.owner_user_id,PREFERENCE_MODEL_VERSION,[...new Set(judged.map(j => j.keys.l2))],row.created_at,HISTORY_LIMIT])).rows.reverse();
  const predictions = judged.map(item => {
    const stats = { l0: emptyStats(), l1: emptyStats(), l2: emptyStats() };
    const seen = { l0: new Set<string>(), l1: new Set<string>(), l2: new Set<string>() };
    for (const entry of history) for (const level of ["l0","l1","l2"] as const) {
      if (entry[`key_${level}`] !== item.keys[level] || seen[level].has(entry.request_id)) continue;
      seen[level].add(entry.request_id);
      stats[level] = applyObservation(stats[level], { outcome: entry.outcome, decidedAt: new Date(entry.decided_at) }, thresholds.halfLifeDays);
    }
    return predictAction(item.keys, stats, item.floor, new Date(row.created_at), thresholds);
  });
  const verdict = predictRequest(predictions);
  await tx.query(`INSERT INTO approval_preference_shadow(request_id,model_version,config_hash,workspace_id,owner_user_id,
    predicted,actual,confidence_lb,action_classes,pattern_keys,explanation,request_created_at,decided_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::text[],$10::text[],$11::jsonb,$12::timestamptz,$13::timestamptz) ON CONFLICT DO NOTHING`,
  [row.id,PREFERENCE_MODEL_VERSION,hash,row.workspace_id,row.owner_user_id,verdict.predicted,outcome,verdict.confidence,
    judged.map(j => j.features.class),judged.flatMap(j => [j.keys.l0,j.keys.l1,j.keys.l2]),JSON.stringify({ actions: predictions }),row.created_at,row.decided_at]);
  const latency = Math.max(0,Math.min(2_147_483_647,Date.parse(row.decided_at)-Date.parse(row.created_at)));
  for (const [i,j] of judged.entries()) await tx.query(`INSERT INTO approval_preference_observations
    (request_id,action_index,model_version,workspace_id,owner_user_id,action_class,key_l0,key_l1,key_l2,floor_reason,
      features,outcome,latency_ms,decided_auth_method,request_created_at,decided_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14,$15::timestamptz,$16::timestamptz) ON CONFLICT DO NOTHING`,
  [row.id,i,PREFERENCE_MODEL_VERSION,row.workspace_id,row.owner_user_id,j.features.class,j.keys.l0,j.keys.l1,j.keys.l2,j.floor,
    JSON.stringify({...j.features,caveats:j.caveats}),outcome,latency,row.decided_auth_method,row.created_at,row.decided_at]);
}
