// Ported from AgentWorkforce/cloud#7407 at 46e1a4fc (read-only reference).
import type { SqlExecutor } from "../../database.js";
import { PREFERENCE_MODEL_VERSION, preferenceThresholds, thresholdsHash, type PreferenceThresholds } from "./config.js";
import { describePatternKey, type PatternKeys } from "./features.js";
import { applyObservation, emptyStats, predictAction, weightsAt, wilsonLowerBound, type PatternStats, type PreferenceOutcome } from "./model.js";
import { preferenceCursorName } from "./sweep.js";

/**
 * The owner's preference report: what they keep approving, how a shadow
 * model would have done, and which patterns WOULD be recommended. Read-only:
 * nothing here is active, and no recommendation changes any decision.
 */
const DAY_MS = 86_400_000;
const OBSERVATION_WINDOW_DAYS = 365;
const SHADOW_WINDOW_DAYS = 90;
const ROW_LIMIT = 20_000;
const PATTERN_LIMIT = 50;
const FALSE_APPROVAL_LIMIT = 50;

type PatternAccumulator = {
  key: string; level: "l1" | "l2"; actionClass: string; stats: PatternStats; floors: Set<string>; caveats: Set<string>; latencies: number[];
  /** Requests already counted: one owner decision counts once per pattern, however many of its actions match. */
  requests: Set<string>;
};

export type PreferencePattern = {
  key: string;
  level: "l1" | "l2";
  description: string;
  action_class: string;
  approved: number;
  denied: number;
  ignored: number;
  streak: number;
  confidence_lb: number;
  last_denied_at: string | null;
  last_seen_at: string | null;
  median_latency_ms: number | null;
  floor: string | null;
  caveats: string[];
  /**
   * This pattern judged IN ISOLATION at `now` (its own level only): the full model also weighs the other levels,
   * so it can abstain where this reads approve. Recommendations therefore gate on `shadow_approve_share`.
   */
  model_verdict: "approve" | "abstain";
  verdict_scope: "pattern_in_isolation";
  model_reason: string;
  /** Correct-or-denied approve predictions in the gate window (recommendWindowDays). */
  shadow_matches: number;
  /** Decided requests matching this pattern in the gate window. */
  shadow_requests: number;
  /** Of those, the share the full model predicted approve; null with none. */
  shadow_approve_share: number | null;
  /**
   * LIFETIME false approvals for this pattern in the current model generation (review 8079160119 M4): every
   * shadow row ever recorded where the model predicted approve and the owner denied, with no time window.
   */
  shadow_false_approvals: number;
};

export type PreferenceReport = {
  model_version: number;
  generated_at: string;
  active: false;
  thresholds: PreferenceThresholds;
  /** The threshold generation every shadow number below was computed under. */
  config_hash: string;
  /** When this workspace's sweep last advanced under this generation, or null if it has not run. */
  swept_at: string | null;
  totals: { decisions: number; approved: number; denied: number; ignored: number };
  shadow: {
    window_days: number;
    requests: number;
    predicted_approve: number;
    correct_approvals: number;
    false_approvals: number;
    predicted_approve_ignored: number;
    coverage: number | null;
    precision: number | null;
    false_approval_rate: number | null;
    by_class: Record<string, { requests: number; predicted_approve: number; false_approvals: number }>;
    false_approval_requests: Array<{ request_id: string; created_at: string; action_classes: string[]; explanation: unknown }>;
  };
  patterns: PreferencePattern[];
  recommendations: Array<PreferencePattern & { active: false }>;
};

function median(values: number[]): number | null {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)]!;
}

function ratio(numerator: number, denominator: number): number | null {
  return denominator > 0 ? Math.round((numerator / denominator) * 10_000) / 10_000 : null;
}

export async function getPreferenceReport(db: SqlExecutor, input: { workspaceId: string; ownerUserId: string; now?: Date;
  thresholds?: PreferenceThresholds }): Promise<PreferenceReport> {
  const now = input.now ?? new Date();
  const thresholds = input.thresholds ?? preferenceThresholds();
  const configHash = thresholdsHash(thresholds);
  // Only the columns the report needs: never the per-row explanation, except for the few false approvals listed.
  const scope = [input.workspaceId, input.ownerUserId, PREFERENCE_MODEL_VERSION];
  const observations = (await db.query<{ requestId: string; outcome: PreferenceOutcome; decidedAt: Date;
    keyL1: string; keyL2: string; actionClass: string; floorReason: string | null; latencyMs: number | null; caveats: unknown }>(
    `SELECT request_id AS "requestId",outcome,decided_at AS "decidedAt",key_l1 AS "keyL1",key_l2 AS "keyL2",
      action_class AS "actionClass",floor_reason AS "floorReason",latency_ms AS "latencyMs",features->'caveats' AS caveats
      FROM approval_preference_observations WHERE workspace_id=$1 AND owner_user_id=$2 AND model_version=$3
      AND decided_at >= $4 ORDER BY decided_at DESC,request_id DESC,action_index DESC LIMIT $5`,
    [...scope,new Date(now.getTime()-OBSERVATION_WINDOW_DAYS*DAY_MS),ROW_LIMIT])).rows.reverse();
  const shadowRows = (await db.query<{ requestId: string; predicted: string; actual: string; actionClasses: string[];
    patternKeys: string[]; requestCreatedAt: Date }>(`SELECT request_id AS "requestId",predicted,actual,
      action_classes AS "actionClasses",pattern_keys AS "patternKeys",request_created_at AS "requestCreatedAt"
      FROM approval_preference_shadow WHERE workspace_id=$1 AND owner_user_id=$2 AND model_version=$3 AND config_hash=$4
      AND request_created_at >= $5 ORDER BY request_created_at DESC,request_id DESC LIMIT $6`,
    [...scope,configHash,new Date(now.getTime()-SHADOW_WINDOW_DAYS*DAY_MS),ROW_LIMIT])).rows;

  // Totals count requests, not actions.
  const requestOutcomes = new Map<string, string>();
  const patterns = new Map<string, PatternAccumulator>();
  for (const row of observations) {
    requestOutcomes.set(row.requestId, row.outcome);
    const entry = { outcome: row.outcome as PreferenceOutcome, decidedAt: row.decidedAt };
    const caveats = Array.isArray(row.caveats) ? row.caveats.filter((caveat): caveat is string => typeof caveat === "string") : [];
    for (const [level, key] of [["l1", row.keyL1], ["l2", row.keyL2]] as const) {
      const pattern = patterns.get(key) ?? { key, level, actionClass: row.actionClass, stats: emptyStats(), floors: new Set(), caveats: new Set(),
        latencies: [], requests: new Set() };
      if (row.floorReason) pattern.floors.add(row.floorReason);
      caveats.forEach(caveat => pattern.caveats.add(caveat));
      patterns.set(key, pattern);
      if (pattern.requests.has(row.requestId)) continue;
      pattern.requests.add(row.requestId);
      pattern.stats = applyObservation(pattern.stats, entry, thresholds.halfLifeDays);
      if (row.outcome === "approved" && row.latencyMs !== null) pattern.latencies.push(row.latencyMs);
    }
  }
  const totals = { decisions: requestOutcomes.size, approved: 0, denied: 0, ignored: 0 };
  for (const outcome of requestOutcomes.values()) totals[outcome as "approved" | "denied" | "ignored"] += 1;

  // Lifetime false approvals per pattern (review 8079160119 M4), so a pattern with a false approval 91 days ago
  // never becomes eligible again. Aggregated in SQL over EVERY false approval for this report's pattern keys, with
  // no row cap (independent review 6511227193): a capped read could miss a known false approval and let the pattern
  // through the recommendation gate. Within the current generation (each generation backfills the full history).
  // The keys travel as one JSON parameter, whatever their number; unnest in FROM is implicitly lateral.
  const falseEver = new Map<string, number>();
  const candidateKeys = [...patterns.keys()];
  if (candidateKeys.length) {
    const rows = (await db.query<{ key: string; n: number }>(`SELECT false_key.key,count(DISTINCT request_id)::int AS n
      FROM approval_preference_shadow,unnest(pattern_keys) AS false_key(key)
      WHERE workspace_id=$1 AND owner_user_id=$2 AND model_version=$3 AND config_hash=$4
      AND predicted='approve' AND actual='denied'
      AND false_key.key IN (SELECT jsonb_array_elements_text($5::jsonb)) GROUP BY false_key.key`,
      [...scope,configHash,JSON.stringify(candidateKeys)])).rows;
    for (const row of rows) falseEver.set(row.key, Number(row.n));
  }

  // Shadow metrics, and per-pattern shadow matches for the recommendation gate.
  const gateAfter = now.getTime() - thresholds.recommendWindowDays * DAY_MS;
  const matches = new Map<string, { matches: number; falseApprovals: number; requests: number }>();
  const byClass: PreferenceReport["shadow"]["by_class"] = {};
  let predictedApprove = 0, correct = 0, falseApprovals = 0, approveIgnored = 0, decidedRequests = 0;
  const falseIds: Array<{ request_id: string; created_at: string; action_classes: string[] }> = [];
  for (const row of shadowRows) {
    const approve = row.predicted === "approve";
    if (row.actual !== "ignored") decidedRequests += 1;
    if (approve) {
      predictedApprove += 1;
      if (row.actual === "approved") correct += 1;
      else if (row.actual === "denied") falseApprovals += 1;
      else approveIgnored += 1;
    }
    if (approve && row.actual === "denied" && falseIds.length < FALSE_APPROVAL_LIMIT) {
      falseIds.push({ request_id: row.requestId, created_at: row.requestCreatedAt.toISOString(), action_classes: row.actionClasses });
    }
    for (const actionClass of new Set(row.actionClasses)) {
      const entry = byClass[actionClass] ??= { requests: 0, predicted_approve: 0, false_approvals: 0 };
      entry.requests += 1;
      if (approve) entry.predicted_approve += 1;
      if (approve && row.actual === "denied") entry.false_approvals += 1;
    }
    const inGate = row.requestCreatedAt.getTime() >= gateAfter && row.actual !== "ignored";
    for (const key of new Set(row.patternKeys)) {
      const entry = matches.get(key) ?? { matches: 0, falseApprovals: 0, requests: 0 };
      if (inGate) entry.requests += 1;
      if (approve && inGate) {
        entry.matches += 1;
        if (row.actual === "denied") entry.falseApprovals += 1;
      }
      matches.set(key, entry);
    }
  }

  const views: PreferencePattern[] = [...patterns.values()].map(pattern => {
    const levels = { l0: emptyStats(), l1: emptyStats(), l2: emptyStats(), [pattern.level]: pattern.stats };
    const floor = pattern.floors.size ? [...pattern.floors].sort().join(",") : null;
    const keys: PatternKeys = { l0: "", l1: "", l2: "", [pattern.level]: pattern.key };
    const verdict = predictAction(keys, levels, floor, now, thresholds);
    const weights = weightsAt(pattern.stats, now, thresholds.halfLifeDays);
    const shadow = matches.get(pattern.key);
    return {
      key: pattern.key, level: pattern.level, description: describePatternKey(pattern.key), action_class: pattern.actionClass,
      approved: pattern.stats.nApprove, denied: pattern.stats.nDeny, ignored: pattern.stats.nIgnored, streak: pattern.stats.streak,
      confidence_lb: Math.round(wilsonLowerBound(weights.approve, weights.approve + weights.deny, thresholds.z) * 10_000) / 10_000,
      last_denied_at: pattern.stats.lastDenyAt?.toISOString() ?? null, last_seen_at: pattern.stats.lastSeenAt?.toISOString() ?? null,
      median_latency_ms: median(pattern.latencies), floor,
      // An L1 pattern keys on a family derived from a free-form agent name: not a trust signal (review H3/M4).
      caveats: [...pattern.caveats, ...(pattern.level === "l1" ? ["requester_family_unverified"] : [])].sort(),
      model_verdict: verdict.predicted, verdict_scope: "pattern_in_isolation" as const, model_reason: verdict.reason,
      shadow_matches: shadow?.matches ?? 0, shadow_false_approvals: falseEver.get(pattern.key) ?? 0,
      shadow_requests: shadow?.requests ?? 0, shadow_approve_share: ratio(shadow?.matches ?? 0, shadow?.requests ?? 0),
    };
  }).sort((a, b) => (b.approved + b.denied) - (a.approved + a.denied) || a.key.localeCompare(b.key));

  const explanations = new Map((falseIds.length ? (await db.query<{ requestId: string; explanation: unknown }>(
    `SELECT request_id AS "requestId",explanation FROM approval_preference_shadow
      WHERE workspace_id=$1 AND owner_user_id=$2 AND model_version=$3 AND config_hash=$4 AND request_id=ANY($5::text[])`,
    [...scope,configHash,falseIds.map(item => item.request_id)])).rows : []).map(row => [row.requestId,row.explanation]));
  const swept = (await db.query<{ at: Date | null }>("SELECT max(updated_at) AS at FROM approval_preference_cursors WHERE name=$1",
    [preferenceCursorName(configHash,input.workspaceId)])).rows[0];

  // Recommended only when: not floored; not an L1 (unverified family) pattern; the pattern reads approve; the
  // live model approved at least `recommendMinMatches` of its requests in the window, and at least
  // `recommendMinApproveShare` of them; and no false approval ever (lifetime, current generation).
  const recommendations = views.filter(pattern => !pattern.floor && pattern.level !== "l1" && pattern.model_verdict === "approve"
    && pattern.shadow_matches >= thresholds.recommendMinMatches && pattern.shadow_false_approvals === 0
    && pattern.shadow_matches / pattern.shadow_requests >= thresholds.recommendMinApproveShare)
    .map(pattern => ({ ...pattern, active: false as const }));

  return {
    model_version: PREFERENCE_MODEL_VERSION,
    generated_at: now.toISOString(),
    active: false,
    thresholds,
    config_hash: configHash,
    swept_at: swept?.at?.toISOString() ?? null,
    totals,
    shadow: {
      window_days: SHADOW_WINDOW_DAYS,
      requests: shadowRows.length,
      predicted_approve: predictedApprove,
      correct_approvals: correct,
      false_approvals: falseApprovals,
      predicted_approve_ignored: approveIgnored,
      coverage: ratio(correct + falseApprovals, decidedRequests),
      precision: ratio(correct, correct + falseApprovals),
      false_approval_rate: ratio(falseApprovals, correct + falseApprovals),
      by_class: byClass,
      false_approval_requests: falseIds.map(item => ({ ...item, explanation: explanations.get(item.request_id) ?? null })),
    },
    patterns: views.slice(0, PATTERN_LIMIT),
    recommendations,
  };
}
