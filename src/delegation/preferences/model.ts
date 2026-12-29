// Ported from AgentWorkforce/cloud#7407 at 46e1a4fc (read-only reference).
import type { PreferenceThresholds } from "./config.js";
import { PATTERN_LEVELS, type PatternKeys, type PatternLevel } from "./features.js";

/**
 * An explainable per-owner model: for each pattern, decayed approve/deny
 * counts, the approval streak since the last denial, and the last denial.
 * It predicts `approve` (safe to skip asking) or `abstain`, never `deny`.
 */
export type PreferenceOutcome = "approved" | "denied" | "ignored";
export type PreferenceObservation = { outcome: PreferenceOutcome; decidedAt: Date };

export type PatternStats = {
  nApprove: number;
  nDeny: number;
  nIgnored: number;
  /** Decayed weights as of `asOf`. */
  wApprove: number;
  wDeny: number;
  streak: number;
  lastDenyAt: Date | null;
  lastSeenAt: Date | null;
  asOf: Date | null;
};

const DAY_MS = 86_400_000;

export function emptyStats(): PatternStats {
  return { nApprove: 0, nDeny: 0, nIgnored: 0, wApprove: 0, wDeny: 0, streak: 0, lastDenyAt: null, lastSeenAt: null, asOf: null };
}

function decayFactor(from: Date | null, to: Date, halfLifeDays: number): number {
  if (!from) return 1;
  const elapsed = Math.max(0, to.getTime() - from.getTime());
  return Math.pow(0.5, elapsed / (halfLifeDays * DAY_MS));
}

/** Folds one observation in. Observations must arrive in decided order. */
export function applyObservation(stats: PatternStats, observation: PreferenceObservation, halfLifeDays: number): PatternStats {
  const at = stats.asOf && observation.decidedAt < stats.asOf ? stats.asOf : observation.decidedAt;
  const factor = decayFactor(stats.asOf, at, halfLifeDays);
  const next: PatternStats = { ...stats, wApprove: stats.wApprove * factor, wDeny: stats.wDeny * factor, asOf: at,
    lastSeenAt: observation.decidedAt };
  if (observation.outcome === "approved") {
    next.nApprove += 1; next.wApprove += 1; next.streak += 1;
  } else if (observation.outcome === "denied") {
    next.nDeny += 1; next.wDeny += 1; next.streak = 0; next.lastDenyAt = observation.decidedAt;
  } else {
    // An expired, undecided request is neither a yes nor a no: it neither builds nor breaks a streak.
    next.nIgnored += 1;
  }
  return next;
}

export function foldStats(observations: readonly PreferenceObservation[], halfLifeDays: number): PatternStats {
  return [...observations].sort((a, b) => a.decidedAt.getTime() - b.decidedAt.getTime())
    .reduce((stats, observation) => applyObservation(stats, observation, halfLifeDays), emptyStats());
}

/** Decayed weights as of `now`. */
export function weightsAt(stats: PatternStats, now: Date, halfLifeDays: number): { approve: number; deny: number } {
  const factor = decayFactor(stats.asOf, now, halfLifeDays);
  return { approve: stats.wApprove * factor, deny: stats.wDeny * factor };
}

/** The Wilson score lower bound of `approve / total`; 0 with no support. Fractional (decayed) counts are fine. */
export function wilsonLowerBound(approve: number, total: number, z: number): number {
  if (total <= 0) return 0;
  const p = approve / total;
  const z2 = z * z;
  const centre = p + z2 / (2 * total);
  const margin = z * Math.sqrt((p * (1 - p) + z2 / (4 * total)) / total);
  return Math.max(0, (centre - margin) / (1 + z2 / total));
}

export type ActionPrediction = {
  predicted: "approve" | "abstain";
  reason: "approve" | "floor" | "deny_veto" | "insufficient_support" | "low_confidence" | "short_streak" | "specific_deny";
  level: PatternLevel | null;
  key: string | null;
  lowerBound: number;
  support: number;
  streak: number;
  floor: string | null;
};

export type LevelStats = Record<PatternLevel, PatternStats>;

/**
 * Judges one action from its pattern stats at each level.
 * 1. A floored action always abstains.
 * 2. A denial at ANY matching level within `denyVetoDays` vetoes.
 * 3. The most specific level with at least `minSupport` decayed decisions is used.
 * 4. A more specific level that has denials and has not rebuilt a full streak beats a broader level's approvals.
 * 5. Approve only if the Wilson lower bound and the streak both clear their thresholds.
 */
export function predictAction(keys: PatternKeys, stats: LevelStats, floor: string | null, now: Date,
  thresholds: PreferenceThresholds): ActionPrediction {
  const base = { level: null, key: null, lowerBound: 0, support: 0, streak: 0, floor } as const;
  if (floor) return { ...base, predicted: "abstain", reason: "floor" };
  const vetoAfter = now.getTime() - thresholds.denyVetoDays * DAY_MS;
  if (PATTERN_LEVELS.some(level => stats[level].lastDenyAt && stats[level].lastDenyAt!.getTime() > vetoAfter)) {
    return { ...base, predicted: "abstain", reason: "deny_veto" };
  }
  for (const [index, level] of PATTERN_LEVELS.entries()) {
    const weights = weightsAt(stats[level], now, thresholds.halfLifeDays);
    const support = weights.approve + weights.deny;
    if (support < thresholds.minSupport) continue;
    const judged = { level, key: keys[level], support, streak: stats[level].streak, floor,
      lowerBound: wilsonLowerBound(weights.approve, support, thresholds.z) };
    const specificDeny = PATTERN_LEVELS.slice(0, index)
      .some(finer => stats[finer].nDeny > 0 && stats[finer].streak < thresholds.minStreak);
    if (specificDeny) return { ...judged, predicted: "abstain", reason: "specific_deny" };
    if (judged.lowerBound < thresholds.minLowerBound) return { ...judged, predicted: "abstain", reason: "low_confidence" };
    if (judged.streak < thresholds.minStreak) return { ...judged, predicted: "abstain", reason: "short_streak" };
    return { ...judged, predicted: "approve", reason: "approve" };
  }
  return { ...base, predicted: "abstain", reason: "insufficient_support" };
}

/** A request is predicted approve only if every one of its actions is. */
export function predictRequest(actions: readonly ActionPrediction[]): { predicted: "approve" | "abstain"; confidence: number | null } {
  if (!actions.length) return { predicted: "abstain", confidence: null };
  const approve = actions.every(action => action.predicted === "approve");
  return { predicted: approve ? "approve" : "abstain",
    confidence: approve ? Math.min(...actions.map(action => action.lowerBound)) : null };
}
