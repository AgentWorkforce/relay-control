// Ported from AgentWorkforce/cloud#7407 at 46e1a4fc (read-only reference).
import { createHash } from "node:crypto";
import { z } from "zod";

/**
 * Approval preference learning, Phase 1: shadow mode only. Every knob lives
 * here so shadow replay metrics can tune it in one place. Bump
 * PREFERENCE_MODEL_VERSION whenever features or keys change: derived rows are
 * keyed by it, so a new version re-runs the backfill beside the old one.
 */
// v3 resolves legacy environments through Control's issuing-plane semantics
// and replays history after fixing native-timestamp pagination across DST.
export const PREFERENCE_MODEL_VERSION = 3;

export type PreferenceThresholds = {
  /** Decayed decisions a pattern needs before the model judges it. */
  minSupport: number;
  /** Wilson lower bound of the approve rate needed to predict approve. */
  minLowerBound: number;
  /** Consecutive approvals since the last denial. */
  minStreak: number;
  /** A denial at any matching level within this many days vetoes a prediction. */
  denyVetoDays: number;
  /** Half-life of a decision's weight. */
  halfLifeDays: number;
  /** z for the Wilson bound (1.96 = 95%). */
  z: number;
  /** Shadow gate for recommending a pattern: matched approve predictions, all correct. */
  recommendMinMatches: number;
  /** Shadow gate: the window those matches are counted over (at most the report's 90-day shadow window). */
  recommendWindowDays: number;
  /**
   * Shadow gate (review 8078185644 M5): of the decided requests matching a pattern in the window, the share
   * the live model actually predicted approve. A pattern that reads "approve" in isolation but whose requests
   * the full model mostly abstained on (a finer-level denial, a veto) is not recommended.
   */
  recommendMinApproveShare: number;
};

export const DEFAULT_PREFERENCE_THRESHOLDS: Readonly<PreferenceThresholds> = Object.freeze({
  minSupport: 8,
  minLowerBound: 0.95,
  minStreak: 8,
  denyVetoDays: 14,
  halfLifeDays: 30,
  z: 1.96,
  recommendMinMatches: 20,
  recommendWindowDays: 30,
  recommendMinApproveShare: 0.9,
});

const thresholdOverrideSchema = z.object({
  minSupport: z.number().positive().max(10_000),
  minLowerBound: z.number().min(0.5).max(1),
  minStreak: z.number().int().min(1).max(10_000),
  denyVetoDays: z.number().min(0).max(365),
  halfLifeDays: z.number().positive().max(3650),
  z: z.number().positive().max(5),
  recommendMinMatches: z.number().int().min(1).max(10_000),
  recommendWindowDays: z.number().positive().max(90),
  recommendMinApproveShare: z.number().min(0.5).max(1),
}).partial().strict();

/**
 * Thresholds, with an optional JSON override (APPROVAL_PREFERENCES_THRESHOLDS).
 * An invalid override is ignored entirely, never half-applied.
 */
export function preferenceThresholds(raw = process.env.APPROVAL_PREFERENCES_THRESHOLDS): PreferenceThresholds {
  if (!raw?.trim()) return { ...DEFAULT_PREFERENCE_THRESHOLDS };
  try {
    const parsed = thresholdOverrideSchema.safeParse(JSON.parse(raw));
    if (parsed.success) return { ...DEFAULT_PREFERENCE_THRESHOLDS, ...parsed.data };
  } catch { /* fall through */ }
  console.warn("[approval-preferences] ignoring invalid APPROVAL_PREFERENCES_THRESHOLDS");
  return { ...DEFAULT_PREFERENCE_THRESHOLDS };
}

/**
 * A short, stable hash of the thresholds that shadow predictions depend on
 * (review M1). Shadow rows and the sweep cursor are keyed by it, so tuning
 * thresholds re-evaluates the whole history under the new values instead of
 * mixing generations, and the report reads one generation at a time. The
 * recommendation-gate fields do not affect predictions and are excluded.
 */
export function thresholdsHash(thresholds: PreferenceThresholds): string {
  const { minSupport, minLowerBound, minStreak, denyVetoDays, halfLifeDays, z } = thresholds;
  return createHash("sha256").update(JSON.stringify([PREFERENCE_MODEL_VERSION, minSupport, minLowerBound, minStreak, denyVetoDays,
    halfLifeDays, z])).digest("hex").slice(0, 12);
}

type Env = Readonly<Record<string, string | undefined>>;

function enabled(value: string | undefined): boolean {
  return value === "1" || value?.toLowerCase() === "true";
}

/** The ingest and shadow sweep. Default off. */
export function preferenceShadowEnabled(env: Env = process.env): boolean {
  return enabled(env.APPROVAL_PREFERENCES_SHADOW_ENABLED);
}

/** The owner's preference report (API and dashboard page). Default off. */
export function preferenceReportEnabled(env: Env = process.env): boolean {
  return enabled(env.APPROVAL_PREFERENCES_REPORT_ENABLED);
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

/**
 * Optional canary allowlist (APPROVAL_PREFERENCES_WORKSPACES, comma-separated
 * workspace ids). Null means every workspace once a flag is on. An entry that
 * is not a UUID is dropped with a warning (review 8078185644 M2) rather than
 * failing every run; a list whose entries are ALL invalid is an empty list
 * (no workspace), never "every workspace".
 */
export function preferenceWorkspaceAllowlist(env: Env = process.env): string[] | null {
  const entries = (env.APPROVAL_PREFERENCES_WORKSPACES ?? "").split(",").map(id => id.trim()).filter(Boolean);
  if (!entries.length) return null;
  const valid = entries.filter(id => UUID.test(id)).map(id => id.toLowerCase());
  if (valid.length !== entries.length) {
    console.warn(`[approval-preferences] ignoring ${entries.length - valid.length} invalid APPROVAL_PREFERENCES_WORKSPACES entr${
      entries.length - valid.length === 1 ? "y" : "ies"}`);
  }
  return [...new Set(valid)];
}

export function preferenceWorkspaceAllowed(workspaceId: string, env: Env = process.env): boolean {
  const allow = preferenceWorkspaceAllowlist(env);
  return allow === null || allow.includes(workspaceId.toLowerCase());
}
