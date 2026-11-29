import { recordedSummaryResponse } from "./summary.js";
import { isRecord, nonEmptyString } from "./history.js";

/**
 * Projections for the desktop's per-session brief and analysis reads
 * (`GET .../sessions/:id/brief` and `.../analysis` in ./routes.ts). Both keep
 * the bodies Agent Relay Desktop already parses from Cloud's legacy
 * `.../reflex/sessions/:id/{brief,analysis}`, so moving the desktop to these
 * routes is only a path change. Nothing here generates or substitutes text.
 */

/** The read API's harness names (`HARNESS_NAME` there, and session_briefs' CHECK). */
export const HARNESS = /^[a-z0-9][a-z0-9._-]{0,63}$/;
/** session_briefs' title bound, in code points (and the read API's titles bound). */
const TITLE_MAX = 90;

/**
 * The cached brief title for exactly `source:sessionId` from
 * `GET /v1/sessions/titles`. `null` when the read API has none; `undefined`
 * when the page is malformed or names any other session.
 */
export function briefTitleOf(body: Record<string, unknown>, source: string, sessionId: string): string | null | undefined {
  if (!Array.isArray(body.titles)) return undefined;
  let title: string | null = null;
  for (const entry of body.titles) {
    if (!isRecord(entry) || entry.source !== source || entry.sessionId !== sessionId) return undefined;
    if (title !== null || !nonEmptyString(entry.title)) return undefined;
    const trimmed = entry.title.trim();
    if (Array.from(trimmed).length > TITLE_MAX) return undefined;
    title = trimmed;
  }
  return title;
}

export type CurrentBrief = { description: string; model: string; generatedAt: string };

/**
 * The brief description from `GET /v1/sessions/:id/summary?kind=short`, which
 * the read API serves only when the session's native brief is ready AND was
 * generated from the session's current revisions
 * (`sessions.session_brief_summary_for`). `null` is "no current brief" (none,
 * or one that later uploads made stale; the read API does not say which).
 * A summary whose provenance is not the brief (the read API's
 * `session_summary` fallback) is not a brief description and is `null` too.
 * `undefined` is a malformed body; `"unsupported"` an in-band unsupported.
 */
export function currentBriefOf(body: Record<string, unknown>): CurrentBrief | null | undefined | "unsupported" {
  const parsed = recordedSummaryResponse(body, "short");
  if (!parsed) return undefined;
  const summary = parsed.summary;
  if (summary.status === "unsupported") return "unsupported";
  if (summary.status === "empty") return null;
  if (parsed.provenance && parsed.provenance.source !== "session_brief") return null;
  return { description: summary.summary, model: summary.model, generatedAt: summary.builtAt };
}

const ANALYSIS_STATUS = new Set(["queued", "running", "completed", "failed"]);

/**
 * relayhistory's v1 analysis page (`{sessionId, requests, analyses}`) for
 * exactly `sessionId`, passed through as the read API serves it (its
 * `correlationId` dropped). `null` when it is malformed or names another
 * session.
 */
export function analysisPageOf(body: Record<string, unknown>, sessionId: string) {
  if (body.sessionId !== sessionId || !Array.isArray(body.requests) || !Array.isArray(body.analyses)) return null;
  for (const request of body.requests) {
    if (!isRecord(request) || !nonEmptyString(request.status)) return null;
    if (request.analysisId !== null && typeof request.analysisId !== "string") return null;
    if (request.error !== null && typeof request.error !== "string") return null;
  }
  for (const analysis of body.analyses) {
    if (
      !isRecord(analysis) || !nonEmptyString(analysis.id) || analysis.sessionId !== sessionId ||
      typeof analysis.status !== "string" || !ANALYSIS_STATUS.has(analysis.status) ||
      (analysis.result !== null && analysis.result !== undefined && !isRecord(analysis.result))
    ) {
      return null;
    }
  }
  return {
    sessionId,
    requests: body.requests as Record<string, unknown>[],
    analyses: body.analyses as Record<string, unknown>[],
  };
}
