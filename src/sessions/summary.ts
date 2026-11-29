import { z } from "zod";

// Preserve recorded model provenance. A missing model or timestamp is not a
// ready summary, and a backend must never substitute configured defaults.
const recordedState = z.strictObject({
  state: z.enum(["active", "done", "abandoned", "unknown"]),
  classifiedAt: z.iso.datetime({ offset: true }),
}).nullable();
const nonBlank = z.string().min(1).refine((value) => value.trim().length > 0);
const kind = z.enum(["short", "long"]);
const summary = z.discriminatedUnion("status", [
  z.strictObject({
    status: z.literal("ready"),
    kind,
    summary: nonBlank.max(32_000),
    model: nonBlank.max(128),
    builtAt: z.iso.datetime({ offset: true }),
    state: recordedState,
  }),
  z.strictObject({ status: z.literal("empty"), kind, state: recordedState }),
  z.strictObject({ status: z.literal("unsupported") }),
]);

// Dashboard and People already consume this short-only projection. Keep its
// existing text/model limits and outer-field handling independent of the MCP
// Reader envelope so the new bounds do not change those consumers.
const shortProjection = z.object({ summary: z.discriminatedUnion("status", [
  z.strictObject({
    status: z.literal("ready"), kind: z.literal("short"),
    summary: nonBlank, model: nonBlank,
    builtAt: z.iso.datetime({ offset: true }), state: recordedState,
  }),
  z.strictObject({ status: z.literal("empty"), kind: z.literal("short"), state: recordedState }),
  z.strictObject({ status: z.literal("unsupported") }),
]) });

const response = z.strictObject({
  summary,
  provenance: z.strictObject({
    source: z.enum(["session_brief", "session_summary"]), kind,
    generatedAt: z.iso.datetime({ offset: true }), revision: z.number().int().nullable(),
    truncated: z.boolean(),
  }).nullable().optional(),
}).superRefine((body, ctx) => {
  if (body.summary.status === "ready" &&
      Array.from(body.summary.summary).length > (body.summary.kind === "short" ? 320 : 16_000)) {
    ctx.addIssue({ code: "custom", path: ["summary", "summary"], message: "Recorded summary exceeds its kind's limit" });
  }
  if (body.provenance && (body.summary.status !== "ready" || body.provenance.kind !== body.summary.kind)) {
    ctx.addIssue({ code: "custom", path: ["provenance"], message: "Provenance must describe the returned summary kind" });
  }
});

/** Validate the Reader envelope without substituting a different summary kind. */
export function recordedSummaryResponse(body: unknown, requestedKind: z.infer<typeof kind> = "short") {
  const parsed = response.safeParse(body);
  if (!parsed.success || (parsed.data.summary.status !== "unsupported" && parsed.data.summary.kind !== requestedKind)) return null;
  return parsed.data;
}

/** The read API's harness names (its `HARNESS_NAME`, and the titles key's source). */
export const HARNESS_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
/** session_briefs' title bound in code points, and the read API titles route's. */
const BRIEF_TITLE_MAX = 90;

/**
 * The cached brief title of exactly `source:sessionId` from the read API's
 * `GET /v1/sessions/titles?key=<source>:<sessionId>`. `null` when it has none;
 * `undefined` when the page is malformed or names any other session.
 *
 * That title is the session's latest stored brief title whatever the brief's
 * status or freshness (sessions.session_brief_titles_for, migration
 * 20261105043000): it may predate the session's latest revisions, or be a
 * migrated legacy title. The read API sends no generation time with it.
 */
export function briefTitleOf(body: Record<string, unknown>, source: string, sessionId: string): string | null | undefined {
  if (!Array.isArray(body.titles)) return undefined;
  let title: string | null = null;
  for (const entry of body.titles) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) return undefined;
    const row = entry as Record<string, unknown>;
    if (row.source !== source || row.sessionId !== sessionId || title !== null) return undefined;
    if (typeof row.title !== "string") return undefined;
    const trimmed = row.title.trim();
    if (!trimmed || Array.from(trimmed).length > BRIEF_TITLE_MAX) return undefined;
    title = trimmed;
  }
  return title;
}

/** Preserve the existing dashboard/People short-summary contract. */
export function recordedSummary(body: Record<string, unknown>) {
  const parsed = shortProjection.safeParse(body);
  return parsed.success ? parsed.data.summary : null;
}
