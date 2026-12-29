import { createHash } from "node:crypto";
import { z } from "zod";
import type { Database, SqlExecutor } from "../database.js";
import { decideAsOf, type TeamlessAudience } from "./audience-decision.js";
import { lockIntent, openObligation, type Key } from "./audience-ledger.js";

/**
 * The `session.created.v1` intake (docs/proposals/session-created-v1-control.md, "The intake, as
 * Control serves it"). The pipeline RFC (relayhistory-pipeline docs/design/session-created-v1.md)
 * owns the schema. Delivery is at least once; `Idempotency-Key` equals `event_id`. A 2xx means the
 * decision is durable (transactions 1 and 2) or the request repeats one that is. The relaygate write
 * follows from the armed state, never from the request.
 */

export const SESSION_CREATED_PATH = "/internal/v1/events/session-created";

const UUID = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
const OPAQUE = z.string().min(1).max(256).regex(/^[^\u0000-\u001f\u007f]+$/u);
const RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;

/**
 * A real UTC instant: Date.parse rolls impossible dates over (2026-02-30 becomes March 2), while
 * PostgreSQL rejects them. Unchecked, such an event would fail in the database with a 503 the
 * pipeline retries forever, instead of the 422 that ends it. A leap second (:60) is refused too.
 */
function isCalendarInstant(value: string): boolean {
  const parts = value.slice(0, 19).split(/[-T:]/).map(Number);
  if (parts.length !== 6) return false;
  const [year, month, day, hour, minute, second] = parts as [number, number, number, number, number, number];
  if (year < 1 || month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59) return false;
  return day <= new Date(Date.UTC(year, month, 0)).getUTCDate();
}

const EventSchema = z
  .strictObject({
    type: z.literal("session.created.v1"),
    event_id: UUID,
    // Control's own ids (agreed with the pipeline): org and workspace are Control ids, the session is relaygate's.
    org_id: UUID,
    workspace_id: UUID,
    harness: OPAQUE,
    canonical_session_id: z.string().min(1).max(256).regex(/^[A-Za-z0-9._:@-]+$/),
    creator_user_id: UUID.nullable(),
    attribution: z.enum(["verified", "unknown"]),
    source: z.enum(["live", "replay", "reconstruction", "legacy_replay", "unknown"]),
    accepted_at: z.string().regex(RFC3339_UTC).refine((value) => isCalendarInstant(value) && !Number.isNaN(Date.parse(value))),
  })
  .refine((event) => event.attribution !== "verified" || event.creator_user_id !== null, "verified needs a creator");

export type SessionCreatedEvent = z.infer<typeof EventSchema>;

export type IntakeAnswer = {
  status: 200 | 409 | 422;
  body: Record<string, unknown>;
  /** A default_write obligation armed by this request, for the engine to drive. */
  armed?: number;
};

/** The event in canonical form: keys sorted, so a redelivery of identical bytes or fields matches. */
function digestOf(event: SessionCreatedEvent): string {
  const sorted = Object.fromEntries(Object.entries(event).sort(([a], [b]) => (a < b ? -1 : 1)));
  return createHash("sha256").update(JSON.stringify(sorted)).digest("hex");
}

const rejected = (message: string): IntakeAnswer => ({ status: 422, body: { error: "invalid_event", message } });

export function parseSessionCreated(raw: string, idempotencyKey: string | undefined): SessionCreatedEvent | IntakeAnswer {
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    return rejected("The body is not JSON");
  }
  const parsed = EventSchema.safeParse(json);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return rejected(`${issue?.path.join(".") || "body"}: ${issue?.message ?? "invalid"}`.slice(0, 200));
  }
  if (!idempotencyKey || idempotencyKey.toLowerCase() !== parsed.data.event_id.toLowerCase()) {
    return rejected("Idempotency-Key must equal event_id");
  }
  return { ...parsed.data, event_id: parsed.data.event_id.toLowerCase() };
}

type Existing = { kind: "duplicate" | "mismatch" | "claimed"; state?: string; decision?: string | null };

async function priorAnswer(tx: SqlExecutor, event: SessionCreatedEvent, digest: string): Promise<Existing | null> {
  const prior = await tx.query<{ event_digest: string; state: string; decision: string | null }>(
    "SELECT event_digest, state, decision FROM session_audience_init WHERE event_id = $1",
    [event.event_id],
  );
  if (prior.rows[0]) {
    return prior.rows[0].event_digest === digest
      ? { kind: "duplicate", state: prior.rows[0].state, decision: prior.rows[0].decision }
      : { kind: "mismatch" };
  }
  const refused = await tx.query<{ event_digest: string }>(
    "SELECT event_digest FROM session_audience_refusals WHERE event_id = $1",
    [event.event_id],
  );
  if (refused.rows[0]) return refused.rows[0].event_digest === digest ? { kind: "claimed" } : { kind: "mismatch" };
  return null;
}

function answerFor(existing: Existing): IntakeAnswer {
  if (existing.kind === "mismatch") {
    return { status: 409, body: { error: "event_mismatch", message: "This event_id was received with a different body" } };
  }
  if (existing.kind === "claimed") {
    return { status: 409, body: { error: "key_claimed", message: "Another event_id already claimed this session" } };
  }
  return { status: 200, body: { outcome: "duplicate", state: existing.state, decision: existing.decision } };
}

/** Eligibility before any policy: only a trusted live admission with a verified sole creator. */
function ineligible(event: SessionCreatedEvent): string | null {
  if (event.source !== "live") return `source_${event.source}`;
  if (event.attribution !== "verified" || !event.creator_user_id) return "attribution_unknown";
  return null;
}

/**
 * Transaction 1 (claim and decide), then transaction 2 (arm) when the decision is a default.
 * Throws only on a database failure, which the route answers with 503 so the pipeline retries.
 */
export async function acceptSessionCreated(db: Database, event: SessionCreatedEvent, teamless: TeamlessAudience = "workspace"): Promise<IntakeAnswer> {
  const digest = digestOf(event);
  const key: Key = { orgId: event.org_id, workspaceId: event.workspace_id, sessionId: event.canonical_session_id };

  const claimed = await claim(db, event, digest, key, teamless);
  // A decided default, or a duplicate of one whose arm never committed (a 503 after transaction 1).
  const toArm = claimed.status === 200 && claimed.body.state === "pending" &&
    (claimed.body.outcome === "decided" || claimed.body.outcome === "duplicate");
  if (!toArm) return claimed;

  // Transaction 2: arm, unless a fence committed in between.
  const armed = await db.transaction(async (tx) => {
    const intent = await lockIntent(tx, key);
    if (!intent || intent.state !== "pending" || intent.eventId !== event.event_id) return { state: intent?.state ?? "private" };
    await tx.query(
      `UPDATE session_audience_init SET state = 'applying', updated_at = now()
        WHERE org_id = $1 AND workspace_id = $2 AND canonical_session_id = $3`,
      [key.orgId, key.workspaceId, key.sessionId],
    );
    return { state: "applying", obligation: await openObligation(tx, key, "default_write", intent.revision) };
  });
  return "obligation" in armed && armed.obligation
    ? { status: 200, body: { ...claimed.body, state: armed.state }, armed: armed.obligation.id }
    : { status: 200, body: { ...claimed.body, state: armed.state } };
}

async function claim(db: Database, event: SessionCreatedEvent, digest: string, key: Key, teamless: TeamlessAudience, retried = false): Promise<IntakeAnswer> {
  const result = await db.transaction(async (tx): Promise<IntakeAnswer | "retry"> => {
    const existing = await priorAnswer(tx, event, digest);
    if (existing) return answerFor(existing);
    const intent = await lockIntent(tx, key);
    // A concurrent delivery of this same event committed after the look above (READ COMMITTED
    // reads it here): answer as a redelivery, never as another event claiming the key.
    if (intent?.eventId === event.event_id) {
      return answerFor(intent.eventDigest === digest
        ? { kind: "duplicate", state: intent.state, decision: intent.decision }
        : { kind: "mismatch" });
    }
    if (intent?.eventId) {
      await tx.query(
        `INSERT INTO session_audience_refusals (event_id, event_digest, org_id, workspace_id, canonical_session_id, reason)
         VALUES ($1, $2, $3, $4, $5, 'key_claimed') ON CONFLICT DO NOTHING`,
        [event.event_id, digest, key.orgId, key.workspaceId, key.sessionId],
      );
      return answerFor({ kind: "claimed" });
    }
    if (intent) {
      // A fence with no event yet: record the event, with no default.
      await tx.query(
        `UPDATE session_audience_init SET event_id = $4, event_digest = $5, harness = $6, decision = 'private',
            decision_inputs = $7::jsonb, decided_at = now(), updated_at = now()
          WHERE org_id = $1 AND workspace_id = $2 AND canonical_session_id = $3`,
        [key.orgId, key.workspaceId, key.sessionId, event.event_id, digest, event.harness,
          JSON.stringify({ fenced: intent.state, acceptedAt: event.accepted_at })],
      );
      return { status: 200, body: { outcome: "fenced", state: intent.state, decision: "private" } };
    }
    const reason = ineligible(event);
    const decided = reason
      ? { decision: "private" as const, reason, inputs: { reason, source: event.source, attribution: event.attribution } }
      : await decideAsOf(tx, { orgId: key.orgId, workspaceId: key.workspaceId, userId: event.creator_user_id!, at: event.accepted_at, teamless });
    const inputs = { ...decided.inputs, creatorUserId: event.creator_user_id, ...(decided.decision === "teams" ? { teamId: decided.teamId } : {}) };
    const inserted = await tx.query(
      `INSERT INTO session_audience_init
         (org_id, workspace_id, canonical_session_id, harness, event_id, event_digest, state, decision, decision_inputs, reason, decided_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, now())
       ON CONFLICT DO NOTHING RETURNING 1`,
      [key.orgId, key.workspaceId, key.sessionId, event.harness, event.event_id, digest,
        decided.decision === "private" ? "private" : "pending", decided.decision, JSON.stringify(inputs),
        decided.decision === "private" ? decided.reason : null],
    );
    if (!inserted.rows.length) return "retry";
    return { status: 200, body: { outcome: "decided", decision: decided.decision, state: decided.decision === "private" ? "private" : "pending" } };
  });
  if (result === "retry") {
    if (retried) throw new Error("session_created_claim_contended");
    return claim(db, event, digest, key, teamless, true);
  }
  return result;
}
