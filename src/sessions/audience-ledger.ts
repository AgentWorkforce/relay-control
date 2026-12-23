import { createHash } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import type { Card, Policy } from "./audience-policy.js";
import { isPrivate, samePolicy } from "./audience-policy.js";

/**
 * The default-audience ledger (docs/proposals/session-created-v1-control.md, "Ledger, fences and
 * obligations"): one intent per key, and the remote work not yet proven done. Every state change
 * takes the intent row's lock and re-checks the revision; the lock is never held across I/O.
 */

export type Key = { orgId: string; workspaceId: string; sessionId: string };
export type ObligationKind = "default_write" | "fence" | "revoke";
export type IntentState = "pending" | "applying" | "applied" | "private" | "manual" | "suppressed" | "unresolved";

/** A manual target: a policy, or a reset to relaygate's defaults (which Control cannot compute). */
export type Target = { policy: Policy } | { reset: true };

export type Intent = {
  state: IntentState;
  revision: number;
  eventId: string | null;
  eventDigest: string | null;
  decision: string | null;
  decisionInputs: Record<string, unknown> | null;
};

export type Obligation = {
  id: number;
  key: Key;
  kind: ObligationKind;
  revision: number;
  reason: string;
  actorUserId: string | null;
  target: Target | null;
  proofPolicy: Policy | null;
  shareOutcome: "applied" | "failed" | null;
  attempts: number;
  sentAt: Date | null;
  createdAt: Date;
};

const KEY_WHERE = "org_id = $1 AND workspace_id = $2 AND canonical_session_id = $3";
const keyParams = (key: Key) => [key.orgId, key.workspaceId, key.sessionId];

/** `<kind>:<digest>:<revision>`: the first 32 hex of SHA-256 over `org|workspace|session`. */
export function reasonTag(kind: ObligationKind, key: Key, revision: number): string {
  const digest = createHash("sha256").update(`${key.orgId}|${key.workspaceId}|${key.sessionId}`).digest("hex").slice(0, 32);
  return `${kind}:${digest}:${revision}`;
}

/** The tag, then the person's own reason after one space, cut to relaygate's 200 characters. */
export function taggedReason(tag: string, own: unknown): string {
  const text = typeof own === "string" ? own.replace(/[\u0000-\u001f\u007f]/gu, " ").trim() : "";
  if (!text) return tag;
  // relaygate counts UTF-16 units; never cut a surrogate pair in half.
  let cut = `${tag} ${text}`.slice(0, 200);
  const last = cut.charCodeAt(cut.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut = cut.slice(0, -1);
  return cut;
}

/** True when a history row's reason carries exactly this tag. */
export function carriesTag(reason: string | null, tag: string): boolean {
  return reason === tag || (reason?.startsWith(`${tag} `) ?? false);
}

/** The actors whose writes can prove an obligation of this kind. */
export function allowedActors(obligation: Pick<Obligation, "kind" | "actorUserId">): string[] {
  if (obligation.kind === "default_write") return ["svc:session-defaults"];
  if (obligation.kind === "revoke") return ["svc:session-recovery"];
  return ["svc:session-recovery", ...(obligation.actorUserId ? [`ctl:${obligation.actorUserId}`] : [])];
}

/** Proof rule 3: the read-back equals what this obligation must prove. */
export function proofMatches(obligation: Pick<Obligation, "kind" | "target" | "proofPolicy">, card: Card): boolean {
  if (obligation.kind === "revoke") return isPrivate(card.policy);
  if (obligation.proofPolicy) return samePolicy(card.policy, obligation.proofPolicy);
  const target = obligation.target;
  if (!target) return false;
  if ("reset" in target) return card.reset && !card.runtime;
  return samePolicy(card.policy, target.policy);
}

type IntentRow = {
  state: IntentState;
  revision: string | number;
  event_id: string | null;
  event_digest: string | null;
  decision: string | null;
  decision_inputs: Record<string, unknown> | null;
};

function intentOf(row: IntentRow): Intent {
  return {
    state: row.state,
    revision: Number(row.revision),
    eventId: row.event_id,
    eventDigest: row.event_digest,
    decision: row.decision,
    decisionInputs: row.decision_inputs,
  };
}

type ObligationRow = {
  id: string | number;
  org_id: string;
  workspace_id: string;
  canonical_session_id: string;
  kind: ObligationKind;
  revision: string | number;
  reason: string;
  actor_user_id: string | null;
  target_policy: Target | null;
  proof_policy: Policy | null;
  share_outcome: "applied" | "failed" | null;
  attempts: number;
  sent_at: Date | string | null;
  created_at: Date | string;
};

function obligationOf(row: ObligationRow): Obligation {
  return {
    id: Number(row.id),
    key: { orgId: row.org_id, workspaceId: row.workspace_id, sessionId: row.canonical_session_id },
    kind: row.kind,
    revision: Number(row.revision),
    reason: row.reason,
    actorUserId: row.actor_user_id,
    target: row.target_policy,
    proofPolicy: row.proof_policy,
    shareOutcome: row.share_outcome,
    attempts: row.attempts,
    sentAt: row.sent_at === null ? null : new Date(row.sent_at),
    createdAt: new Date(row.created_at),
  };
}

const OBLIGATION_COLUMNS = `id, org_id, workspace_id, canonical_session_id, kind, revision, reason, actor_user_id,
  target_policy, proof_policy, share_outcome, attempts, sent_at, created_at`;

/** The intent, locked for this transaction. */
export async function lockIntent(tx: SqlExecutor, key: Key): Promise<Intent | null> {
  const { rows } = await tx.query<IntentRow>(
    `SELECT state, revision, event_id, event_digest, decision, decision_inputs
       FROM session_audience_init WHERE ${KEY_WHERE} FOR UPDATE`,
    keyParams(key),
  );
  return rows[0] ? intentOf(rows[0]) : null;
}

/** Create the intent row if there is none (as `state`), then lock it. */
export async function ensureIntent(tx: SqlExecutor, key: Key, state: IntentState): Promise<Intent> {
  await tx.query(
    `INSERT INTO session_audience_init (org_id, workspace_id, canonical_session_id, state)
     VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
    [...keyParams(key), state],
  );
  return (await lockIntent(tx, key))!;
}

/** Open a new obligation at `revision`, superseding every older open one for the key. */
export async function openObligation(
  tx: SqlExecutor,
  key: Key,
  kind: ObligationKind,
  revision: number,
  extra: { actorUserId?: string | null; target?: Target | null } = {},
): Promise<Obligation> {
  await tx.query(
    `UPDATE session_audience_obligations SET superseded_at = now()
      WHERE ${KEY_WHERE} AND proven_at IS NULL AND superseded_at IS NULL`,
    keyParams(key),
  );
  const { rows } = await tx.query<ObligationRow>(
    `INSERT INTO session_audience_obligations
       (org_id, workspace_id, canonical_session_id, kind, revision, reason, actor_user_id, target_policy, next_attempt_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb,
             -- A person's write is still in flight: recovery waits past its timeout.
             now() + CASE WHEN $4 = 'fence' THEN interval '60 seconds' ELSE interval '0' END)
     RETURNING ${OBLIGATION_COLUMNS}`,
    [...keyParams(key), kind, revision, reasonTag(kind, key, revision), extra.actorUserId ?? null,
      extra.target ? JSON.stringify(extra.target) : null],
  );
  return obligationOf(rows[0]!);
}

export async function obligationById(tx: SqlExecutor, id: number): Promise<Obligation | null> {
  const { rows } = await tx.query<ObligationRow>(`SELECT ${OBLIGATION_COLUMNS} FROM session_audience_obligations WHERE id = $1`, [id]);
  return rows[0] ? obligationOf(rows[0]) : null;
}

/**
 * Run `step` under the intent's lock, only while the obligation is still the current work: open,
 * not superseded, and at the intent's revision. Returns null when it is not.
 */
export async function whileCurrent<T>(
  db: Database,
  obligationId: number,
  step: (tx: SqlExecutor, intent: Intent, obligation: Obligation) => Promise<T>,
): Promise<T | null> {
  return db.transaction(async (tx) => {
    const peek = await obligationById(tx, obligationId);
    if (!peek) return null;
    const intent = await lockIntent(tx, peek.key);
    const { rows } = await tx.query<ObligationRow & { proven_at: unknown; superseded_at: unknown }>(
      `SELECT ${OBLIGATION_COLUMNS}, proven_at, superseded_at FROM session_audience_obligations WHERE id = $1`,
      [obligationId],
    );
    const row = rows[0];
    if (!intent || !row || row.proven_at !== null || row.superseded_at !== null) return null;
    const obligation = obligationOf(row);
    if (obligation.revision !== intent.revision) return null;
    return step(tx, intent, obligation);
  });
}

export async function markProven(tx: SqlExecutor, obligation: Obligation, version: number, share?: "applied" | "failed"): Promise<void> {
  await tx.query(
    `UPDATE session_audience_obligations
        SET proven_at = now(), last_seen_version = $2, share_outcome = coalesce(share_outcome, $3)
      WHERE id = $1`,
    [obligation.id, version, share ?? null],
  );
}

export async function supersede(tx: SqlExecutor, obligationId: number, why: string): Promise<void> {
  await tx.query(
    "UPDATE session_audience_obligations SET superseded_at = now(), last_error = $2 WHERE id = $1 AND superseded_at IS NULL",
    [obligationId, why],
  );
}

export async function setIntentState(tx: SqlExecutor, key: Key, state: IntentState, reason?: string | null): Promise<void> {
  await tx.query(
    `UPDATE session_audience_init SET state = $4, reason = coalesce($5, reason), updated_at = now() WHERE ${KEY_WHERE}`,
    [...keyParams(key), state, reason ?? null],
  );
}

/** Back off an obligation after an attempt; recovery picks it up at `next_attempt_at`. */
export async function deferObligation(
  tx: SqlExecutor,
  obligationId: number,
  fields: { error?: string | null; proofPolicy?: Policy | null; shareOutcome?: "failed"; seenVersion?: number; needsAdmin?: string },
): Promise<void> {
  await tx.query(
    `UPDATE session_audience_obligations SET
        attempts = attempts + 1,
        next_attempt_at = now() + make_interval(secs => least(600, 5 * power(2, least(attempts, 7))::int)),
        last_error = coalesce($2, last_error),
        proof_policy = CASE WHEN $3::boolean THEN $4::jsonb ELSE proof_policy END,
        share_outcome = coalesce(share_outcome, $5),
        last_seen_version = coalesce($6, last_seen_version),
        needs_admin = coalesce($7, needs_admin)
      WHERE id = $1`,
    [obligationId, fields.error ?? null, fields.proofPolicy !== undefined,
      fields.proofPolicy ? JSON.stringify(fields.proofPolicy) : null, fields.shareOutcome ?? null,
      fields.seenVersion ?? null, fields.needsAdmin ?? null],
  );
}

export type ManualCommit = { outcome: "committed"; obligation: Obligation } | { outcome: "suppressed" };

/**
 * "Manual choices win", step 1: refuse when suppressed; otherwise a new revision, `manual`, and a
 * fence obligation for it, committed before any relaygate call.
 */
export async function commitManual(db: Database, key: Key, target: Target, actorUserId: string): Promise<ManualCommit> {
  return db.transaction(async (tx) => {
    const intent = await ensureIntent(tx, key, "manual");
    if (intent.state === "suppressed") return { outcome: "suppressed" as const };
    const revision = intent.revision + 1;
    await tx.query(
      `UPDATE session_audience_init SET state = 'manual', revision = $4, target_policy = $5::jsonb, updated_at = now()
        WHERE ${KEY_WHERE}`,
      [...keyParams(key), revision, JSON.stringify(target)],
    );
    const obligation = await openObligation(tx, key, "fence", revision, { actorUserId, target });
    return { outcome: "committed" as const, obligation };
  });
}

/** Erasure: `suppressed`, a new revision and a revoke obligation, before erasure starts. Idempotent. */
export async function commitSuppression(db: Database, key: Key): Promise<Obligation> {
  return db.transaction(async (tx) => {
    const intent = await ensureIntent(tx, key, "suppressed");
    if (intent.state === "suppressed") {
      const open = await tx.query<ObligationRow>(
        `SELECT ${OBLIGATION_COLUMNS} FROM session_audience_obligations
          WHERE ${KEY_WHERE} AND kind = 'revoke' AND revision = $4`,
        [...keyParams(key), intent.revision],
      );
      if (open.rows[0]) return obligationOf(open.rows[0]);
    }
    const revision = intent.revision + 1;
    await tx.query(
      `UPDATE session_audience_init SET state = 'suppressed', revision = $4, updated_at = now() WHERE ${KEY_WHERE}`,
      [...keyParams(key), revision],
    );
    return openObligation(tx, key, "revoke", revision);
  });
}

/** Whether a default write was ever sent for the key (only then can one land late). */
export async function defaultEverSent(tx: SqlExecutor, key: Key): Promise<boolean> {
  const { rows } = await tx.query(
    `SELECT 1 FROM session_audience_obligations WHERE ${KEY_WHERE} AND kind = 'default_write' AND sent_at IS NOT NULL LIMIT 1`,
    keyParams(key),
  );
  return rows.length > 0;
}

/** Open obligations due now, oldest first. */
export async function dueObligations(db: Database, limit: number): Promise<number[]> {
  const { rows } = await db.query<{ id: string | number }>(
    `SELECT id FROM session_audience_obligations
      WHERE proven_at IS NULL AND superseded_at IS NULL AND needs_admin IS NULL AND next_attempt_at <= now()
      ORDER BY next_attempt_at, id LIMIT $1`,
    [limit],
  );
  return rows.map((row) => Number(row.id));
}

/** The erase's view of its revoke: proven, pending, or waiting on an administrator. */
export async function revokeStatus(db: Database, key: Key): Promise<"proven" | "pending" | "needs_admin" | "none"> {
  const { rows } = await db.query<{ proven_at: unknown; needs_admin: string | null; superseded_at: unknown }>(
    `SELECT o.proven_at, o.needs_admin, o.superseded_at FROM session_audience_obligations o
       JOIN session_audience_init i USING (org_id, workspace_id, canonical_session_id)
      WHERE o.org_id = $1 AND o.workspace_id = $2 AND o.canonical_session_id = $3
        AND o.kind = 'revoke' AND o.revision = i.revision`,
    keyParams(key),
  );
  const row = rows[0];
  if (!row) return "none";
  if (row.proven_at !== null) return "proven";
  return row.needs_admin ? "needs_admin" : "pending";
}
