import { includeTiming, timingFields } from "../messaging/delivery-timing.js";
import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import { INBOX_REQUEST_ID, InboxError, inboxRequestStatus, OwnerInbox, type InboxActor, type InboxDatabase, type InboxDeps,
  type InboxOwner, type InboxRow, type InboxSql } from "./engine.js";

/**
 * Task Ledger hooks for the Owner Inbox (docs/owner-inbox-task-ledger-hooks.md).
 *
 * Portable like engine.ts: only the InboxSql seam, no service imports.
 * relay-control is canonical. Cloud keeps a byte-identical copy at
 * packages/web/lib/human-inbox/task-ledger.ts, checked by owner-inbox parity.
 *
 * Every lineage value is the creator's claim. A claim never grants: an
 * orchestrator_id has authority only through the owner's controller registry,
 * and ledger_origin_session_id is never the verified origin_session_id.
 *
 * Principals (T2273) are separate, role-specific fields: orchestrator, origin
 * and filer. They come only from a server-verified binding (TaskPrincipals),
 * never from a claimed id, and are null while a role is unresolved. The Relay
 * agent id is not yet proven to be a stable, workspace-bound, never-reassigned
 * principal, so no resolver ships and every principal stays null.
 */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const CONTROL = /[\u0000-\u001f\u007f]/u;
const uuid = z.string().regex(UUID, "must be a UUID").transform(value => value.toLowerCase());
const ref = (max: number) => z.string().trim().min(1).max(max).refine(value => !CONTROL.test(value), "control characters are not allowed");

export const taskPrSchema = z.object({
  repository: z.string().regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/u, "must be owner/name"),
  number: z.number().int().min(1).max(2_147_483_647),
  relation: z.enum(["owner", "mention"]),
}).strict();

export const taskLineageSchema = z.object({
  task_id: uuid.describe("The Task Ledger task this request belongs to."),
  task_group_id: uuid.optional().describe("The ledger's own task-group UUID; its owner is the inbox owner. Not a work-groups key."),
  work_group_id: ref(512).optional().describe("The session-intel-work-groups/1 group id (wg_explicit_spawn_… or wg_explicit_task_…), the only join key to work groups."),
  orchestrator_id: ref(128).optional().describe("Relay agent id of the task's accountable orchestrator. Grants nothing unless the owner registered it."),
  ledger_origin_source: ref(128).optional().describe("Source of ledger_origin_session_id: a work-groups session is {source, sessionId}. Claimed."),
  ledger_origin_session_id: ref(255).optional().describe("The ledger's claimed originating work-groups sessionId (1-255 chars), unique only with ledger_origin_source. Not a verified attestation."),
  origin_agent_id: ref(128).optional().describe("Relay agent id of the task's agent, as claimed."),
  origin_registration_ref: ref(256).optional().describe("The task agent's session_directory_agents.registration_ref, as claimed."),
  dedupe_key: ref(128).optional().describe("At most one open item per owner carries this key. A second request of the same kind with it returns the open item; another kind conflicts. Keys starting stalled_task: or unconfirmed_delivery: are reserved for escalations of that kind."),
  prs: z.array(taskPrSchema).max(20).optional()
    .refine(prs => !prs || new Set(prs.map(pr => `${pr.repository.toLowerCase()}#${pr.number}`)).size === prs.length, "one entry per pull request")
    .describe("Claimed PR hints: {repository, number, relation: owner|mention}. Not the verified work-groups pullRequests evidence."),
}).strict().refine(task => (task.ledger_origin_source === undefined) === (task.ledger_origin_session_id === undefined),
  { message: "ledger_origin_source and ledger_origin_session_id go together", path: ["ledger_origin_session_id"] });
export type TaskLineage = z.infer<typeof taskLineageSchema>;

export const ESCALATION_KINDS = ["stalled_task", "unconfirmed_delivery"] as const;
export type EscalationKind = typeof ESCALATION_KINDS[number];
export type TaskEscalation = { kind: EscalationKind; filedByAgentId: string; filedByName: string };
/**
 * Principals resolved from server-verified bindings only. Never build one
 * from request input or a lineage claim; leave a role undefined (stored null)
 * when its binding is missing, ambiguous, revoked or mismatched.
 */
export type TaskPrincipals = { orchestrator?: string | null; origin?: string | null; filer?: string | null };

export type TaskLinkRow = {
  request_id: string; workspace_id: string; owner_user_id: string; item_kind: "approval" | "question";
  task_id: string; task_group_id: string | null; work_group_id: string | null; orchestrator_id: string | null;
  ledger_origin_source: string | null; ledger_origin_session_id: string | null; origin_agent_id: string | null; origin_registration_ref: string | null;
  orchestrator_principal_id: string | null; origin_principal_id: string | null; filer_principal_id: string | null;
  dedupe_key: string | null; dedupe_released_at: Date | string | null; prs: unknown;
  escalation_kind: EscalationKind | null; filed_by_agent_id: string | null; filed_by_name: string | null;
  created_by_agent_id: string; created_at: Date | string;
  /** From human_inbox_resolutions, when the request was auto-resolved or dismissed. */
  resolution?: string | null; resolution_reason?: string | null; resolution_reason_detail?: string | null;
  resolution_evidence_ref?: string | null; resolution_actor_kind?: string | null; resolved_at?: Date | string | null;
};

const linkColumns = (p = "") => `${p}request_id, ${p}workspace_id::text AS workspace_id, ${p}owner_user_id::text AS owner_user_id,
  ${p}item_kind, ${p}task_id::text AS task_id, ${p}task_group_id::text AS task_group_id, ${p}work_group_id, ${p}orchestrator_id,
  ${p}ledger_origin_source, ${p}ledger_origin_session_id, ${p}origin_agent_id, ${p}origin_registration_ref,
  ${p}orchestrator_principal_id, ${p}origin_principal_id, ${p}filer_principal_id, ${p}dedupe_key,
  ${p}dedupe_released_at, ${p}prs, ${p}escalation_kind, ${p}filed_by_agent_id, ${p}filed_by_name, ${p}created_by_agent_id, ${p}created_at`;
const LINK_COLUMNS = linkColumns();

const itemKind = (requestId: string): "approval" | "question" => requestId.startsWith("apq_") ? "approval" : "question";
const requestTable = (requestId: string) => itemKind(requestId) === "approval" ? "delegation_approval_requests" : "human_inbox_questions";

/** The stored values a lineage claim produces, in one fixed order (also the idempotency comparison). */
function lineageValues(task: TaskLineage | null | undefined, escalation: EscalationKind | null | undefined) {
  return task ? [task.task_id, task.task_group_id ?? null, task.work_group_id ?? null, task.orchestrator_id ?? null,
    task.ledger_origin_source ?? null, task.ledger_origin_session_id ?? null, task.origin_agent_id ?? null, task.origin_registration_ref ?? null,
    task.dedupe_key ?? null, (task.prs ?? []).map(pr => [pr.repository, pr.number, pr.relation]), escalation ?? null] : null;
}
function rowValues(link: TaskLinkRow | undefined) {
  const prs = Array.isArray(link?.prs) ? link.prs as Array<{ repository: string; number: number; relation: string }> : [];
  return link ? [link.task_id, link.task_group_id, link.work_group_id, link.orchestrator_id, link.ledger_origin_source, link.ledger_origin_session_id,
    link.origin_agent_id, link.origin_registration_ref, link.dedupe_key, prs.map(pr => [pr.repository, pr.number, pr.relation]),
    link.escalation_kind] : null;
}

/** A stable fingerprint of a lineage claim, for request fingerprints that predate lineage. */
export function taskLineageFingerprint(task: TaskLineage, escalation?: EscalationKind | null): unknown[] {
  return ["task-lineage-v1", lineageValues(task, escalation)];
}

export async function taskLink(executor: InboxSql, owner: InboxOwner, requestId: string): Promise<TaskLinkRow | undefined> {
  return (await executor.query<TaskLinkRow>(`SELECT ${LINK_COLUMNS} FROM human_inbox_task_links
    WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3`, [owner.workspaceId, owner.ownerUserId, requestId])).rows[0];
}

/** True when a replayed request carries exactly the lineage (or absence of it) that this retry claims. */
export async function sameTaskLineage(executor: InboxSql, owner: InboxOwner, requestId: string,
  task: TaskLineage | null | undefined, escalation?: EscalationKind | null): Promise<boolean> {
  return JSON.stringify(rowValues(await taskLink(executor, owner, requestId))) === JSON.stringify(lineageValues(task, escalation));
}

/**
 * The open item holding a dedupe key, if any. Call under the owner's inbox
 * quota lock, after resolving an idempotency replay and before inserting.
 * Lock order matches the engine: the request row first, then the link. A
 * holder that is no longer pending (decided, answered, cancelled, expired by
 * deadline or sweep) releases the key here.
 */
export async function openDedupeHolder(tx: InboxSql, owner: InboxOwner, dedupeKey: string, now: Date):
  Promise<{ requestId: string; itemKind: "approval" | "question"; escalationKind: EscalationKind | null; row: InboxRow } | null> {
  const link = (await tx.query<{ request_id: string; escalation_kind: EscalationKind | null }>(`SELECT request_id, escalation_kind
    FROM human_inbox_task_links WHERE workspace_id=$1 AND owner_user_id=$2 AND dedupe_key=$3 AND dedupe_released_at IS NULL`,
  [owner.workspaceId, owner.ownerUserId, dedupeKey])).rows[0];
  if (!link) return null;
  const row = (await tx.query<InboxRow>(`SELECT * FROM ${requestTable(link.request_id)}
    WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3 FOR SHARE`, [owner.workspaceId, owner.ownerUserId, link.request_id])).rows[0];
  if (row && inboxRequestStatus(row, now) === "pending") {
    return { requestId: link.request_id, itemKind: itemKind(link.request_id), escalationKind: link.escalation_kind ?? null, row };
  }
  await tx.query(`UPDATE human_inbox_task_links SET dedupe_released_at=$4
    WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3 AND dedupe_released_at IS NULL`,
  [owner.workspaceId, owner.ownerUserId, link.request_id, now]);
  return null;
}

/**
 * Dedupe replays. A submission answered by an open dedupe holder records its
 * own idempotency key against that holder, so a retry with the same key
 * returns the same request after the holder settles, when the open-item slot
 * would otherwise accept it as a new filing or hand it another holder. A
 * replay is bound to the submission's terms: a retry with other terms
 * conflicts. Call under the owner's inbox quota lock, after resolving the
 * caller's own idempotent replay and before checking the current holder.
 * `idempotencyRef` is the key the kind replays by (an approval's
 * deterministic request id, a question's idempotency key).
 */
export function dedupeReplayFingerprint(terms: unknown): string {
  return createHash("sha256").update(JSON.stringify(["dedupe-replay-v1", terms])).digest("hex");
}

/** One recorded dedupe replay of the caller's key, judged by its holder: its terms, and whether the owner already decided it. */
export type DedupeReplayCandidate = { requestId: string; requesterAgentId: string; sameTerms: boolean; answered: boolean };

/**
 * Every identity's recorded dedupe replay for this key, in the caller's
 * identity order, with whether its holder is already answered (a question)
 * or decided (an approval). The caller judges them together with its direct
 * rows, so an answered holder with matching terms outranks the identity
 * order, as an answered direct row does.
 */
export async function dedupeReplays(tx: InboxSql, owner: InboxOwner, input: { requesterAgentIds: string[];
  itemKind: "approval" | "question"; idempotencyRef: string; fingerprint: string }): Promise<DedupeReplayCandidate[]> {
  const rows = (await tx.query<{ request_id: string; requester_agent_id: string; terms_fingerprint: string; answered: boolean }>(`SELECT
      r.request_id, r.requester_agent_id, r.terms_fingerprint,
      COALESCE((SELECT q.answer IS NOT NULL FROM human_inbox_questions q WHERE q.id=r.request_id AND q.workspace_id=r.workspace_id
          AND q.owner_user_id=r.owner_user_id),
        (SELECT a.status IN ('approved','denied') FROM delegation_approval_requests a WHERE a.id=r.request_id
          AND a.workspace_id=r.workspace_id AND a.owner_user_id=r.owner_user_id), false) AS answered
    FROM human_inbox_dedupe_replays r
    WHERE r.workspace_id=$1 AND r.owner_user_id=$2 AND r.item_kind=$3 AND r.idempotency_ref=$4
      AND r.requester_agent_id IN (SELECT jsonb_array_elements_text($5::jsonb))`,
  [owner.workspaceId, owner.ownerUserId, input.itemKind, input.idempotencyRef, JSON.stringify(input.requesterAgentIds)])).rows;
  return input.requesterAgentIds.map(id => rows.find(candidate => candidate.requester_agent_id === id))
    .filter((row): row is NonNullable<typeof row> => Boolean(row))
    .map(row => ({ requestId: row.request_id, requesterAgentId: row.requester_agent_id,
      sameTerms: row.terms_fingerprint === input.fingerprint, answered: row.answered === true }));
}

/**
 * The recorded dedupe replay a retry follows: an answered holder with the
 * same terms first, else the first in the caller's identity order (whose
 * other terms are a conflict), as direct rows are chosen.
 */
export async function dedupeReplay(tx: InboxSql, owner: InboxOwner, input: { requesterAgentIds: string[];
  itemKind: "approval" | "question"; idempotencyRef: string; fingerprint: string }): Promise<DedupeReplayCandidate | null> {
  const all = await dedupeReplays(tx, owner, input);
  return all.find(row => row.sameTerms && row.answered) ?? all[0] ?? null;
}

export async function recordDedupeReplay(tx: InboxSql, owner: InboxOwner, input: { requesterAgentId: string;
  itemKind: "approval" | "question"; idempotencyRef: string; fingerprint: string; requestId: string; now: Date }) {
  await tx.query(`INSERT INTO human_inbox_dedupe_replays (workspace_id, owner_user_id, requester_agent_id, item_kind, idempotency_ref,
      request_id, terms_fingerprint, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
  [owner.workspaceId, owner.ownerUserId, input.requesterAgentId, input.itemKind, input.idempotencyRef, input.requestId,
    input.fingerprint, input.now]);
}

/** A dedupe replay is kept 30 days, and longer while its request is still pending. */
export const DEDUPE_REPLAY_RETENTION_MS = 30 * 86_400_000;

/**
 * Bounded dedupe replay retention, run by the inbox sweep as the service. A
 * replay older than DEDUPE_REPLAY_RETENTION_MS whose request is no longer
 * pending is deleted; a retry with its key after that files a new request.
 * `signal` is the sweep's deadline and shutdown signal: an engine whose
 * database takes one disposes of a stalled connection when it aborts, which
 * no SQL timeout can do. One already aborted prunes nothing.
 */
export async function pruneDedupeReplays(deps: TaskLedgerDeps, limit = 100, signal?: AbortSignal): Promise<number> {
  if (!Number.isInteger(limit) || limit < 1 || limit > 500) throw new InboxError("invalid_request", 400);
  if (signal?.aborted) return 0;
  // Each engine's own transaction signature: one that takes no signal ignores it.
  const database = deps.database as { transaction<T>(run: (tx: InboxSql) => Promise<T>, signal?: AbortSignal): Promise<T> };
  return database.transaction(async tx => {
    await tx.query("SELECT set_config('lock_timeout', '250ms', true), set_config('statement_timeout', '1s', true)");
    const now = await ledgerNow(deps, tx);
    return (await tx.query(`DELETE FROM human_inbox_dedupe_replays d USING (
        SELECT r.workspace_id, r.owner_user_id, r.requester_agent_id, r.item_kind, r.idempotency_ref FROM human_inbox_dedupe_replays r
        WHERE r.created_at < $1
          AND NOT EXISTS (SELECT 1 FROM delegation_approval_requests a WHERE a.id=r.request_id AND a.status='pending'
            AND a.cancelled_at IS NULL AND a.expires_at > $2)
          AND NOT EXISTS (SELECT 1 FROM human_inbox_questions q WHERE q.id=r.request_id AND q.answer IS NULL
            AND q.cancelled_at IS NULL AND (q.expires_at IS NULL OR q.expires_at > $2))
        ORDER BY r.created_at LIMIT $3) old
      WHERE d.workspace_id=old.workspace_id AND d.owner_user_id=old.owner_user_id AND d.requester_agent_id=old.requester_agent_id
        AND d.item_kind=old.item_kind AND d.idempotency_ref=old.idempotency_ref RETURNING 1`,
    [new Date(now.getTime() - DEDUPE_REPLAY_RETENTION_MS), now, limit])).rows.length;
  }, signal);
}

/** Records lineage for a request inserted in this same transaction. */
export async function linkTaskRequest(tx: InboxSql, owner: InboxOwner, input: { requestId: string; task: TaskLineage;
  createdByAgentId: string; now: Date; escalation?: TaskEscalation; principals?: TaskPrincipals }): Promise<void> {
  const { task, escalation } = input;
  const kind = itemKind(input.requestId);
  if (escalation && kind !== "question") throw new InboxError("invalid_request", 400);
  await tx.query(`INSERT INTO human_inbox_task_links (request_id, workspace_id, owner_user_id, item_kind, task_id, task_group_id,
      work_group_id, orchestrator_id, ledger_origin_session_id, origin_agent_id, origin_registration_ref, dedupe_key, prs,
      escalation_kind, filed_by_agent_id, filed_by_name, created_by_agent_id, created_at,
      orchestrator_principal_id, origin_principal_id, filer_principal_id, ledger_origin_source)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16,$17,$18,$19,$20,$21,$22)`,
  [input.requestId, owner.workspaceId, owner.ownerUserId, kind, task.task_id, task.task_group_id ?? null, task.work_group_id ?? null,
    task.orchestrator_id ?? null, task.ledger_origin_session_id ?? null, task.origin_agent_id ?? null,
    task.origin_registration_ref ?? null, task.dedupe_key ?? null, JSON.stringify(task.prs ?? []),
    escalation?.kind ?? null, escalation?.filedByAgentId ?? null, escalation?.filedByName ?? null, input.createdByAgentId, input.now,
    input.principals?.orchestrator ?? null, input.principals?.origin ?? null, input.principals?.filer ?? null, task.ledger_origin_source ?? null]);
}

export async function taskLinks(executor: InboxSql, owner: InboxOwner, requestIds: readonly string[]): Promise<Map<string, TaskLinkRow>> {
  if (!requestIds.length) return new Map();
  const rows = (await executor.query<TaskLinkRow>(`SELECT ${linkColumns("l.")},
      r.resolution, r.reason AS resolution_reason, r.reason_detail AS resolution_reason_detail,
      r.evidence_ref AS resolution_evidence_ref, r.actor_kind AS resolution_actor_kind, r.created_at AS resolved_at
    FROM human_inbox_task_links l LEFT JOIN human_inbox_resolutions r ON r.request_id=l.request_id
      AND r.workspace_id=l.workspace_id AND r.owner_user_id=l.owner_user_id
    WHERE l.workspace_id=$1 AND l.owner_user_id=$2 AND l.request_id IN (SELECT jsonb_array_elements_text($3::jsonb))`,
  [owner.workspaceId, owner.ownerUserId, JSON.stringify([...new Set(requestIds)])])).rows;
  return new Map(rows.map(row => [row.request_id, row]));
}

export type TaskDecisionStatus = "pending" | "resolved";
/** The item's lineage as every projection shows it: lineage is not private, unlike an owner's answer. */
export function taskBlock(link: TaskLinkRow, status: string) {
  const action = link.escalation_kind ? "escalation" : link.item_kind;
  const pending = status === "pending";
  return {
    task_id: link.task_id, task_group_id: link.task_group_id, work_group_id: link.work_group_id,
    orchestrator_id: link.orchestrator_id, ledger_origin_source: link.ledger_origin_source, ledger_origin_session_id: link.ledger_origin_session_id,
    origin_agent_id: link.origin_agent_id, origin_registration_ref: link.origin_registration_ref,
    dedupe_key: link.dedupe_key, prs: Array.isArray(link.prs) ? link.prs : [],
    // Role-specific verified principals (T2273); null while a role is unresolved.
    principals: { orchestrator_principal_id: link.orchestrator_principal_id ?? null, origin_principal_id: link.origin_principal_id ?? null,
      filer_principal_id: link.filer_principal_id ?? null },
    escalation: link.escalation_kind ? { kind: link.escalation_kind,
      filed_by: { agent_id: link.filed_by_agent_id, name: link.filed_by_name } } : null,
    resolution: link.resolution ? { resolution: link.resolution, reason: link.resolution_reason ?? null,
      reason_detail: link.resolution_reason_detail ?? null, evidence_ref: link.resolution_evidence_ref ?? null,
      actor_kind: link.resolution_actor_kind ?? null, resolved_at: link.resolved_at ? new Date(link.resolved_at).toISOString() : null } : null,
    // An inbox decision summary in the session-intel-work-groups/1 Decision shape: id is the request id and
    // evidence resolves to this inbox item. owner is the inbox owner's user id, not a T2270 principalId.
    // The ledger, not the inbox, reopens.
    decisions: [{ id: link.request_id, owner: link.owner_user_id, action, status: (pending ? "pending" : "resolved") as TaskDecisionStatus,
      resolution: pending ? null : link.resolution ?? status,
      evidence: [{ kind: "owner_inbox_request" as const, request_id: link.request_id }] }],
  };
}
export type TaskBlock = ReturnType<typeof taskBlock>;

/** Adds `task` to each view that has lineage; views without lineage are returned unchanged. */
export async function withTaskLineage<T extends { request_id: string; status: string }>(executor: InboxSql, owner: InboxOwner,
  views: T[]): Promise<Array<T & { task?: TaskBlock }>> {
  const links = await taskLinks(executor, owner, views.map(view => view.request_id));
  return views.map(view => {
    const link = links.get(view.request_id);
    return link ? { ...view, task: taskBlock(link, view.status) } : view;
  });
}
export async function withTaskView<T extends { request_id: string; status: string }>(executor: InboxSql, owner: InboxOwner, view: T) {
  return (await withTaskLineage(executor, owner, [view]))[0]!;
}

/**
 * A dedupe hit as the caller sees it. The caller's own item: its full view.
 * Another identity's item: only routing facts and lineage, never its text,
 * actions or requester, so dedupe is no cross-agent read path. A replay can
 * reach a settled item, so the free-text note on its resolution is withheld too.
 */
export function dedupedView<T extends { request_id: string; kind: string; status: string; severity: string;
  created_at: string | null; expires_at: string | null; task?: TaskBlock }>(view: T, ownItem: boolean):
  (T | Pick<T, "kind" | "request_id" | "status" | "severity" | "created_at" | "expires_at" | "task">) & { deduplicated: true } {
  if (ownItem) return { ...view, deduplicated: true };
  const task = view.task?.resolution ? { ...view.task, resolution: { ...view.task.resolution, reason_detail: null } } : view.task;
  return { kind: view.kind, request_id: view.request_id, status: view.status,
    severity: view.severity, created_at: view.created_at, expires_at: view.expires_at, task, deduplicated: true };
}

/**
 * The v1 engine with lineage on every returned view. The engine stays
 * unchanged; lineage is read after its transaction. A link never changes
 * after creation except for dedupe release, so this read cannot disagree with
 * the decision the engine just recorded.
 */
export class TaskAwareOwnerInbox extends OwnerInbox {
  override async get(owner: InboxOwner, id: string, actor: InboxActor) {
    return withTaskView(this.deps.database, owner, await super.get(owner, id, actor));
  }
  override async list(owner: InboxOwner, actor: InboxActor, limit = 100) {
    const listed = await super.list(owner, actor, limit);
    return { ...listed, items: await withTaskLineage(this.deps.database, owner, listed.items) };
  }
  override async prepare(owner: InboxOwner, id: string, actor: InboxActor, input: Parameters<OwnerInbox["prepare"]>[3]) {
    const prepared = await super.prepare(owner, id, actor, input);
    return { ...prepared, request: await withTaskView(this.deps.database, owner, prepared.request) };
  }
  override async confirm(owner: InboxOwner, id: string, confirmationId: string, actor: InboxActor,
    input: { confirmation_token: string; action_digest: string }) {
    return withTaskView(this.deps.database, owner, await super.confirm(owner, id, confirmationId, actor, input));
  }
  override async cancel(owner: InboxOwner, id: string, actor: InboxActor) {
    return withTaskView(this.deps.database, owner, await super.cancel(owner, id, actor));
  }
  /**
   * The engine's bounded expiry maintenance, then dedupe replay retention (each engine's own sweep arguments).
   * Expiry has already committed, so a retention failure (a lock or statement timeout) is logged and reported as
   * null rather than failing the sweep and whatever its caller does next.
   */
  override async sweep(...args: Parameters<OwnerInbox["sweep"]>) {
    const swept = await super.sweep(...args);
    let pruned: number | null = null;
    // The sweep's abort signal, when this engine's sweep takes one, also bounds retention.
    const signal = (args as unknown[]).find((arg): arg is AbortSignal => arg instanceof AbortSignal);
    try { pruned = await pruneDedupeReplays(this.deps, args[0] ?? 100, signal); }
    catch { console.error("[owner-inbox] dedupe replay retention unavailable"); }
    return { ...swept, dedupe_replays_pruned: pruned };
  }
}

// --- Hook 2: the owner's task controllers, auto-resolve and dismiss --------------------------------

export const TASK_CONTROLLER_ROLES = ["orchestrator", "reconciler"] as const;
export type TaskControllerRole = typeof TASK_CONTROLLER_ROLES[number];
export const RESOLUTION_REASONS = ["agent_recovered", "pr_unblocked", "delivery_acked", "task_completed", "task_cancelled",
  "superseded", "duplicate", "other"] as const;

export const taskControllerInputSchema = z.object({
  agent_id: ref(128).describe("The Relay agent id allowed to act for this owner."),
  role: z.enum(TASK_CONTROLLER_ROLES),
  task_group_id: uuid.optional().describe("Limit the grant to one task group; omitted, every group of this owner."),
  receive_events: z.boolean().optional().describe("Deliver this owner's task events to the agent. Default true."),
}).strict();
export const resolveInputSchema = z.object({
  resolution: z.enum(["auto_resolved", "dismissed"]),
  reason: z.enum(RESOLUTION_REASONS),
  reason_detail: ref(500).optional(),
  evidence_ref: ref(512).describe("What shows the card is stale: a URL or an opaque ledger reference."),
  idempotency_key: ref(128),
}).strict().refine(input => input.reason !== "other" || input.reason_detail !== undefined,
  { message: "reason_detail is required when reason is other", path: ["reason_detail"] });
export const dismissInputSchema = z.object({ reason_detail: ref(500).optional(), idempotency_key: ref(128) }).strict();
export type ResolveInput = z.infer<typeof resolveInputSchema>;

/**
 * An agent acting through a Relay identity, or the inbox's own human owner.
 * `authorize` re-proves the live credential inside the transaction, as the
 * engine's actors do; `client` is a server-derived binding for the audit.
 */
export type TaskActor =
  | { kind: "agent"; agentId: string; authMethod: string; client: string; authorize: (tx: InboxSql) => Promise<boolean>;
      /** The caller's principal from a server-verified binding; never request input. Unset until a resolver exists. */
      principalId?: string | null }
  | { kind: "owner"; authMethod: string; client: string; authorize: (tx: InboxSql) => Promise<boolean> };
export type TaskLedgerDeps = Pick<InboxDeps, "member" | "audit" | "clock"> & { database: InboxDatabase };

function auditActor(actor: TaskActor): InboxActor {
  return actor.kind === "owner" ? { kind: "owner", authMethod: actor.authMethod, client: actor.client, authorize: actor.authorize }
    : { kind: "requester", authMethod: actor.authMethod, client: actor.client, agentId: actor.agentId, authorize: actor.authorize };
}
async function ledgerNow(deps: TaskLedgerDeps, tx: InboxSql): Promise<Date> {
  if (deps.clock) return deps.clock();
  return new Date((await tx.query<{ at: Date | string }>("SELECT clock_timestamp() AS at")).rows[0]!.at);
}
/**
 * Membership is locked before the caller's credential, as OwnerInbox.authorize does. Workspace departure
 * takes the same two locks in that order (membership, then token revocation), so the reverse could deadlock.
 */
async function authorized(deps: TaskLedgerDeps, tx: InboxSql, owner: InboxOwner, actor: TaskActor): Promise<boolean> {
  return await deps.member(tx, owner) && await actor.authorize(tx);
}

export type TaskControllerRow = { id: string; agent_id: string; role: TaskControllerRole; task_group_id: string | null;
  receive_events: boolean; created_at: Date | string; revoked_at: Date | string | null };
const CONTROLLER_COLUMNS = `id, agent_id, role, task_group_id::text AS task_group_id, receive_events, created_at, revoked_at`;
export function taskControllerView(row: TaskControllerRow) {
  return { controller_id: row.id, agent_id: row.agent_id, role: row.role, task_group_id: row.task_group_id,
    receive_events: row.receive_events, created_at: new Date(row.created_at).toISOString(),
    revoked_at: row.revoked_at ? new Date(row.revoked_at).toISOString() : null };
}

/**
 * The roles an agent holds for this owner and task group. Rows are share
 * locked: a concurrent revocation either commits first and is seen, or waits
 * for the action that relied on the grant.
 */
export async function controllerRoles(tx: InboxSql, owner: InboxOwner, agentId: string, taskGroupId: string | null):
  Promise<Set<TaskControllerRole>> {
  const rows = (await tx.query<{ role: TaskControllerRole }>(`SELECT role FROM human_inbox_task_controllers
    WHERE workspace_id=$1 AND owner_user_id=$2 AND agent_id=$3 AND revoked_at IS NULL
      AND (task_group_id IS NULL OR task_group_id=$4::uuid) ORDER BY id FOR SHARE`,
  [owner.workspaceId, owner.ownerUserId, agentId, taskGroupId])).rows;
  return new Set(rows.map(row => row.role));
}

/** Owner only: one active grant per agent, role and group. Repeat-safe; a changed receive_events is updated and audited. */
export async function grantTaskController(deps: TaskLedgerDeps, owner: InboxOwner, actor: TaskActor & { kind: "owner" },
  input: z.infer<typeof taskControllerInputSchema>) {
  const result = await deps.database.transaction(async tx => {
    if (!await authorized(deps, tx, owner, actor)) return new InboxError("not_found", 404);
    const now = await ledgerNow(deps, tx);
    const receive = input.receive_events ?? true, group = input.task_group_id ?? null;
    const inserted = (await tx.query<TaskControllerRow>(`INSERT INTO human_inbox_task_controllers
        (id, workspace_id, owner_user_id, agent_id, role, task_group_id, receive_events, granted_by_user_id, created_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$3,$8) ON CONFLICT DO NOTHING RETURNING ${CONTROLLER_COLUMNS}`,
    [`itc_${randomBytes(16).toString("hex")}`, owner.workspaceId, owner.ownerUserId, input.agent_id, input.role, group, receive, now])).rows[0];
    if (inserted) {
      await deps.audit(tx, owner, "human_inbox.task_controller_granted", auditActor(actor), { controller_id: inserted.id,
        agent_id: input.agent_id, role: input.role, task_group_id: group, receive_events: receive });
      return { created: true, controller: taskControllerView(inserted) };
    }
    const existing = (await tx.query<TaskControllerRow>(`SELECT ${CONTROLLER_COLUMNS} FROM human_inbox_task_controllers
      WHERE workspace_id=$1 AND owner_user_id=$2 AND agent_id=$3 AND role=$4 AND task_group_id IS NOT DISTINCT FROM $5::uuid
        AND revoked_at IS NULL FOR UPDATE`, [owner.workspaceId, owner.ownerUserId, input.agent_id, input.role, group])).rows[0]!;
    if (existing.receive_events !== receive) {
      await tx.query("UPDATE human_inbox_task_controllers SET receive_events=$2 WHERE id=$1", [existing.id, receive]);
      existing.receive_events = receive;
      await deps.audit(tx, owner, "human_inbox.task_controller_changed", auditActor(actor), { controller_id: existing.id, receive_events: receive });
    }
    return { created: false, controller: taskControllerView(existing) };
  });
  if (result instanceof InboxError) throw result;
  return result;
}

export async function revokeTaskController(deps: TaskLedgerDeps, owner: InboxOwner, actor: TaskActor & { kind: "owner" }, controllerId: string) {
  const result = await deps.database.transaction(async tx => {
    if (!await authorized(deps, tx, owner, actor)) return new InboxError("not_found", 404);
    const now = await ledgerNow(deps, tx);
    const row = (await tx.query<TaskControllerRow>(`SELECT ${CONTROLLER_COLUMNS} FROM human_inbox_task_controllers
      WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3 FOR UPDATE`, [owner.workspaceId, owner.ownerUserId, controllerId])).rows[0];
    if (!row) return new InboxError("not_found", 404);
    if (row.revoked_at) return taskControllerView(row);
    const revoked = (await tx.query<TaskControllerRow>(`UPDATE human_inbox_task_controllers SET revoked_at=$2, revoked_by_user_id=$3
      WHERE id=$1 RETURNING ${CONTROLLER_COLUMNS}`, [row.id, now, owner.ownerUserId])).rows[0]!;
    await deps.audit(tx, owner, "human_inbox.task_controller_revoked", auditActor(actor), { controller_id: row.id,
      agent_id: row.agent_id, role: row.role, task_group_id: row.task_group_id });
    return taskControllerView(revoked);
  });
  if (result instanceof InboxError) throw result;
  return result;
}

export async function listTaskControllers(deps: TaskLedgerDeps, owner: InboxOwner, actor: TaskActor & { kind: "owner" }, includeRevoked = false) {
  const result = await deps.database.transaction(async tx => {
    if (!await authorized(deps, tx, owner, actor)) return new InboxError("not_found", 404);
    return (await tx.query<TaskControllerRow>(`SELECT ${CONTROLLER_COLUMNS} FROM human_inbox_task_controllers
      WHERE workspace_id=$1 AND owner_user_id=$2 AND ($3::boolean OR revoked_at IS NULL) ORDER BY created_at, id LIMIT 500`,
    [owner.workspaceId, owner.ownerUserId, includeRevoked])).rows.map(taskControllerView);
  });
  if (result instanceof InboxError) throw result;
  return { controllers: result };
}

type ResolutionRow = { request_id: string; resolution: string; reason: string; reason_detail: string | null; evidence_ref: string | null;
  idempotency_key: string; actor_kind: string; actor_agent_id: string | null; actor_user_id: string | null; created_at: Date | string };
function resolutionResult(requestId: string, row: ResolutionRow, replayed: boolean) {
  return { request_id: requestId, kind: requestId.startsWith("apq_") ? "approval" as const : "question" as const,
    status: "cancelled" as const, replayed,
    resolution: { resolution: row.resolution, reason: row.reason, reason_detail: row.reason_detail, evidence_ref: row.evidence_ref,
      actor_kind: row.actor_kind, resolved_at: new Date(row.created_at).toISOString() } };
}

/**
 * Who may resolve this request, or null. The request's own requester may
 * resolve any of its requests. For a linked request: a reconciler for the
 * owner and group; or an orchestrator for them whose own verified principal
 * equals the request's resolved orchestrator_principal_id. Fail-closed
 * (T2273): a claimed orchestrator_id never confers authority, and an
 * unresolved, missing or mismatched principal grants nothing. The owner
 * dismisses only through the human route.
 */
async function resolverKind(tx: InboxSql, owner: InboxOwner, row: InboxRow, link: TaskLinkRow | undefined, actor: TaskActor) {
  if (actor.kind === "owner") return "owner" as const;
  if (row.requester_agent_id === actor.agentId) return "requester" as const;
  if (!link) return null;
  const roles = await controllerRoles(tx, owner, actor.agentId, link.task_group_id);
  if (roles.has("reconciler")) return "reconciler" as const;
  if (roles.has("orchestrator") && link.orchestrator_principal_id !== null && actor.principalId != null
    && actor.principalId === link.orchestrator_principal_id) return "orchestrator" as const;
  return null;
}

/**
 * Auto-resolve or dismiss one still-pending request: compare-and-set on the
 * locked request row, in the engine's lock order (request, then everything
 * else). It cancels the request with a recorded reason. It never decides it,
 * never mints an approval and never writes an answer. A request a human
 * already decided, or that expired, is left as it is (409). A replay of the
 * recorded resolution returns it; any other replay conflicts. Origin-only
 * cancel is unchanged and separate.
 */
export async function resolveOwnerRequest(deps: TaskLedgerDeps, owner: InboxOwner, id: string, actor: TaskActor,
  input: ResolveInput | { resolution: "dismissed"; reason: "owner_dismissed"; reason_detail?: string; evidence_ref?: undefined; idempotency_key: string }) {
  if (!INBOX_REQUEST_ID.test(id)) throw new InboxError("not_found", 404);
  if ((actor.kind === "owner") !== (input.reason === "owner_dismissed")) throw new InboxError("invalid_request", 400);
  const table = requestTable(id);
  const result = await deps.database.transaction(async tx => {
    if (!await authorized(deps, tx, owner, actor)) return new InboxError("not_found", 404);
    const row = (await tx.query<InboxRow>(`SELECT * FROM ${table} WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3 FOR UPDATE`,
      [owner.workspaceId, owner.ownerUserId, id])).rows[0];
    if (!row) return new InboxError("not_found", 404);
    const link = await taskLink(tx, owner, id);
    const kind = await resolverKind(tx, owner, row, link, actor);
    if (!kind) return new InboxError("not_found", 404);
    const agentId = actor.kind === "agent" ? actor.agentId : null;
    const recorded = (await tx.query<ResolutionRow>(`SELECT * FROM human_inbox_resolutions WHERE request_id=$1 AND workspace_id=$2
      AND owner_user_id=$3`, [id, owner.workspaceId, owner.ownerUserId])).rows[0];
    if (recorded) {
      const same = recorded.idempotency_key === input.idempotency_key && recorded.resolution === input.resolution &&
        recorded.reason === input.reason && recorded.reason_detail === (input.reason_detail ?? null) &&
        recorded.evidence_ref === (input.evidence_ref ?? null) && recorded.actor_kind === kind && recorded.actor_agent_id === agentId;
      return same ? resolutionResult(id, recorded, true) : new InboxError("resolution_conflict", 409);
    }
    let now = await ledgerNow(deps, tx);
    const settled = async () => {
      const status = inboxRequestStatus(row, now);
      if (status === "pending") return null;
      if (status === "expired") {
        const marked = await tx.query(`UPDATE ${table} SET inbox_expired_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3
          AND inbox_expired_at IS NULL RETURNING id`, [owner.workspaceId, owner.ownerUserId, id, now]);
        if (marked.rows.length) await deps.audit(tx, owner, "human_inbox.expired", null, { request_id: id });
        return new InboxError("expired", 409);
      }
      return new InboxError("already_decided", 409);
    };
    const refused = await settled();
    if (refused) return refused;
    // Grants and credentials can wait on locks: re-prove and re-sample before writing.
    if (!await authorized(deps, tx, owner, actor) || await resolverKind(tx, owner, row, link, actor) !== kind) return new InboxError("not_found", 404);
    now = await ledgerNow(deps, tx);
    const late = await settled();
    if (late) return late;
    const resolution = (await tx.query<ResolutionRow>(`INSERT INTO human_inbox_resolutions (request_id, workspace_id, owner_user_id,
        resolution, reason, reason_detail, evidence_ref, idempotency_key, actor_kind, actor_agent_id, actor_user_id, auth_method,
        before_status, after_status, created_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'pending','cancelled',$13) RETURNING *`,
    [id, owner.workspaceId, owner.ownerUserId, input.resolution, input.reason, input.reason_detail ?? null, input.evidence_ref ?? null,
      input.idempotency_key, kind, agentId, actor.kind === "owner" ? owner.ownerUserId : null, actor.authMethod, now])).rows[0]!;
    await tx.query(`UPDATE ${table} SET cancelled_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3 AND cancelled_at IS NULL`,
      [owner.workspaceId, owner.ownerUserId, id, now]);
    await tx.query(`UPDATE human_inbox_confirmations SET consumed_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3
      AND consumed_at IS NULL`, [owner.workspaceId, owner.ownerUserId, id, now]);
    await tx.query(`UPDATE human_inbox_outbox SET settled_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3
      AND settled_at IS NULL`, [owner.workspaceId, owner.ownerUserId, id, now]);
    await tx.query(`UPDATE human_inbox_task_links SET dedupe_released_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3
      AND dedupe_key IS NOT NULL AND dedupe_released_at IS NULL`, [owner.workspaceId, owner.ownerUserId, id, now]);
    await deps.audit(tx, owner, input.resolution === "auto_resolved" ? "human_inbox.auto_resolved" : "human_inbox.dismissed",
      auditActor(actor), { request_id: id, resolution: input.resolution, reason: input.reason, evidence_ref: input.evidence_ref ?? null,
        actor_kind: kind, before_status: "pending", after_status: "cancelled", task_id: link?.task_id ?? null });
    return resolutionResult(id, resolution, false);
  });
  if (result instanceof InboxError) throw result;
  return withTaskView(deps.database, owner, result);
}

// --- Hook 3: the outbound event bus ----------------------------------------------------------------
// Events and deliveries are written by the human_inbox_task_event trigger, in the same transaction as
// the request's terminal transition. These functions only lease, acknowledge, replay and read them.

export const TASK_EVENT_MAX_ATTEMPTS = 10;
export const claimInputSchema = z.object({
  includeTiming,
  limit: z.number().int().min(1).max(100).optional(),
  lease_seconds: z.number().int().min(30).max(600).optional(),
}).strict();
export const ackInputSchema = z.object({
  includeTiming,
  lease_id: z.string().regex(/^ile_[a-f0-9]{32}$/u),
  delivery_ids: z.array(z.string().regex(/^hid_[a-f0-9]{48}$/u)).min(1).max(100),
  outcome: z.enum(["delivered", "retry"]),
}).strict();
export const replayInputSchema = z.object({
  delivery_ids: z.array(z.string().regex(/^hid_[a-f0-9]{48}$/u)).min(1).max(500).optional(),
  from_seq: z.number().int().min(0).optional(),
  include_delivered: z.boolean().optional(),
}).strict().refine(input => input.delivery_ids === undefined || input.from_seq === undefined, "use delivery_ids or from_seq, not both");
/** An opaque feed position: the (writer transaction, seq) of the last event a page returned. */
const FEED_CURSOR = /^tc1\.([0-9]{1,20})\.([0-9]{1,20})$/u;
const FEED_START = "tc1.0.0";
export const feedInputSchema = z.object({
  after: z.string().regex(FEED_CURSOR, "use next_cursor from a previous page").optional(),
  limit: z.number().int().min(1).max(500).optional(),
}).strict();

type DeliveryRow = { first_fetched_at: Date | null; id: string; event_id: string; workspace_id: string; owner_user_id: string; attempts: number; seq: string;
  task_group_id: string | null; payload: Record<string, unknown> };
const backoffSeconds = (attempts: number) => Math.min(900, 2 ** Math.min(attempts, 10));
/** A controller's deliveries are live only while one of its grants for that owner and group still receives events. */
const LIVE_SUBSCRIBER = `EXISTS (SELECT 1 FROM human_inbox_task_controllers c WHERE c.workspace_id=d.workspace_id
  AND c.owner_user_id=d.owner_user_id AND c.agent_id=d.subscriber_id AND c.revoked_at IS NULL AND c.receive_events
  AND (c.task_group_id IS NULL OR c.task_group_id=e.task_group_id))`;
/** One subscriber's due deliveries: $1 workspace, $2 subscriber, $3 now. */
const DUE_DELIVERIES = `FROM human_inbox_event_deliveries d JOIN human_inbox_events e ON e.id=d.event_id
  WHERE d.workspace_id=$1 AND d.subscriber_kind='controller' AND d.subscriber_id=$2 AND d.delivered_at IS NULL
    AND d.dead_lettered_at IS NULL AND d.next_attempt_at<=$3 AND ${LIVE_SUBSCRIBER}`;
/** The most owners one claim locks. It locks them before the caller is authorized, so the number is bounded. */
const CLAIM_MAX_OWNERS = 100;

/**
 * Lease the caller's due deliveries in this workspace, oldest event first.
 * At-least-once: an unacknowledged lease becomes due again after the lease
 * plus an exponential backoff, and a delivery that has had its tenth attempt
 * is dead-lettered instead of leased again. A delivery for an owner who is no
 * longer a workspace member is dead-lettered too (replay revives it), so such
 * rows never hold the head of the queue and starve the caller's live owners;
 * the claim then reads on until it fills its limit. SKIP LOCKED keeps
 * concurrent consumers of one identity from leasing the same delivery.
 * Memberships are locked before the credential and the deliveries, in the
 * order authorized() documents: those of the owners with the oldest due events,
 * in id order so that two claims cannot deadlock. An owner past that bound, or
 * whose first delivery falls due later, is left for the next claim.
 */
export async function claimTaskEvents(deps: TaskLedgerDeps, workspaceId: string, actor: TaskActor & { kind: "agent" },
  input: z.infer<typeof claimInputSchema> = {}) {
  const limit = input.limit ?? 50, lease = input.lease_seconds ?? 120;
  return deps.database.transaction(async tx => {
    const due = (await tx.query<{ owner_user_id: string }>(`SELECT o.owner_user_id::text AS owner_user_id FROM (
        SELECT d.owner_user_id ${DUE_DELIVERIES} GROUP BY d.owner_user_id ORDER BY min(e.seq) LIMIT $4) o
      ORDER BY o.owner_user_id`, [workspaceId, actor.agentId, await ledgerNow(deps, tx), CLAIM_MAX_OWNERS])).rows;
    const members = new Map<string, boolean>();
    for (const { owner_user_id: ownerUserId } of due) members.set(ownerUserId, await deps.member(tx, { workspaceId, ownerUserId }));
    if (!await actor.authorize(tx)) throw new InboxError("not_found", 404);
    const now = await ledgerNow(deps, tx);
    const owners = JSON.stringify([...members.keys()]);
    const leaseId = `ile_${randomBytes(16).toString("hex")}`, leaseExpires = new Date(now.getTime() + lease * 1000);
    const deliveries: Array<ReturnType<typeof timingFields> & { delivery_id: string; attempt: number; seq: number; event: Record<string, unknown> }> = [];
    const deadLettered: string[] = [];
    const deadLetter = async (row: DeliveryRow, owner: InboxOwner, reason: "max_attempts" | "owner_not_member") => {
      await tx.query("UPDATE human_inbox_event_deliveries SET dead_lettered_at=$2, lease_id=NULL, lease_expires_at=NULL WHERE id=$1", [row.id, now]);
      await deps.audit(tx, owner, "human_inbox.task_event_dead_lettered", null, { delivery_id: row.id, event_id: row.event_id,
        subscriber_id: actor.agentId, attempts: row.attempts, reason });
      deadLettered.push(row.id);
    };
    // Every fetched row is leased (due again only later) or dead-lettered, so each round reads past the last; bounded anyway.
    for (let round = 0; round < 10 && deliveries.length < limit; round++) {
      const want = limit - deliveries.length;
      const rows = (await tx.query<DeliveryRow>(`SELECT d.id, d.first_fetched_at, d.event_id, d.workspace_id::text AS workspace_id,
          d.owner_user_id::text AS owner_user_id, d.attempts, e.seq::text AS seq, e.task_group_id::text AS task_group_id, e.payload
        ${DUE_DELIVERIES}
          AND d.owner_user_id::text IN (SELECT jsonb_array_elements_text($5::jsonb))
        ORDER BY e.seq LIMIT $4 FOR UPDATE OF d SKIP LOCKED`, [workspaceId, actor.agentId, now, want, owners])).rows;
      for (const row of rows) {
        const owner = { workspaceId: row.workspace_id, ownerUserId: row.owner_user_id };
        if (!members.get(owner.ownerUserId)) { await deadLetter(row, owner, "owner_not_member"); continue; }
        if (row.attempts >= TASK_EVENT_MAX_ATTEMPTS) { await deadLetter(row, owner, "max_attempts"); continue; }
        await tx.query(`UPDATE human_inbox_event_deliveries SET attempts=attempts+1, lease_id=$2, lease_expires_at=$3,
          next_attempt_at=$4, first_fetched_at=coalesce(first_fetched_at,$5) WHERE id=$1`, [row.id, leaseId, leaseExpires,
          new Date(leaseExpires.getTime() + backoffSeconds(row.attempts + 1) * 1000), now]);
        deliveries.push({ delivery_id: row.id, ...timingFields(input.includeTiming, "polling", null, null, row.first_fetched_at ?? now),
          attempt: row.attempts + 1, seq: Number(row.seq), event: row.payload });
      }
      if (rows.length < want) break;
    }
    return { lease_id: deliveries.length ? leaseId : null, lease_expires_at: deliveries.length ? leaseExpires.toISOString() : null,
      deliveries, dead_lettered: deadLettered };
  });
}

/**
 * Settle leased deliveries. `delivered` is final and accepted from the lease
 * that holds the row or after that lease has lapsed, never over a newer live
 * lease. `retry` releases only rows this live lease still holds, with backoff.
 */
export async function ackTaskEvents(deps: TaskLedgerDeps, workspaceId: string, actor: TaskActor & { kind: "agent" },
  input: z.infer<typeof ackInputSchema>) {
  return deps.database.transaction(async tx => {
    if (!await actor.authorize(tx)) throw new InboxError("not_found", 404);
    const now = await ledgerNow(deps, tx);
    const changed = input.outcome === "delivered"
      ? (await tx.query<{ id: string; first_fetched_at: Date | null; delivered_at: Date | null }>(`UPDATE human_inbox_event_deliveries SET delivered_at=$5, lease_id=NULL, lease_expires_at=NULL
          WHERE workspace_id=$1 AND subscriber_kind='controller' AND subscriber_id=$2 AND id IN (SELECT jsonb_array_elements_text($3::jsonb)) AND delivered_at IS NULL
            AND dead_lettered_at IS NULL AND (lease_id=$4 OR lease_expires_at<=$5) RETURNING id, first_fetched_at, delivered_at`,
        [workspaceId, actor.agentId, JSON.stringify(input.delivery_ids), input.lease_id, now])).rows
      : (await tx.query<{ id: string; first_fetched_at: Date | null; delivered_at: Date | null }>(`UPDATE human_inbox_event_deliveries
          SET lease_id=NULL, lease_expires_at=NULL, next_attempt_at=$5::timestamptz + (LEAST(900, power(2, LEAST(attempts, 10)))::integer * interval '1 second')
          WHERE workspace_id=$1 AND subscriber_kind='controller' AND subscriber_id=$2 AND id IN (SELECT jsonb_array_elements_text($3::jsonb)) AND delivered_at IS NULL
            AND dead_lettered_at IS NULL AND lease_id=$4 AND lease_expires_at>$5 RETURNING id, first_fetched_at, delivered_at`,
        [workspaceId, actor.agentId, JSON.stringify(input.delivery_ids), input.lease_id, now])).rows;
    const accepted = new Set(changed.map(row => row.id));
    return { outcome: input.outcome, acknowledged: [...accepted],
      ...(input.includeTiming && { deliveries: changed.map(row => ({ delivery_id: row.id,
        ...timingFields(true, "polling", null, row.delivered_at, row.first_fetched_at) })) }),
      ignored: input.delivery_ids.filter(id => !accepted.has(id)) };
  });
}

/**
 * Make deliveries due again: dead-lettered ones by default, delivered ones
 * too with include_delivered. The owner replays any of their own deliveries;
 * a controller replays only its own. Audited.
 */
export async function replayTaskEvents(deps: TaskLedgerDeps, scope: { owner: InboxOwner; actor: TaskActor & { kind: "owner" } }
  | { workspaceId: string; actor: TaskActor & { kind: "agent" } }, input: z.infer<typeof replayInputSchema>) {
  const result = await deps.database.transaction(async tx => {
    const owner = "owner" in scope ? scope.owner : null;
    if (owner ? !await authorized(deps, tx, owner, scope.actor) : !await scope.actor.authorize(tx)) return new InboxError("not_found", 404);
    const now = await ledgerNow(deps, tx);
    const workspaceId = owner ? owner.workspaceId : (scope as { workspaceId: string }).workspaceId;
    const rows = (await tx.query<{ id: string; owner_user_id: string }>(`UPDATE human_inbox_event_deliveries d SET attempts=0, next_attempt_at=$3,
        lease_id=NULL, lease_expires_at=NULL, dead_lettered_at=NULL, delivered_at=CASE WHEN $4 THEN NULL ELSE d.delivered_at END
      FROM human_inbox_events e
      WHERE e.id=d.event_id AND d.workspace_id=$1 AND ($2::text IS NULL OR d.owner_user_id=$2::uuid)
        AND ($5::text IS NULL OR (d.subscriber_kind='controller' AND d.subscriber_id=$5))
        AND ($6::jsonb IS NULL OR d.id IN (SELECT jsonb_array_elements_text($6::jsonb))) AND ($7::bigint IS NULL OR e.seq>=$7)
        AND (d.dead_lettered_at IS NOT NULL OR ($4 AND d.delivered_at IS NOT NULL))
      RETURNING d.id, d.owner_user_id::text AS owner_user_id`,
    [workspaceId, owner?.ownerUserId ?? null, now, input.include_delivered ?? false, scope.actor.kind === "agent" ? scope.actor.agentId : null,
      input.delivery_ids ? JSON.stringify(input.delivery_ids) : null, input.from_seq ?? null])).rows;
    for (const ownerUserId of new Set(rows.map(row => row.owner_user_id))) {
      await deps.audit(tx, { workspaceId, ownerUserId }, "human_inbox.task_events_replayed", auditActor(scope.actor),
        { count: rows.filter(row => row.owner_user_id === ownerUserId).length, include_delivered: input.include_delivered ?? false,
          from_seq: input.from_seq ?? null });
    }
    return { replayed: rows.length };
  });
  if (result instanceof InboxError) throw result;
  return result;
}

/**
 * The read-only event feed. It is gap-free: it returns only events whose
 * writer transaction is older than every transaction still open, in
 * (transaction id, seq) order, and pages by that pair. A transaction's id is
 * fixed at its first write, not at the event insert, so seq alone is not
 * commit order: an open writer can hold a lower seq than an event already
 * committed. Every transaction id below the horizon has finished, so no
 * event can later appear behind the cursor. Resume with `after` set to the
 * previous page's `next_cursor`. The owner reads their own events; a
 * controller reads events of owners and groups it holds a live
 * event-receiving grant for, while that owner is still a workspace member.
 */
export async function feedTaskEvents(deps: TaskLedgerDeps, scope: { owner: InboxOwner; actor: TaskActor & { kind: "owner" } }
  | { workspaceId: string; actor: TaskActor & { kind: "agent" } }, input: z.infer<typeof feedInputSchema> = {}) {
  const limit = input.limit ?? 100, after = input.after ?? FEED_START;
  const [, afterXact, afterSeq] = FEED_CURSOR.exec(after) ?? [];
  if (afterXact === undefined || afterSeq === undefined) throw new InboxError("invalid_request", 400);
  const owner = "owner" in scope ? scope.owner : null;
  const authorizedNow = await deps.database.transaction(async tx =>
    owner ? authorized(deps, tx, owner, scope.actor) : scope.actor.authorize(tx));
  if (!authorizedNow) throw new InboxError("not_found", 404);
  const workspaceId = owner ? owner.workspaceId : (scope as { workspaceId: string }).workspaceId;
  // Not in a transaction: the horizon must be this statement's own snapshot.
  const rows = (await deps.database.query<{ xact_id: string; seq: string; owner_user_id: string; payload: Record<string, unknown> }>(`SELECT
      e.xact_id::text AS xact_id, e.seq::text AS seq, e.owner_user_id::text AS owner_user_id, e.payload
    FROM human_inbox_events e
    WHERE e.workspace_id=$1 AND (e.xact_id, e.seq) > ($2::text::xid8, $3::bigint)
      AND e.xact_id < pg_snapshot_xmin(pg_current_snapshot())
      AND ($4::text IS NULL OR e.owner_user_id=$4::uuid)
      AND ($5::text IS NULL OR EXISTS (SELECT 1 FROM human_inbox_task_controllers c WHERE c.workspace_id=e.workspace_id
        AND c.owner_user_id=e.owner_user_id AND c.agent_id=$5 AND c.revoked_at IS NULL AND c.receive_events
        AND (c.task_group_id IS NULL OR c.task_group_id=e.task_group_id)))
    ORDER BY e.xact_id, e.seq LIMIT $6`,
  [workspaceId, afterXact, afterSeq, owner?.ownerUserId ?? null, scope.actor.kind === "agent" ? scope.actor.agentId : null, limit + 1])).rows;
  const page = rows.slice(0, limit), last = page[page.length - 1];
  // A controller reads only owners who are still workspace members, as claim delivers. The cursor still moves past a
  // skipped owner's events, so a page can hold fewer than limit events while more is true.
  const members = owner ? null : await deps.database.transaction(async tx => {
    const live = new Set<string>();
    for (const ownerUserId of new Set(page.map(row => row.owner_user_id))) {
      if (await deps.member(tx, { workspaceId, ownerUserId })) live.add(ownerUserId);
    }
    return live;
  });
  return { events: page.filter(row => !members || members.has(row.owner_user_id)).map(row => ({ seq: Number(row.seq), event: row.payload })),
    next_cursor: last ? `tc1.${last.xact_id}.${last.seq}` : after, more: rows.length > limit };
}

// --- Hook 4: orchestrator-filed escalations ---------------------------------------------------------

export const escalationInputSchema = z.object({
  escalation_kind: z.enum(ESCALATION_KINDS).describe("stalled_task: the task's agent stopped making progress. unconfirmed_delivery: delivery was not acknowledged."),
  question: z.string().trim().min(1).max(4_000).describe("What the owner should know or decide."),
  severity: z.enum(["blocking", "urgent", "normal"]),
  idempotency_key: ref(128),
  expires_in_minutes: z.number().int().min(1).max(1_440).optional().describe("Default 60."),
  owner_user_id: uuid.optional().describe("HTTP only, when this agent is a controller for more than one owner in the workspace."),
  task: taskLineageSchema.describe("The task this card is about. origin_* identify the task's agent, which need not be reachable or in this workspace."),
}).strict();
export type EscalationInput = z.infer<typeof escalationInputSchema>;

/** The escalation's lineage: one open card per task and kind by default, and the filer as orchestrator unless named. */
export function escalationLineage(input: EscalationInput, filerAgentId: string): TaskLineage {
  return { ...input.task, dedupe_key: input.task.dedupe_key ?? `${input.escalation_kind}:${input.task.task_id}`,
    orchestrator_id: input.task.orchestrator_id ?? filerAgentId };
}

/**
 * Dedupe keys starting `<escalation_kind>:` (the default escalation keys) are
 * reserved for escalations of that kind, so a plain question or approval
 * cannot hold one and block or answer a controller's filing. Returns the
 * refusal for this lineage, or null.
 */
export function dedupeKeyRefusal(task: TaskLineage | null | undefined, escalation?: EscalationKind | null): InboxError | null {
  const reserved = ESCALATION_KINDS.find(kind => task?.dedupe_key?.startsWith(`${kind}:`));
  return reserved !== undefined && reserved !== escalation ? new InboxError("reserved_dedupe_key", 409) : null;
}

/** A dedupe holder answers a filing only when it is the same kind of item: approval, question, or escalation of one kind. */
export function sameDedupeKind(holder: { itemKind: "approval" | "question"; escalationKind: EscalationKind | null },
  itemKind: "approval" | "question", escalation?: EscalationKind | null): boolean {
  return holder.itemKind === itemKind && holder.escalationKind === (escalation ?? null);
}

/** Inside the creating transaction: the filer must hold a live controller grant from this owner for the task's group. */
export async function requireTaskController(tx: InboxSql, owner: InboxOwner, agentId: string, taskGroupId: string | null) {
  const roles = await controllerRoles(tx, owner, agentId, taskGroupId);
  if (!roles.size) throw new InboxError("not_a_task_controller", 403);
  return roles;
}

/** The owners in this workspace that hold a live grant for the agent, for routes that authenticate only the agent. */
export async function controllerOwners(executor: InboxSql, workspaceId: string, agentId: string): Promise<string[]> {
  return (await executor.query<{ owner_user_id: string }>(`SELECT DISTINCT owner_user_id::text AS owner_user_id
    FROM human_inbox_task_controllers WHERE workspace_id=$1 AND agent_id=$2 AND revoked_at IS NULL ORDER BY 1`,
  [workspaceId, agentId])).rows.map(row => row.owner_user_id);
}
