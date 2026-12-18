import { z } from "zod";
import { InboxError, inboxRequestStatus, OwnerInbox, type InboxActor, type InboxOwner, type InboxRow, type InboxSql } from "./engine.js";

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
  dedupe_key: ref(128).optional().describe("At most one open item per owner carries this key. A second request with it returns the open item."),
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
};

const LINK_COLUMNS = `request_id, workspace_id::text AS workspace_id, owner_user_id::text AS owner_user_id, item_kind,
  task_id::text AS task_id, task_group_id::text AS task_group_id, work_group_id, orchestrator_id,
  ledger_origin_source, ledger_origin_session_id, origin_agent_id, origin_registration_ref,
  orchestrator_principal_id, origin_principal_id, filer_principal_id, dedupe_key,
  dedupe_released_at, prs, escalation_kind, filed_by_agent_id, filed_by_name, created_by_agent_id, created_at`;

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
  Promise<{ requestId: string; itemKind: "approval" | "question"; row: InboxRow } | null> {
  const link = (await tx.query<{ request_id: string }>(`SELECT request_id FROM human_inbox_task_links
    WHERE workspace_id=$1 AND owner_user_id=$2 AND dedupe_key=$3 AND dedupe_released_at IS NULL`,
  [owner.workspaceId, owner.ownerUserId, dedupeKey])).rows[0];
  if (!link) return null;
  const row = (await tx.query<InboxRow>(`SELECT * FROM ${requestTable(link.request_id)}
    WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3 FOR SHARE`, [owner.workspaceId, owner.ownerUserId, link.request_id])).rows[0];
  if (row && inboxRequestStatus(row, now) === "pending") return { requestId: link.request_id, itemKind: itemKind(link.request_id), row };
  await tx.query(`UPDATE human_inbox_task_links SET dedupe_released_at=$4
    WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3 AND dedupe_released_at IS NULL`,
  [owner.workspaceId, owner.ownerUserId, link.request_id, now]);
  return null;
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
  const rows = (await executor.query<TaskLinkRow>(`SELECT ${LINK_COLUMNS} FROM human_inbox_task_links
    WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id IN (SELECT jsonb_array_elements_text($3::jsonb))`,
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
    // An inbox decision summary in the session-intel-work-groups/1 Decision shape: id is the request id and
    // evidence resolves to this inbox item. owner is the inbox owner's user id, not a T2270 principalId.
    // The ledger, not the inbox, reopens.
    decisions: [{ id: link.request_id, owner: link.owner_user_id, action, status: (pending ? "pending" : "resolved") as TaskDecisionStatus,
      resolution: pending ? null : status,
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
 * actions or requester, so dedupe is no cross-agent read path.
 */
export function dedupedView<T extends { request_id: string; kind: string; status: string; severity: string;
  created_at: string | null; expires_at: string | null; task?: TaskBlock }>(view: T, ownItem: boolean):
  (T | Pick<T, "kind" | "request_id" | "status" | "severity" | "created_at" | "expires_at" | "task">) & { deduplicated: true } {
  return ownItem ? { ...view, deduplicated: true } : { kind: view.kind, request_id: view.request_id, status: view.status,
    severity: view.severity, created_at: view.created_at, expires_at: view.expires_at, task: view.task, deduplicated: true };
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
  override async prepare(owner: InboxOwner, id: string, actor: InboxActor,
    input: { decision: "approve" | "deny" | "answer"; action_digest: string; answer?: string }) {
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
}
