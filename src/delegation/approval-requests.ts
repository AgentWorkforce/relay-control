import { createHash } from "node:crypto";
import { enforceInboxCreationRate, lockInboxQuota, enqueueInboxAlerts } from "../human-inbox/engine.js";
import { inboxKeySchema, severitySchema, type Severity } from "../human-inbox/questions.js";
import { z } from "zod";
import { signalInboxAlerts } from "../human-inbox/alert-wake.js";
import { InboxError, type InboxSql } from "../human-inbox/engine.js";
import { dedupedView, dedupeKeyRefusal, dedupeReplay, linkTaskRequest, openDedupeHolder, recordDedupeReplay, sameDedupeKind,
  taskLineageFingerprint, withTaskView,
  type TaskLineage } from "../human-inbox/task-ledger.js";
import type { Database, SqlExecutor } from "../database.js";
import { loadPolicy, memberRole, mintId, recordDelegationAudit, type DelegationPolicy } from "./service.js";
import { logRefused } from "./observe.js";
import {
  APPROVAL_DEFAULT_MS, APPROVAL_MAX_MS, MAX_ACTIONS, actionSchema, canonicalAction, configTarget, isUndelegableSetting,
  approvalEnvironmentSchema, approvalEnvironment, issuingApprovalEnvironment, type Action, type ApprovalEnvironment,
} from "./scope.js";

/**
 * One-tap Tier O approval requests, the self-hosted twin of Cloud's
 * lib/delegation/approval-requests.ts (cloud#6704).
 *
 * A delegate asks its own owner to approve exact actions. The owner opens the
 * approve link and approves or denies through their own human session; only
 * then does Control mint the Tier O approval, exactly as POST
 * delegates/approvals would. Nothing here mints on the requester's behalf: a
 * request and its status grant nothing, and the requester learns the
 * `approval_id` only after the owner approved. The delegate then sends it as
 * `approval_ref`, and attest and redeem decide as for any Tier O approval.
 */
export const APPROVAL_REQUEST_DEFAULT_MINUTES = 60;
export const APPROVAL_REQUEST_MAX_MINUTES = APPROVAL_MAX_MS / 60_000;
export const APPROVAL_REQUEST_NOTE_MAX = 500;
export const APPROVAL_REQUEST_ID = /^apq_[A-Za-z0-9]{8,64}$/u;

export const approvalRequestInputSchema = z.object({
  actions: z.array(actionSchema).min(1).max(MAX_ACTIONS)
    .refine(actions => new Set(actions.map(action => `${action.class}\u0000${action.target}`)).size === actions.length,
      "one entry per class and target"),
  note: z.string().trim().min(1).max(APPROVAL_REQUEST_NOTE_MAX).optional(),
  single_use: z.literal(true).optional(),
  severity: severitySchema.optional(),
  idempotency_key: inboxKeySchema.optional(),
  expires_in_minutes: z.number().int().min(1).max(APPROVAL_REQUEST_MAX_MINUTES).optional(),
  environment: approvalEnvironmentSchema.optional(),
  notify: z.array(z.string().trim().min(1).max(128)).max(10, "at most 10 participants").optional(),
}).strict();
export type ApprovalRequestInput = z.infer<typeof approvalRequestInputSchema>;

/** The first schema issue as the field it names, e.g. `actions[0]: invalid target or conditions for this action`. */
export function approvalRequestIssue(error: z.ZodError): string {
  const issue = error.issues[0];
  if (!issue) return "invalid approval request";
  const field = issue.path.map((part, index) => typeof part === "number" ? `[${part}]` : `${index ? "." : ""}${String(part)}`).join("");
  return `${field || "request"}: ${issue.message}`;
}

export type ApprovalRequestRefusal = { code: "not_enabled" | "out_of_scope" | "idempotency_conflict"; error: string };

/**
 * Why the workspace policy refuses these actions now, if it does: the same
 * checks, in the same order, as POST delegates/approvals.
 */
export function approvalRequestRefusal(actions: readonly Action[], policy: DelegationPolicy): ApprovalRequestRefusal | null {
  if (!policy.delegation_enabled) return { code: "not_enabled", error: "Delegation is off for this workspace" };
  if (actions.some(action => action.class === "config_change" && isUndelegableSetting(configTarget(action.target)?.setting ?? ""))) {
    return { code: "out_of_scope", error: "Delegation settings themselves are never delegable" };
  }
  const refused = policy.allowed_classes ? [...new Set(actions.map(action => action.class))]
    .filter(item => !policy.allowed_classes!.includes(item)) : [];
  return refused.length ? { code: "out_of_scope", error: `Policy does not allow delegating: ${refused.join(", ")}` } : null;
}

/** The dashboard page the owner taps to decide a request, as Cloud's approveUrl. */
export function approveUrl(origin: string, workspaceId: string, requestId: string): string {
  const url = new URL(`/dashboard/approvals/${encodeURIComponent(requestId)}`, origin);
  url.searchParams.set("workspace", workspaceId);
  return url.toString();
}

export type ApprovalRequestStatus = "pending" | "approved" | "denied" | "expired" | "cancelled";
type ApprovalRequestRow = {
  id: string;
  workspace_id: string;
  owner_user_id: string;
  requester_agent_id: string;
  requester_agent_name: string;
  actions: Action[];
  environment: ApprovalEnvironment | null;
  note: string | null;
  single_use: boolean;
  severity: Severity;
  request_fingerprint: string | null;
  status: ApprovalRequestStatus;
  cancelled_at?: Date | string | null;
  approval_id: string | null;
  expires_at: Date | string;
  created_at: Date | string;
  decided_at: Date | string | null;
  notify_agents?: unknown;
};
/** A participant told of the decision besides the requester (approval-subscribers.ts). */
export type ApprovalSubscriber = { agentId: string; name: string };
export type ApprovalRequestRecord = {
  id: string;
  workspaceId: string;
  ownerUserId: string;
  requesterAgentId: string;
  requesterAgentName: string;
  actions: Action[];
  environment: ApprovalEnvironment;
  note: string | null;
  singleUse: boolean;
  severity: Severity;
  status: ApprovalRequestStatus;
  approvalId: string | null;
  expiresAt: Date;
  createdAt: Date;
  decidedAt: Date | null;
  /** Participants notified with the requester. The requester is not listed again. */
  subscribers: ApprovalSubscriber[];
};

const COLUMNS = `id, workspace_id, owner_user_id::text AS owner_user_id, requester_agent_id, requester_agent_name, actions, environment, note, cancelled_at,
  single_use, severity, request_fingerprint, status, approval_id, expires_at, created_at, decided_at, notify_agents`;

function subscribersFrom(value: unknown): ApprovalSubscriber[] {
  if (!Array.isArray(value)) return [];
  const subscribers: ApprovalSubscriber[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const row = item as { agent_id?: unknown; name?: unknown };
    if (typeof row.agent_id !== "string" || typeof row.name !== "string" || !row.agent_id || !row.name) continue;
    subscribers.push({ agentId: row.agent_id, name: row.name });
  }
  return subscribers;
}

function recordFrom(row: ApprovalRequestRow): ApprovalRequestRecord {
  return { id: row.id, workspaceId: row.workspace_id, ownerUserId: row.owner_user_id, requesterAgentId: row.requester_agent_id,
    requesterAgentName: row.requester_agent_name, actions: row.actions, environment: approvalEnvironment(row.environment),
    note: row.note, singleUse: row.single_use, severity: row.severity,
    status: row.cancelled_at ? "cancelled" : row.status, approvalId: row.approval_id, expiresAt: new Date(row.expires_at), createdAt: new Date(row.created_at),
    decidedAt: row.decided_at === null ? null : new Date(row.decided_at), subscribers: subscribersFrom(row.notify_agents) };
}

/** When an approved request's minted approval stops being redeemable: at most 1 hour, never past the request deadline. */
export function mintedApprovalExpiry(request: ApprovalRequestRecord): string | null {
  if (request.status !== "approved" || !request.approvalId || !request.decidedAt) return null;
  // decideApprovalRequest and the inbox confirm mint min(decided_at + the default window, the request's expires_at).
  return new Date(Math.min(request.decidedAt.getTime() + APPROVAL_DEFAULT_MS, request.expiresAt.getTime())).toISOString();
}

/** A request as its owner and its requester read it. Carries no secret: an approval id grants nothing alone. */
export function approvalRequestView(request: ApprovalRequestRecord) {
  return { request_id: request.id, status: request.status, actions: request.actions, environment: request.environment, note: request.note,
    single_use: request.singleUse, severity: request.severity, requester: { agent_id: request.requesterAgentId, name: request.requesterAgentName },
    approval_id: request.approvalId, approval_expires_at: mintedApprovalExpiry(request),
    expires_at: request.expiresAt.toISOString(), created_at: request.createdAt.toISOString(),
    decided_at: request.decidedAt?.toISOString() ?? null };
}

/**
 * What a subscriber who did not file the request may read: no note, no
 * actions, no approval id. The same shape is not returned to anyone else.
 */
function approvalSubscriberView(request: ApprovalRequestRecord) {
  return { request_id: request.id, status: request.status, decided_at: request.decidedAt?.toISOString() ?? null,
    expires_at: request.expiresAt.toISOString() };
}

export class ApprovalRequestRefused extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
  }
}

/** The owner is no longer a member of the workspace (Cloud's MembershipGoneError). */
export class ApprovalRequestMembershipGone extends Error {}
export type VerifyRequesterCustody = (tx: SqlExecutor) => Promise<boolean>;

/**
 * Inserts one Tier O approval and its `approval.minted` event, as POST
 * delegates/approvals does; `requestId` names the request it decides.
 */
export async function insertOwnerApproval(tx: SqlExecutor, input: { workspaceId: string; ownerUserId: string; actions: Action[];
  singleUse: boolean; expiresAt: Date; actorUserId: string; authMethod: string; requestId?: string;
  environment?: ApprovalEnvironment }): Promise<string> {
  const id = mintId("apv");
  const environment = input.environment ?? issuingApprovalEnvironment();
  await tx.query(
    `INSERT INTO delegation_approvals (id, workspace_id, owner_user_id, tier, actions, single_use, expires_at, environment)
     VALUES ($1, $2, $3, 'O', $4::jsonb, $5, $6, $7)`,
    [id, input.workspaceId, input.ownerUserId, JSON.stringify(input.actions), input.singleUse, input.expiresAt, environment],
  );
  await recordDelegationAudit(tx, {
    workspaceId: input.workspaceId, event: "approval.minted", actorUserId: input.actorUserId, authMethod: input.authMethod,
    ownerUserId: input.ownerUserId, approvalId: id,
    data: { actions: input.actions, single_use: input.singleUse, environment, expires_at: input.expiresAt.toISOString(),
      ...(input.requestId ? { request_id: input.requestId } : {}) },
  });
  return id;
}

/**
 * Opens a request from one of the caller's own Relay identities to the
 * caller's own user: the delegate's owner. Refused when delegation is off or
 * the policy would refuse minting these actions anyway. Records the request
 * and its `approval_request.requested` event under the owner's membership
 * lock, and grants nothing.
 */
export async function openApprovalRequest(database: Database, input: { workspaceId: string; ownerUserId: string; authMethod: string;
  requester: { agentId: string; name: string }; verifyCustody?: VerifyRequesterCustody; request: ApprovalRequestInput; origin: string;
  task?: TaskLineage; subscribers?: ApprovalSubscriber[] }, at?: Date) {
  const actions = input.request.actions.map(action => canonicalAction(action));
  const refused = approvalRequestRefusal(actions, await loadPolicy(database, input.workspaceId));
  if (refused) throw new ApprovalRequestRefused(refused.code, refused.error);
  const minutes = input.request.expires_in_minutes ?? APPROVAL_REQUEST_DEFAULT_MINUTES;
  const singleUse = true;
  const note = input.request.note ?? null;
  const severity = input.request.severity ?? "normal";
  const environment = input.request.environment ?? issuingApprovalEnvironment();
  const digest = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");
  const key = input.request.idempotency_key;
  const id = key ? `apq_${digest(["approval-inbox-v1", input.workspaceId, input.ownerUserId, input.requester.agentId, key]).slice(0, 48)}` : mintId("apq");
  // Lineage joins the fingerprint only when present, so earlier keys replay unchanged.
  const task = input.task;
  const reserved = dedupeKeyRefusal(task);
  if (reserved) throw reserved;
  const lineage = task ? [taskLineageFingerprint(task)] : [];
  const subscribers = [...(input.subscribers ?? [])].sort((left, right) => left.agentId < right.agentId ? -1 : left.agentId > right.agentId ? 1 : 0);
  // Subscribers join the fingerprint only when named, so a retry filed before notify existed replays unchanged,
  // and a retry naming different subscribers is an idempotency conflict.
  const named = subscribers.length ? [subscribers.map(subscriber => subscriber.agentId)] : [];
  const fingerprint = key ? digest([actions, note, singleUse, minutes, severity, environment, ...lineage, ...named]) : null;
  const owner = { workspaceId: input.workspaceId, ownerUserId: input.ownerUserId };
  let created = false;
  const opened = await database.transaction(async (tx): Promise<{ request: ApprovalRequestRecord; deduplicatedFrom?: string }> => {
    if (!await memberRole(tx, input.workspaceId, input.ownerUserId, true)) throw new ApprovalRequestMembershipGone();
    await lockInboxQuota(tx,{workspaceId:input.workspaceId,ownerUserId:input.ownerUserId});
    if (input.verifyCustody && !await input.verifyCustody(tx)) {
      throw new ApprovalRequestRefused("requester_unavailable", "The spawned worker is no longer bound to this session");
    }
    const now = at ?? new Date((await tx.query<{at:Date|string}>("SELECT clock_timestamp() at")).rows[0]!.at);
    const expiresAt = new Date(now.getTime()+minutes*60_000);
    // An idempotent retry resolves before dedupe, exactly as without lineage.
    const keyed = key !== undefined && (await tx.query("SELECT 1 FROM delegation_approval_requests WHERE id=$1", [id])).rows.length > 0;
    // A key that was answered by a dedupe holder replays that holder, whatever its status now.
    if (key && !keyed) {
      const aliased = await dedupeReplay(tx as InboxSql, owner, { requesterAgentIds: [input.requester.agentId], itemKind: "approval",
        idempotencyRef: id, fingerprint: fingerprint! });
      if (aliased) {
        if (!aliased.sameTerms) throw new ApprovalRequestRefused("idempotency_conflict", "This request key was used for a different approval request");
        const held = (await tx.query<ApprovalRequestRow>(`SELECT ${COLUMNS} FROM delegation_approval_requests
          WHERE id=$1 AND workspace_id=$2 AND owner_user_id=$3 FOR UPDATE`, [aliased.requestId, input.workspaceId, input.ownerUserId])).rows[0]!;
        const current = held.status === "pending" && new Date(held.expires_at) <= now ? await expireRequestRow(tx, held, now) ?? held : held;
        return { request: recordFrom(current), deduplicatedFrom: held.requester_agent_id };
      }
    }
    if (task?.dedupe_key && !keyed) {
      const holder = await openDedupeHolder(tx as InboxSql, owner, task.dedupe_key, now);
      if (holder && !sameDedupeKind(holder, "approval")) throw new InboxError("dedupe_kind_conflict", 409);
      if (holder) {
        if (key) await recordDedupeReplay(tx as InboxSql, owner, { requesterAgentId: input.requester.agentId, itemKind: "approval",
          idempotencyRef: id, fingerprint: fingerprint!, requestId: holder.requestId, now });
        return { request: recordFrom(holder.row as unknown as ApprovalRequestRow), deduplicatedFrom: holder.row.requester_agent_id };
      }
    }
    const row = (await tx.query<ApprovalRequestRow>(
      `INSERT INTO delegation_approval_requests
         (id, workspace_id, owner_user_id, requester_agent_id, requester_agent_name, actions, note, single_use, expires_at, severity, request_fingerprint, created_at, environment, notify_agents)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12, $13, $14::jsonb)
       ON CONFLICT (id) DO NOTHING
       RETURNING ${COLUMNS}`,
      [id, input.workspaceId, input.ownerUserId, input.requester.agentId, input.requester.name,
        JSON.stringify(actions), note, singleUse, expiresAt, severity, fingerprint, now, environment,
        JSON.stringify(subscribers.map(subscriber => ({ agent_id: subscriber.agentId, name: subscriber.name })))],
    )).rows[0];
    if (!row) {
      const existing = (await tx.query<ApprovalRequestRow>(
        `SELECT ${COLUMNS} FROM delegation_approval_requests
           WHERE id = $1 AND workspace_id = $2 AND owner_user_id = $3 AND requester_agent_id = $4 FOR UPDATE`,
        [id, input.workspaceId, input.ownerUserId, input.requester.agentId],
      )).rows[0];
      // Before single-use became mandatory, an omitted flag was fingerprinted
      // as false. Return that row with its original terms on the same input.
      const legacyMatch = !named.length && existing?.single_use === false && input.request.single_use === undefined &&
        input.request.environment === undefined &&
        existing.request_fingerprint === digest([actions, note, false, minutes, severity, ...lineage]);
      const previousMatch = !named.length && existing?.environment === null && input.request.environment === undefined &&
        existing.request_fingerprint === digest([actions, note, singleUse, minutes, severity, ...lineage]);
      if (!key || !existing || (existing.request_fingerprint !== fingerprint && !legacyMatch && !previousMatch)) {
        throw new ApprovalRequestRefused("idempotency_conflict", "This request key was used for a different approval request");
      }
      if (existing.status === "pending" && new Date(existing.expires_at) <= now) {
        return { request: recordFrom(await expireRequestRow(tx, existing, now) ?? existing) };
      }
      return { request: recordFrom(existing) };
    }
    if (task) await linkTaskRequest(tx as InboxSql, owner, { requestId: row.id, task, createdByAgentId: input.requester.agentId, now });
    await enforceInboxCreationRate(tx,{workspaceId:input.workspaceId,ownerUserId:input.ownerUserId},input.requester.agentId,true);
    await recordDelegationAudit(tx, {
      workspaceId: input.workspaceId, event: "approval_request.requested", actorUserId: input.ownerUserId,
      actorAgentId: input.requester.agentId, authMethod: input.authMethod, ownerUserId: input.ownerUserId,
      data: { request_id: row.id, requester_agent_name: input.requester.name, actions, single_use: singleUse, environment,
        expires_at: expiresAt.toISOString(), severity, client: "mcp", actor_kind: "requester",
        ...(task ? { task_id: task.task_id, dedupe_key: task.dedupe_key ?? null } : {}) },
    });
    await enqueueInboxAlerts(tx, { workspaceId: input.workspaceId, ownerUserId: input.ownerUserId }, row.id, severity, "approval");
    created = true;
    return { request: recordFrom(row) };
  });
  const { request } = opened;
  if (created) signalInboxAlerts();
  const base = { ...approvalRequestView(request), approve_url: approveUrl(input.origin, input.workspaceId, request.id) };
  if (!task) return base;
  const withTask = await withTaskView(database, owner, { ...base, kind: "approval" as const });
  if (opened.deduplicatedFrom === undefined) return withTask;
  const { kind: _kind, ...deduped } = dedupedView(withTask, opened.deduplicatedFrom === input.requester.agentId);
  return deduped;
}

/** Marks a pending request past its expiry as expired, once, with its audit event. */
async function expireRequestRow(tx: SqlExecutor, row: ApprovalRequestRow, now: Date): Promise<ApprovalRequestRow | null> {
  const expired = (await tx.query<ApprovalRequestRow>(
    `UPDATE delegation_approval_requests SET status = 'expired', decided_at = $2
      WHERE id = $1 AND status = 'pending' AND cancelled_at IS NULL RETURNING ${COLUMNS}`,
    [row.id, now],
  )).rows[0];
  if (!expired) return null;
  await recordDelegationAudit(tx, {
    workspaceId: row.workspace_id, event: "approval_request.expired", actorUserId: null, authMethod: "system",
    ownerUserId: row.owner_user_id, actorAgentId: row.requester_agent_id, reason: "expired",
    data: { request_id: row.id, expires_at: new Date(row.expires_at).toISOString() },
  });
  return expired;
}

/** One request, read now: a pending one past its expiry is expired first. */
export async function getApprovalRequest(database: Database, workspaceId: string, requestId: string,
  at?: Date, caller?: { ownerUserId: string; requesterAgentId: string; verifyCustody: VerifyRequesterCustody }): Promise<ApprovalRequestRecord | null> {
  if (caller) return database.transaction(async tx => {
    if (!await memberRole(tx,workspaceId,caller.ownerUserId,true) || !await caller.verifyCustody(tx)) return null;
    const row = (await tx.query<ApprovalRequestRow>(`SELECT ${COLUMNS} FROM delegation_approval_requests
      WHERE workspace_id=$1 AND id=$2 AND owner_user_id=$3 AND requester_agent_id=$4 FOR UPDATE`,
      [workspaceId,requestId,caller.ownerUserId,caller.requesterAgentId])).rows[0];
    if (!row) return null;
    const now = at ?? new Date((await tx.query<{ at: Date | string }>("SELECT clock_timestamp() at")).rows[0]!.at);
    if (row.cancelled_at || row.status !== "pending" || new Date(row.expires_at)>now) return recordFrom(row);
    return recordFrom(await expireRequestRow(tx,row,now) ?? row);
  });
  const now = at ?? new Date();
  const row = (await database.query<ApprovalRequestRow>(
    `SELECT ${COLUMNS} FROM delegation_approval_requests WHERE workspace_id = $1 AND id = $2`, [workspaceId, requestId])).rows[0];
  if (!row) return null;
  if (row.cancelled_at || row.status !== "pending" || new Date(row.expires_at) > now) return recordFrom(row);
  const expired = await database.transaction(tx => expireRequestRow(tx, row, now));
  if (expired) return recordFrom(expired);
  return getApprovalRequest(database, workspaceId, requestId, now);
}

type ApprovalReadInput = { workspaceId: string; ownerUserId: string; requestId: string; requesterAgentId: string;
  verifyCustody?: VerifyRequesterCustody };

/**
 * The requester's read: only its own requests, addressed to the caller's own
 * user. Redeeming reads through this, so a subscriber can never redeem.
 */
export async function readApprovalRequest(database: Database, input: ApprovalReadInput) {
  const request = await getApprovalRequest(database, input.workspaceId, input.requestId, undefined,
    input.verifyCustody ? { ownerUserId: input.ownerUserId, requesterAgentId: input.requesterAgentId, verifyCustody: input.verifyCustody } : undefined);
  if (!request) return null;
  if (request.ownerUserId !== input.ownerUserId || request.requesterAgentId !== input.requesterAgentId) {
    // Ids only: never the note, the actions or the approval id.
    logRefused("approval_request", { workspaceId: input.workspaceId, reason: "approval_request_read_denied",
      request_id: request.id, requester_agent_id: request.requesterAgentId, caller_agent_id: input.requesterAgentId,
      same_owner: request.ownerUserId === input.ownerUserId });
    return null;
  }
  return approvalRequestView(request);
}

/**
 * readApprovalRequest, or else a subscriber's decision-only read of a request
 * made to the caller's own user that names the caller in notify: request_id,
 * status, decided_at and expires_at, never the note, the actions or the
 * approval id. Anyone else reads nothing (and cannot tell the request exists).
 */
export async function readApprovalRequestOrDecision(database: Database, input: ApprovalReadInput) {
  if (input.verifyCustody) return readApprovalRequest(database, input);
  const request = await getApprovalRequest(database, input.workspaceId, input.requestId);
  if (!request) return null;
  if (request.ownerUserId === input.ownerUserId && request.requesterAgentId === input.requesterAgentId) return approvalRequestView(request);
  if (request.ownerUserId === input.ownerUserId && request.subscribers.some(subscriber => subscriber.agentId === input.requesterAgentId)) {
    return approvalSubscriberView(request);
  }
  logRefused("approval_request", { workspaceId: input.workspaceId, reason: "approval_request_read_denied",
    request_id: request.id, requester_agent_id: request.requesterAgentId, caller_agent_id: input.requesterAgentId,
    same_owner: request.ownerUserId === input.ownerUserId });
  return null;
}

export async function pendingApprovalRequests(executor: SqlExecutor, owner: { workspaceId: string; ownerUserId: string },
  limit: number, now: Date) {
  return (await executor.query<ApprovalRequestRow>(
    `SELECT ${COLUMNS} FROM delegation_approval_requests
       WHERE workspace_id = $1 AND owner_user_id = $2 AND status = 'pending' AND cancelled_at IS NULL AND expires_at > $3
       ORDER BY CASE severity WHEN 'blocking' THEN 0 WHEN 'urgent' THEN 1 ELSE 2 END, created_at, id LIMIT $4`,
    [owner.workspaceId, owner.ownerUserId, now, limit],
  )).rows.map(row => ({ kind: "approval" as const, ...approvalRequestView(recordFrom(row)) }));
}

export type ApprovalRequestDecision =
  | { ok: true; request: ApprovalRequestRecord }
  | { ok: false; reason: "not_found" }
  | { ok: false; reason: "refused"; code: ApprovalRequestRefusal["code"]; error: string }
  | { ok: false; reason: "decided" | "expired"; request: ApprovalRequestRecord };

/**
 * The owner approves or denies one pending request. The request row is locked
 * FOR UPDATE, so two taps decide it once. Only the request's owner may decide;
 * anyone else is answered as if it did not exist. Approving mints exactly the
 * requested actions as a Tier O approval, with the default one-hour approval
 * window from now, under the owner's membership lock, in the same transaction
 * that marks the request approved. Approving re-checks the policy in that
 * transaction on a share-locked policy row (Cloud's c2ddd8ed): turning
 * delegation off or narrowing the classes either commits first and refuses
 * this mint, or waits for it.
 */
export async function decideApprovalRequest(database: Database, input: { workspaceId: string; requestId: string; userId: string;
  authMethod: string; decision: "approve" | "deny" }, now = new Date()): Promise<ApprovalRequestDecision> {
  return database.transaction(async (tx): Promise<ApprovalRequestDecision> => {
    const row = (await tx.query<ApprovalRequestRow>(
      `SELECT ${COLUMNS} FROM delegation_approval_requests WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
      [input.workspaceId, input.requestId])).rows[0];
    if (!row || row.owner_user_id !== input.userId) return { ok: false, reason: "not_found" };
    if (row.cancelled_at) return { ok: false, reason: "decided", request: recordFrom(row) };
    // A request the read just before this expired answers `expired`, not `decided`.
    if (row.status !== "pending") return { ok: false, reason: row.status === "expired" ? "expired" : "decided", request: recordFrom(row) };
    if (new Date(row.expires_at) <= now) {
      const expired = await expireRequestRow(tx, row, now);
      return { ok: false, reason: "expired", request: recordFrom(expired ?? row) };
    }
    if (!await memberRole(tx, input.workspaceId, input.userId, true)) throw new ApprovalRequestMembershipGone();
    if (input.decision === "approve") {
      const refused = approvalRequestRefusal(row.actions, await loadPolicy(tx, input.workspaceId, true));
      if (refused) return { ok: false, reason: "refused", ...refused };
    }
    const approvalId = input.decision === "approve" ? await insertOwnerApproval(tx, { workspaceId: input.workspaceId,
      ownerUserId: input.userId, actions: row.actions, singleUse: row.single_use,
      environment: approvalEnvironment(row.environment),
      expiresAt: new Date(Math.min(new Date(row.expires_at).getTime(), now.getTime() + APPROVAL_DEFAULT_MS)), actorUserId: input.userId, authMethod: input.authMethod,
      requestId: row.id }) : null;
    const decided = (await tx.query<ApprovalRequestRow>(
      `UPDATE delegation_approval_requests SET status = $2, approval_id = $3, decided_at = $4, decided_auth_method = $5
        WHERE id = $1 RETURNING ${COLUMNS}`,
      [row.id, approvalId ? "approved" : "denied", approvalId, now, input.authMethod],
    )).rows[0]!;
    await recordDelegationAudit(tx, {
      workspaceId: input.workspaceId, event: approvalId ? "approval_request.approved" : "approval_request.denied",
      actorUserId: input.userId, authMethod: input.authMethod, ownerUserId: input.userId, actorAgentId: row.requester_agent_id,
      approvalId, data: { request_id: row.id, actions: row.actions },
    });
    return { ok: true, request: recordFrom(decided) };
  });
}

/**
 * Expires up to `limit` pending requests past their deadline, once each, with
 * the same audit event as a read that expires one. A cancelled request is
 * left alone. Returns how many it expired.
 */
export async function expireDueApprovalRequests(database: Database, now: Date, limit: number): Promise<number> {
  return database.transaction(async tx => {
    const rows = (await tx.query<ApprovalRequestRow>(
      `SELECT ${COLUMNS} FROM delegation_approval_requests
         WHERE status = 'pending' AND cancelled_at IS NULL AND expires_at <= $1
         ORDER BY expires_at, id LIMIT $2 FOR UPDATE SKIP LOCKED`, [now, limit])).rows;
    let expired = 0;
    for (const row of rows) if (await expireRequestRow(tx, row, now)) expired += 1;
    return expired;
  });
}

/**
 * Decided or expired requests, decided at or after `since`, that still owe a
 * recipient (the requester or a subscriber) a sent notice for their status.
 * Never-tried requests come first, then the least recently tried, so one
 * recipient that keeps failing cannot hold the head of the queue.
 */
export async function owedApprovalDecisions(executor: SqlExecutor, since: Date, limit: number): Promise<ApprovalRequestRecord[]> {
  return (await executor.query<ApprovalRequestRow>(
    `SELECT ${COLUMNS} FROM delegation_approval_requests r
       WHERE r.status IN ('approved', 'denied', 'expired') AND r.cancelled_at IS NULL
         AND r.decided_at IS NOT NULL AND r.decided_at >= $1
         -- An old request a pass only now expires is expired silently: an expiry notice is owed only for a recent deadline.
         AND (r.status <> 'expired' OR r.expires_at >= $1)
         AND EXISTS (
           SELECT 1 FROM (
             SELECT r.requester_agent_id AS recipient
             UNION ALL
             SELECT agent->>'agent_id' FROM jsonb_array_elements(r.notify_agents) agent
           ) recipients
           WHERE NOT EXISTS (
             SELECT 1 FROM delegation_approval_decision_notices n
              WHERE n.request_id = r.id AND n.status = r.status AND n.recipient_agent_id = recipients.recipient
                AND n.sent_at IS NOT NULL))
       ORDER BY (SELECT max(n.claimed_at) FROM delegation_approval_decision_notices n WHERE n.request_id = r.id) ASC NULLS FIRST,
         r.decided_at, r.id
       LIMIT $2`, [since, limit])).rows.map(recordFrom);
}
