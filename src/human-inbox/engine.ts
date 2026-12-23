import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { approvalEnvironment } from "../delegation/scope.js";
import { questionDigestShape, questionShapeView, resolveSelection, selectionDigest, selectionView, type ChoiceSelection } from "./choices.js";

/** Portable HTTP contract implementation. Each service supplies its own DB and authority adapters. */
export interface InboxSql {
  query<T extends Record<string, unknown> = Record<string, unknown>>(text: string, values?: unknown[]): Promise<{ rows: T[] }>;
}
export interface InboxDatabase extends InboxSql { transaction<T>(run: (tx: InboxSql) => Promise<T>, signal?: AbortSignal): Promise<T> }
export type InboxOwner = { workspaceId: string; ownerUserId: string };
export type InboxActor = {
  kind: "owner" | "reviewer" | "requester";
  authMethod: string;
  /** Server-derived client/session binding, never accepted from a request body. */
  client: string;
  agentId?: string;
  grantId?: string;
  /** Called after obtaining decision locks. Human adapters re-prove live credentials here. */
  authorize: (tx: InboxSql) => Promise<boolean>;
};
export type InboxRow = Record<string, unknown> & {
  id: string; workspace_id: string; owner_user_id: string; requester_agent_id: string; requester_agent_name: string;
  delegatee_agent_id?: string | null; delegatee_address?: string | null;
  severity: "normal" | "urgent" | "blocking"; created_at: Date | string; expires_at: Date | string | null;
  cancelled_at: Date | string | null; inbox_version: number;
};
export type InboxDeps = {
  database: InboxDatabase;
  origin: string;
  basePath?: string;
  member: (tx: InboxSql, owner: InboxOwner) => Promise<boolean>;
  audit: (tx: InboxSql, owner: InboxOwner, event: string, actor: InboxActor | null, data: Record<string, unknown>) => Promise<void>;
  /** Acquire and validate policy locks before the engine's final deadline check. */
  validateApproval: (tx: InboxSql, owner: InboxOwner, row: InboxRow, actor: InboxActor) => Promise<void>;
  approve: (tx: InboxSql, owner: InboxOwner, row: InboxRow, actor: InboxActor, expiresAt: Date) => Promise<string>;
  clock?: () => Date;
};
export class InboxError extends Error {
  constructor(readonly code: string, readonly status: number, message = code) { super(message); }
}
const digest = (value: unknown): string => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const iso = (value: unknown): string | null => value == null ? null : new Date(value as string | Date).toISOString();
export const INBOX_REQUEST_ID = /^(?:apq|huq)_[A-Za-z0-9]{8,64}$/u;
export const INBOX_CONFIRMATION_ID = /^icf_[a-f0-9]{32}$/u;

function compareCanonical(a: unknown, b: unknown): number {
  const x = JSON.stringify(a), y = JSON.stringify(b); return x < y ? -1 : x > y ? 1 : 0;
}
function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value !== null && typeof value === "object") return Object.fromEntries(Object.entries(value)
    .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, item]) => [key, canonical(item)]));
  return value;
}
export function inboxActionDigest(row: InboxRow): string {
  const actions = Array.isArray(row.actions) ? row.actions.map(action => {
    const a = action as Record<string, unknown>;
    return canonical({ class: a.class, target: a.target, conditions: Array.isArray(a.conditions)
      ? a.conditions.map(canonical).sort((x, y) => compareCanonical(x, y)) : [] });
  }).sort((a, b) => compareCanonical(a, b)) : null;
  return digest(["owner-inbox-v1", row.workspace_id, row.owner_user_id, row.id,
    actions ?? canonical({ question: row.question, ...questionDigestShape(row) }),
    ...(actions && row.environment != null ? [approvalEnvironment(row.environment as string)] : []),
    ...(actions && row.delegatee_agent_id ? [[row.delegatee_agent_id, row.delegatee_address]] : [])]);
}
function table(id: string): string {
  if (!INBOX_REQUEST_ID.test(id)) throw new InboxError("not_found", 404);
  return id.startsWith("apq_") ? "delegation_approval_requests" : "human_inbox_questions";
}
export function inboxRequestStatus(row: Pick<InboxRow, "cancelled_at" | "expires_at"> & { answer?: unknown; status?: unknown }, now: Date): string {
  if (row.cancelled_at) return "cancelled";
  if (row.answer != null) return "answered";
  if (row.status && row.status !== "pending") return String(row.status);
  return row.expires_at && new Date(row.expires_at) <= now ? "expired" : "pending";
}
export function inboxDetailUrl(origin: string, basePath: string, owner: InboxOwner, id: string): string {
  if (!INBOX_REQUEST_ID.test(id)) throw new InboxError("not_found", 404);
  // The existing dashboard renders approvals only. Until question UI lands,
  // expose the working human-authenticated detail route instead of a dead page.
  const detailPath = id.startsWith("huq_")
    ? `${basePath || "/cloud"}/api/v1/workspaces/${encodeURIComponent(owner.workspaceId)}/delegates/inbox/requests/${encodeURIComponent(id)}`
    : `${basePath}/dashboard/approvals/${encodeURIComponent(id)}`;
  const url = new URL(detailPath, origin);
  if (!/^https?:$/u.test(url.protocol) || url.username || url.password) throw new Error("Invalid configured inbox origin");
  url.searchParams.set("workspace", owner.workspaceId);
  return url.toString();
}
export function inboxView(row: InboxRow, owner: InboxOwner, actor: InboxActor, now: Date, origin: string, basePath = "") {
  const kind = row.id.startsWith("apq_") ? "approval" : "question";
  return {
    kind, request_id: row.id, status: inboxRequestStatus(row, now), severity: row.severity,
    requester: { agent_id: row.requester_agent_id, name: row.requester_agent_name },
    created_at: iso(row.created_at), expires_at: iso(row.expires_at), cancelled_at: iso(row.cancelled_at),
    action_digest: inboxActionDigest(row), approve_url: inboxDetailUrl(origin, basePath, owner, row.id),
    ...(kind === "approval" ? { actions: row.actions, note: row.note, single_use: row.single_use,
      ...(row.environment !== undefined ? { environment: approvalEnvironment(row.environment as string | null) } : {}),
      ...(row.delegatee_agent_id && row.delegatee_address
        ? { delegatee: { agent_id: row.delegatee_agent_id, address: row.delegatee_address } } : {}),
      approval_id: actor.kind === "reviewer" ? null : row.approval_id,
      decided_at: iso(row.decided_at), replacement_required: row.single_use !== true } : {
      question: row.question, ...questionShapeView(row), answered_at: iso(row.answered_at),
      // Consent to REVIEW is never consent to read the owner's answer.
      ...(actor.kind === "owner" ? { answer: row.answer ?? null, ...selectionView(row) } : {}),
    }),
  };
}
export async function lockInboxQuota(tx: InboxSql, owner: InboxOwner): Promise<void> {
  await tx.query(`INSERT INTO human_inbox_quota_locks (workspace_id, owner_user_id) VALUES ($1,$2)
    ON CONFLICT DO NOTHING`, [owner.workspaceId, owner.ownerUserId]);
  await tx.query(`SELECT workspace_id FROM human_inbox_quota_locks WHERE workspace_id=$1 AND owner_user_id=$2 FOR UPDATE`,
    [owner.workspaceId, owner.ownerUserId]);
}
/** Call under the owner quota lock, after resolving an idempotency replay. */
export async function enforceInboxCreationRate(tx: InboxSql, owner: InboxOwner, agentId: string, alreadyInserted = false) {
  const rate = (await tx.query<{total:string;per_agent:string}>(`SELECT count(*)::text total,
    count(*) FILTER (WHERE requester_agent_id=$3)::text per_agent FROM (
      SELECT requester_agent_id,created_at FROM human_inbox_questions WHERE workspace_id=$1 AND owner_user_id=$2
      UNION ALL SELECT requester_agent_id,created_at FROM delegation_approval_requests WHERE workspace_id=$1 AND owner_user_id=$2
    ) requests WHERE created_at>clock_timestamp()-interval '60 seconds'`, [owner.workspaceId,owner.ownerUserId,agentId])).rows[0]!;
  if (Number(rate.total) >= 400+(alreadyInserted?1:0) || Number(rate.per_agent) >= 40+(alreadyInserted?1:0)) {
    throw new InboxError("inbox_request_rate_limit",429);
  }
}
export async function enqueueInboxAlerts(tx: InboxSql, owner: InboxOwner, id: string, severity: string, kind: "approval" | "question"): Promise<void> {
  // Every approval needs owner attention; questions retain their severity gate.
  if (kind === "question" && severity !== "urgent" && severity !== "blocking") return;
  for (const destination of ["desktop", "mobile"]) await tx.query(
    `INSERT INTO human_inbox_outbox (id,workspace_id,owner_user_id,request_id,destination)
      VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
    [digest([owner.workspaceId, owner.ownerUserId, id, destination]), owner.workspaceId, owner.ownerUserId, id, destination]);
}

export class OwnerInbox {
  constructor(readonly deps: InboxDeps) {}
  private async now(tx: InboxSql): Promise<Date> {
    if (this.deps.clock) return this.deps.clock();
    const [row] = (await tx.query<{ at: Date | string }>("SELECT clock_timestamp() AS at")).rows;
    return new Date(row!.at);
  }
  private async authorize(tx: InboxSql, owner: InboxOwner, actor: InboxActor, human = false) {
    if (human && actor.kind !== "owner") throw new InboxError("human_confirmation_required", 403);
    if (!await this.deps.member(tx, owner) || !await actor.authorize(tx)) throw new InboxError("not_found", 404);
  }
  private async refusal(tx: InboxSql, owner: InboxOwner, id: string, actor: InboxActor, code: string, status: number) {
    // Call only after an authorized owner-scoped lookup; outsiders never
    // produce victim-specific audit records. Do not retain supplied secrets.
    await this.deps.audit(tx,owner,"human_inbox.confirmation_refused",actor,{request_id:id,reason:code});
    return new InboxError(code,status);
  }
  private async row(tx: InboxSql, owner: InboxOwner, id: string): Promise<InboxRow> {
    const row = (await tx.query<InboxRow>(`SELECT * FROM ${table(id)} WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3 FOR UPDATE`,
      [owner.workspaceId, owner.ownerUserId, id])).rows[0];
    if (!row) throw new InboxError("not_found", 404);
    return row;
  }
  private view(row: InboxRow, owner: InboxOwner, actor: InboxActor, now: Date) {
    return inboxView(row, owner, actor, now, this.deps.origin, this.deps.basePath);
  }
  private async expire(tx: InboxSql, owner: InboxOwner, row: InboxRow, now: Date) {
    if (inboxRequestStatus(row, now) !== "expired") return;
    const result = await tx.query(`UPDATE ${table(row.id)} SET inbox_expired_at=$4
      WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3 AND inbox_expired_at IS NULL RETURNING id`,
    [owner.workspaceId, owner.ownerUserId, row.id, now]);
    if (result.rows.length) await this.deps.audit(tx, owner, "human_inbox.expired", null, { request_id: row.id });
  }
  /** Bounded expiry maintenance; callers run only as the service, never on an agent's authority. */
  async sweep(limit = 100, signal?: AbortSignal) {
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) throw new InboxError("invalid_request", 400);
    return this.deps.database.transaction(async tx => {
      await tx.query("SELECT set_config('lock_timeout', '250ms', true), set_config('statement_timeout', '1s', true)");
      const now = await this.now(tx); let expired = 0;
      for (const name of ["delegation_approval_requests", "human_inbox_questions"]) {
        const pending = name === "delegation_approval_requests" ? "status IN ('pending','expired')" : "answer IS NULL";
        const rows = (await tx.query<InboxRow>(`SELECT * FROM ${name} WHERE ${pending} AND cancelled_at IS NULL
          AND expires_at<=$1 AND inbox_expired_at IS NULL ORDER BY expires_at,id LIMIT $2 FOR UPDATE SKIP LOCKED`, [now,limit])).rows;
        for (const row of rows) {
          const owner = { workspaceId:row.workspace_id, ownerUserId:row.owner_user_id };
          await this.expire(tx,owner,row,now); expired++;
          await tx.query(`UPDATE human_inbox_outbox SET settled_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3 AND settled_at IS NULL`,
            [owner.workspaceId,owner.ownerUserId,row.id,now]);
        }
      }
      // Capability and proposed-answer retention is bounded after settlement/expiry.
      await tx.query(`DELETE FROM human_inbox_confirmations WHERE id IN (SELECT id FROM human_inbox_confirmations
        WHERE expires_at<$1 ORDER BY expires_at LIMIT $2)`, [new Date(now.getTime()-86_400_000),limit]);
      return {expired};
    }, signal);
  }
  async get(owner: InboxOwner, id: string, actor: InboxActor) {
    return this.deps.database.transaction(async tx => {
      await this.authorize(tx, owner, actor);
      const row = await this.row(tx, owner, id);
      if (actor.kind === "requester" && row.requester_agent_id !== actor.agentId) throw new InboxError("not_found", 404);
      const now = await this.now(tx);
      await this.expire(tx, owner, row, now);
      await this.authorize(tx, owner, actor);
      await this.deps.audit(tx, owner, "human_inbox.read", actor, { request_id: id });
      return this.view(row, owner, actor, now);
    });
  }
  async list(owner: InboxOwner, actor: InboxActor, limit = 100) {
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new InboxError("invalid_request", 400);
    return this.deps.database.transaction(async tx => {
      await this.authorize(tx, owner, actor);
      if (actor.kind === "requester") throw new InboxError("forbidden", 403);
      const now = await this.now(tx);
      const rows: InboxRow[] = [];
      for (const [name, pending] of [["delegation_approval_requests", "status='pending'"], ["human_inbox_questions", "answered_at IS NULL"]]) {
        rows.push(...(await tx.query<InboxRow>(`SELECT * FROM ${name} WHERE workspace_id=$1 AND owner_user_id=$2
          AND ${pending} AND cancelled_at IS NULL AND (expires_at IS NULL OR expires_at>$3)
          ORDER BY CASE severity WHEN 'blocking' THEN 0 WHEN 'urgent' THEN 1 ELSE 2 END,created_at,id LIMIT $4`,
        [owner.workspaceId, owner.ownerUserId, now, limit + 1])).rows);
      }
      const rank = { blocking: 0, urgent: 1, normal: 2 };
      rows.sort((a, b) => rank[a.severity] - rank[b.severity] || iso(a.created_at)!.localeCompare(iso(b.created_at)!) || a.id.localeCompare(b.id));
      await this.authorize(tx, owner, actor);
      await this.deps.audit(tx, owner, "human_inbox.listed", actor, { count: Math.min(rows.length, limit), truncated: rows.length > limit });
      return { items: rows.slice(0, limit).map(row => this.view(row, owner, actor, now)), truncated: rows.length > limit,
        capabilities: {owner_confirmation_v1:{version:1,human_client_only:true,max_age_seconds:300}} };
    });
  }
  async prepare(owner: InboxOwner, id: string, actor: InboxActor, input: { decision: "approve" | "deny" | "answer"; action_digest: string;
    answer?: string; choice_id?: string; choice_ids?: string[] }) {
    const result = await this.deps.database.transaction(async tx => {
      await this.authorize(tx, owner, actor, true);
      const row = await this.row(tx, owner, id);
      let now = await this.now(tx);
      if (inboxRequestStatus(row, now) !== "pending") {
        await this.expire(tx, owner, row, now);
        return this.refusal(tx,owner,id,actor,inboxRequestStatus(row,now) === "expired" ? "expired" : "already_decided",409);
      }
      if (input.action_digest !== inboxActionDigest(row)) return this.refusal(tx,owner,id,actor,"stale_action",409);
      if (id.startsWith("apq_") ? input.decision === "answer" : input.decision !== "answer") return this.refusal(tx,owner,id,actor,"invalid_decision",400);
      if (id.startsWith("apq_") && input.decision === "approve" && row.single_use !== true) return this.refusal(tx,owner,id,actor,"replacement_required",409);
      const choosing = input.choice_id !== undefined || input.choice_ids !== undefined;
      if (input.decision !== "answer" && choosing) return this.refusal(tx,owner,id,actor,"invalid_choice",400);
      let selection: ChoiceSelection | null = null;
      if (input.decision === "answer") {
        selection = resolveSelection(row, input);
        if (!selection) return this.refusal(tx,owner,id,actor,row.choices != null || choosing ? "invalid_choice" : "invalid_answer",400);
      }
      const structured = selection !== null && row.choices != null;
      const answer = selection?.answer ?? null;
      const actionDigest = selectionDigest(input.action_digest, structured ? selection : null);
      // The locked request row serializes preparations, including parallel clients.
      const recent = (await tx.query<{ n: string }>(`SELECT count(*)::text n FROM human_inbox_confirmations
        WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3 AND created_at>$4`,
        [owner.workspaceId, owner.ownerUserId, id, new Date(now.getTime()-60_000)])).rows[0]!;
      if (Number(recent.n) >= 10) return this.refusal(tx,owner,id,actor,"confirmation_rate_limit",429);
      await this.authorize(tx, owner, actor, true);
      now = await this.now(tx);
      if (inboxRequestStatus(row, now) !== "pending") {
        await this.expire(tx, owner, row, now);
        return this.refusal(tx,owner,id,actor,inboxRequestStatus(row,now) === "expired" ? "expired" : "already_decided",409);
      }
      const confirmationId = `icf_${randomBytes(16).toString("hex")}`;
      const token = randomBytes(32).toString("hex");
      const expires = new Date(Math.min(now.getTime() + 300_000, row.expires_at ? new Date(row.expires_at).getTime() : Infinity));
      await tx.query(`INSERT INTO human_inbox_confirmations
        (id,workspace_id,owner_user_id,request_id,client_binding,action_digest,decision,answer,token_hash,expires_at,created_at,choice_ids,answer_other)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13)`,
      [confirmationId, owner.workspaceId, owner.ownerUserId, id, actor.client, actionDigest, input.decision, answer,
        digest(token), expires, now, structured ? JSON.stringify(selection!.choiceIds) : null, structured ? selection!.other : null]);
      await this.deps.audit(tx, owner, "human_inbox.confirmation_prepared", actor, { request_id: id, confirmation_id: confirmationId, action_digest: actionDigest, decision: input.decision });
      return { confirmation_id: confirmationId, confirmation_token: token, expires_at: expires.toISOString(),
        decision: input.decision, action_digest: actionDigest,
        ...(structured ? { choice_ids: selection!.choiceIds, ...(selection!.choiceIds.length ? { choice_id: selection!.choiceIds[0] } : {}),
          ...(selection!.other === null ? {} : { other: selection!.other }) } : {}),
        request: this.view(row, owner, actor, now) };
    });
    if (result instanceof InboxError) throw result;
    return result;
  }
  async confirm(owner: InboxOwner, id: string, confirmationId: string, actor: InboxActor,
    input: { confirmation_token: string; action_digest: string }) {
    // Return conflicts AFTER commit, so expiry marking/audit isn't rolled back.
    const result = await this.deps.database.transaction(async tx => {
      await this.authorize(tx, owner, actor, true);
      const row = await this.row(tx, owner, id);
      const confirmation = (await tx.query<Record<string, unknown>>(`SELECT * FROM human_inbox_confirmations
        WHERE id=$1 AND workspace_id=$2 AND owner_user_id=$3 AND request_id=$4 FOR UPDATE`,
      [confirmationId, owner.workspaceId, owner.ownerUserId, id])).rows[0];
      if (!confirmation || confirmation.client_binding !== actor.client) return this.refusal(tx,owner,id,actor,"not_found",404);
      const supplied = Buffer.from(digest(input.confirmation_token));
      const expected = Buffer.from(String(confirmation.token_hash));
      if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return this.refusal(tx,owner,id,actor,"invalid_confirmation",403);
      let now = await this.now(tx);
      if (inboxRequestStatus(row, now) !== "pending" || confirmation.consumed_at) {
        await this.expire(tx, owner, row, now);
        return this.refusal(tx,owner,id,actor,inboxRequestStatus(row,now) === "expired" ? "expired" : "already_decided",409);
      }
      if (new Date(confirmation.expires_at as string) <= now) return this.refusal(tx,owner,id,actor,"expired",409);
      const decision = confirmation.decision;
      // A structured answer re-resolves its bound selection against the current
      // question; the digest covers the choices, so any edit is a stale action.
      // This server records choice_ids on every structured card. A card an older server prepared on a structured
      // question (choice_ids NULL) carries free text: it settles as that text, bound to the request digest it was issued for.
      const structuredCard = decision === "answer" && row.choices != null && confirmation.choice_ids != null;
      const bound = structuredCard ? resolveSelection(row, {
        choice_ids: Array.isArray(confirmation.choice_ids) ? confirmation.choice_ids as string[] : [],
        ...(typeof confirmation.answer_other === "string" ? { answer: confirmation.answer_other } : {}) }) : null;
      // An older server's digest covered only {question, choices}; accept it for its own (legacy) cards.
      const legacyDigest = decision === "answer" && row.choices != null && !structuredCard
        ? inboxActionDigest({ ...row, multi_select: false, allow_other: false, source: null }) : null;
      if (confirmation.action_digest !== input.action_digest || (structuredCard && !bound) ||
          (selectionDigest(inboxActionDigest(row), bound) !== input.action_digest && legacyDigest !== input.action_digest)) {
        return this.refusal(tx,owner,id,actor,"stale_action",409);
      }
      if (decision === "approve") {
        try {await this.deps.validateApproval(tx,owner,row,actor);}
        catch(error) {if (error instanceof InboxError) return this.refusal(tx,owner,id,actor,error.code,error.status);throw error;}
      }
      await this.authorize(tx, owner, actor, true);
      // Credential and policy locks can wait past either deadline. Sample time
      // only after those checks before minting or recording any decision.
      now = await this.now(tx);
      if (inboxRequestStatus(row, now) !== "pending" || new Date(confirmation.expires_at as string) <= now) {
        await this.expire(tx, owner, row, now);
        return this.refusal(tx,owner,id,actor,"expired",409);
      }
      if (decision === "approve") {
        let approvalId: string;
        try {approvalId = await this.deps.approve(tx,owner,row,actor,new Date(Math.min(new Date(row.expires_at!).getTime(),now.getTime()+3_600_000)));}
        catch(error) {if (error instanceof InboxError) return this.refusal(tx,owner,id,actor,error.code,error.status);throw error;}
        await tx.query(`UPDATE delegation_approval_requests SET status='approved',approval_id=$4,decided_at=$5,decided_auth_method=$6
          WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3`, [owner.workspaceId, owner.ownerUserId, id, approvalId, now, actor.authMethod]);
        row.status = "approved"; row.approval_id = approvalId; row.decided_at = now;
      } else if (decision === "deny") {
        await tx.query(`UPDATE delegation_approval_requests SET status='denied',decided_at=$4,decided_auth_method=$5
          WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3`, [owner.workspaceId, owner.ownerUserId, id, now, actor.authMethod]);
        row.status = "denied"; row.decided_at = now;
      } else {
        const answer = bound?.answer ?? confirmation.answer;
        await tx.query(`UPDATE human_inbox_questions SET answer=$4,answered_at=$5,choice_ids=$6::jsonb,answer_other=$7
          WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3`,
          [owner.workspaceId, owner.ownerUserId, id, answer, now, bound ? JSON.stringify(bound.choiceIds) : null, bound?.other ?? null]);
        row.answer = answer; row.answered_at = now; row.choice_ids = bound?.choiceIds ?? null; row.answer_other = bound?.other ?? null;
      }
      await tx.query(`UPDATE human_inbox_confirmations SET consumed_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3 AND consumed_at IS NULL`,
        [owner.workspaceId, owner.ownerUserId, id, now]);
      await this.deps.audit(tx, owner, `human_inbox.${decision === "answer" ? "answered" : decision === "approve" ? "approved" : "denied"}`, actor,
        { request_id: id, action_digest: input.action_digest, confirmation_id: confirmationId });
      await tx.query(`UPDATE human_inbox_outbox SET settled_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3`,
        [owner.workspaceId, owner.ownerUserId, id, now]);
      return this.view(row, owner, actor, now);
    });
    if (result instanceof InboxError) throw result;
    return result;
  }
  async cancel(owner: InboxOwner, id: string, actor: InboxActor) {
    const result = await this.deps.database.transaction(async tx => {
      await this.authorize(tx, owner, actor);
      const row = await this.row(tx, owner, id);
      if (actor.kind !== "requester" || !actor.agentId || row.requester_agent_id !== actor.agentId) throw new InboxError("not_found", 404);
      let now = await this.now(tx);
      if (inboxRequestStatus(row, now) !== "pending") {
        await this.expire(tx, owner, row, now);
        return new InboxError(inboxRequestStatus(row, now) === "expired" ? "expired" : "already_decided", 409);
      }
      await this.authorize(tx, owner, actor);
      now = await this.now(tx);
      if (inboxRequestStatus(row, now) !== "pending") {
        await this.expire(tx, owner, row, now);
        return new InboxError(inboxRequestStatus(row, now) === "expired" ? "expired" : "already_decided", 409);
      }
      await tx.query(`UPDATE ${table(id)} SET cancelled_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3`,
        [owner.workspaceId, owner.ownerUserId, id, now]);
      await tx.query(`UPDATE human_inbox_confirmations SET consumed_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3 AND consumed_at IS NULL`,
        [owner.workspaceId, owner.ownerUserId, id, now]);
      await tx.query(`UPDATE human_inbox_outbox SET settled_at=$4 WHERE workspace_id=$1 AND owner_user_id=$2 AND request_id=$3`,
        [owner.workspaceId, owner.ownerUserId, id, now]);
      row.cancelled_at = now;
      await this.deps.audit(tx, owner, "human_inbox.cancelled", actor, { request_id: id });
      return this.view(row, owner, actor, now);
    });
    if (result instanceof InboxError) throw result;
    return result;
  }
}
