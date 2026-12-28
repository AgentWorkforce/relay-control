import { z } from "zod";
import type { Database, SqlExecutor } from "../database.js";
import { memberRole, mintId, recordDelegationAudit } from "../delegation/service.js";
import { enforceInboxCreationRate, enqueueInboxAlerts, InboxError, lockInboxQuota } from "./engine.js";
import { signalInboxAlerts } from "./alert-wake.js";
import { choiceIdSchema, InvalidQuestionShape, questionShape, questionShapeInput, questionShapeView, resolveSelection, sameQuestionShape,
  selectionView, type InboxChoice, type InboxQuestionSource } from "./choices.js";
import { dedupedView, dedupeKeyRefusal, dedupeReplay, dedupeReplayFingerprint, escalationLineage, linkTaskRequest, openDedupeHolder,
  recordDedupeReplay, requireTaskController, sameDedupeKind, sameTaskLineage, taskLineageFingerprint, withTaskView,
  type EscalationInput, type TaskEscalation, type TaskLineage } from "./task-ledger.js";

export const severitySchema = z.enum(["blocking", "urgent", "normal"]);
export type Severity = z.infer<typeof severitySchema>;
export const inboxKeySchema = z.string().trim().min(1).max(128).describe("Stable key for this request. Reuse it when retrying the same request.");
export const questionIdSchema = z.string().regex(/^huq_[A-Za-z0-9]{8,64}$/u);
export const questionInputSchema = z.object({
  question: z.string().trim().min(1).max(4_000),
  severity: severitySchema,
  ...questionShapeInput,
  idempotency_key: inboxKeySchema,
  inbox_version: z.literal(1).optional().describe("Opt into the version 1 lifetime: default 60 minutes, maximum 1440. Legacy callers retain their original deadline contract."),
  expires_in_minutes: z.number().int().min(1).max(10_080).optional()
    .describe("Question lifetime: v1 defaults to 60 and caps at 1440 minutes. Without inbox_version, omission preserves no expiry and the legacy cap is 10080 minutes."),
});
/** A free-text answer, or for a structured question the chosen IDs and, where allowed, typed text. */
export const answerInputSchema = z.object({
  answer: z.string().trim().min(1).max(4_000).optional(),
  choice_ids: z.array(choiceIdSchema).min(1).max(10).optional(),
}).strict().refine(body => body.answer !== undefined || body.choice_ids !== undefined, "Send answer or choice_ids");

type Owner = { workspaceId: string; ownerUserId: string };
type WorkspaceQuestionAgent = { workspaceId: string; organizationId: string; agentIdentityId: string };
type QuestionCaller = (Owner & { verifyCustody?: (tx: SqlExecutor) => Promise<boolean> }) | WorkspaceQuestionAgent;
type Requester = { agentId: string; name: string };
type QuestionRow = {
  id: string;
  owner_user_id: string;
  requester_agent_id: string;
  requester_agent_name: string;
  question: string;
  severity: Severity;
  answer: string | null;
  choices: InboxChoice[] | null;
  multi_select: boolean;
  allow_other: boolean;
  source: InboxQuestionSource | null;
  choice_ids: string[] | null;
  answer_other: string | null;
  created_at: Date | string;
  answered_at: Date | string | null;
  expires_at: Date | string | null;
  cancelled_at: Date | string | null;
};
const COLUMNS = "id, owner_user_id, requester_agent_id, requester_agent_name, question, severity, answer, choices, multi_select, allow_other, source, choice_ids, answer_other, created_at, answered_at, expires_at, cancelled_at";

async function questionTime(executor: SqlExecutor, clock?: () => Date): Promise<Date> {
  if (clock) return clock();
  const { rows } = await executor.query<{ now: Date | string }>("SELECT clock_timestamp() AS now");
  return new Date(rows[0]!.now);
}

function view(row: QuestionRow, now: Date) {
  const expiresAt = row.expires_at === null ? null : new Date(row.expires_at);
  const status = row.cancelled_at ? "cancelled" : row.answer !== null ? "answered" : expiresAt && expiresAt <= now ? "expired" : "pending";
  return {
    kind: "question" as const,
    request_id: row.id,
    requester: { agent_id: row.requester_agent_id, name: row.requester_agent_name },
    question: row.question,
    ...questionShapeView(row),
    severity: row.severity,
    status,
    answer: row.answer,
    ...selectionView(row),
    created_at: new Date(row.created_at).toISOString(),
    answered_at: row.answered_at && new Date(row.answered_at).toISOString(),
    expires_at: expiresAt?.toISOString() ?? null,
  };
}

export class InboxKeyConflict extends Error {}
export class InboxMembershipGone extends Error {}
export class InboxQuestionExpired extends Error {}
export class InboxQuestionOwnerUnavailable extends Error {}
export class InboxQuestionRecipientUnavailable extends InboxQuestionOwnerUnavailable {}

async function lockWorkspaceQuestionAgent(tx: SqlExecutor, caller: WorkspaceQuestionAgent, agentId: string) {
  if (agentId !== caller.agentIdentityId) throw new InboxQuestionOwnerUnavailable();
  const { rows } = await tx.query("SELECT id FROM agent_identities WHERE id=$1 AND workspace_id=$2 AND organization_id=$3 FOR SHARE",
    [caller.agentIdentityId, caller.workspaceId, caller.organizationId]);
  if (!rows.length) throw new InboxQuestionOwnerUnavailable();
}

async function lockQuestionOwner(tx: SqlExecutor, caller: QuestionCaller): Promise<Owner & { creatorUserId?: string | null }> {
  if ("ownerUserId" in caller) {
    if (!await memberRole(tx, caller.workspaceId, caller.ownerUserId, true)) throw new InboxMembershipGone();
    return {workspaceId:caller.workspaceId,ownerUserId:caller.ownerUserId};
  }
  // Keep the original creator across token rotations. If they have left,
  // pick the longest-serving current workspace owner, with a stable tie-break.
  const [owner] = (await tx.query<{ user_id: string; created_by_user_id: string | null }>(
    `SELECT m.user_id, a.created_by_user_id FROM agent_identities a
       JOIN organization_memberships m ON m.organization_id = a.organization_id
      WHERE a.id = $1 AND a.workspace_id = $2 AND a.organization_id = $3
        AND m.role <> 'guest' AND (m.user_id = a.created_by_user_id OR m.role = 'owner')
      ORDER BY (m.user_id IS DISTINCT FROM a.created_by_user_id), m.created_at, m.user_id
      LIMIT 1 FOR SHARE OF m`, [caller.agentIdentityId, caller.workspaceId, caller.organizationId],
  )).rows;
  if (!owner) throw new InboxQuestionOwnerUnavailable();
  return { workspaceId: caller.workspaceId, ownerUserId: owner.user_id, creatorUserId: owner.created_by_user_id };
}

/**
 * `options.task` attaches Task Ledger lineage (task-ledger.ts); with a
 * dedupe_key, an open item holding it is returned instead of a new one.
 * `options.escalation` marks an orchestrator-filed escalation card, and
 * `options.authorize` runs inside the creating transaction (the filer's grant).
 */
export async function openQuestion(database: Database, caller: QuestionCaller, requester: Requester,
  input: z.infer<typeof questionInputSchema>, clock?: () => Date,
  options: { task?: TaskLineage; escalation?: TaskEscalation; authorize?: (tx: SqlExecutor) => Promise<void> } = {}) {
  let shape: ReturnType<typeof questionShape>;
  try { shape = questionShape(input); } catch (error) {
    if (error instanceof InvalidQuestionShape) throw new InboxError("invalid_choices", 400);
    throw error;
  }
  if (input.inbox_version === 1 && (input.expires_in_minutes ?? 60) > 1440) throw new InboxError("invalid_expiry", 400);
  const reserved = dedupeKeyRefusal(options.task, options.escalation?.kind);
  if (reserved) throw reserved;
  const lifetime = input.expires_in_minutes === undefined ? input.inbox_version === 1 ? 3_600_000 : null : input.expires_in_minutes * 60_000;
  async function replayQuestion(tx: SqlExecutor, owner: Owner, replay: QuestionRow, now: Date) {
    const previousLifetime = replay.expires_at === null ? null : new Date(replay.expires_at).getTime() - new Date(replay.created_at).getTime();
    if (replay.question !== input.question || replay.severity !== input.severity || previousLifetime !== lifetime ||
        !sameQuestionShape(replay, shape)) throw new InboxKeyConflict();
    if (!await sameTaskLineage(tx, owner, replay.id, options.task, options.escalation?.kind)) throw new InboxKeyConflict();
    return options.task ? withTaskView(tx, owner, view(replay, now)) : view(replay, now);
  }
  // The terms a dedupe replay is bound to: what a direct replay compares, so inbox_version counts only through the lifetime it sets.
  const terms = dedupeReplayFingerprint([input.question, input.severity, lifetime, shape,
    options.task ? taskLineageFingerprint(options.task, options.escalation?.kind) : null]);
  async function replayDeduped(tx: SqlExecutor, owner: Owner, requestId: string, sameTerms: boolean, now: Date) {
    if (!sameTerms) throw new InboxKeyConflict();
    const held = (await tx.query<QuestionRow>(`SELECT ${COLUMNS} FROM human_inbox_questions WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3`,
      [owner.workspaceId, owner.ownerUserId, requestId])).rows[0]!;
    return dedupedView(await withTaskView(tx, owner, view(held, now)), held.requester_agent_id === requester.agentId);
  }
  let notify = "ownerUserId" in caller && input.severity !== "normal";
  const result = await database.transaction(async tx => {
    if ("agentIdentityId" in caller) {
      // Serialize this agent's requests so routing receipts have one order.
      const key = JSON.stringify(["workspace-agent-question", caller.workspaceId, caller.agentIdentityId]);
      await tx.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [key]);
      const [replay] = (await tx.query<QuestionRow>(`SELECT ${COLUMNS} FROM human_inbox_questions
        WHERE workspace_id=$1 AND requester_agent_id=$2 AND idempotency_key=$3 ORDER BY created_at, id LIMIT 1`,
      [caller.workspaceId, caller.agentIdentityId, input.idempotency_key])).rows;
      if (replay) {
        await lockWorkspaceQuestionAgent(tx, caller, requester.agentId);
        // Recheck the stored recipient without locking membership after the identity lock.
        if (!await memberRole(tx, caller.workspaceId, replay.owner_user_id)) throw new InboxQuestionRecipientUnavailable();
        return replayQuestion(tx, { workspaceId: caller.workspaceId, ownerUserId: replay.owner_user_id }, replay,
          await questionTime(tx, clock));
      }
      // A key answered by a dedupe holder stays with that holder's recipient too, before a new recipient is chosen.
      const [receipt] = (await tx.query<{ owner_user_id: string; request_id: string; terms_fingerprint: string }>(
        `SELECT owner_user_id, request_id, terms_fingerprint FROM human_inbox_dedupe_replays
          WHERE workspace_id=$1 AND requester_agent_id=$2 AND item_kind='question' AND idempotency_ref=$3
          ORDER BY created_at, owner_user_id LIMIT 1`,
        [caller.workspaceId, caller.agentIdentityId, input.idempotency_key])).rows;
      if (receipt) {
        await lockWorkspaceQuestionAgent(tx, caller, requester.agentId);
        if (!await memberRole(tx, caller.workspaceId, receipt.owner_user_id)) throw new InboxQuestionRecipientUnavailable();
        return replayDeduped(tx, { workspaceId: caller.workspaceId, ownerUserId: receipt.owner_user_id }, receipt.request_id,
          receipt.terms_fingerprint === terms, await questionTime(tx, clock));
      }
    }
    const { creatorUserId, ...owner } = await lockQuestionOwner(tx, caller);
    // Take the membership lock before the identity lock when both are needed.
    if ("agentIdentityId" in caller) await lockWorkspaceQuestionAgent(tx, caller, requester.agentId);
    await lockInboxQuota(tx, owner);
    if ("ownerUserId" in caller && caller.verifyCustody && !await caller.verifyCustody(tx)) {
      throw new InboxQuestionOwnerUnavailable();
    }
    // An escalation filer's grant is checked under the same lock, before any replay or dedupe answer.
    if (options.authorize) await options.authorize(tx);
    // Quota acquisition can wait: creation, expiry and replay status must use
    // the clock after that wait, as must the pending quota below.
    const now = await questionTime(tx, clock);
    const expiresAt = lifetime === null ? null : new Date(now.getTime() + lifetime);
    const replay = (await tx.query<QuestionRow>(`SELECT ${COLUMNS} FROM human_inbox_questions
      WHERE workspace_id=$1 AND owner_user_id=$2 AND requester_agent_id=$3 AND idempotency_key=$4`,
    [owner.workspaceId, owner.ownerUserId, requester.agentId, input.idempotency_key])).rows[0];
    if (replay) return replayQuestion(tx, owner, replay, now);
    // A key that was answered by a dedupe holder replays that holder, whatever its status now.
    const aliased = await dedupeReplay(tx, owner, { requesterAgentIds: [requester.agentId], itemKind: "question",
      idempotencyRef: input.idempotency_key, fingerprint: terms });
    if (aliased) return replayDeduped(tx, owner, aliased.requestId, aliased.sameTerms, now);
    if (options.task?.dedupe_key) {
      const holder = await openDedupeHolder(tx, owner, options.task.dedupe_key, now);
      // Only the same kind of item answers: a plain question never stands in for an escalation, nor one escalation kind for another.
      if (holder && !sameDedupeKind(holder, "question", options.escalation?.kind)) throw new InboxError("dedupe_kind_conflict", 409);
      if (holder) {
        await recordDedupeReplay(tx, owner, { requesterAgentId: requester.agentId, itemKind: "question",
          idempotencyRef: input.idempotency_key, fingerprint: terms, requestId: holder.requestId, now });
        return dedupedView(await withTaskView(tx, owner, view(holder.row as unknown as QuestionRow, now)),
          holder.row.requester_agent_id === requester.agentId);
      }
    }
    await enforceInboxCreationRate(tx,owner,requester.agentId);
    const quota = (await tx.query<{ total: string; per_agent: string }>(`SELECT count(*)::text AS total,
      count(*) FILTER (WHERE requester_agent_id=$3)::text AS per_agent FROM human_inbox_questions
      WHERE workspace_id=$1 AND owner_user_id=$2 AND answered_at IS NULL AND cancelled_at IS NULL
        AND (expires_at IS NULL OR expires_at>$4)`, [owner.workspaceId, owner.ownerUserId, requester.agentId, now])).rows[0]!;
    if (Number(quota.total) >= 200 || Number(quota.per_agent) >= 20) throw new InboxError("pending_question_limit", 429);
    const inserted = (await tx.query<QuestionRow>(
      `INSERT INTO human_inbox_questions
        (id, workspace_id, owner_user_id, requester_agent_id, requester_agent_name, question, severity, idempotency_key, created_at, expires_at,
         choices, multi_select, allow_other, source)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12, $13, $14::jsonb)
       ON CONFLICT (workspace_id, owner_user_id, requester_agent_id, idempotency_key) DO NOTHING
       RETURNING ${COLUMNS}`,
      [mintId("huq"), owner.workspaceId, owner.ownerUserId, requester.agentId, requester.name,
        input.question, input.severity, input.idempotency_key, now, expiresAt,
        shape.choices && JSON.stringify(shape.choices), shape.multi_select, shape.allow_other, shape.source && JSON.stringify(shape.source)],
    )).rows[0];
    if (inserted) {
      await tx.query("UPDATE human_inbox_questions SET inbox_version=$2 WHERE id=$1", [inserted.id, input.inbox_version ?? 0]);
      if (options.task) await linkTaskRequest(tx, owner, { requestId: inserted.id, task: options.task,
        createdByAgentId: requester.agentId, now, escalation: options.escalation });
      const data: Record<string, unknown> = { request_id: inserted.id, kind: "question", severity: input.severity,
        client: "mcp", expires_at: expiresAt?.toISOString() ?? null,
        ...(options.task ? { task_id: options.task.task_id, dedupe_key: options.task.dedupe_key ?? null } : {}),
        ...(options.escalation ? { escalation_kind: options.escalation.kind, filed_by: options.escalation.filedByAgentId,
          origin_agent_id: options.task?.origin_agent_id ?? null } : {}) };
      if ("agentIdentityId" in caller) {
        const [previous] = (await tx.query<{ owner_user_id: string | null }>(`SELECT owner_user_id FROM delegation_audit_events
          WHERE workspace_id=$1 AND actor_agent_id=$2 AND event='human_inbox.requested' AND data->>'kind'='question'
          ORDER BY id DESC LIMIT 1`, [owner.workspaceId, requester.agentId])).rows;
        const previousOwner = previous?.owner_user_id ?? creatorUserId;
        data.recipient_route = owner.ownerUserId === creatorUserId ? "creator" : "workspace_owner";
        if (previousOwner && previousOwner !== owner.ownerUserId) data.previous_owner_user_id = previousOwner;
      }
      await recordDelegationAudit(tx, { ...owner, event: "human_inbox.requested", actorUserId: "agentIdentityId" in caller ? null : owner.ownerUserId,
        actorAgentId: requester.agentId, authMethod: "agentIdentityId" in caller ? "agent_identity" : "mcp", data });
      await enqueueInboxAlerts(tx, owner, inserted.id, input.severity, "question");
      notify = input.severity !== "normal";
      return options.task ? withTaskView(tx, owner, view(inserted, now)) : view(inserted, now);
    }
    const existing = (await tx.query<QuestionRow>(
      `SELECT ${COLUMNS} FROM human_inbox_questions
         WHERE workspace_id = $1 AND owner_user_id = $2 AND requester_agent_id = $3 AND idempotency_key = $4 FOR SHARE`,
      [owner.workspaceId, owner.ownerUserId, requester.agentId, input.idempotency_key],
    )).rows[0];
    if (!existing) throw new InboxKeyConflict();
    return replayQuestion(tx, owner, existing, await questionTime(tx, clock));
  });
  if (notify) signalInboxAlerts();
  return result;
}

export async function readQuestion(database: Database, caller: QuestionCaller, requesterAgentId: string, questionId: string, clock?: () => Date) {
  return database.transaction(async tx => {
    let ownerUserId: string | null = null;
    if ("agentIdentityId" in caller) {
      if (caller.agentIdentityId !== requesterAgentId) return null;
      await lockWorkspaceQuestionAgent(tx, caller, requesterAgentId);
    } else {
      ownerUserId = (await lockQuestionOwner(tx, caller)).ownerUserId;
      if (caller.verifyCustody && !await caller.verifyCustody(tx)) return null;
    }
    const row = (await tx.query<QuestionRow>(
      `SELECT ${COLUMNS} FROM human_inbox_questions
         WHERE workspace_id = $1 AND ($2::uuid IS NULL OR owner_user_id = $2)
           AND requester_agent_id = $3 AND id = $4 FOR SHARE`,
      [caller.workspaceId, ownerUserId, requesterAgentId, questionId],
    )).rows[0];
    if (!row || ("agentIdentityId" in caller && !await memberRole(tx, caller.workspaceId, row.owner_user_id))) return null;
    // Task Ledger lineage is keyed by the stored recipient, which a workspace agent caller does not name.
    return withTaskView(tx, { workspaceId: caller.workspaceId, ownerUserId: row.owner_user_id }, view(row, await questionTime(tx, clock)));
  });
}

export async function pendingQuestions(executor: SqlExecutor, owner: Owner, limit: number, clock?: () => Date) {
  const now = await questionTime(executor, clock);
  return (await executor.query<QuestionRow>(
    `SELECT ${COLUMNS} FROM human_inbox_questions
       WHERE workspace_id = $1 AND owner_user_id = $2 AND answered_at IS NULL AND cancelled_at IS NULL
         AND (expires_at IS NULL OR expires_at > $4)
       ORDER BY CASE severity WHEN 'blocking' THEN 0 WHEN 'urgent' THEN 1 ELSE 2 END, created_at, id LIMIT $3`,
    [owner.workspaceId, owner.ownerUserId, limit, now],
  )).rows.map(row => view(row, now));
}

export async function answerQuestion(database: Database, owner: Owner, questionId: string,
  input: string | { answer?: string; choice_ids?: string[] }, authMethod: string, clock?: () => Date) {
  const body = typeof input === "string" ? { answer: input } : input;
  return database.transaction(async tx => {
    if (!await memberRole(tx, owner.workspaceId, owner.ownerUserId, true)) throw new InboxMembershipGone();
    const params = [owner.workspaceId, owner.ownerUserId, questionId];
    // Polls wait for an in-flight answer. Sample time under the row lock so a
    // request delayed before taking this lock cannot answer an expired question.
    const existing = (await tx.query<QuestionRow>(
      `SELECT ${COLUMNS} FROM human_inbox_questions WHERE workspace_id = $1 AND owner_user_id = $2 AND id = $3 FOR UPDATE`, params,
    )).rows[0];
    if (!existing) return null;
    const now = await questionTime(tx, clock);
    const question = view(existing, now);
    if (question.status === "cancelled") throw new InboxKeyConflict();
    if (question.status === "expired") throw new InboxQuestionExpired();
    // An older server may have settled a structured question as free text (no
    // choice_ids) during a rolling upgrade: an exact replay of that answer is
    // the same answer, not a new selection.
    if (question.status === "answered" && existing.choices !== null && existing.choice_ids === null) {
      if (body.choice_ids !== undefined || body.answer?.trim() !== existing.answer) throw new InboxKeyConflict();
      return question;
    }
    const selection = resolveSelection(existing, body);
    if (!selection) throw new InboxError(existing.choices !== null || body.choice_ids !== undefined ? "invalid_choice" : "invalid_answer", 400);
    const structured = existing.choices !== null;
    if (question.status === "answered") {
      if (existing.answer !== selection.answer || structured && (JSON.stringify(existing.choice_ids ?? []) !== JSON.stringify(selection.choiceIds) ||
          (existing.answer_other ?? null) !== selection.other)) throw new InboxKeyConflict();
      return question;
    }
    const updated = (await tx.query<QuestionRow>(
      `UPDATE human_inbox_questions SET answer = $4, answered_at = $5, choice_ids = $6::jsonb, answer_other = $7
         WHERE workspace_id = $1 AND owner_user_id = $2 AND id = $3 RETURNING ${COLUMNS}`,
      [...params, selection.answer, now, structured ? JSON.stringify(selection.choiceIds) : null, structured ? selection.other : null],
    )).rows[0];
    await recordDelegationAudit(tx, { workspaceId: owner.workspaceId, event: "human_inbox.question_answered",
      actorUserId: owner.ownerUserId, ownerUserId: owner.ownerUserId, recipientAgentId: existing.requester_agent_id,
      authMethod, data: { request_id: questionId } });
    return view(updated!, now);
  });
}

/**
 * Task Ledger hook 4: an owner's registered orchestrator or reconciler files a
 * stalled-task or unconfirmed-delivery card for a task's agent, which need not
 * be reachable or share the filer's workspace identity. The filer is the
 * requester (origin-only cancel and quotas apply to it); the task's agent is
 * kept only as claimed lineage. It is an inbox v1 question.
 */
export async function fileTaskEscalation(database: Database, owner: Owner, filer: Requester, input: EscalationInput, clock?: () => Date) {
  const task = escalationLineage(input, filer.agentId);
  return openQuestion(database, owner, filer, { question: input.question, severity: input.severity, idempotency_key: input.idempotency_key,
    inbox_version: 1, expires_in_minutes: input.expires_in_minutes }, clock, {
    task, escalation: { kind: input.escalation_kind, filedByAgentId: filer.agentId, filedByName: filer.name },
    authorize: async tx => { await requireTaskController(tx, owner, filer.agentId, task.task_group_id ?? null); },
  });
}
