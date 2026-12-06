import { z } from "zod";
import type { Database, SqlExecutor } from "../database.js";
import { memberRole, mintId, recordDelegationAudit } from "../delegation/service.js";

export const severitySchema = z.enum(["blocking", "urgent", "normal"]);
export type Severity = z.infer<typeof severitySchema>;
export const inboxKeySchema = z.string().trim().min(1).max(128).describe("Stable key for this request. Reuse it when retrying the same request.");
export const questionIdSchema = z.string().regex(/^huq_[A-Za-z0-9]{8,64}$/u);
export const questionInputSchema = z.object({
  question: z.string().trim().min(1).max(4_000),
  severity: severitySchema,
  idempotency_key: inboxKeySchema,
});
export const answerInputSchema = z.object({ answer: z.string().trim().min(1).max(4_000) }).strict();

type Owner = { workspaceId: string; ownerUserId: string };
type Requester = { agentId: string; name: string };
type QuestionRow = {
  id: string;
  requester_agent_id: string;
  requester_agent_name: string;
  question: string;
  severity: Severity;
  answer: string | null;
  created_at: Date | string;
  answered_at: Date | string | null;
};
const COLUMNS = "id, requester_agent_id, requester_agent_name, question, severity, answer, created_at, answered_at";

function view(row: QuestionRow) {
  return {
    kind: "question" as const,
    request_id: row.id,
    requester: { agent_id: row.requester_agent_id, name: row.requester_agent_name },
    question: row.question,
    severity: row.severity,
    status: row.answer === null ? "pending" as const : "answered" as const,
    answer: row.answer,
    created_at: new Date(row.created_at).toISOString(),
    answered_at: row.answered_at && new Date(row.answered_at).toISOString(),
  };
}

export class InboxKeyConflict extends Error {}
export class InboxMembershipGone extends Error {}

export async function openQuestion(database: Database, owner: Owner, requester: Requester,
  input: z.infer<typeof questionInputSchema>, now = new Date()) {
  return database.transaction(async tx => {
    if (!await memberRole(tx, owner.workspaceId, owner.ownerUserId, true)) throw new InboxMembershipGone();
    const inserted = (await tx.query<QuestionRow>(
      `INSERT INTO human_inbox_questions
        (id, workspace_id, owner_user_id, requester_agent_id, requester_agent_name, question, severity, idempotency_key, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (workspace_id, owner_user_id, requester_agent_id, idempotency_key) DO NOTHING
       RETURNING ${COLUMNS}`,
      [mintId("huq"), owner.workspaceId, owner.ownerUserId, requester.agentId, requester.name, input.question, input.severity, input.idempotency_key, now],
    )).rows[0];
    if (inserted) return view(inserted);
    const existing = (await tx.query<QuestionRow>(
      `SELECT ${COLUMNS} FROM human_inbox_questions
         WHERE workspace_id = $1 AND owner_user_id = $2 AND requester_agent_id = $3 AND idempotency_key = $4`,
      [owner.workspaceId, owner.ownerUserId, requester.agentId, input.idempotency_key],
    )).rows[0];
    if (!existing || existing.question !== input.question || existing.severity !== input.severity) throw new InboxKeyConflict();
    return view(existing);
  });
}

export async function readQuestion(database: Database, owner: Owner, requesterAgentId: string, questionId: string) {
  return database.transaction(async tx => {
    if (!await memberRole(tx, owner.workspaceId, owner.ownerUserId, true)) throw new InboxMembershipGone();
    const row = (await tx.query<QuestionRow>(
      `SELECT ${COLUMNS} FROM human_inbox_questions
         WHERE workspace_id = $1 AND owner_user_id = $2 AND requester_agent_id = $3 AND id = $4`,
      [owner.workspaceId, owner.ownerUserId, requesterAgentId, questionId],
    )).rows[0];
    return row ? view(row) : null;
  });
}

export async function pendingQuestions(executor: SqlExecutor, owner: Owner, limit: number) {
  return (await executor.query<QuestionRow>(
    `SELECT ${COLUMNS} FROM human_inbox_questions
       WHERE workspace_id = $1 AND owner_user_id = $2 AND answered_at IS NULL
       ORDER BY CASE severity WHEN 'blocking' THEN 0 WHEN 'urgent' THEN 1 ELSE 2 END, created_at, id LIMIT $3`,
    [owner.workspaceId, owner.ownerUserId, limit],
  )).rows.map(view);
}

export async function answerQuestion(database: Database, owner: Owner, questionId: string, answer: string, authMethod: string, now: Date) {
  return database.transaction(async tx => {
    if (!await memberRole(tx, owner.workspaceId, owner.ownerUserId, true)) throw new InboxMembershipGone();
    const params = [owner.workspaceId, owner.ownerUserId, questionId];
    const updated = (await tx.query<QuestionRow>(
      `UPDATE human_inbox_questions SET answer = $4, answered_at = $5
         WHERE workspace_id = $1 AND owner_user_id = $2 AND id = $3 AND answered_at IS NULL RETURNING ${COLUMNS}`,
      [...params, answer, now],
    )).rows[0];
    if (updated) {
      await recordDelegationAudit(tx, { workspaceId: owner.workspaceId, event: "human_inbox.question_answered",
        actorUserId: owner.ownerUserId, ownerUserId: owner.ownerUserId, authMethod, data: { request_id: questionId } });
      return view(updated);
    }
    const existing = (await tx.query<QuestionRow>(
      `SELECT ${COLUMNS} FROM human_inbox_questions WHERE workspace_id = $1 AND owner_user_id = $2 AND id = $3`, params,
    )).rows[0];
    if (!existing) return null;
    if (existing.answer !== answer) throw new InboxKeyConflict();
    return view(existing);
  });
}
