import { createHash } from "node:crypto";
import { z } from "zod";

/**
 * Portable structured-question module: Control and Cloud carry byte-identical
 * copies (modulo relative import suffixes), checked by the owner inbox parity job.
 *
 * A structured question offers ordered `choices`. `multi_select` lets the owner
 * pick more than one. `allow_other` lets the owner type a free-text answer
 * instead of, or with a multi-select, alongside the choices. `source` is display
 * metadata about where the question came from; it is agent-supplied and never
 * authority.
 */
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u;
const text = (max: number) => z.string().trim().min(1).max(max).refine(value => !CONTROL.test(value), "Control characters are not allowed");

export const CHOICE_ID = /^[A-Za-z0-9_-]{1,64}$/u;
export const choiceIdSchema = z.string().regex(CHOICE_ID);
export const choiceSchema = z.object({
  id: choiceIdSchema,
  label: text(200),
  description: text(1_000).optional(),
}).strict();
export type InboxChoice = z.infer<typeof choiceSchema>;
export const questionChoicesSchema = z.array(choiceSchema).min(2).max(10)
  .refine(choices => new Set(choices.map(choice => choice.id)).size === choices.length, "Choice IDs must be unique");

export const questionSourceSchema = z.object({
  kind: z.enum(["agent", "session", "workflow", "task"]).optional(),
  label: text(200).optional(),
  agent_name: text(200).optional(),
  harness: text(64).optional(),
  repository: text(200).optional(),
  branch: text(200).optional(),
  session_id: text(200).optional(),
  url: z.string().url().max(2_000).refine(value => /^https:\/\//u.test(value), "Use an https URL").optional(),
}).strict().refine(source => Object.keys(source).length > 0, "Source needs at least one field");
export type InboxQuestionSource = z.infer<typeof questionSourceSchema>;

/** The structured fields a question is created with. All are optional and absent means free text. */
export const questionShapeInput = {
  choices: questionChoicesSchema.optional()
    .describe("Ordered options (2-10) for the owner to pick from: {id, label, description?}. Requires inbox_version 1."),
  multi_select: z.boolean().optional().describe("Let the owner pick more than one choice. Requires choices."),
  allow_other: z.boolean().optional().describe("Also let the owner type a free-text answer. Requires choices."),
  source: questionSourceSchema.optional().describe("Display-only metadata about where this question comes from, such as the repository, branch or session."),
};
export type QuestionShape = {
  choices: InboxChoice[] | null; multi_select: boolean; allow_other: boolean; source: InboxQuestionSource | null;
};
export class InvalidQuestionShape extends Error {}

/** Validates the structured fields. Throws InvalidQuestionShape; the caller maps it to `invalid_choices` 400. */
export function questionShape(input: { inbox_version?: number; choices?: unknown; multi_select?: unknown;
  allow_other?: unknown; source?: unknown }): QuestionShape {
  const choices = questionChoicesSchema.optional().safeParse(input.choices);
  const multi = z.boolean().optional().safeParse(input.multi_select);
  const other = z.boolean().optional().safeParse(input.allow_other);
  const source = questionSourceSchema.optional().safeParse(input.source);
  if (!choices.success || !multi.success || !other.success || !source.success) throw new InvalidQuestionShape();
  if (choices.data !== undefined && input.inbox_version !== 1) throw new InvalidQuestionShape();
  if (choices.data === undefined && (multi.data === true || other.data === true)) throw new InvalidQuestionShape();
  return { choices: choices.data ?? null, multi_select: multi.data === true, allow_other: other.data === true,
    source: source.data ?? null };
}

function canonicalJson(value: unknown): string {
  const sort = (item: unknown): unknown => Array.isArray(item) ? item.map(sort)
    : item !== null && typeof item === "object" ? Object.fromEntries(Object.entries(item)
      .filter(([, inner]) => inner !== undefined).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, inner]) => [key, sort(inner)]))
      : item;
  return JSON.stringify(sort(value));
}
/** Idempotent replays must ask the same structured question, choice order included. */
export function sameQuestionShape(stored: Partial<QuestionShape>, requested: QuestionShape): boolean {
  return canonicalJson(stored.choices ?? null) === canonicalJson(requested.choices) &&
    (stored.multi_select === true) === requested.multi_select && (stored.allow_other === true) === requested.allow_other &&
    canonicalJson(stored.source ?? null) === canonicalJson(requested.source);
}

/** What the request digest covers beyond the question text. Absent and false fields are omitted so free-text digests never change. */
export function questionDigestShape(row: Record<string, unknown>): Record<string, unknown> {
  return { choices: row.choices ?? null, ...(row.multi_select === true ? { multi_select: true } : {}),
    ...(row.allow_other === true ? { allow_other: true } : {}), ...(row.source != null ? { source: row.source } : {}) };
}

export type ChoiceSelection = { choiceIds: string[]; other: string | null; answer: string };
/**
 * Resolves an owner's answer to a stored question. `choice_id` is the
 * single-choice alias of `choice_ids`. Returns null when the selection does not
 * fit the question; a free-text question returns its trimmed answer.
 */
export function resolveSelection(row: Record<string, unknown>,
  input: { choice_ids?: string[]; choice_id?: string; answer?: string }): ChoiceSelection | null {
  const choices = Array.isArray(row.choices) ? row.choices as InboxChoice[] : null;
  if (input.choice_id !== undefined && input.choice_ids !== undefined) return null;
  const requested = input.choice_ids ?? (input.choice_id === undefined ? [] : [input.choice_id]);
  const other = input.answer === undefined ? null : input.answer.trim();
  if (other !== null && (!other || other.length > 4_000 || other.includes("\0"))) return null;
  if (!choices) return requested.length || other === null ? null : { choiceIds: [], other: null, answer: other };
  if (new Set(requested).size !== requested.length || requested.some(id => !choices.some(choice => choice.id === id))) return null;
  if (other !== null && row.allow_other !== true) return null;
  if (requested.length + (other === null ? 0 : 1) === 0) return null;
  if (row.multi_select !== true && requested.length + (other === null ? 0 : 1) > 1) return null;
  const selected = choices.filter(choice => requested.includes(choice.id));
  return { choiceIds: selected.map(choice => choice.id), other,
    answer: [...selected.map(choice => choice.label), ...(other === null ? [] : [other])].join("\n") };
}

const sha256 = (value: unknown): string => createHash("sha256").update(JSON.stringify(value)).digest("hex");
/**
 * The confirmation digest. A free-text answer, and a structured answer of no
 * choice, confirm the request digest. One choice keeps the original
 * `owner-inbox-v1-choice` form; several, or a choice with free text, bind the
 * ordered IDs and the typed text.
 */
export function selectionDigest(requestDigest: string, selection: Pick<ChoiceSelection, "choiceIds" | "other"> | null): string {
  if (!selection || selection.choiceIds.length === 0 && selection.other === null) return requestDigest;
  if (selection.choiceIds.length === 0) return sha256(["owner-inbox-v1-other", requestDigest, selection.other]);
  if (selection.choiceIds.length === 1 && selection.other === null) return sha256(["owner-inbox-v1-choice", requestDigest, selection.choiceIds[0]]);
  return sha256(["owner-inbox-v1-choices", requestDigest, selection.choiceIds, selection.other]);
}

/** Owner and requester projection of a settled structured answer. */
export function selectionView(row: Record<string, unknown>): Record<string, unknown> {
  if (row.choices == null || row.answer == null) return {};
  const ids = Array.isArray(row.choice_ids) ? row.choice_ids as string[] : typeof row.choice_id === "string" ? [row.choice_id] : [];
  return { choice_ids: ids, ...(ids.length === 1 ? { choice_id: ids[0] } : {}),
    ...(typeof row.answer_other === "string" ? { other: row.answer_other } : {}) };
}

/** Question-shape fields every projection shows (reviewers included: these are the question, not the answer). */
export function questionShapeView(row: Record<string, unknown>): Record<string, unknown> {
  return { choices: row.choices ?? null, multi_select: row.multi_select === true, allow_other: row.allow_other === true,
    source: row.source ?? null };
}
