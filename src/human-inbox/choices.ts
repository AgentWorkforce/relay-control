import { z } from "zod";

export const choiceIdSchema = z.string().regex(/^[A-Za-z0-9_-]{1,64}$/u);
const choiceSchema = z.object({
  id: choiceIdSchema,
  label: z.string().trim().min(1).max(200).refine(label => !label.includes("\0")),
}).strict();
export type InboxChoice = z.infer<typeof choiceSchema>;
export const questionChoicesSchema = z.array(choiceSchema).min(2).max(10)
  .refine(choices => new Set(choices.map(choice => choice.id)).size === choices.length, "Choice IDs must be unique");

export function sameQuestionChoices(stored: InboxChoice[] | null, requested: InboxChoice[] | undefined): boolean {
  if (stored === null || requested === undefined) return stored === null && requested === undefined;
  return stored.length === requested.length &&
    stored.every((choice, index) => choice.id === requested[index]?.id && choice.label === requested[index]?.label);
}
