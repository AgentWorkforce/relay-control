import { z } from "zod";
import { spawnInput } from "./relay-spawn.js";

export const taskTimezone = z
  .string()
  .max(100)
  .default("UTC")
  .refine((value) => {
    try {
      new Intl.DateTimeFormat("en", { timeZone: value });
      return true;
    } catch {
      return false;
    }
  }, "Use an IANA timezone.");
const due = z
  .string()
  .refine(
    (value) =>
      /^\d{4}-\d{2}-\d{2}(T.*(?:Z|[+-]\d{2}:\d{2}))?$/.test(value) &&
      Number.isFinite(Date.parse(value)) &&
      (value.length !== 10 || new Date(value).toISOString().slice(0, 10) === value),
    "Use an ISO date or timestamp with timezone.",
  )
  .nullable();
export const taskOwner = z
  .discriminatedUnion("kind", [
    z.object({ kind: z.literal("person"), user_id: z.string().uuid() }).strict(),
    z
      .object({
        kind: z.literal("agent"),
        agent_id: z.string().min(1).max(200).optional(),
        agent_name: z.string().min(1).max(128),
      })
      .strict(),
  ])
  .nullable();
const fields = z.object({
  title: z
    .string()
    .trim()
    .min(1)
    .max(512)
    .refine((value) => Buffer.byteLength(value, "utf8") <= 512, "Title must be at most 512 UTF-8 bytes."),
  notes: z
    .string()
    .max(6000)
    .refine((value) => Buffer.byteLength(value, "utf8") <= 6000, "Notes must be at most 6000 UTF-8 bytes."),
  due_at: due,
  status: z.enum(["todo", "in_progress", "done"]),
  owner: taskOwner,
  result_summary: z.string().max(16000).nullable(),
  result_url: z
    .string()
    .url()
    .max(2048)
    .refine((v) => /^https?:\/\//.test(v))
    .nullable(),
  label: z.string().max(80).nullable(),
});
export const createTaskInput = fields.partial().extend({ title: fields.shape.title }).strict();
export const updateTaskInput = fields.partial().extend({ revision: z.number().int().nonnegative() }).strict();
export const listTaskInput = z
  .object({
    limit: z.coerce.number().int().min(1).max(200).default(100),
    cursor: z.string().max(1024).optional(),
    owned: z.boolean().optional(),
    status: fields.shape.status.optional(),
    due_before: due.unwrap().optional(),
    overdue: z.boolean().optional(),
    timezone: taskTimezone,
  })
  .strict();
export const spawnTaskInput = spawnInput.pick({
  target_node: true,
  cli: true,
  worker_cwd: true,
  approval_profile: true,
});
export function ownerColumns(owner: z.infer<typeof taskOwner>) {
  return {
    ownerKind: owner?.kind ?? null,
    ownerUserId: owner?.kind === "person" ? owner.user_id : null,
    ownerAgentId: owner?.kind === "agent" ? (owner.agent_id ?? null) : null,
    ownerAgentName: owner?.kind === "agent" ? owner.agent_name : null,
  };
}
export function taskDateFlags(
  dueAt: Date | null,
  status: string,
  timezone: string,
  now = new Date(),
  dateOnly = false,
) {
  const format = new Intl.DateTimeFormat("en-CA", {
    timeZone: timezone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  });
  const date = (value: Date) => {
    const parts = format.formatToParts(value);
    return ["year", "month", "day"].map((key) => parts.find((p) => p.type === key)!.value).join("-");
  };
  return {
    overdue: !!dueAt && status !== "done" && (dateOnly ? dueAt.toISOString().slice(0, 10) : date(dueAt)) < date(now),
    due_today:
      !!dueAt && status !== "done" && (dateOnly ? dueAt.toISOString().slice(0, 10) : date(dueAt)) === date(now),
  };
}
export function deniedTaskNode(values: string[], patterns: string[]) {
  return patterns.some((pattern) => {
    const re = new RegExp(
      "^" +
        pattern
          .split("*")
          .map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
          .join(".*") +
        "$",
      "i",
    );
    return values.some((value) => re.test(value));
  });
}

export class RelayTaskError extends Error {
  constructor(
    public status: number,
    public code: string,
  ) {
    super(code);
  }
}
