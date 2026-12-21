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
const ref = (max = 256) => z.string().min(1).max(max).nullable().optional();
/** Nullable until T2273 principals exist; stored as given. */
const principal = ref().describe("Principal id, when known (T2273). Optional.");
/** The work-groups agentRef pieces, snake_case on input; tasks answer them as agentRef. */
const agentRefFields = {
  registration_ref: ref().describe("The agent's registration ref (relay#2499 sends its agent id)."),
  relay_address: ref().describe("The agent's direct Relay address."),
  principal_id: principal,
};
export const taskOwner = z
  .discriminatedUnion("kind", [
    z.object({ kind: z.literal("person"), user_id: z.string().uuid(), principal_id: principal }).strict(),
    z
      .object({
        kind: z.literal("agent"),
        agent_id: z.string().min(1).max(200).optional(),
        agent_name: z.string().min(1).max(128),
        ...agentRefFields,
      })
      .strict(),
  ])
  .nullable();
/** Who coordinates the task. Claimed provenance only: it grants no owner input, approval or release. */
export const taskOrchestrator = z
  .object({
    agent_id: ref(200),
    agent_name: z.string().min(1).max(128),
    ...agentRefFields,
    session_source: ref(64),
    session_id: ref(),
  })
  .strict()
  .nullable();
export const TASK_PR_STATES = ["open", "draft", "merged", "closed"] as const;
export const TASK_CI_STATES = ["pending", "passing", "failing", "unknown"] as const;
export const TASK_RECONCILE_STATES = [
  "on_track",
  "due_soon",
  "overdue",
  "stalled",
  "dropped",
  "blocked_on_decision",
  "completed",
  "unknown",
] as const;
export const TASK_TREE_INCLUDE = ["active", "settled", "archived"] as const;
/** Provisional (work-groups/2 did not lock it): a task due within this window is `due_soon`. */
export const TASK_DUE_SOON_MS = 24 * 60 * 60 * 1000;
/** Parent chains deeper than this are refused (409 parent_too_deep). */
export const TASK_TREE_MAX_DEPTH = 64;
/** A GitHub pull request URL: https://github.com/<owner>/<repo>/pull/<number>. */
export const PULL_REQUEST_URL =
  /^https:\/\/github\.com\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9._-]{1,100})\/pull\/([1-9][0-9]{0,9})\/?$/;
export function parsePullRequestUrl(url: string) {
  const match = PULL_REQUEST_URL.exec(url);
  return match ? { owner: match[1]!, repo: match[2]!, number: Number(match[3]) } : null;
}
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
  parent_task_id: z.string().uuid().nullable().describe("The parent task in this workspace; the tree nests under it."),
  task_group_id: z.string().uuid().nullable(),
  session_id: z.string().min(1).max(256).nullable().describe("The owner's session id (agentRef.session.sessionId)."),
  session_source: z.string().min(1).max(64).nullable().describe("Where session_id comes from, such as claude or codex."),
  orchestrator: taskOrchestrator,
  pr_url: z.string().max(2048).regex(PULL_REQUEST_URL, "Use a GitHub pull request URL.").nullable(),
  pr_state: z.enum(TASK_PR_STATES).nullable(),
  ci_state: z.enum(TASK_CI_STATES).nullable(),
  reconcile_state: z.enum(TASK_RECONCILE_STATES).nullable(),
  next_step: z.string().max(2000).nullable(),
  expected_state: z.string().max(2000).nullable(),
  archived: z.boolean(),
});
export const createTaskInput = fields.partial().extend({ title: fields.shape.title }).strict();
export const updateTaskInput = fields
  .partial()
  .extend({
    revision: z.number().int().nonnegative(),
    refresh_pr: z.boolean().optional().describe("Re-read pr_state and ci_state from GitHub for pr_url."),
  })
  .strict();
export const listTaskInput = z
  .object({
    limit: z.coerce.number().int().min(1).max(200).default(100),
    cursor: z.string().max(1024).optional(),
    owned: z.boolean().optional(),
    status: fields.shape.status.optional(),
    archived: z.boolean().optional(),
    due_before: due.unwrap().optional(),
    overdue: z.boolean().optional(),
    timezone: taskTimezone,
  })
  .strict();
const treeInclude = z
  .string()
  .max(64)
  .default("active,settled")
  .transform((value, ctx) => {
    const parts = [...new Set(value.split(",").map((part) => part.trim()).filter(Boolean))];
    if (parts.length === 0 || parts.some((part) => !(TASK_TREE_INCLUDE as readonly string[]).includes(part))) {
      ctx.addIssue({ code: "custom", message: "Use a comma list of active, settled and archived." });
      return z.NEVER;
    }
    return parts as Array<(typeof TASK_TREE_INCLUDE)[number]>;
  });
export const treeTaskInput = z
  .object({
    include: treeInclude,
    timezone: taskTimezone,
    task_group_id: z.string().uuid().optional(),
    limit: z.coerce.number().int().min(1).max(200).default(100),
    cursor: z.string().max(1024).optional(),
  })
  .strict();
export const spawnTaskInput = spawnInput.pick({
  target_node: true,
  cli: true,
  model: true, reasoning_effort: true, worker_cwd: true,
  approval_profile: true,
});
export function ownerColumns(owner: z.infer<typeof taskOwner>) {
  return {
    ownerKind: owner?.kind ?? null,
    ownerUserId: owner?.kind === "person" ? owner.user_id : null,
    ownerAgentId: owner?.kind === "agent" ? (owner.agent_id ?? null) : null,
    ownerAgentName: owner?.kind === "agent" ? owner.agent_name : null,
    ownerPrincipalId: owner?.principal_id ?? null,
    ownerRegistrationRef: owner?.kind === "agent" ? (owner.registration_ref ?? null) : null,
    ownerRelayAddress: owner?.kind === "agent" ? (owner.relay_address ?? null) : null,
  };
}
export function orchestratorColumns(orchestrator: z.infer<typeof taskOrchestrator>) {
  return {
    orchestrator_agent_id: orchestrator?.agent_id ?? null,
    orchestrator_agent_name: orchestrator?.agent_name ?? null,
    orchestrator_principal_id: orchestrator?.principal_id ?? null,
    orchestrator_registration_ref: orchestrator?.registration_ref ?? null,
    orchestrator_relay_address: orchestrator?.relay_address ?? null,
    orchestrator_session_source: orchestrator?.session_source ?? null,
    orchestrator_session_id: orchestrator?.session_id ?? null,
  };
}
/** Stored states a passed due date overrides: a stale "on track" must never hide an overdue task. */
const OPTIMISTIC_RECONCILE_STATES = new Set(["on_track", "due_soon", "unknown"]);
/**
 * The derived reconcile state when no reconciler has set one (as Cloud):
 * settled tasks are completed; otherwise the due date decides.
 */
export function derivedReconcileState(
  input: { status: string; dueAt: Date | null; overdue: boolean; stored: string | null },
  now = new Date(),
) {
  if (input.status === "done") return "completed";
  // A stale optimistic state never hides an overdue task (as Cloud).
  if (input.overdue && (!input.stored || OPTIMISTIC_RECONCILE_STATES.has(input.stored))) return "overdue";
  if (input.stored) return input.stored;
  if (input.dueAt && input.dueAt.getTime() - now.getTime() <= TASK_DUE_SOON_MS) return "due_soon";
  return input.dueAt ? "on_track" : "unknown";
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
