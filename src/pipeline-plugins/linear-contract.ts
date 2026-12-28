// This protocol is shared with relay-control as an HTTP contract. No provider credential or GraphQL crosses it.
import { createHash } from "node:crypto";
import { z } from "zod";

export const LINEAR_PLUGIN_PATH = "/internal/v1/pipeline-plugins/linear";
export const controlBearer = z.string().regex(/^plg_linear_[A-Za-z0-9_-]{32,128}$/u);
export const tenantId = z.string().min(1).max(255).regex(/^[^\s\x00-\x1f]+$/u);
export const tenant = z.strictObject({ orgId: tenantId, workspaceId: tenantId });
export type Tenant = z.infer<typeof tenant>;
export const canonicalUuid = z.uuid().transform((id) => id.toLowerCase());
export const issueId = canonicalUuid;
export const issueKey = z.string().regex(/^[A-Z][A-Z0-9]{0,15}-[1-9][0-9]{0,11}$/u);
export const pullRequest = z.string().regex(/^https:\/\/github\.com\/[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}\/pull\/[1-9][0-9]{0,9}$/u);
const digest = z.string().regex(/^[a-f0-9]{64}$/u);
const cursor = z.string().min(1).max(1024);
export const issue = z.strictObject({ id: issueId, key: issueKey, title: z.string().min(1).max(512) });
export type LinearIssue = z.infer<typeof issue>;
export const MAX_OPTED_OUT_USERS = 1000;
export const settings = z.strictObject({
  enabled: z.boolean(),
  dryRun: z.boolean(),
  suggestions: z.boolean(),
  optedOutUsers: z.array(tenantId).max(MAX_OPTED_OUT_USERS),
  optedOutTeams: z.array(z.string().regex(/^[A-Z][A-Z0-9]{0,15}$/u)).max(100),
  optedOutIssues: z.array(issueId).max(1000),
});
export type PluginSettings = z.infer<typeof settings>;
const aggregate = z.strictObject({
  sessions: z.number().int().min(1).max(1_000_000),
  lastCompletedOn: z.iso.date(),
});
export type Aggregate = z.infer<typeof aggregate>;
const comment = { issueId, commentId: z.uuidv4().transform((id) => id.toLowerCase()) };
const erasure = { erasure: z.boolean() };
const accepted = z.strictObject({ accepted: z.literal(true) });
export const protocol = {
  getConfig: { input: z.strictObject({}), output: settings },
  listIssues: {
    input: z.strictObject({ cursor: cursor.nullable() }),
    output: z.strictObject({ issues: z.array(issue).max(100), cursor: cursor.nullable() }),
  },
  getIssue: {
    input: z.union([z.strictObject({ key: issueKey }), z.strictObject({ pullRequest })]),
    output: z.strictObject({ issues: z.array(issue).max(10) }),
  },
  findComment: {
    input: z.strictObject(comment),
    output: z.discriminatedUnion("present", [
      z.strictObject({ present: z.literal(false) }),
      z.strictObject({ present: z.literal(true), digest }),
    ]),
  },
  createComment: { input: z.strictObject({ ...comment, aggregate }), output: accepted },
  updateComment: { input: z.strictObject({ ...comment, aggregate, ...erasure }), output: accepted },
  deleteComment: { input: z.strictObject({ ...comment, erasure: z.literal(true) }), output: accepted },
  publishSuggestion: {
    input: z.strictObject({
      ownerId: canonicalUuid, sessionId: z.string().min(1).max(512), source: tenantId,
      issueId, dedupeKey: digest, score: z.number().min(0.5).max(0.89),
    }),
    output: accepted,
  },
} as const;
export type Operation = keyof typeof protocol;
export type Input<K extends Operation> = z.infer<(typeof protocol)[K]["input"]>;
export type Output<K extends Operation> = z.infer<(typeof protocol)[K]["output"]>;

export const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
export function renderComment({ sessions, lastCompletedOn }: Aggregate): string {
  const label = sessions === 1 ? "session" : "sessions";
  return `Agent Relay work-group update: ${sessions} completed ${label}. Latest completion: ${lastCompletedOn}.`;
}

/** Cleanup can change the completion date, but can never increase the visible session count. */
export function erasureRewriteRule(priorBody: string, aggregate: Aggregate): "allow" | "growth" | "unrecognized" {
  const original = /^Agent Relay work-group update: ([1-9][0-9]*) completed sessions?\. Latest completion: (\d{4}-\d{2}-\d{2})\.$/u.exec(priorBody);
  if (!original) return "unrecognized";
  return aggregate.sessions > Number(original[1]) ? "growth" : "allow";
}
