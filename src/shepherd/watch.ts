import { z } from "zod";
import type { TaskGithub } from "../mcp/relay-task-github.js";
import { redactShareText } from "../sessions/share-egress.js";
import { scrubText } from "../telemetry/technical-foul-scrub.js";
import { BRANCH_CHECK_LIMIT, graphRef, githubInput, livePullBase, readWatchPage, REVIEW_FOLLOWUPS } from "./github.js";

type WatchScope = { workspaceId: string; repo: string; repoId: string; workflow: "pulls" | "branches" };
export type WatchCursor = { after?: string };
export type WatchItem = {
  key: string;
  number?: number;
  terminal?: { state:"merged"|"closed"; closedAt:string; mergeCommit:string|null };
  branch: string;
  head: string;
  base: string;
  ci: "passing" | "failing" | "pending" | "unknown";
  failedChecks: string[];
  requested: string[];
  reviewDecision?: string | null;
  verdicts?: string[];
  /** Only the merge-train:hold label. Unknown for incomplete or historical observations. */
  mergeHold?: boolean | null;
  /** Absent on branches, legacy observations and unverified snapshots. */
  isDraft?: boolean;
  unresolved: number | null;
  stale: boolean | null;
  /** This exact branch tip is already contained in main. */
  landed?: boolean;
  /** Candidate for independent verification only. Never authorizes landing. */
  ready: boolean;
  errors: string[];
};
export type WatchScan = { items: WatchItem[]; next: WatchCursor; wrapped: boolean; errors: string[] };

const sha = githubInput.shape.sha.unwrap();
const ref = graphRef;
export const watchRef = ref;
const cursorValue = githubInput.shape.cursor.unwrap();
const oid = z.object({ oid: sha });
const page = z.object({ nodes: z.array(z.unknown()).max(50), pageInfo: z.object({ hasNextPage: z.boolean() }) });
const branchCheckPage = page.extend({ nodes: z.array(z.unknown()).max(BRANCH_CHECK_LIMIT) });
const expandedPage = page.extend({ nodes: z.array(z.unknown()).max(50 + REVIEW_FOLLOWUPS * 100) });
const discovery = z.object({
  nodes: z.array(z.unknown()).max(25),
  pageInfo: z.object({ hasNextPage: z.boolean(), endCursor: cursorValue.nullable() }),
});
const pull = z.object({
  number: githubInput.shape.number.unwrap(), state: z.literal("OPEN"),
  headRefName: ref, headRefOid: sha, baseRefOid: sha, baseRef: livePullBase, isDraft: z.boolean(),
  mergeStateStatus: z.string(), mergeable: z.string(), reviewDecision: z.string().nullable(),
  labels: z.unknown(), commits: z.unknown(), reviewRequests: z.unknown(), latestOpinionatedReviews: z.unknown(), reviewThreads: z.unknown(),
});
const branch = z.object({ prefix: z.literal("refs/heads/"), name: ref, target: oid.passthrough(), compare: z.unknown() });
const compare = z.object({
  baseTarget: oid, headTarget: oid, aheadBy: z.number().int().nonnegative(), behindBy: z.number().int().nonnegative(),
});
const label = z.string().min(1).max(256).regex(/^[^\p{Cc}\p{Cf}]+$/u)
  .transform(value => scrubText(redactShareText(value)));
const context = z.union([
  z.object({ name: label, status: z.string(), conclusion: z.string().nullable() }),
  z.object({ context: label, state: z.enum(["PENDING", "EXPECTED", "FAILURE", "ERROR", "SUCCESS"]) }),
]);
const reviewer = z.object({ requestedReviewer: z.union([z.object({ login: label }), z.object({ slug: label })]) });
const opinion = z.object({ state: z.string(), commit: oid.nullable() });
const thread = z.object({ isResolved: z.boolean() });
const commit = oid.extend({ statusCheckRollup: z.object({
  state: z.enum(["SUCCESS", "FAILURE", "ERROR", "EXPECTED", "PENDING"]), contexts: z.unknown(),
}).nullable() });
const tip = z.object({ nodes: z.tuple([z.object({ commit: z.unknown() })]) });
const unique = (values: string[]) => [...new Set(values)].sort();

// Never infer "none" from partial or missing connections. Keep known blockers
// even when a different part of an item's evidence is unavailable.
function rows<T>(raw: unknown, schema: z.ZodType<T>, errors: string[], field: string, connection = page): T[] {
  const parsed = connection.safeParse(raw);
  if (!parsed.success) {
    errors.push(field + "_unavailable");
    return [];
  }
  if (parsed.data.pageInfo.hasNextPage) errors.push(field + "_truncated");
  const items: T[] = [];
  for (const row of parsed.data.nodes) {
    const value = schema.safeParse(row);
    if (value.success) items.push(value.data);
    else errors.push(field + "_invalid");
  }
  return items;
}

function checks(raw: unknown, head: string, errors: string[], connection = page): Pick<WatchItem, "ci" | "failedChecks"> {
  const parsed = commit.safeParse(raw);
  if (!parsed.success || parsed.data.oid !== head) {
    errors.push("commit_mismatch_or_missing");
    return { ci: "unknown", failedChecks: [] };
  }
  const rollup = parsed.data.statusCheckRollup;
  if (!rollup) return { ci: "unknown", failedChecks: [] };
  const failedChecks: string[] = [];
  for (const check of rows(rollup.contexts, context, errors, "checks", connection)) {
    if ("context" in check) {
      if (["FAILURE", "ERROR"].includes(check.state)) failedChecks.push(check.context);
    } else if (check.status === "COMPLETED") {
      if (!check.conclusion) errors.push("check_missing_conclusion");
      else if (!["SUCCESS", "NEUTRAL", "SKIPPED"].includes(check.conclusion)) failedChecks.push(check.name);
    } else if (rollup.state === "SUCCESS") errors.push("check_not_complete");
  }
  const ci = failedChecks.length || ["FAILURE", "ERROR"].includes(rollup.state) ? "failing"
    : rollup.state === "SUCCESS" ? "passing" : "pending";
  return { ci, failedChecks: unique(failedChecks) };
}

// Preserve a positive match even if the connection is incomplete. Never
// persist arbitrary label names or infer clearance from missing pages.
function mergeHoldEvidence(raw: unknown): boolean | null {
  const labels = page.extend({ totalCount: z.number().int().nonnegative() }).safeParse(raw);
  if (!labels.success) return null;
  const { nodes, totalCount, pageInfo } = labels.data;
  const names = new Set<string>();
  for (const row of nodes) {
    const parsed = z.object({ name: label }).safeParse(row);
    if (!parsed.success) continue;
    const name = parsed.data.name.toLowerCase();
    if (name === "merge-train:hold") return true;
    names.add(name);
  }
  return !pageInfo.hasNextPage && nodes.length === totalCount && names.size === totalCount ? false : null;
}

function pullItem(raw: unknown, errors: string[]): WatchItem {
  const p = pull.parse(raw);
  const head = p.headRefOid;
  const mergeHold = mergeHoldEvidence(p.labels);
  if (mergeHold === null) errors.push("labels_unverified");
  const last = tip.safeParse(p.commits);
  const result = checks(last.data?.nodes[0].commit, head, errors);
  const requested = unique(rows(p.reviewRequests, reviewer, errors, "requests").map(({ requestedReviewer: r }) =>
    "login" in r ? r.login : "team:" + r.slug));
  const reviews = rows(p.latestOpinionatedReviews, opinion, errors, "reviews", expandedPage);
  const approved = (p.reviewDecision === "APPROVED" || p.reviewDecision === null)
    && reviews.some(r => r.state === "APPROVED" && r.commit?.oid === head)
    && !reviews.some(r => r.state === "CHANGES_REQUESTED");
  const threads = rows(p.reviewThreads, thread, errors, "threads", expandedPage);
  const unresolved = errors.some(e => e.startsWith("threads_")) ? null : threads.filter(t => !t.isResolved).length;
  const stale = p.mergeStateStatus === "UNKNOWN" ? null : ["BEHIND", "DIRTY"].includes(p.mergeStateStatus);
  return {
    key: "pull:" + p.number, number: p.number, branch: p.headRefName, head, base: p.baseRef.target.oid, ...result,
    mergeHold, isDraft: p.isDraft, reviewDecision: p.reviewDecision,
    // Keep repeated verdicts (two approvals on one head) but ignore API ordering.
    verdicts: reviews.map(r => r.state + "@" + (r.commit?.oid ?? "unknown")).sort(),
    requested, unresolved, stale, errors: unique(errors),
    ready: mergeHold === false && !errors.length && result.ci === "passing" && approved && !requested.length && unresolved === 0
      && !p.isDraft && p.mergeable === "MERGEABLE" && p.mergeStateStatus === "CLEAN",
  };
}

// GitHub can omit manually dispatched Actions runs from statusCheckRollup.
// Suite order does not establish which invocation superseded another.
// This never upgrades a missing rollup to passing or consumes a webhook as CI.
const branchSuites = z.object({
  totalCount: z.number().int().min(1).max(25),
  pageInfo: z.object({ hasNextPage: z.literal(false) }),
  nodes: z.array(z.object({
    status: z.string(), conclusion: z.string().nullable(),
    branch: z.object({ name: ref }).nullable(), commit: oid,
  })).max(25),
});
function branchChecks(target: z.infer<typeof branch>["target"], name: string, errors: string[]) {
  const result = checks(target, target.oid, errors, branchCheckPage);
  if (errors.length || target.statusCheckRollup !== null) return result;
  const suites = branchSuites.safeParse(target.checkSuites);
  if (!suites.success || suites.data.nodes.length !== suites.data.totalCount) return result;
  if (suites.data.nodes.some(s => !s.branch || s.commit.oid !== target.oid)) return result;
  const candidates = suites.data.nodes.filter(s => s.branch?.name === name);
  if (!candidates.length) return result;
  if (candidates.some(s => s.conclusion === null &&
      ["QUEUED", "IN_PROGRESS", "WAITING", "PENDING", "REQUESTED"].includes(s.status)))
    return { ci: "pending" as const, failedChecks: [] };
  if (candidates.every(s => s.status === "COMPLETED" && ["FAILURE", "TIMED_OUT"].includes(s.conclusion ?? "")))
    return { ci: "failing" as const, failedChecks: ["GitHub Actions"] };
  return result;
}

function branchItem(raw: unknown, base: string, errors: string[]): WatchItem | null {
  const b = branch.parse(raw);
  // GitHub's query is a substring filter, not a ref namespace fence.
  if (!b.name.startsWith("review/")) return null;
  const head = b.target.oid;
  const result = branchChecks(b.target, b.name, errors);
  const comparison = compare.safeParse(b.compare);
  // compare is called on the review ref with main as its "head". A positive
  // aheadBy means MAIN advanced. A positive behindBy means unlanded work.
  let stale: boolean | null = null;
  let unlanded = false;
  if (!comparison.success || comparison.data.baseTarget.oid !== head || comparison.data.headTarget.oid !== base) {
    errors.push("comparison_mismatch_or_missing");
  } else {
    stale = comparison.data.aheadBy > 0;
    unlanded = comparison.data.behindBy > 0;
  }
  return {
    key: "branch:" + b.name, branch: b.name, head, base, ...result, requested: [], unresolved: null, stale,
    ...(stale !== null && !errors.length ? { landed: !unlanded } : {}),
    ready: !errors.length && result.ci === "passing" && unlanded && stale === false, errors: unique(errors),
  };
}

/** One immutable-ID probe, one discovery page and bounded review continuations. Save the
 * returned cursor separately from the last good observation. A missing item
 * is never a deletion signal. Never replace good facts with an errored row. */
export async function scanGithub(github: TaskGithub, scope: WatchScope, cursor: WatchCursor = {}): Promise<WatchScan> {
  const result: WatchScan = { items: [], next: {}, wrapped: false, errors: [] };
  if (!githubInput.shape.cursor.safeParse(cursor.after).success) return { ...result, errors: ["invalid_cursor"] };
  const response = await readWatchPage(github, scope, cursor.after);
  if (!response.node) return { ...result, next: cursor, errors: [response.error] };
  const parsed = discovery.safeParse(response.node.changes);
  if (!parsed.success) return { ...result, next: cursor, errors: ["discovery_unavailable"] };
  const { hasNextPage, endCursor } = parsed.data.pageInfo;
  if (hasNextPage && (!endCursor || endCursor === cursor.after)) return { ...result, errors: ["invalid_next_cursor"] };
  if (hasNextPage && endCursor) result.next = { after: endCursor };
  result.wrapped = !hasNextPage;
  if (!response.affected || response.affected.size) result.errors.push("graphql_partial");
  const main = z.object({ target: oid }).safeParse(response.node.main);
  if (scope.workflow === "branches" && !main.success) return { ...result, errors: ["main_unavailable"] };
  for (const [index, raw] of parsed.data.nodes.entries()) {
    try {
      const errors = !response.affected || response.affected.has(index) ? ["graphql_partial"] : [];
      const item = scope.workflow === "pulls" ? pullItem(raw, errors) : branchItem(raw, main.data!.target.oid, errors);
      if (item) result.items.push(item);
    } catch {
      result.errors.push("invalid_change");
    }
  }
  result.errors = unique(result.errors);
  return result;
}
