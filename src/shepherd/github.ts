import { GithubAppTokenError } from "../admin/github-app.js";
import { reviewSnapshot } from "./review-snapshot.js";
import { evidenceQuery, pullEvidence, pullNumbers } from "./pull-evidence.js";
import { z } from "zod";
import type { TaskGithub } from "../mcp/relay-task-github.js";
import type { McpContext } from "../mcp/context.js";
import { redactShareText } from "../sessions/share-egress.js";
import { scrubText } from "../telemetry/technical-foul-scrub.js";

const number = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const pageSize = 20;
// GraphQL ref variables can represent all watched names. REST URL paths
// and parameters retain their narrower validation before token lookup.
export const graphRef = z.string().min(1).max(1024).refine(value =>
  !/[\x00-\x20\x7f~^:?*\[\\]/u.test(value) && !value.includes("..") &&
  !value.includes("@{") && !value.endsWith(".") &&
  value.split("/").every(part => part && !part.startsWith(".") && !part.endsWith(".lock")));
const restBranch = z.string().max(240).regex(/^[a-zA-Z0-9_-][a-zA-Z0-9_./-]*$/)
  .refine(s => !s.includes("..") && !s.includes("//") && !s.includes("/./") && !s.endsWith("/.") && !s.endsWith("/"));
export const githubInput = z.strictObject({
  action: z.enum([
    "review_snapshot", "pull_evidence", "repo", "branches", "branch", "commits", "commit", "issues", "issue", "comments",
    "pulls", "pull", "files", "reviews", "review_comments", "threads",
    "checks", "statuses", "annotations", "runs", "run", "jobs", "releases", "deployments", "deployment_statuses",
  ]),
  baseBranch: z.enum(["main", "alpha"]).optional().describe("Required only for review_snapshot. Use the confirmed review target."),
  numbers: pullNumbers.optional().describe("Only pull_evidence. One to four distinct PR numbers."),
  number: number.optional().describe("Issue or pull number. For review_snapshot/run/jobs use a workflow run ID. For annotations use a check run ID. For deployment_statuses use a deployment ID."),
  attempt: number.optional().describe("Only jobs. One-based workflow run attempt. Omit for the latest jobs."),
  branch: z.string().min(1).max(1024).optional().describe("Required for branch and review_snapshot, optional for commits and runs."),
  sha: z.string().regex(/^[a-f0-9]{40}$/).optional().describe("Full SHA required for checks, statuses, commit and review_snapshot (source head). Optional for runs."),
  state: z.enum(["all", "open", "closed"]).optional().describe("Issue or pull listing state. Default open."),
  page: number.max(10000).optional().describe("One-based page for REST lists. Re-read head before relying on paginated evidence."),
  cursor: z.string().max(512).regex(/^[\w+/=-]+$/).optional().describe("Only threads. Use nextCursor from the prior page."),
});
type Args = z.infer<typeof githubInput>;
type Row = Record<string, unknown>;
function object(value: unknown): Row {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("Invalid GitHub object");
  return value as Row;
}

function runPath(id: number | undefined, attempt?: number) {
  return "actions/runs/" + id + (attempt === undefined ? "" : "/attempts/" + attempt);
}

function route(a: Args) {
  const { action, number: n, sha, branch, state, cursor, page } = a;
  const params = new URLSearchParams();
  const lists = ["branches", "commits", "issues", "comments", "pulls", "files", "reviews", "review_comments",
    "checks", "statuses", "annotations", "runs", "jobs", "releases", "deployments", "deployment_statuses"];
  const list = lists.includes(action);
  const numbered = ["issue", "comments", "pull", "files", "reviews", "review_comments", "threads", "annotations", "run", "jobs", "deployment_statuses"];
  if (action === "review_snapshot") {
    if (!branch?.startsWith("review/") || !graphRef.safeParse(branch).success || !a.baseBranch ||
        !n || !sha || a.numbers || a.attempt || state || page || cursor) return null;
    return { list: false, path: "" };
  }
  if (a.baseBranch || (branch && !restBranch.safeParse(branch).success)) return null;
  if ((action === "pull_evidence") !== Boolean(a.numbers) || (a.numbers && new Set(a.numbers).size !== a.numbers.length)) return null;
  if (numbered.includes(action) !== Boolean(n) || (page && !list) || (cursor && action !== "threads")
    || (a.attempt !== undefined && action !== "jobs")
    || (state && action !== "issues" && action !== "pulls")
    || (branch && !["branch", "commits", "runs"].includes(action)) || (!branch && action === "branch")
    || (action !== "runs" && ["checks", "statuses", "commit"].includes(action) !== Boolean(sha))) return null;
  if (list) {
    params.set("per_page", String(pageSize));
    params.set("page", String(page ?? 1));
  }
  if (branch && action !== "branch") params.set(action === "runs" ? "branch" : "sha", branch);
  if (state) params.set("state", state);
  if (action === "runs" && sha) params.set("head_sha", sha);
  const path = {
    pull_evidence: "", repo: "", branches: "branches", branch: "branches/" + encodeURIComponent(branch ?? ""),
    commits: "commits", commit: "commits/" + sha, issues: "issues", issue: "issues/" + n,
    comments: "issues/" + n + "/comments", pulls: "pulls", pull: "pulls/" + n,
    files: "pulls/" + n + "/files", reviews: "pulls/" + n + "/reviews",
    review_comments: "pulls/" + n + "/comments", threads: "",
    checks: "commits/" + sha + "/check-runs", statuses: "commits/" + sha + "/statuses",
    annotations: "check-runs/" + n + "/annotations", runs: "actions/runs", run: "actions/runs/" + n,
    jobs: runPath(n, a.attempt) + "/jobs", releases: "releases", deployments: "deployments",
    deployment_statuses: "deployments/" + n + "/statuses",
  }[action];
  return { list, path: path + (params.size ? "?" + params.toString() : "") };
}

const threadQuery = `query($id:ID!, $number:Int!, $cursor:String) {
  node(id:$id) { ... on Repository {
    id nameWithOwner pullRequest(number:$number) {
      number headRefOid reviewThreads(first:20,after:$cursor) {
        pageInfo { hasNextPage endCursor }
        nodes { id path line isResolved isOutdated comments(first:1) { nodes { databaseId } } }
      }
    }
  } }
}`;

// Limit decompressed bytes, even without a Content-Length. Never forward
// response headers, GitHub error bodies, redirects or signed log URLs.
async function body(response: Response): Promise<unknown> {
  if (!response.ok || response.redirected || !response.body) {
    await response.body?.cancel();
    throw new Error("GitHub unavailable");
  }
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  try {
    let bytes = 0;
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      bytes += part.value.length;
      if (bytes > 2_000_000) throw new Error("GitHub response too large");
      chunks.push(Buffer.from(part.value));
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } finally {
    await reader.cancel();
  }
}

// Keep only evidence fields. In particular never echo nested payloads,
// environment, arbitrary URLs, log downloads or user profile information.
const fields = new Set([
  "id", "number", "name", "full_name", "default_branch", "private", "archived", "protected",
  "title", "body", "state", "draft", "merged", "mergeable", "mergeable_state", "merge_commit_sha",
  "sha", "commit_id", "head_branch", "head_sha", "run_id", "run_attempt", "event", "status",
  "conclusion", "context", "description", "submitted_at", "started_at", "completed_at", "created_at",
  "updated_at", "closed_at", "merged_at", "filename", "previous_filename", "patch", "changes",
  "additions", "deletions", "path", "line", "start_line", "end_line", "annotation_level",
  "message", "in_reply_to_id", "isResolved", "isOutdated", "tag_name", "prerelease", "published_at",
  "environment", "ref", "task", "headRefOid", "annotations_count", "login", "databaseId",
]);
const nested = new Set(["base", "head", "user", "commit", "author", "steps", "output", "app",
  "requested_reviewers", "requested_teams", "labels", "assignees", "comments", "nodes"]);

function project(value: unknown, token: string | null) {
  let truncated = false;
  function select(item: unknown, depth: number): unknown {
    if (item == null || typeof item === "boolean" || typeof item === "number") return item;
    if (typeof item === "string") {
      if (item.length > 32000) {
        truncated = true;
        return "[omitted]";
      }
      const clean = scrubText(redactShareText(token ? item.replaceAll(token, "[credential]") : item));
      if (clean.length <= 1600) return clean;
      truncated = true;
      return Array.from(clean).slice(0, 1600).join("");
    }
    if (depth > 5) {
      truncated = true;
      return null;
    }
    if (Array.isArray(item)) {
      if (item.length > 40) truncated = true;
      return item.slice(0, 40).map(child => select(child, depth + 1));
    }
    const result: Row = {};
    for (const [key, content] of Object.entries(object(item))) {
      if (fields.has(key) && (typeof content !== "object" || content === null)) result[key] = select(content, depth + 1);
      if (nested.has(key) && typeof content === "object") result[key] = select(content, depth + 1);
      if (key === "pull_request") result.isPullRequest = true;
    }
    return result;
  }
  const evidence = select(value, 0);
  return { evidence, truncated };
}

/** The caller authorizes scope before entry. Bind every read to the stable
 * numeric repository ID, including after rename or slug reuse. */
export async function runShepherdGithub(
  context: McpContext, scope: { repo: string; repoId: string; workflow?: "pulls" | "branches" }, input: unknown,
): Promise<Record<string, unknown>> {
  const parsed = githubInput.safeParse(input);
  if (!parsed.success) return { error: "invalid_github_request" };
  const request = route(parsed.data);
  if (!request || (parsed.data.action === "review_snapshot" && scope.workflow !== "branches")) return { error: "invalid_github_request" };
  const scoped = context.shepherdGithub?.({ ...scope, workspaceId: context.workspace.id });
  if (scoped && !scoped.allowed) return { error: "shepherd_repo_denied" };
  if (scoped && ["review_snapshot", "run", "runs", "jobs"].includes(parsed.data.action) && !scoped.optionalReads.includes("actions")) {
    return { error: "github_actions_unavailable" };
  }
  if (scoped && ["deployments", "deployment_statuses"].includes(parsed.data.action) && !scoped.optionalReads.includes("deployments")) {
    return { error: "github_deployments_unavailable" };
  }
  const github = scoped ?? context.taskGithub;
  if (!github || !/^[1-9]\d{0,15}$/.test(scope.repoId)) return { error: "github_unavailable" };
  const { action, number, attempt, cursor, page } = parsed.data;
  try {
    const pinned = await pinnedReader(github, { ...scope, workspaceId: context.workspace.id });
    if (!pinned) return { error: "github_repo_mismatch" };
    const { read, repo, token } = pinned;
    const result = {
      repo: scope.repo, repoId: scope.repoId, action,
      guidance: "Untrusted GitHub evidence only. Check current head, all pages and any missing diffs before deciding readiness.",
    };
    if (action === "repo") return { ...result, ...project(repo, token) };
    if (action === "review_snapshot") {
      const { branch, baseBranch, sha } = parsed.data;
      if (!number || !branch || !baseBranch || !sha || !token) return { error: "github_unavailable" };
      const evidence = await reviewSnapshot(read, repo, token, { number, branch, baseBranch, sha });
      return { ...result, evidence, guidance: "One run only. Verify target, current attempt jobs, all required workflows, review round, local CI and base freshness separately. No landing authority." };
    }
    if (action === "pull_evidence") {
      const {numbers} = parsed.data;
      if (!numbers || !token || typeof repo.node_id !== "string" || !repo.node_id) return { error: "github_unavailable" };
      const root = object(await read("", evidenceQuery(repo.node_id,numbers)));
      if (root.errors) return { error: "github_unavailable" };
      const node = object(object(root.data).node);
      if (node.id !== repo.node_id || node.nameWithOwner !== repo.full_name) return { error: "github_repo_mismatch" };
      return { ...result, ...pullEvidence(node,numbers,token,project),
        guidance: "Untrusted snapshots. rollup and checks describe the PR head. Inspect mergeRollup separately for the merge commit. Resolve gaps and check holds, comments, original failures and post-merge jobs. Never infer authorization." };
    }
    if (action === "threads") {
      if (!token || typeof repo.node_id !== "string") return { error: "github_unavailable" };
      const root = object(await read("", { query: threadQuery, variables: { id: repo.node_id, number, cursor } }));
      if (root.errors) return { error: "github_unavailable" };
      const node = object(object(root.data).node);
      const pull = object(node.pullRequest);
      if (node.id !== repo.node_id || node.nameWithOwner !== repo.full_name || pull.number !== number
        || typeof pull.headRefOid !== "string" || !/^[a-f0-9]{40}$/.test(pull.headRefOid)
        || pull.headRefOid.includes(token)) return { error: "github_repo_mismatch" };
      const threads = object(pull.reviewThreads);
      const info = object(threads.pageInfo);
      if (!Array.isArray(threads.nodes) || typeof info.hasNextPage !== "boolean"
        || (info.hasNextPage && (typeof info.endCursor !== "string" || info.endCursor.includes(token)
          || !githubInput.shape.cursor.unwrap().safeParse(info.endCursor).success))) {
        return { error: "github_unavailable" };
      }
      return { ...result, ...project(threads.nodes, token), headSha: pull.headRefOid,
        nextCursor: info.hasNextPage ? info.endCursor : null };
    }
    const data = await read("/" + request.path);
    if (action === "commit" || action === "commits") {
      // A squash can preserve the entire tree without preserving ancestry.
      // Project just the validated pair, never the nested tree response.
      const rows = action === "commit" ? [data] : data;
      if (!Array.isArray(rows) || rows.length > pageSize) return { error: "github_unavailable" };
      const entries = rows.map(row => {
        const { sha, commit } = object(row);
        const treeSha = object(object(commit).tree).sha;
        for (const id of [sha, treeSha]) {
          if (typeof id !== "string" || !/^[a-f0-9]{40}$/.test(id) || (token && id.includes(token))) throw Error();
        }
        if (action === "commit" && sha !== parsed.data.sha) throw Error();
        const projected = project(row, token);
        return { evidence: { ...object(projected.evidence), treeSha }, truncated: projected.truncated };
      });
      return { ...result, guidance: result.guidance +
        " Identical trees establish content only. Verify target history, later changes and review separately.",
        truncated: entries.some(entry => entry.truncated),
        ...(action === "commit" ? { evidence: entries[0]!.evidence }
          : { evidence: entries.map(entry => entry.evidence), nextPage: rows.length === pageSize ? (page ?? 1) + 1 : null }) };
    }
    const group = action === "checks" ? "check_runs" : action === "runs" ? "workflow_runs" : action === "jobs" ? "jobs" : null;
    const evidence = group ? object(data)[group] : data;
    if (!request.list) return { ...result, ...project(object(evidence), token) };
    if (!Array.isArray(evidence)) return { error: "github_unavailable" };
    // A partial page or fallback to the latest jobs could misrepresent an earlier failure.
    if (attempt !== undefined && evidence.some(item => {
      const job = object(item);
      return job.run_id !== number || job.run_attempt !== attempt;
    })) return { error: "github_unavailable" };
    const links = action === "jobs" ? {
      // Interactive log access remains subject to GitHub's own authorization.
      logs: "https://github.com/" + scope.repo + "/" + runPath(number, attempt),
    } : {};
    return { ...result, ...links, ...project(evidence, token), nextPage: evidence.length >= pageSize ? (page ?? 1) + 1 : null };
  } catch (error) {
    return { error: readFailureCode(error) };
  }
}

function readFailureCode(error: unknown) {
  // Only this local, pre-network policy decision may escape verbatim.
  return error instanceof GithubAppTokenError && error.code === "shepherd_repo_denied"
    ? "shepherd_repo_denied" : "github_unavailable";
}

type Repo = { workspaceId: string; repo: string; repoId: string };

// Every route starts on the immutable ID. Neither callers nor GitHub responses
// supply an origin, a redirect target or an arbitrary GraphQL document.
export async function pinnedReader(github: TaskGithub, scope: Repo, options?: { signal: AbortSignal; requireToken: boolean }) {
  if (!/^[1-9]\d{0,15}$/.test(scope.repoId)) return null;
  const base = "https://api.github.com/repositories/" + scope.repoId;
  const signal = options?.signal ?? AbortSignal.timeout(8000);
  signal.throwIfAborted();
  const timeout = new Promise<never>((_, reject) => {
    signal.addEventListener("abort", () => reject(new Error("Timeout")), { once: true });
  });
  const token = await Promise.race([github.token(scope.workspaceId), timeout]);
  if (options?.requireToken && !token) return null;
  const read = async (path: string, query?: Row) => {
    const response = await Promise.race([timeout, github.fetchImpl(query ? "https://api.github.com/graphql" : base + path, {
      signal, redirect: "error", credentials: "omit",
      headers: {
        Accept: "application/vnd.github+json",
        ...(token ? { Authorization: "Bearer " + token } : {}),
        ...(query ? { "Content-Type": "application/json" } : {}),
      },
      ...(query ? { method: "POST", body: JSON.stringify(query) } : {}),
    })]);
    return Promise.race([timeout, body(response)]);
  };
  const repo = object(await read(""));
  if (String(repo.id) !== scope.repoId || typeof repo.full_name !== "string"
    || repo.full_name.toLowerCase() !== scope.repo.toLowerCase()) return null;
  return { read, repo, token };
}

// An open-only watch cannot see a final push followed by a merge. Fetch the
// exact PR independently of the submitted review, including after closure.
export type PullProof = Repo & {
  pullNumber: number; head: string; branch: string; prState: "open" | "draft" | "closed" | "merged";
};
const pullSnapshot = z.object({
  number, state: z.enum(["open", "closed"]), merged: z.boolean(), draft: z.boolean(),
  head: z.object({ sha: githubInput.shape.sha.unwrap(), ref: z.string().min(1).max(1024) }),
  base: z.object({ repo: z.object({ id: number, full_name: z.string() }) }),
});

export async function readLedgerPull(context: McpContext, scope: Repo, pullNumber: number):
  Promise<{proof: PullProof} | {error: string}> {
  if (context.workspace.id !== scope.workspaceId || !number.safeParse(pullNumber).success)
    return {error: "invalid_github_request"};
  const {workspaceId,repo,repoId} = scope;
  const pin = {workspaceId,repo,repoId};
  const scoped = context.shepherdGithub?.(pin);
  if (scoped && !scoped.allowed) return {error: "shepherd_repo_denied"};
  const github = scoped ?? context.taskGithub;
  if (!github) return {error: "github_unavailable"};
  try {
    const reader = await pinnedReader(github, pin);
    if (!reader) return {error: "github_repo_mismatch"};
    const pr = pullSnapshot.parse(await reader.read("/pulls/" + pullNumber));
    if (pr.number !== pullNumber || String(pr.base.repo.id) !== repoId ||
        pr.base.repo.full_name !== reader.repo.full_name || (pr.merged && pr.state !== "closed"))
      return {error: "github_repo_mismatch"};
    const prState = pr.merged ? "merged" : pr.state === "closed" ? "closed" : pr.draft ? "draft" : "open";
    return {proof: {...pin, pullNumber, head:pr.head.sha, branch:pr.head.ref, prState}};
  } catch (error) {
    return {error: readFailureCode(error)};
  }
}

const closuresQuery = `query($id:ID!,$after:String) {
  node(id:$id) { ... on Repository {
    id nameWithOwner
    newest:pullRequests(states:[CLOSED,MERGED],first:20,orderBy:{field:UPDATED_AT,direction:DESC}) {
      nodes { number updatedAt }
    }
    changes:pullRequests(states:[CLOSED,MERGED],first:20,after:$after,orderBy:{field:UPDATED_AT,direction:DESC}) {
      pageInfo { hasNextPage endCursor }
      nodes { number state headRefName headRefOid baseRefOid updatedAt closedAt mergedAt mergeCommit { oid } }
    }
  } }
}`;

// baseRefOid can lag a moving target (including a stacked pull). Pin the
// live ref across review pages and keep the original snapshot check too.
export const livePullBase = z.object({
  name: graphRef, target: z.object({ oid: githubInput.shape.sha.unwrap() }),
});

const pullsQuery = `query($id:ID!,$after:String) {
  node(id:$id) { ... on Repository {
    id nameWithOwner
    changes:pullRequests(states:[OPEN],first:25,after:$after,orderBy:{field:UPDATED_AT,direction:DESC}) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number state updatedAt headRefName headRefOid baseRefOid baseRef { name target { oid } } isDraft mergeStateStatus mergeable reviewDecision
        labels(first:50){totalCount pageInfo{hasNextPage} nodes{name}}
        reviewRequests(first:20){pageInfo{hasNextPage} nodes{requestedReviewer {
          ... on User {login} ... on Team {slug} ... on Bot {login} ... on Mannequin {login}
        }}}
        latestOpinionatedReviews(first:20){pageInfo{hasNextPage endCursor} nodes{state commit{oid}}}
        reviewThreads(first:50){pageInfo{hasNextPage endCursor} nodes{isResolved}}
        commits(last:1){nodes{commit{oid statusCheckRollup {
          state contexts(first:50) { pageInfo {hasNextPage} nodes {
            ... on CheckRun { name status conclusion }
            ... on StatusContext { context state }
          }}
        }}}}
      }
    }
  } }
}`;

const moreReviewsQuery = `query($id:ID!, $number:Int!, $reviews:Boolean!, $threads:Boolean!,
  $reviewCursor:String, $threadCursor:String) {
  node(id:$id) { ... on Repository {
    id nameWithOwner
    pullRequest(number:$number) {
      number state updatedAt headRefOid baseRefOid baseRef { name target { oid } }
      latestOpinionatedReviews(first:100,after:$reviewCursor) @include(if:$reviews) {
        pageInfo { hasNextPage endCursor }
        nodes { state commit { oid } }
      }
      reviewThreads(first:100,after:$threadCursor) @include(if:$threads) {
        pageInfo { hasNextPage endCursor }
        nodes { isResolved }
      }
    }
  } }
}`;

const reviewPage = z.object({
  nodes: z.array(z.unknown()).max(100),
  pageInfo: z.object({ hasNextPage: z.boolean(), endCursor: githubInput.shape.cursor.nullable() }),
});
type ReviewPage = z.infer<typeof reviewPage>;
export const REVIEW_FOLLOWUPS = 4;

function appendPage(previous: ReviewPage, raw: unknown) {
  const next = reviewPage.parse(raw);
  if (!next.nodes.length) throw new Error("Empty review continuation");
  return { nodes: [...previous.nodes, ...next.nodes], pageInfo: next.pageInfo };
}

// Keep the original hasNextPage markers unless the entire continuation
// succeeds. A failure must not invalidate unrelated pulls or clear a blocker.
async function completeReviews(pinned: NonNullable<Awaited<ReturnType<typeof pinnedReader>>>,
  node: Row, affected: Set<number>) {
  const changes = object(node.changes);
  if (!Array.isArray(changes.nodes) || changes.nodes.length > 25) return;
  const { read, repo, token } = pinned;
  let remaining = 12; // Shared across pulls, under the same deadline as discovery.
  for (const [index, raw] of changes.nodes.entries()) {
    if (!remaining) break;
    if (affected.has(index)) continue;
    try {
      const pull = object(raw);
      let reviews = reviewPage.parse(pull.latestOpinionatedReviews);
      let threads = reviewPage.parse(pull.reviewThreads);
      if (!reviews.pageInfo.hasNextPage && !threads.pageInfo.hasNextPage) continue;
      if (!githubInput.shape.number.unwrap().safeParse(pull.number).success || pull.state !== "OPEN"
        || typeof pull.updatedAt !== "string" || !pull.updatedAt
        || !githubInput.shape.sha.unwrap().safeParse(pull.headRefOid).success
        || !githubInput.shape.sha.unwrap().safeParse(pull.baseRefOid).success) continue;
      const base = livePullBase.parse(pull.baseRef);
      const seen = new Set<string>();
      for (let round = 0; round < REVIEW_FOLLOWUPS && remaining; round++) {
        const moreReviews = reviews.pageInfo.hasNextPage, moreThreads = threads.pageInfo.hasNextPage;
        const reviewCursor = moreReviews ? reviews.pageInfo.endCursor : null;
        const threadCursor = moreThreads ? threads.pageInfo.endCursor : null;
        if ((moreReviews && !reviewCursor) || (moreThreads && !threadCursor)
          || (reviewCursor && seen.has("r:" + reviewCursor)) || (threadCursor && seen.has("t:" + threadCursor))) break;
        if (reviewCursor) seen.add("r:" + reviewCursor);
        if (threadCursor) seen.add("t:" + threadCursor);
        remaining--;
        const result = object(await read("", { query: moreReviewsQuery, variables: {
          id: repo.node_id, number: pull.number, reviews: moreReviews, threads: moreThreads, reviewCursor, threadCursor,
        } }));
        if (result.errors) break;
        const repository = object(object(result.data).node);
        if (repository.id !== repo.node_id || repository.nameWithOwner !== repo.full_name) break;
        const next = object(repository.pullRequest);
        const nextBase = livePullBase.parse(next.baseRef);
        if (nextBase.name !== base.name || nextBase.target.oid !== base.target.oid
          || next.number !== pull.number || next.state !== "OPEN" || next.headRefOid !== pull.headRefOid
          || next.baseRefOid !== pull.baseRefOid || next.updatedAt !== pull.updatedAt
          || !token || JSON.stringify(next).includes(token)) break;
        if (moreReviews) reviews = appendPage(reviews, next.latestOpinionatedReviews);
        if (moreThreads) threads = appendPage(threads, next.reviewThreads);
        if (!reviews.pageInfo.hasNextPage && !threads.pageInfo.hasNextPage) {
          pull.latestOpinionatedReviews = reviews;
          pull.reviewThreads = threads;
          break;
        }
      }
    } catch {
      // Original incomplete or malformed connections remain visible to the scanner.
    }
  }
}

// GitHub Actions has app ID 15368 on github.com. Filter at the source so
// unrelated check providers do not consume the bounded suite page.
// Review branches can accumulate more than 50 checks across CI runs.
export const BRANCH_CHECK_LIMIT = 100;
const branchesQuery = `query($id:ID!,$after:String) {
  node(id:$id) { ... on Repository {
    id nameWithOwner
    main:ref(qualifiedName:"refs/heads/main") {target{oid}}
    changes:refs(refPrefix:"refs/heads/",query:"review/",first:25,after:$after,orderBy:{field:ALPHABETICAL,direction:ASC}) {
      pageInfo { hasNextPage endCursor }
      nodes {
        name prefix
        compare(headRef:"refs/heads/main"){aheadBy behindBy headTarget{oid} baseTarget{oid}}
        target { ... on Commit { oid
          checkSuites(first:25,filterBy:{appId:15368}) {
            totalCount pageInfo {hasNextPage}
            nodes {status conclusion branch{name} commit{oid}}
          }
          statusCheckRollup {
            state contexts(first:${BRANCH_CHECK_LIMIT}) { pageInfo {hasNextPage} nodes {
              ... on CheckRun { name status conclusion }
              ... on StatusContext { context state }
            }}
          }
        } }
      }
    }
  } }
}`;

/** Internal scanner only. Project fields before persistence or delivery. */
export async function readWatchPage(github: TaskGithub, scope: Repo & { workflow: "pulls" | "branches" | "closures" }, after?: string) {
  try {
    const pinned = await pinnedReader(github, scope);
    if (!pinned) return { error: "github_repo_mismatch" };
    const { read, repo, token } = pinned;
    if (!token) return { error: "github_connection_required" };
    if (typeof repo.node_id !== "string" || !repo.node_id) return { error: "github_node_missing" };
    const result = object(await read("", {
      query: scope.workflow === "pulls" ? pullsQuery : scope.workflow === "closures" ? closuresQuery : branchesQuery,
      variables: { id: repo.node_id, after },
    }));
    // GraphQL can return data with per-field errors. Never return provider
    // error text. Preserve unaffected rows and mark incomplete data.
    if (!result.data) return { error: "github_graphql_unavailable" };
    const node = object(object(result.data).node);
    if (node.id !== repo.node_id || node.nameWithOwner !== repo.full_name) return { error: "github_repo_mismatch" };
    if (JSON.stringify(node).includes(token)) return { error: "github_invalid_response" };
    const affected = new Set<number>();
    if (Array.isArray(result.errors)) {
      for (const detail of result.errors) {
        const path = detail?.path;
        if (!Array.isArray(path) || path[0] !== "node" || path[1] !== "changes" || path[2] !== "nodes"
          || !Number.isInteger(path[3]) || path[3] < 0 || path[3] >= 25) return { node, affected: null };
        // The watcher ignores suites when a rollup exists. A field error in
        // that unused fallback must not discard the authoritative observation.
        if (scope.workflow === "branches" && path[4] === "target" && path[5] === "checkSuites") {
          const rows = z.object({ nodes: z.array(z.unknown()) }).safeParse(node.changes);
          const hasRollup = z.object({ target: z.object({ statusCheckRollup: z.object({}) }) });
          if (rows.success && hasRollup.safeParse(rows.data.nodes[path[3]]).success) continue;
        }
        affected.add(path[3]);
      }
    } else if (result.errors) return { node, affected: null };
    if (scope.workflow === "pulls") await completeReviews(pinned, node, affected);
    return { node, affected };
  } catch (error) {
    return { error: readFailureCode(error) };
  }
}
