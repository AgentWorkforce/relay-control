import { GithubReadError, type CheckRunFact, type GithubReader, type PullFacts, type RequiredCheck, type ReviewFact,
  type StatusFact } from "./github.js";
import { logDependencyFailed } from "./observe.js";
import { GITHUB_CONDITIONS, PR_TARGET, repoPart, type Action, type Condition } from "./scope.js";

/**
 * Structured conditions, checked live at redeem (§5.5), as Cloud's
 * lib/delegation/conditions.ts. Never cached: the point is the state of the PR
 * at the moment the agent acts.
 */
const pullAdvice = {
  installation_unresolved: "Control could not obtain the workspace GitHub connection token. Check the connection and repository coverage.",
  pull_not_found: "GitHub returned 404. Check the PR number and repository access. An issue number is not a pull request.",
  unavailable: "Control could not read the pull request. Check GitHub access and availability before retrying.",
};
export type PullDiagnostic = { stage: "github_pull"; code: keyof typeof pullAdvice; message: string };

function pullDiagnostic(error: GithubReadError | null): PullDiagnostic {
  const code = error?.step === "connection_token" ? "installation_unresolved"
    : error?.step === "pull" && error.status === 404 && error.reason === "github_no_access" ? "pull_not_found" : "unavailable";
  return { stage: "github_pull", code, message: pullAdvice[code] };
}

export type ConditionVerdict =
  /** `headSha`: the PR head every GitHub condition was judged on, when one was. */
  | { kind: "met"; headSha?: string }
  | { kind: "unmet"; unmet: Condition[] }
  /**
   * Not judged, so refused. `condition_unavailable`: this install has no
   * reader, the target names no PR, or the PR moved while it was read (retry).
   */
  | { kind: "unavailable"; reason: "condition_unavailable" | "github_no_access" | "github_unavailable"; diagnostic?: PullDiagnostic };

const PASSING = new Set(["success", "neutral", "skipped"]);
const passing = (run: CheckRunFact) => run.status === "completed" && PASSING.has(run.conclusion ?? "");
const success = (status: StatusFact) => status.state === "success";

/** The latest status of each context: GitHub keeps every one ever posted. Ordered by update time, then id. */
export function latestStatuses(statuses: readonly StatusFact[]): StatusFact[] {
  const latest = new Map<string, StatusFact>();
  for (const status of statuses) {
    const held = latest.get(status.context);
    const at = Date.parse(status.updatedAt ?? "") || 0, heldAt = Date.parse(held?.updatedAt ?? "") || 0;
    if (!held || at > heldAt || (at === heldAt && (status.id ?? 0) >= (held.id ?? 0))) latest.set(status.context, status);
  }
  return [...latest.values()];
}

type Results = { runs: readonly CheckRunFact[]; statuses: readonly StatusFact[] };

/**
 * Every required check passed on the head, from the GitHub App it is pinned to
 * (a commit status names no app, so it counts only for an unpinned check), and
 * every result under a required name passes: a green one never masks a red one.
 * With none required, everything reported must pass and something must have
 * been reported. On the PR's test merge commit nothing needs to be reported,
 * but whatever is must pass too.
 */
export function ciGreen(input: Results & { required: readonly RequiredCheck[]; merge?: Results }): boolean {
  const head = { runs: input.runs, statuses: latestStatuses(input.statuses) };
  const merge = { runs: input.merge?.runs ?? [], statuses: latestStatuses(input.merge?.statuses ?? []) };
  const green = (results: Results) => results.runs.every(passing) && results.statuses.every(success);
  if (!input.required.length) return head.runs.length + head.statuses.length > 0 && green(head) && green(merge);
  return input.required.every(check => {
    const under = (results: Results) => ({
      runs: results.runs.filter(run => run.name === check.context && (check.appId === null || run.appId === check.appId)),
      statuses: results.statuses.filter(status => status.context === check.context) });
    const own = under(head);
    return green(own) && green(under(merge)) && own.runs.length + (check.appId === null ? own.statuses.length : 0) > 0;
  });
}

const PRIVILEGED = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);

/**
 * At least `min` approving reviews on the current head, and no outstanding
 * request for changes. Each reviewer's latest decisive review counts. Only an
 * approval from an owner, member or collaborator counts, never a bot's; a
 * request for changes from anyone blocks. `unknown`: enough people approved,
 * but too few are visibly members.
 */
export function reviewsApproved(reviews: readonly ReviewFact[], headSha: string, min: number): "yes" | "no" | "unknown" {
  const latest = new Map<string, ReviewFact>();
  for (const review of reviews) {
    if (review.login && review.state !== "COMMENTED" && review.state !== "PENDING") latest.set(review.login, review);
  }
  const decisive = [...latest.values()];
  if (decisive.some(review => review.state === "CHANGES_REQUESTED")) return "no";
  const approvals = decisive.filter(review => review.state === "APPROVED" && review.commitId === headSha && !review.bot);
  if (approvals.filter(review => PRIVILEGED.has(review.association)).length >= min) return "yes";
  return approvals.length >= min ? "unknown" : "no";
}

/**
 * Checks `conditions` for an action. GitHub is read only when one of them needs
 * it. `not_before` is judged first, so a too-early redeem spends no GitHub quota.
 */
export async function evaluateConditions(action: Pick<Action, "class" | "target">, conditions: readonly Condition[],
  github: (() => GithubReader) | undefined, now: Date): Promise<ConditionVerdict> {
  const early = conditions.filter(condition => condition.type === "not_before" && now.getTime() < Date.parse(condition.at));
  if (early.length) return { kind: "unmet", unmet: early };
  if (!conditions.some(condition => GITHUB_CONDITIONS.has(condition.type))) return { kind: "met" };
  const target = repoPart(action);
  if (!github || !PR_TARGET.test(target)) return { kind: "unavailable", reason: "condition_unavailable" };
  const [repo, id] = target.split("#") as [string, string];
  let initialRead = true;
  try {
    const reader = github();
    const pull = await reader.pull(repo, Number(id));
    initialRead = false;
    const unmet: Condition[] = [];
    for (const condition of conditions) {
      if (!await holds(condition, reader, repo, Number(id), pull)) unmet.push(condition);
    }
    // A push or retarget after the first read, or a base that advanced (a new
    // test merge commit), must not be authorized under checks that ran before it.
    const latest = await reader.pull(repo, Number(id));
    if (latest.headSha !== pull.headSha || latest.baseRef !== pull.baseRef || latest.baseSha !== pull.baseSha ||
        latest.mergeSha !== pull.mergeSha) {
      logDependencyFailed("conditions", new Error("pull moved"), { action_class: action.class, step: "pull_moved" });
      return { kind: "unavailable", reason: "condition_unavailable" };
    }
    return unmet.length ? { kind: "unmet", unmet } : { kind: "met", headSha: pull.headSha };
  } catch (error) {
    const failed = error instanceof GithubReadError ? error : null;
    logDependencyFailed("conditions", error, { action_class: action.class, reason: failed?.reason ?? "github_unavailable",
      step: failed?.step });
    return { kind: "unavailable", reason: failed?.reason ?? "github_unavailable",
      ...(initialRead ? { diagnostic: pullDiagnostic(failed) } : {}) };
  }
}

async function holds(condition: Condition, reader: GithubReader, repo: string, id: number, pull: PullFacts): Promise<boolean> {
  switch (condition.type) {
    case "not_before":
      return true; // Judged before any read.
    case "head_sha":
      return pull.headSha === condition.sha;
    case "mergeable":
      // Null while GitHub is still computing it: not met yet.
      return pull.mergeable === true;
    case "reviews_approved": {
      const approved = reviewsApproved(await reader.reviews(repo, id), pull.headSha, condition.min);
      // Without a connection GitHub shows a private member as a contributor, so "not a member" was not established.
      if (approved === "unknown" && await reader.anonymous()) throw new GithubReadError("github_no_access", "review_association");
      return approved === "yes";
    }
    case "ci_green": {
      const none = Promise.resolve([]);
      const [required, runs, statuses, mergeRuns, mergeStatuses] = await Promise.all([
        reader.requiredChecks(repo, pull.baseRef), reader.checkRuns(repo, pull.headSha), reader.statuses(repo, pull.headSha),
        pull.mergeSha ? reader.checkRuns(repo, pull.mergeSha) : none, pull.mergeSha ? reader.statuses(repo, pull.mergeSha) : none,
      ]);
      return ciGreen({ required, runs, statuses, merge: { runs: mergeRuns, statuses: mergeStatuses } });
    }
  }
}
