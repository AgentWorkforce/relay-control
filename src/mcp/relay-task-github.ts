/**
 * Relay Tasks PR and CI state (work-groups/2 M4), as Cloud: a task's `pr_url`
 * is read from GitHub when the task is written. `pr_state` comes from the pull
 * request; `ci_state` from the head commit's Check Runs, falling back to the
 * commit's combined status when it has no check runs. Any failure answers
 * `unknown`; it never fails the task write.
 */

export type TaskGithub = {
  fetchImpl: typeof fetch;
  /** The workspace's GitHub connection token, or null for the public API. */
  token: (workspaceId: string) => Promise<string | null>;
};
export type PrState = "open" | "draft" | "merged" | "closed";
export type CiState = "pending" | "passing" | "failing" | "unknown";

const PR_URL = /^https:\/\/github\.com\/([A-Za-z0-9-]{1,39})\/([A-Za-z0-9._-]{1,100})\/pull\/([1-9][0-9]{0,9})(?:[/?#].*)?$/;
const FAILED_CONCLUSIONS = new Set(["failure", "timed_out", "cancelled", "action_required", "startup_failure"]);
const PASSED_CONCLUSIONS = new Set(["success", "neutral", "skipped"]);

export function parsePrUrl(url: string): { owner: string; repo: string; number: string } | null {
  const match = PR_URL.exec(url);
  return match ? { owner: match[1]!, repo: match[2]!, number: match[3]! } : null;
}

/** Check Runs are authoritative when present: any failure fails, then anything unfinished is pending. */
export function ciFromCheckRuns(runs: Array<{ status?: unknown; conclusion?: unknown }>): CiState | null {
  if (!runs.length) return null;
  if (runs.some(run => run.status === "completed" && FAILED_CONCLUSIONS.has(String(run.conclusion)))) return "failing";
  if (runs.some(run => run.status !== "completed")) return "pending";
  return runs.every(run => PASSED_CONCLUSIONS.has(String(run.conclusion))) ? "passing" : "unknown";
}

/** The combined commit status: only a commit with at least one status has an answer. */
export function ciFromCombinedStatus(body: { state?: unknown; total_count?: unknown; statuses?: unknown }): CiState {
  const count = typeof body.total_count === "number" ? body.total_count : Array.isArray(body.statuses) ? body.statuses.length : 0;
  if (!count) return "unknown";
  if (body.state === "success") return "passing";
  if (body.state === "failure" || body.state === "error") return "failing";
  return body.state === "pending" ? "pending" : "unknown";
}

export function prStateFrom(body: Record<string, unknown>): PrState | null {
  if (body.merged === true || (typeof body.merged_at === "string" && body.merged_at)) return "merged";
  if (body.state === "closed") return "closed";
  if (body.state !== "open") return null;
  return body.draft === true ? "draft" : "open";
}

/** `pr_state` null and `ci_state` unknown when the URL is not a GitHub pull request or GitHub cannot answer. */
export async function readPullRequest(github: TaskGithub | undefined, workspaceId: string, url: string | null):
  Promise<{ pr_state: PrState | null; ci_state: CiState | null }> {
  if (!url) return { pr_state: null, ci_state: null };
  const pr = parsePrUrl(url);
  if (!pr || !github) return { pr_state: null, ci_state: "unknown" };
  let token: string | null = null;
  try { token = await github.token(workspaceId); } catch { token = null; }
  const base = `https://api.github.com/repos/${encodeURIComponent(pr.owner)}/${encodeURIComponent(pr.repo)}`;
  const get = async (path: string): Promise<Record<string, unknown> | null> => {
    try {
      const response = await github.fetchImpl(base + path, {
        headers: { accept: "application/vnd.github+json", "user-agent": "relay-control", "x-github-api-version": "2022-11-28",
          ...(token ? { authorization: `Bearer ${token}` } : {}) },
        redirect: "manual", signal: AbortSignal.timeout(10_000),
      });
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        return null;
      }
      const body = await response.json().catch(() => null) as unknown;
      return body && typeof body === "object" && !Array.isArray(body) ? body as Record<string, unknown> : null;
    } catch {
      return null;
    }
  };
  const pull = await get(`/pulls/${pr.number}`);
  if (!pull) return { pr_state: null, ci_state: "unknown" };
  const pr_state = prStateFrom(pull);
  const sha = (pull.head as Record<string, unknown> | undefined)?.sha;
  if (typeof sha !== "string" || !/^[0-9a-f]{40}$/i.test(sha)) return { pr_state, ci_state: "unknown" };
  const checks = await get(`/commits/${sha}/check-runs?per_page=100`);
  const fromChecks = checks && Array.isArray(checks.check_runs)
    ? ciFromCheckRuns(checks.check_runs as Array<{ status?: unknown; conclusion?: unknown }>) : null;
  if (fromChecks) return { pr_state, ci_state: fromChecks };
  const status = await get(`/commits/${sha}/status`);
  return { pr_state, ci_state: status ? ciFromCombinedStatus(status) : "unknown" };
}
