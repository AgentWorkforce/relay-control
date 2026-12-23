/**
 * Relay Tasks PR and CI state (work-groups/2 M4), as Cloud's
 * relay-task-github.ts: a task's `pr_url` is read from GitHub before the task
 * write. `pr_state` comes from the pull request; `ci_state` from the head
 * commit's Check Runs, with commit statuses as the fallback. Any failure
 * answers `pr_state: null, ci_state: "unknown"`; it never fails the write.
 */
import { parsePullRequestUrl, type TASK_CI_STATES, type TASK_PR_STATES } from "./relay-task-input.js";

export type TaskGithub = {
  fetchImpl: typeof fetch;
  /** The workspace's GitHub connection token, or null for the public API. */
  token: (workspaceId: string) => Promise<string | null>;
};
type PrState = (typeof TASK_PR_STATES)[number];
type CiState = (typeof TASK_CI_STATES)[number];
export type CheckRunFact = { status: string; conclusion: string | null };
export type StatusFact = { context: string; state: string; updatedAt?: string | null; id?: number | null };

/** As Cloud's GitHub reader: never decide on a partial list. */
const MAX_PAGES = 10;
/** The whole read (token, pull request, check runs, statuses) has one deadline (as Cloud). */
export const TASK_PULL_REQUEST_TIMEOUT_MS = 4_000;

export function pullRequestState(pull: { state: string; draft?: boolean; merged?: boolean }): PrState | null {
  if (pull.merged) return "merged";
  if (pull.state === "closed") return "closed";
  if (pull.state === "open") return pull.draft ? "draft" : "open";
  return null;
}

const FAILING_CONCLUSIONS = new Set(["failure", "timed_out", "cancelled", "action_required", "startup_failure", "stale"]);
const PASSING_CONCLUSIONS = new Set(["success", "neutral", "skipped"]);

/** Check runs on the head commit: null when there are none to read. */
function checkRunsState(runs: CheckRunFact[]): CiState | null {
  if (runs.length === 0) return null;
  if (runs.some((run) => run.status === "completed" && FAILING_CONCLUSIONS.has(run.conclusion ?? ""))) return "failing";
  if (runs.some((run) => run.status !== "completed")) return "pending";
  return runs.every((run) => PASSING_CONCLUSIONS.has(run.conclusion ?? "")) ? "passing" : "unknown";
}

/** Commit statuses on the head commit, latest per context: null when there are none. */
function statusesState(statuses: StatusFact[]): CiState | null {
  const latest = new Map<string, StatusFact>();
  for (const status of statuses) {
    const prior = latest.get(status.context);
    const newer =
      !prior ||
      (status.updatedAt ?? "") > (prior.updatedAt ?? "") ||
      ((status.updatedAt ?? "") === (prior.updatedAt ?? "") && (status.id ?? 0) > (prior.id ?? 0));
    if (newer) latest.set(status.context, status);
  }
  const states = [...latest.values()].map((status) => status.state);
  if (states.length === 0) return null;
  if (states.some((state) => state === "failure" || state === "error")) return "failing";
  if (states.some((state) => state === "pending")) return "pending";
  return states.every((state) => state === "success") ? "passing" : "unknown";
}

/**
 * GitHub Check Runs are primary; commit statuses are the fallback when a head
 * has no check runs. A failing or pending commit status still holds back a
 * head whose check runs pass, because GitHub's own merge box counts both.
 */
export function ciState(runs: CheckRunFact[], statuses: StatusFact[]): CiState {
  const primary = checkRunsState(runs),
    fallback = statusesState(statuses);
  if (primary === null) return fallback ?? "unknown";
  if (primary === "failing" || fallback === "failing") return "failing";
  if (primary === "pending" || fallback === "pending") return "pending";
  return primary;
}

class GithubUnreadable extends Error {
  override name = "GithubUnreadable";
}
const record = (value: unknown): Record<string, unknown> =>
  value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};

/**
 * Reads pr_state and ci_state for a task's pull request through the
 * workspace's GitHub connection (else the public API). Never throws.
 */
export async function readTaskPullRequest(
  github: TaskGithub | undefined,
  workspaceId: string,
  url: string,
  options: { timeoutMs?: number } = {},
): Promise<{ prState: PrState | null; ciState: CiState }> {
  const target = parsePullRequestUrl(url);
  if (!target || !github) return { prState: null, ciState: "unknown" };
  const deadline = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      deadline.abort();
      reject(new GithubUnreadable("timeout"));
    }, options.timeoutMs ?? TASK_PULL_REQUEST_TIMEOUT_MS);
  });
  try {
    const work = readWithin(github, workspaceId, target, deadline.signal);
    work.catch(() => undefined);
    return await Promise.race([work, expired]);
  } catch (error) {
    console.warn("[relay-tasks] pull_request_unreadable", { type: error instanceof Error ? error.name : "unknown" });
    return { prState: null, ciState: "unknown" };
  } finally {
    clearTimeout(timer);
  }
}

async function readWithin(
  github: TaskGithub,
  workspaceId: string,
  target: { owner: string; repo: string; number: number },
  signal: AbortSignal,
): Promise<{ prState: PrState | null; ciState: CiState }> {
  {
    let token: string | null = null;
    try {
      token = await github.token(workspaceId);
    } catch {
      token = null;
    }
    const base = `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}`;
    const get = async (path: string): Promise<unknown> => {
      const response = await github.fetchImpl(base + path, {
        headers: {
          accept: "application/vnd.github+json",
          "user-agent": "relay-control",
          "x-github-api-version": "2022-11-28",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        redirect: "manual",
        signal,
      });
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        throw new GithubUnreadable(path);
      }
      return response.json();
    };
    const pages = async <T>(path: string, pick: (body: unknown) => unknown[], map: (item: Record<string, unknown>) => T) => {
      const out: T[] = [];
      for (let page = 1; page <= MAX_PAGES; page += 1) {
        const items = pick(await get(`${path}?per_page=100&page=${page}`));
        out.push(...items.map((item) => map(record(item))));
        if (items.length < 100) return out;
      }
      throw new GithubUnreadable(`${path}:too_many_pages`);
    };
    const body = record(await get(`/pulls/${target.number}`));
    const headSha = record(body.head).sha;
    if (typeof headSha !== "string") throw new GithubUnreadable("pull");
    const pull = {
      state: String(body.state ?? ""),
      ...(typeof body.draft === "boolean" ? { draft: body.draft } : {}),
      ...(typeof body.merged === "boolean" ? { merged: body.merged } : {}),
    };
    const sha = encodeURIComponent(headSha);
    const [runs, statuses] = await Promise.all([
      pages(
        `/commits/${sha}/check-runs`,
        (value) => {
          const runs = record(value).check_runs;
          return Array.isArray(runs) ? runs : [];
        },
        (item): CheckRunFact => ({
          status: String(item.status ?? ""),
          conclusion: typeof item.conclusion === "string" ? item.conclusion : null,
        }),
      ),
      pages(
        `/commits/${sha}/status`,
        (value) => {
          const items = record(value).statuses;
          return Array.isArray(items) ? items : [];
        },
        (item): StatusFact => ({
          context: String(item.context ?? ""),
          state: String(item.state ?? ""),
          updatedAt:
            typeof item.updated_at === "string"
              ? item.updated_at
              : typeof item.created_at === "string"
                ? item.created_at
                : null,
          id: typeof item.id === "number" ? item.id : null,
        }),
      ),
    ]);
    return { prState: pullRequestState(pull), ciState: ciState(runs, statuses) };
  }
}
