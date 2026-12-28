import { drainBody } from "../drain-body.js";

/**
 * GitHub reads for structured PR conditions (§5.5), the twin of the part of
 * Cloud's lib/delegation/github.ts that conditions use. Reads go through the
 * workspace's GitHub connection when it has one, else GitHub's public API
 * (public repositories only), as gate registration does. Every failure throws
 * GithubReadError, so a condition that was not read never counts as met.
 */

/**
 * `github_no_access`: GitHub answered that this caller may not see it (a
 * private repository with no connection, one the connection does not cover, or
 * a refused token). Retrying does not help; the connection needs fixing.
 * `github_unavailable`: an outage, a timeout or a rate limit. Retry.
 */
export type GithubReadFailure = "github_no_access" | "github_unavailable";

export class GithubReadError extends Error {
  /** `step` is a fixed name, never a request path, a body or a token. */
  constructor(readonly reason: GithubReadFailure, readonly step: string, readonly status?: number) {
    super(`GitHub read failed: ${step}`);
    this.name = "GithubReadError";
  }
}

export type PullFacts = {
  baseRef: string;
  baseSha: string | null;
  headSha: string;
  mergeable: boolean | null;
  /** GitHub's test merge commit of the PR into its base; null when GitHub has none yet. */
  mergeSha: string | null;
};
export type CheckRunFact = { name: string; status: string; conclusion: string | null; appId: number | null };
/** A required check, and the GitHub App that must provide it (null: any source). */
export type RequiredCheck = { context: string; appId: number | null };
export type StatusFact = { context: string; state: string; updatedAt: string | null; id: number | null };
/** `association` is GitHub's `author_association`; `bot` is a Bot account. */
export type ReviewFact = { login: string; state: string; commitId: string | null; association: string; bot: boolean };

export type GithubReader = {
  /** True when no connection is used: GitHub then hides private organization memberships. */
  anonymous(): Promise<boolean>;
  pull(repo: string, number: number): Promise<PullFacts>;
  /** Required status checks on a branch (classic protection and rulesets); empty when none. */
  requiredChecks(repo: string, branch: string): Promise<RequiredCheck[]>;
  checkRuns(repo: string, sha: string): Promise<CheckRunFact[]>;
  statuses(repo: string, sha: string): Promise<StatusFact[]>;
  reviews(repo: string, number: number): Promise<ReviewFact[]>;
};

/** One deadline for all the GitHub requests of one redeem. */
export const GITHUB_READ_TIMEOUT_MS = 10_000;
const MAX_PAGES = 10;

const record = (value: unknown): Record<string, unknown> =>
  value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
const text = (value: unknown): string | null => typeof value === "string" && value ? value : null;
/** A list GitHub did not send is a failed read, never an empty list. */
const list = (value: unknown, step: string): unknown[] => {
  if (!Array.isArray(value)) throw new GithubReadError("github_unavailable", step);
  return value;
};
const PLAN_LIMIT = /^Upgrade to GitHub \w+ or make this repository public to enable this feature\.$/u;

/**
 * A reader for one redeem: the token is asked for once and nothing is cached
 * beyond it. `token` answers null when the workspace has no GitHub connection,
 * and throws when the connection cannot give one (never a public fallback).
 */
export function createGithubReader(input: { fetchImpl: typeof fetch; token: () => Promise<string | null>;
  timeoutMs?: number }): GithubReader {
  let asked: Promise<string | null> | undefined;
  let signal: AbortSignal | undefined;
  const bearer = () => asked ??= input.token().catch(() => {
    throw new GithubReadError("github_unavailable", "connection_token");
  });

  /** `planLimited` is answered when the repository's plan has no such feature, where the caller allows it. */
  async function get(path: string, step: string, planLimited?: unknown): Promise<unknown> {
    const token = await bearer();
    signal ??= AbortSignal.timeout(input.timeoutMs ?? GITHUB_READ_TIMEOUT_MS);
    let response: Response;
    try {
      response = await input.fetchImpl(`https://api.github.com${path}`, {
        headers: { accept: "application/vnd.github+json", "user-agent": "relay-control", "x-github-api-version": "2022-11-28",
          ...(token ? { authorization: `Bearer ${token}` } : {}) },
        redirect: "manual", signal,
      });
    } catch {
      throw new GithubReadError("github_unavailable", step);
    }
    if (!response.ok) {
      const { status, headers } = response;
      if (status === 403 && planLimited !== undefined) {
        const message = record(await response.json().catch(() => null)).message;
        if (typeof message === "string" && PLAN_LIMIT.test(message)) return planLimited;
      }
      await drainBody(response, "delegation.github_condition");
      // GitHub answers a rate limit as 403 too: that is an outage, not a missing permission.
      const limited = status === 429 || headers.get("x-ratelimit-remaining") === "0" || headers.has("retry-after");
      throw new GithubReadError(!limited && (status === 401 || status === 403 || status === 404)
        ? "github_no_access" : "github_unavailable", step, status);
    }
    try {
      return await response.json();
    } catch {
      throw new GithubReadError("github_unavailable", step);
    }
  }

  async function pages<T>(path: string, step: string, pick: (body: unknown) => unknown, map: (item: Record<string, unknown>) => T,
    planLimited?: unknown): Promise<T[]> {
    const out: T[] = [];
    for (let page = 1; page <= MAX_PAGES; page += 1) {
      const items = list(pick(await get(`${path}?per_page=100&page=${page}`, step, planLimited)), step);
      out.push(...items.map(item => map(record(item))));
      if (items.length < 100) return out;
    }
    // Too long to read completely: never decide on a partial list.
    throw new GithubReadError("github_unavailable", `${step}:too_many_pages`);
  }

  const base = (repo: string) => `/repos/${repo.split("/").map(encodeURIComponent).join("/")}`;

  return {
    async anonymous() {
      return await bearer() === null;
    },
    async pull(repo, number) {
      const body = record(await get(`${base(repo)}/pulls/${number}`, "pull"));
      const baseRef = text(record(body.base).ref), headSha = text(record(body.head).sha);
      if (!baseRef || !headSha) throw new GithubReadError("github_unavailable", "pull");
      return { baseRef, headSha, baseSha: text(record(body.base).sha), mergeSha: text(body.merge_commit_sha),
        mergeable: typeof body.mergeable === "boolean" ? body.mergeable : null };
    },
    async requiredChecks(repo, branch) {
      const encoded = encodeURIComponent(branch);
      const [branchBody, rules] = await Promise.all([
        get(`${base(repo)}/branches/${encoded}`, "branch"),
        // A plan without rulesets (403 "Upgrade to GitHub ...") has no rules.
        pages(`${base(repo)}/rules/branches/${encoded}`, "branch_rules", body => body, item => item, []),
      ]);
      const branchFacts = record(branchBody), protection = record(branchFacts.protection);
      if (typeof branchFacts.protected !== "boolean" ||
          // Protected, but GitHub did not say by what: never read as "nothing required".
          (branchFacts.protected && typeof protection.enabled !== "boolean") ||
          (protection.enabled === true && !Object.hasOwn(protection, "required_status_checks"))) {
        throw new GithubReadError("github_unavailable", "branch");
      }
      const classic = record(protection.required_status_checks);
      const appOf = (value: unknown) => typeof value === "number" && value > 0 ? value : null;
      const checks = new Map<string, RequiredCheck>();
      const add = (context: unknown, appId: number | null) => {
        if (typeof context === "string") checks.set(`${context}\u0000${appId ?? ""}`, { context, appId });
      };
      const pinned = new Set<unknown>();
      for (const check of Array.isArray(classic.checks) ? classic.checks.map(record) : []) {
        add(check.context, appOf(check.app_id));
        pinned.add(check.context);
      }
      for (const context of Array.isArray(classic.contexts) ? classic.contexts : []) {
        if (!pinned.has(context)) add(context, null);
      }
      for (const rule of rules) {
        if (rule.type !== "required_status_checks") continue;
        for (const check of list(record(rule.parameters).required_status_checks, "branch_rules").map(record)) {
          add(check.context, appOf(check.integration_id));
        }
      }
      return [...checks.values()];
    },
    checkRuns(repo, sha) {
      return pages(`${base(repo)}/commits/${sha}/check-runs`, "check_runs", body => record(body).check_runs, item => ({
        name: String(item.name ?? ""), status: String(item.status ?? ""), conclusion: text(item.conclusion),
        appId: typeof record(item.app).id === "number" ? record(item.app).id as number : null }));
    },
    statuses(repo, sha) {
      return pages(`${base(repo)}/commits/${sha}/status`, "statuses", body => record(body).statuses, item => ({
        context: String(item.context ?? ""), state: String(item.state ?? ""),
        updatedAt: text(item.updated_at) ?? text(item.created_at), id: typeof item.id === "number" ? item.id : null }));
    },
    reviews(repo, number) {
      return pages(`${base(repo)}/pulls/${number}/reviews`, "reviews", body => body, item => ({
        login: String(record(item.user).login ?? "").toLowerCase(), state: String(item.state ?? ""), commitId: text(item.commit_id),
        association: text(item.author_association) ?? "NONE", bot: record(item.user).type === "Bot" }));
    },
  };
}
