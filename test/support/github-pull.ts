/** GitHub's REST API for one pull request, `acme/web#7`, as PR conditions read it. Tests change the fields. */
export const HEAD = "a".repeat(40);
const MERGE = "c".repeat(40);

export function githubPull() {
  const state = {
    /** Private: 404 to a request without this token, as GitHub answers. Null: public. */
    privateToken: null as string | null,
    /** Status for every request; 200 answers normally. */
    status: 200, headers: {} as Record<string, string>,
    pull: { state: "open", mergeable: true as boolean | null, merge_commit_sha: MERGE as string | null,
      head: { sha: HEAD }, base: { ref: "main", sha: "b".repeat(40) } },
    /** Overrides for one path suffix: a body, or a Response. */
    answers: new Map<string, () => unknown>(),
    required: [{ context: "build", app_id: 15368 as number | null }],
    runs: [{ name: "build", status: "completed", conclusion: "success" as string | null, app: { id: 15368 } }],
    mergeRuns: [] as unknown[],
    statuses: [] as unknown[],
    reviews: [{ user: { login: "Reviewer", type: "User" }, state: "APPROVED", commit_id: HEAD, author_association: "MEMBER" }],
    calls: [] as Array<{ path: string; authorization: string | null }>,
  };
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    const authorization = new Headers(init?.headers).get("authorization");
    state.calls.push({ path: url.pathname, authorization });
    if (url.origin !== "https://api.github.com") throw new Error(`unexpected origin ${url.origin}`);
    if (state.status !== 200) return Response.json({ message: "failed" }, { status: state.status, headers: state.headers });
    const path = url.pathname.replace("/repos/acme/web", "");
    if (state.privateToken && authorization !== `Bearer ${state.privateToken}`) return Response.json({ message: "Not Found" }, { status: 404 });
    const body = state.answers.has(path) ? state.answers.get(path)!() : ({
      "/pulls/7": state.pull,
      "/pulls/7/reviews": state.reviews,
      "/branches/main": { protected: true, protection: { enabled: true,
        required_status_checks: { contexts: state.required.map(check => check.context), checks: state.required } } },
      "/rules/branches/main": [],
      [`/commits/${HEAD}/check-runs`]: { check_runs: state.runs },
      [`/commits/${HEAD}/status`]: { statuses: state.statuses },
      [`/commits/${MERGE}/check-runs`]: { check_runs: state.mergeRuns },
      [`/commits/${MERGE}/status`]: { statuses: [] },
    } as Record<string, unknown>)[path];
    if (body instanceof Response) return body;
    return body === undefined ? Response.json({ message: "Not Found" }, { status: 404 }) : Response.json(body);
  }) as typeof fetch;
  return { state, fetchImpl, mergeSha: MERGE };
}
