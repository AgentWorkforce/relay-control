import { z } from "zod";

const sha = z.string().regex(/^[a-f0-9]{40}$/);
const oid = z.object({ oid: sha });
const commit = oid.extend({ tree: oid });
const ref = z.object({ prefix: z.literal("refs/heads/"), name: z.string(), target: oid });
const count = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const comparison = z.object({ aheadBy: count, behindBy: count, headTarget: oid, baseTarget: oid });
const node = z.object({
  id: z.string(), nameWithOwner: z.string(),
  source: ref.extend({ target: commit, compare: comparison }),
  base: ref,
  snapshot: commit.extend({ parents: z.object({ totalCount: z.literal(1), nodes: z.tuple([oid]) }) }),
});
const workflows = {
  "Desktop CI": ".github/workflows/desktop-ci.yml",
  "Agent CI": ".github/workflows/agent-ci.yml",
  "Mobile CI": ".github/workflows/mobile-ci.yml",
};
const repo = z.object({ id: count.positive(), full_name: z.string() });
const runSchema = z.object({
  id: count.positive(), workflow_id: count.positive(), run_attempt: count.positive(), path: z.string(),
  name: z.enum(["Desktop CI", "Agent CI", "Mobile CI"]), event: z.literal("workflow_dispatch"),
  repository: repo, head_repository: repo, head_branch: z.string(), head_sha: sha,
  head_commit: z.object({ id: sha, tree_id: sha, message: z.string() }),
  status: z.enum(["requested", "waiting", "pending", "queued", "in_progress", "completed"]),
  conclusion: z.enum(["success", "failure", "cancelled", "skipped", "timed_out", "action_required",
    "neutral", "stale", "startup_failure"]).nullable(),
});

const query = `
query($id:ID!, $branch:String!, $base:String!, $snapshot:GitObjectID!) {
  node(id:$id) { ... on Repository {
    id nameWithOwner
    source:ref(qualifiedName:$branch) {
      prefix name target { ... on Commit { oid tree { oid } } }
      compare(headRef:$base) { aheadBy behindBy headTarget {oid} baseTarget {oid} }
    }
    base:ref(qualifiedName:$base) { prefix name target {oid} }
    snapshot:object(oid:$snapshot) {
      ... on Commit { oid tree {oid} parents(first:2) {totalCount nodes {oid}} }
    }
  }}
}
`;

type Request = { number: number; branch: string; sha: string; baseBranch: "main" | "alpha" };

// The snapshot ref can be deleted. Verify the immutable commit, the run's
// recorded tree and its parent against the live review ref in one query.
export async function reviewSnapshot(read: (path: string, query?: Record<string, unknown>) => Promise<unknown>,
  pinned: Record<string, unknown>, token: string, request: Request) {
  if (!token || typeof pinned.node_id !== "string" || !pinned.node_id) throw Error();
  const run = runSchema.parse(await read("/actions/runs/" + request.number));
  if (run.id !== request.number || run.path !== workflows[run.name] ||
      [run.repository, run.head_repository].some(r => r.id !== pinned.id || r.full_name !== pinned.full_name) ||
      run.head_branch !== "ci/" + run.head_sha.slice(0, 12) || run.head_commit.id !== run.head_sha ||
      run.head_commit.message.trimEnd() !== "CI snapshot (flows/ci.flow.ts)" ||
      (run.status === "completed") !== (run.conclusion !== null)) throw Error();

  const variables = { id: pinned.node_id, branch: "refs/heads/" + request.branch,
    base: "refs/heads/" + request.baseBranch, snapshot: run.head_sha };
  const result = z.object({ errors: z.never().optional(), data: z.object({ node }) })
    .parse(await read("", { query, variables })).data.node;
  const { source, base, snapshot } = result;
  const head = source.target.oid;
  const tree = source.target.tree.oid;
  if (result.id !== pinned.node_id || result.nameWithOwner !== pinned.full_name ||
      base.name !== request.baseBranch || source.name !== request.branch || head !== request.sha ||
      source.compare.baseTarget.oid !== head || source.compare.headTarget.oid !== base.target.oid ||
      snapshot.oid !== run.head_sha || snapshot.parents.nodes[0].oid !== head || snapshot.oid === head ||
      tree !== snapshot.tree.oid || tree !== run.head_commit.tree_id ||
      [head, tree, snapshot.oid, base.target.oid].some(id => id.includes(token))) throw Error();

  return { head, snapshot: snapshot.oid, tree, baseBranch: request.baseBranch, base: base.target.oid,
    commitsBehind: source.compare.aheadBy, commitsAhead: source.compare.behindBy,
    workflowId: run.workflow_id, workflow: run.name, run: run.id, attempt: run.run_attempt,
    status: run.status, conclusion: run.conclusion };
}
