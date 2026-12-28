import { z } from "zod";
import type { McpContext } from "../mcp/context.js";
import type { ShepherdBinding } from "./bindings.js";
import { triageEnabled } from "./event-triage.js";
import { pinnedReader } from "./github.js";

export const wakeEvidenceEnabled = (b: ShepherdBinding) => b.stagingWakeEvidence === true && triageEnabled(b);

// Interpret only literal commands on the stored, verified DM. No callback
// arguments, interpolated text, URLs, repo selectors or search expressions.
export function evidenceCommand(text: unknown): "pulls" | number | undefined {
  if (text === "shepherd pr status") return "pulls";
  if (typeof text !== "string" || !/^shepherd run [1-9][0-9]{0,15}$/.test(text)) return;
  const id = Number(text.slice("shepherd run ".length));
  if (Number.isSafeInteger(id) && text === "shepherd run " + id) return id;
}

type Reader = NonNullable<Awaited<ReturnType<typeof pinnedReader>>>;
const id = z.number().int().positive();
const page = z.object({ hasNextPage: z.boolean() });
const query = `query($id: ID!) {
  node(id:$id) { ... on Repository { id nameWithOwner
    pullRequests(first:100,states:[OPEN]) { totalCount pageInfo {hasNextPage}
      nodes { number state isDraft mergeable
        labels(first:50) { pageInfo {hasNextPage} nodes {name} }
        commits(last:1) { nodes { commit { statusCheckRollup {state} } } }
      }
    }
  } }
}`;
const rollup = z.object({ state: z.enum(["PENDING", "EXPECTED", "ERROR", "FAILURE", "SUCCESS"]) });
const pull = z.object({
  number: id,
  state: z.literal("OPEN"),
  isDraft: z.boolean(),
  mergeable: z.enum(["CONFLICTING", "MERGEABLE", "UNKNOWN"]),
  labels: z.object({ pageInfo: page, nodes: z.array(z.object({ name: z.string() })).max(50) }),
  commits: z.object({
    nodes: z.array(z.object({ commit: z.object({ statusCheckRollup: rollup.nullable() }) })).length(1),
  }),
});
const snapshot = z.object({
  errors: z.array(z.unknown()).max(0).optional(),
  data: z.object({
    node: z.object({
      id: z.string(),
      nameWithOwner: z.string(),
      pullRequests: z.object({
        totalCount: z.number().int().nonnegative(),
        pageInfo: page,
        nodes: z.array(pull).max(100),
      }),
    }),
  }),
});

async function pulls(reader: Reader, repo: string) {
  const nodeId = z.string().min(1).max(256).parse(reader.repo.node_id);
  const {
    data: { node },
  } = snapshot.parse(await reader.read("", { query, variables: { id: nodeId } }));
  if (node.id !== nodeId || node.nameWithOwner.toLowerCase() !== repo.toLowerCase()) throw Error();
  const { nodes, totalCount: open, pageInfo } = node.pullRequests;
  if (new Set(nodes.map((p) => p.number)).size !== nodes.length || open < nodes.length) throw Error();
  if (open !== nodes.length || pageInfo.hasNextPage || nodes.some((p) => p.labels.pageInfo.hasNextPage))
    return { status: "partial", open };
  const counts = { drafts: 0, held: 0, conflicts: 0, mergeabilityUnknown: 0 };
  const ci = { failing: 0, pending: 0, passing: 0, noRollup: 0 };
  for (const p of nodes) {
    if (p.isDraft) counts.drafts++;
    if (p.labels.nodes.some((l) => l.name.toLowerCase() === "merge-train:hold")) counts.held++;
    if (p.mergeable === "CONFLICTING") counts.conflicts++;
    if (p.mergeable === "UNKNOWN") counts.mergeabilityUnknown++;
    const state = p.commits.nodes[0]!.commit.statusCheckRollup?.state;
    if (!state) ci.noRollup++;
    else if (state === "FAILURE" || state === "ERROR") ci.failing++;
    else if (state === "SUCCESS") ci.passing++;
    else ci.pending++;
  }
  return { status: "complete", open, ...counts, ci };
}

const result = z.object({
  id,
  head_sha: z.string().regex(/^[0-9a-f]{40}$/),
  status: z.enum(["requested", "queued", "pending", "waiting", "in_progress", "completed"]),
  conclusion: z
    .enum([
      "success",
      "failure",
      "cancelled",
      "timed_out",
      "action_required",
      "neutral",
      "skipped",
      "stale",
      "startup_failure",
    ])
    .nullable(),
});
const run = result.extend({ run_attempt: id, repository: z.object({ id, full_name: z.string() }) });
const jobs = z.object({
  total_count: z.number().int().nonnegative(),
  jobs: z.array(result.extend({ run_id: id, run_attempt: id })).max(100),
});

async function workflow(reader: Reader, repo: string, runId: number) {
  const path = "/actions/runs/" + runId;
  const read = async () => {
    const r = run.parse(await reader.read(path));
    if (
      r.id !== runId ||
      r.repository.id !== reader.repo.id ||
      r.repository.full_name.toLowerCase() !== repo.toLowerCase() ||
      (r.status === "completed") !== !!r.conclusion
    )
      throw Error();
    return { runId, attempt: r.run_attempt, head: r.head_sha, state: r.status, conclusion: r.conclusion };
  };
  const current = await read();
  const page = jobs.parse(await reader.read(path + "/attempts/" + current.attempt + "/jobs?per_page=100"));
  if (
    page.jobs.some(
      (j) =>
        j.run_id !== runId ||
        j.run_attempt !== current.attempt ||
        j.head_sha !== current.head ||
        (j.status === "completed") !== !!j.conclusion,
    ) ||
    new Set(page.jobs.map((j) => j.id)).size !== page.jobs.length ||
    page.jobs.length > page.total_count ||
    JSON.stringify(current) !== JSON.stringify(await read())
  )
    throw Error();
  if (page.jobs.length !== page.total_count) return { status: "partial", ...current };
  const counts = { succeeded: 0, failed: 0, skipped: 0, cancelled: 0, pending: 0, other: 0 };
  for (const j of page.jobs) {
    switch (j.conclusion) {
      case "success":
        counts.succeeded++;
        break;
      case "failure":
      case "timed_out":
      case "startup_failure":
        counts.failed++;
        break;
      case "cancelled":
        counts.cancelled++;
        break;
      case "skipped":
        counts.skipped++;
        break;
      case null:
        counts.pending++;
        break;
      default:
        counts.other++;
    }
  }
  return { status: "complete", ...current, jobs: counts };
}

// No anonymous or workspace-token fallback. Share one four-second deadline
// across mint, pin, reads and response bodies. Never expose upstream errors.
export async function readWakeEvidence(context: McpContext, b: ShepherdBinding, command: "pulls" | number) {
  const { repoId, repo, workspaceId } = b;
  const pin = { repoId, repo, workspaceId };
  try {
    if (!wakeEvidenceEnabled(b) || context.workspace.id !== workspaceId) throw Error();
    const signal = AbortSignal.timeout(4000);
    const github = context.shepherdGithub?.(pin, signal);
    if (
      !github?.allowed ||
      (command !== "pulls" &&
        (!github.optionalReads.includes("actions") || !Number.isSafeInteger(command) || command <= 0))
    )
      throw Error();
    const reader = await pinnedReader(github, pin, { signal, requireToken: true });
    if (!reader?.token) throw Error();
    const evidence = command === "pulls" ? await pulls(reader, repo) : await workflow(reader, repo, command);
    if (JSON.stringify(evidence).includes(reader.token)) throw Error();
    return evidence;
  } catch {
    return { status: "unavailable" };
  }
}
