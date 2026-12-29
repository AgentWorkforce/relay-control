import { z } from "zod";

// Keep the response bounded even if every PR has a full check matrix.
// Only the slot indices enter the query. Numbers are GraphQL variables.
export const pullNumbers = z.array(z.number().int().positive().max(2_147_483_647)).min(1).max(4);

export function evidenceQuery(id: string, numbers: number[]) {
  const variables: Record<string, string | number> = { id };
  const declarations = numbers.map((_, i) => "$n" + i + ":Int!");
  const fields = numbers.map((n, i) => {
    variables["n" + i] = n;
    return "p" + i + ":pullRequest(number:$n" + i + "){...Evidence}";
  });
  return { variables, query: `query($id:ID!,${declarations.join(",")}) {
    node(id:$id) { ... on Repository { id nameWithOwner ${fields.join(" ")} } }
  }
  fragment Evidence on PullRequest {
    number state isDraft headRefOid mergeCommit { oid statusCheckRollup { state } } reviewDecision
    labels(first:20) { totalCount pageInfo {hasNextPage} nodes {name} }
    reviewThreads(first:100) { totalCount pageInfo {hasNextPage} nodes {isResolved} }
    commits(last:1) { nodes { commit { oid statusCheckRollup {
      state contexts(first:40) { totalCount pageInfo {hasNextPage} nodes {
        __typename
        ... on CheckRun {name status conclusion}
        ... on StatusContext {context state}
      }}
    }}}}
  }` };
}

const sha = z.string().regex(/^[a-f0-9]{40}$/);
const status = z.enum(["EXPECTED","ERROR","FAILURE","PENDING","SUCCESS"]);
const check = z.discriminatedUnion("__typename", [
  z.object({__typename:z.literal("CheckRun"), name:z.string(), status:z.enum([
    "COMPLETED","IN_PROGRESS","PENDING","QUEUED","REQUESTED","WAITING",
  ]), conclusion:z.enum([
    "ACTION_REQUIRED","CANCELLED","FAILURE","NEUTRAL","SKIPPED","STALE","STARTUP_FAILURE","SUCCESS","TIMED_OUT",
  ]).nullable()}),
  z.object({__typename:z.literal("StatusContext"), context:z.string(), state:status}),
]);
function page<T extends z.ZodType>(schema:T, limit:number) {
  return z.object({totalCount:z.number().int().nonnegative(),pageInfo:z.object({hasNextPage:z.boolean()}),
    nodes:z.array(schema).max(limit)});
}
function partial(p:{totalCount:number;pageInfo:{hasNextPage:boolean};nodes:unknown[]}) {
  return p.pageInfo.hasNextPage || p.nodes.length !== p.totalCount;
}
const pull = z.object({
  number:z.number().int(), state:z.enum(["OPEN","CLOSED","MERGED"]), isDraft:z.boolean(),
  headRefOid:sha, mergeCommit:z.object({oid:sha,statusCheckRollup:z.object({state:status}).nullable()}).nullable(),
  reviewDecision:z.enum(["APPROVED","CHANGES_REQUESTED","REVIEW_REQUIRED"]).nullable(),
  labels:page(z.object({name:z.string()}),20),
  reviewThreads:page(z.object({isResolved:z.boolean()}),100),
  commits:z.object({nodes:z.tuple([z.object({commit:z.object({oid:sha,
    statusCheckRollup:z.object({state:status,contexts:page(check,40)}).nullable()})})])}),
});

export function pullEvidence(node:Record<string,unknown>, numbers:number[], token:string,
  project:(value:unknown, token:string)=>{evidence:unknown;truncated:boolean}) {
  let truncated = false;
  const evidence = numbers.map((number,i) => {
    const pr = pull.parse(node["p"+i]);
    const {commit} = pr.commits.nodes[0];
    if (pr.number !== number || commit.oid !== pr.headRefOid || pr.headRefOid.includes(token)
        || pr.mergeCommit?.oid.includes(token)) throw Error("Pull mismatch");
    const gaps:string[] = [];
    const rollup = commit.statusCheckRollup;
    const labels = project(pr.labels.nodes.map(l=>l.name),token);
    const checks = project(rollup?.contexts.nodes ?? [],token);
    if (partial(pr.labels) || labels.truncated) gaps.push("labels");
    if (partial(pr.reviewThreads)) gaps.push("threads");
    if (!rollup || !rollup.contexts.nodes.length || partial(rollup.contexts) || checks.truncated) gaps.push("checks");
    if (pr.state === "MERGED" && !pr.mergeCommit) gaps.push("merge_commit");
    // GitHub can expose a simulated merge commit on an open PR.
    const merged = pr.state==="MERGED" ? pr.mergeCommit : null;
    if (merged && !merged.statusCheckRollup) gaps.push("merge_checks");
    if (gaps.length) truncated = true;
    return {number,state:pr.state,draft:pr.isDraft,head:pr.headRefOid,
      mergeCommit:merged?.oid ?? null,mergeRollup:merged?.statusCheckRollup?.state ?? null,
      reviewDecision:pr.reviewDecision,labels:labels.evidence,
      unresolvedThreads:partial(pr.reviewThreads) ? null : pr.reviewThreads.nodes.filter(t=>!t.isResolved).length,
      rollup:rollup?.state ?? null,checks:checks.evidence,gaps};
  });
  return {evidence,truncated};
}
