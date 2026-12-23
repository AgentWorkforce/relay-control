import { z } from "zod";
import type { TaskGithub } from "../mcp/relay-task-github.js";
import type { ShepherdBinding } from "./bindings.js";
import { githubInput, readWatchPage } from "./github.js";
import { watchRef, type WatchItem } from "./watch.js";

const time = z.string().datetime();
const sha = githubInput.shape.sha.unwrap();
const anchor = z.object({number:githubInput.shape.number.unwrap(),updatedAt:time});
const closure = anchor.extend({
  state: z.enum(["MERGED","CLOSED"]), headRefName:watchRef, baseRefOid:sha,
  headRefOid: sha, closedAt: time, mergedAt: time.nullable(), mergeCommit:z.object({oid:sha}).nullable(),
});
const page = z.object({
  nodes: z.array(closure).max(20),
  pageInfo: z.object({hasNextPage:z.boolean(),endCursor:githubInput.shape.cursor.nullable()}),
});
export type ClosureCheckpoint = {
  from:number; since:number; lagging?:boolean;
  pending?:{after:string;until:number;first:string;tail:number;ties:number[];drift:boolean};
};
export type ClosureBatch = { checkpoint:ClosureCheckpoint; items:WatchItem[]; error?:string };

export function closureStart(start:Date,lastAttempt?:Date|null):ClosureCheckpoint {
  const from=Math.max(0,Math.min(+start,Number(lastAttempt??start))-600_000);
  return {from,since:from};
}

// Never derive closure from disappearance, a comment, or a simulated merge.
export async function scanClosures(github:TaskGithub, b:Pick<ShepherdBinding,"repo"|"repoId"|"workspaceId">,
    start:Date, previous?:ClosureCheckpoint|null, lastAttempt?:Date|null):Promise<ClosureBatch> {
  const prior = previous ?? closureStart(start,lastAttempt);
  // Restart failed or reordered traversals from the same lower bound. The
  // observation fingerprint suppresses duplicate alerts on replay.
  const fail = (error="invalid_closure_page"):ClosureBatch => ({
    checkpoint:{from:prior.from,since:prior.since},items:[],error,
  });
  const until = prior.pending?.until ?? (+start-60_000);
  if (until <= prior.since || until > +start) return fail();
  const result = await readWatchPage(github,{...b,workflow:"closures"},prior.pending?.after);
  if (!result.node) return fail(result.error);
  if (!result.affected || result.affected.size) return fail();
  const parsed = page.safeParse(result.node.changes);
  const newest = z.object({nodes:z.array(anchor).max(1)}).safeParse(result.node.newest);
  if (!parsed.success || !newest.success) return fail();
  const {nodes,pageInfo:{hasNextPage,endCursor}} = parsed.data;
  const first=JSON.stringify(newest.data.nodes);
  if (!prior.pending && first!==JSON.stringify(nodes.slice(0,1).map(r=>anchor.parse(r)))) return fail();
  // Continue collecting older receipts even on a busy feed. If the top
  // changed, replay the whole interval before advancing the time boundary.
  const drift=!!prior.pending && (prior.pending.drift || first!==prior.pending.first);
  if (hasNextPage && (!nodes.length || !endCursor || endCursor===prior.pending?.after)) return fail();
  let updated = prior.pending?.tail ?? Infinity;
  const ties=new Set(prior.pending?.ties);
  const items:WatchItem[] = [];
  const seen=new Set<number>();
  for (const row of nodes) {
    const closed = Date.parse(row.closedAt);
    const merged = row.state==="MERGED";
    if (seen.has(row.number) || Date.parse(row.updatedAt)>updated || closed>Date.parse(row.updatedAt) ||
        merged !== !!row.mergedAt || (merged && (!row.mergeCommit || Date.parse(row.mergedAt!)>closed))) return fail();
    seen.add(row.number);
    if (updated!==Date.parse(row.updatedAt)) ties.clear();
    if (ties.has(row.number)) return fail();
    ties.add(row.number);
    updated=Date.parse(row.updatedAt);
    if (closed<prior.since || closed>=until) continue;
    items.push({key:"pull:"+row.number,number:row.number,branch:row.headRefName,head:row.headRefOid,
      base:row.baseRefOid,ci:"unknown",failedChecks:[],requested:[],unresolved:null,stale:null,ready:false,errors:[],
      terminal:{state:merged?"merged":"closed",closedAt:row.closedAt,mergeCommit:merged?row.mergeCommit!.oid:null}});
  }
  // Only a stable traversal through the lower boundary can advance the window.
  const pending = hasNextPage && updated>=prior.since
    ? {after:endCursor!,until,first,tail:updated,ties:[...ties],drift} : undefined;
  const since=pending || drift ? prior.since : until;
  return {items,checkpoint:{from:prior.from,since,pending,lagging:since < +start-60_000}};
}
