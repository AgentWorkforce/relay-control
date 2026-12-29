import { advanceWriter, freezeWriter, reserveEffect } from "../src/shepherd/effect-fence.js";
import { installTestWriter } from "./support/shepherd-writer-functions.js";
import { readinessBrief, wakeScanSummary } from "../src/shepherd/brief.js";
import { runLedger, sweepLedger } from "../src/shepherd/ledger.js";
import type { PullProof } from "../src/shepherd/github.js";
import { scanGithub, type WatchScan, type WatchItem } from "../src/shepherd/watch.js";
import test, { type TestContext } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { PGliteDatabase } from "./support/harness.js";
import { migrate } from "../src/migrations.js";
import { parseShepherds } from "../src/shepherd/bindings.js";
import { checkpoint, observations,saveBatch } from "../src/shepherd/watch-state.js";

async function setup(t: TestContext) {
  const db=new PGliteDatabase();
  t.after(()=>db.close());
  await migrate(db);
  const org=randomUUID();
  const b=parseShepherds(JSON.stringify([{workspaceId:randomUUID(),userId:randomUUID(),agentId:"agent",agentName:"pilot",
    grantId:randomUUID(),participantId:randomUUID(),identityId:randomUUID(),repo:"org/one",repoId:"12",workflow:"pulls"}]))[0]!;
  await db.query("INSERT INTO users (id,email,name) VALUES ($1,'u@example.test','User')",[b.userId]);
  await db.query("INSERT INTO organizations (id,name) VALUES ($1,'Org')",[org]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES($1,$2,'Workspace','rw','unused')`,[b.workspaceId,org]);
  return {db,b};
}

test("GitHub watch preserves checkpoints, isolates repositories and rejects stale or repeated results",async t=>{
  const {db,b} = await setup(t);
  const item={key:"pull:4",number:4,mergeHold:false,branch:"feature",head:"1".repeat(40),base:"2".repeat(40),ci:"passing" as const,
    failedChecks:[],requested:[],unresolved:0,stale:false,ready:true,errors:[]};
  const scan={items:[item],next:{},wrapped:true,errors:[]};
  const now=Date.now();
  assert.equal(await saveBatch(db,{...b,repoId:"13"},new Date(now),{scan:{...scan,items:[]}}),undefined);
  const first=await db.transaction(tx=>saveBatch(tx,b,new Date(now),{scan}));
  assert.deepEqual(first?.changed,["pull:4"]);
  const prior=await checkpoint(db,b);
  assert.equal(await saveBatch(db,b,new Date(now+1),{scan,prior}),undefined);
  const failed={...scan,items:[],errors:["provider_unavailable"]};
  assert.equal(await saveBatch(db,b,new Date(now+2),{scan:failed,prior}),undefined);
  const failure=await saveBatch(db,b,new Date(now+3),{scan:failed,prior:await checkpoint(db,b)});
  assert.equal(failure?.fault,"incomplete_github_read");
  assert.equal(await saveBatch(db,b,new Date(now+4),{scan:failed,prior:await checkpoint(db,b)}),undefined);
  assert.equal(+(await checkpoint(db,b))!.completed_at!,now+1);
  const old=await observations(db,b,{});
  assert.equal(old.items?.length,1);
  assert.equal((await observations(db,{...b,repoId:"13"},{})).items?.length,0);
  const updated={...scan,items:[{...item,head:"3".repeat(40)}]};
  const delta=await saveBatch(db,b,new Date(now+5),{scan:updated,prior:await checkpoint(db,b)});
  assert.deepEqual(delta?.changed,["pull:4"]);
  assert.equal((await observations(db,b,{since:new Date(now+6).toISOString()})).items?.length,0);
  const batch=(n:number,next:typeof scan.next,wrapped:boolean,errors:string[]=[])=>db.transaction(async tx=>
    saveBatch(tx,b,new Date(now+n),{scan:{...updated,next,wrapped,errors},prior:await checkpoint(tx,b)}));
  assert.equal((await batch(7,{after:"more"},false,["partial"]))?.fault,"incomplete_github_read");
  await batch(8,{},true);
  assert.equal(+(await checkpoint(db,b))!.completed_at!,now+5);
  assert.equal(await batch(9,{after:"more"},false),undefined);
  assert.equal((await checkpoint(db,b))?.fault,"incomplete_github_read");
  assert.equal((await batch(10,{},true))?.fault,null);
  assert.equal(+(await checkpoint(db,b))!.completed_at!,now+10);
  const blocked={...item,ci:"failing" as const,ready:false};
  const verdictScan=async(n:number,verdicts:string[])=>saveBatch(db,b,new Date(now+n),{
    scan:{...scan,items:[{...blocked,verdicts}]},prior:await checkpoint(db,b)});
  await verdictScan(11,[]);
  assert.deepEqual((await verdictScan(12,["APPROVED@"+item.head]))?.changed,["pull:4"]);
  assert.equal(await verdictScan(13,["APPROVED@"+item.head]),undefined);

  const denied = "shepherd_repo_denied";
  await batch(14,{after:"pending"},false);
  const refuse = async (n:number) => saveBatch(db,b,new Date(now+n),{
    scan:{items:[],errors:[denied],wrapped:false,next:{after:"pending"}},prior:await checkpoint(db,b)});
  assert.equal((await refuse(15))?.fault,denied);
  assert.equal(await refuse(16),undefined);
  assert.deepEqual((await checkpoint(db,b))?.cursor,{});
  assert.equal((await observations(db,b,{})).fault,denied);
  assert.equal((await observations(db,b,{})).items?.length,1);
  assert.equal(await batch(17,{},false,["github_unavailable"]),undefined);
  assert.equal((await checkpoint(db,b))?.fault,denied);
  assert.equal(await batch(18,{after:"partial"},false,["graphql_partial"]),undefined);
  assert.equal(await batch(19,{},true),undefined);
  assert.equal((await checkpoint(db,b))?.fault,denied);
  assert.equal(await batch(20,{after:"restarted"},false),undefined);
  assert.equal((await checkpoint(db,b))?.fault,denied);
  assert.equal(+(await checkpoint(db,b))!.completed_at!,now+13);
  assert.equal((await batch(21,{},true))?.fault,null);
  assert.equal((await observations(db,b,{})).fault,null);
  assert.equal(+(await checkpoint(db,b))!.completed_at!,now+21);
});

test("fenced watch rolls back checkpoints and task changes until the writer and task are clear", async t => {
  const {db,b} = await setup(t);
  b.mode = "lead";
  b.writerEpoch = "1";
  b.wakeSubscriptionIds = ["sub_" + "a".repeat(32)];
  await installTestWriter(db,b);
  const writer = {binding:b,epoch:"1"};
  const time = Date.now();
  const old = "a".repeat(40);
  const head = "b".repeat(40);
  const item = {key:"pull:4",number:4,mergeHold:false,branch:"review/writer",head,base:"2".repeat(40),ci:"passing" as const,
    failedChecks:[],requested:[],unresolved:0,stale:false,ready:true,errors:[]};
  const scan = {items:[item],next:{},wrapped:true,errors:[]};
  const created = await db.transaction(tx => runLedger(tx,b,{
    action:"create",workKey:"writer",title:"Inspect",source:"issue",doneWhen:"verified",nextStep:"check",
    branch:item.branch,pullNumber:item.number,head:old,
  }, new Date(time)));
  const taskId = (created.task as {id:string}).id;
  const apply = (scope = b) => db.transaction(tx => saveBatch(tx,scope,new Date(time+1000),{scan}));
  const state = async () => (await db.query(`SELECT t.revision,s.next_wake_at,s.details
    FROM relay_tasks t JOIN shepherd_tasks s ON s.task_id=t.id WHERE t.id=$1`,[taskId])).rows;
  const original = await state();
  const unchanged = async () => {
    assert.deepEqual(await state(),original);
    assert.equal(await checkpoint(db,b),undefined);
    assert.deepEqual((await observations(db,b,{})).items,[]);
  };
  await db.transaction(tx => reserveEffect(tx,writer,{taskId,id:randomUUID(),generation:1,kind:"assignment",
    target:"worker",payloadHash:"c".repeat(64)}));
  await assert.rejects(apply(), /writer_fenced/);
  const sweep = await db.transaction(tx => sweepLedger(tx,b,new Date(time+86400000)));
  assert.deepEqual(sweep.items,[]);
  await unchanged();
  await freezeWriter(db,writer);
  await assert.rejects(apply(), /writer_fenced/);
  await unchanged();
  const next = await advanceWriter(db,writer,b);
  await assert.rejects(apply(), /writer_fenced/);
  await unchanged();
  await apply({...b,writerEpoch:next});
  assert.equal((await checkpoint(db,b))?.generation,"1");
  assert.equal(((await state())[0]!.details as {head:string}).head,head);
});

test("verified watch invalidates only the live exact ledger claim and requires new evidence", async t => {
  const {db,b} = await setup(t);
  let clock = Date.now();
  const now = () => new Date(++clock);
  const run = (input: unknown, proof?: PullProof, startedAt = now()) =>
    db.transaction(tx => runLedger(tx,b,input,now(),proof && { ...proof, startedAt }));
  const create = {action:"create",title:"Investigate",source:"issue",doneWhen:"verified",nextStep:"check"};
  const branch = "review/Pilot";
  const old = "a".repeat(40);
  const head = "b".repeat(40);
  const item = { key:"pull:4",number:4,mergeHold:false,branch,head,base:"2".repeat(40),ci:"passing" as const,
    failedChecks:[],requested:[],unresolved:0,stale:false,ready:true,errors:[] };
  const scan = {items:[item],next:{},wrapped:true,errors:[]};
  const apply = (scope = b, page: WatchScan = scan, startedAt = now()) => db.transaction(async tx =>
    saveBatch(tx,scope,now(),{scan:page,prior:await checkpoint(tx,scope),startedAt}));
  const id = async (workKey: string, extra: object) =>
    ((await run({...create,workKey,...extra})).task as {id:string}).id;
  const taskId = await id("pull",{pullNumber:4,branch,head:old});
  const get = async (id = taskId) => (await run({action:"get",taskId:id})).task as {
    revision:number;state:string;ci_state:string|null;pr_state:string|null;pr_checked_at:Date|null;
    details:Record<string,unknown>;
  };
  const review = {head:old,pullNumber:4,ciState:"passing",prState:"open",unresolvedFeedback:2,source:"provider"};
  const check = {action:"check",taskId,note:"fresh",nextStep:"verify"};
  const started = now();
  const proof = {workspaceId:b.workspaceId,repo:b.repo,repoId:b.repoId,branch,pullNumber:4,head:old,prState:"open" as const};
  await run({...check,revision:0,review,state:"review",approvalRef:"prior",staleBranch:true},proof);
  await apply({...b,repoId:"13"});
  await apply({...b,agentId:"other"});
  await apply({...b,repo:"org/other"});
  await apply(b,{...scan,items:[{...item,number:5,key:"pull:5"}]});
  await apply(b,{...scan,items:[{...item,branch:branch.toLowerCase()}]});
  await apply(b,{...scan,items:[{...item,errors:["threads_truncated"]}]});
  await apply(b,{...scan,errors:["shepherd_repo_denied"]});
  await apply(b,scan,started);
  assert.equal((await get()).revision,1);
  const stale = await checkpoint(db,b);
  await assert.rejects(db.transaction(async tx => {
    await saveBatch(tx,b,now(),{scan,prior:stale});
    throw Error("rollback");
  }),/rollback/);
  assert.equal((await get()).revision,1);
  await apply();
  const changed = await get();
  assert.equal(changed.state,"active");
  assert.equal(changed.revision,2);
  assert.equal(changed.details.head,head);
  assert.equal(changed.details.reviewRequired,true);
  for (const field of ["approvalRef","unresolvedFeedback","staleBranch"]) assert.equal(changed.details[field],undefined);
  for (const field of ["ci_state","pr_state","pr_checked_at"] as const) assert.equal(changed[field],null);
  const sweep = () => db.transaction(tx => sweepLedger(tx,b,now()));
  assert.deepEqual((await sweep()).items,[{taskId,revision:2,reason:"refresh_pull"}]);
  await saveBatch(db,b,now(),{scan:{...scan,items:[{...item,head:old}]},prior:stale});
  await apply();
  assert.deepEqual(await get(),changed);
  const history = (await run({action:"history",taskId})).items as {action:string;details:Record<string,unknown>}[];
  assert.deepEqual(history.filter(h => h.action === "github_head_changed").map(h => h.details),
    [{ref:item.key,previous:old,head,revision:2,generation:1}]);
  const close = {action:"close",outcome:"done",taskId,revision:2,note:"verified",head,evidence:["run"]};
  await assert.rejects(run({...close,revision:1,head:old}),/revision_conflict/);
  await assert.rejects(run(close),/verification_blocked/);
  await assert.rejects(run({...check,revision:2,review}),/head_mismatch/);
  // The final push and merge are absent from open-PR discovery.
  const final = {...proof,head:"c".repeat(40),prState:"merged" as const};
  const merged = {...check,revision:2,review:{...review,head:final.head,prState:"merged",unresolvedFeedback:0}};
  await assert.rejects(run(merged),/head_mismatch/);
  await assert.rejects(run({...merged,proof:final}),/unrecognized_keys/);
  await assert.rejects(run({...merged,review:{...merged.review,head}},final),/head_mismatch/);
  await assert.rejects(run({...merged,revision:1},final),/revision_conflict/);
  for (const wrong of [{branch:"other"},{repoId:"13"},{repo:"org/two"},{workspaceId:randomUUID()},
    {pullNumber:5},{head},{prState:"open" as const}])
    await assert.rejects(run(merged,{...final,...wrong}),/head_mismatch/);
  assert.deepEqual(await get(),changed);
  await run(merged,final);
  const updated = await get();
  assert.equal(updated.details.head,final.head);
  assert.equal(updated.details.watchRefresh,undefined);
  assert.equal(updated.pr_state,"merged");
  await assert.rejects(run({...check,revision:3,head}),/head_mismatch/);
  await assert.rejects(run({...close,revision:3}),/verification_required/);
  await run({...close,revision:3,head:final.head});
  const closed = await get();
  await apply(b,{...scan,items:[{...item,head:old}]});
  assert.deepEqual(await get(),closed);

  const branches = {...b,workflow:"branches" as const};
  const runBranch = (input:unknown) => db.transaction(tx => runLedger(tx,branches,input,now()));
  await assert.rejects(runBranch({...create,workKey:"mixed",pullNumber:4,branch}),/separate_branch_and_pull/);
  await assert.rejects(runBranch({action:"reopen",taskId,revision:closed.revision,note:"again"}),/separate_branch_and_pull/);
  const second = await id("branch",{branch,head:old});
  const update = {...check,taskId:second};
  await assert.rejects(runBranch({...update,revision:0,review}),/separate_branch_and_pull/);
  await runBranch({...update,revision:0,state:"blocked",approvalRef:"prior"});
  const ref = (name:string) => ({...item,key:"branch:"+name,branch:name,number:undefined,landed:true});
  await apply();
  await apply(branches,{...scan,items:[ref(branch.toLowerCase())]});
  assert.equal((await get(second)).revision,1);
  await apply(branches,{...scan,items:[ref(branch)]});
  const held = await get(second);
  assert.equal(held.state,"blocked");
  assert.equal(held.details.hold,true);
  assert.equal(held.details.reviewRequired,true,"legacy closure gate stays set throughout branch refresh");
  assert.equal(held.details.approvalRef,undefined);
  assert.equal(held.details.head,head);
  assert.deepEqual((await sweep()).items,[{taskId:second,revision:2,reason:"check_branch"}]);
  await runBranch({...update,revision:2,state:"active",staleBranch:false});
  assert.equal((await get(second)).details.reviewRequired,true);
  await assert.rejects(run({...close,taskId:second,revision:3}),/verification_blocked/);
  await runBranch({...update,revision:3,head,staleBranch:false});
  assert.equal((await get(second)).details.reviewRequired,undefined);
  await assert.rejects(runBranch({...update,revision:4,review}),/separate_branch_and_pull/);
  await runBranch({...close,taskId:second,revision:4});
  const legacy = await id("legacy",{pullNumber:6,branch,head:old});
  await apply(branches,{...scan,items:[ref(branch)]});
  assert.equal((await get(legacy)).details.head,old,"a workflow change must not overwrite a claimed PR head");
  await assert.rejects(runBranch({...close,taskId:legacy,revision:0,head:old}),/separate_branch_and_pull/);
  const third = await id("reused",{pullNumber:4});
  await apply();
  assert.equal((await get(third)).details.head,head);
  assert.equal((await get(third)).details.reviewRequired,true);
  await assert.rejects(run({...close,taskId:third,revision:1}),/verification_blocked/);
  assert.deepEqual(await get(),closed);
});

test("readiness counts only this orchestrator's open ledger with projected assignments", async t => {
  const { db, b } = await setup(t);
  const now = new Date();
  const read = (scope = b) => readinessBrief(db, scope, now);
  const empty = { open: 0, blocked: 0, withoutVisibleAssignee: 0, checkpointsDue: 0, sending: 0, uncertain: 0 };
  assert.deepEqual((await read()).ledger, empty);
  const create = async (workKey: string, assigned = false) => {
    const result = await db.transaction(tx => runLedger(tx, b, {
      action: "create", workKey, title: "private title", source: "issue", doneWhen: "check", nextStep: "review",
      ...(assigned ? { owner: { id: "private-id", name: "private-worker" } } : {}),
    }, now));
    return (result.task as { id: string }).id;
  };
  const due = await create("due");
  await create("visible", true);
  const hidden = await create("hidden", true);
  const closed = await create("closed");
  await db.query("UPDATE relay_tasks SET session_id='private-session' WHERE id=$1", [hidden]);
  await db.query("UPDATE shepherd_tasks SET state='blocked',next_check_at=$2 WHERE task_id=$1", [due, now]);
  await db.query("UPDATE shepherd_tasks SET state='done',next_check_at=NULL WHERE task_id=$1", [closed]);
  await db.query(`UPDATE shepherd_tasks SET details=details || '{"dispatch":{"state":"uncertain"}}'::jsonb
    WHERE task_id IN ($1,$2)`, [due, closed]);
  await db.query(`UPDATE shepherd_tasks SET details=details || '{"dispatch":{"state":"sending"}}'::jsonb
    WHERE task_id=$1`, [hidden]);
  const result = await read();
  assert.deepEqual(result.ledger, { open: 3, blocked: 1, withoutVisibleAssignee: 2, checkpointsDue: 1, sending: 1, uncertain: 1 });
  assert.doesNotMatch(JSON.stringify(result), /private/);
  for (const patch of [{ workspaceId: randomUUID() }, { userId: randomUUID() }, { repoId: "99" }, { agentId: "other" }])
    assert.deepEqual((await read({ ...b, ...patch })).ledger, empty);
});

test("readiness distinguishes incomplete scans, prior observations, empty scans and unresolved PRs", async t => {
  const { db, b } = await setup(t);
  const now = Date.now();
  const read = async (scope = b) => (await readinessBrief(db, scope, new Date(now + 90_000))).github;
  const item = (number: number) => ({
    key: "pull:" + number, number, mergeHold: false, isDraft: false, branch: "private-branch", head: "1".repeat(40), base: "2".repeat(40),
    ci: "passing" as const, failedChecks: [], requested: [], unresolved: 0, stale: false, ready: true, errors: [],
  });
  const batch = (n: number, items: WatchScan["items"], wrapped = true, errors: string[] = []) =>
    db.transaction(async tx => saveBatch(tx, b, new Date(now + n), {
      scan: { items, next: wrapped ? {} : { after: "next" }, wrapped, errors }, prior: await checkpoint(tx, b),
    }));
  assert.equal((await read()).coverage, "unknown");
  assert.equal((await read()).verified, null);
  await batch(0, [item(1), item(2)]);
  await batch(1, [item(1)], false);
  const partial = await read();
  assert.equal(partial.coverage, "partial");
  assert.equal(partial.verified, null);
  assert.deepEqual(partial.lastComplete, new Date(now));
  const summary = () => wakeScanSummary(db, b, new Date(now + 90_000));
  assert.deepEqual(await summary(), { workflow: "pulls", coverage: "partial", lastComplete: new Date(now), refs: null });
  await batch(2, [{ ...item(3), isDraft: true, mergeHold: true, ci: "failing", ready: false, unresolved: 5 },
    { ...item(4), ci: "pending", ready: false, unresolved: null }, { ...item(5), ci: "unknown", ready: false }]);
  const result = await read();
  assert.equal(result.coverage, "complete");
  assert.deepEqual(await summary(), { workflow: "pulls", coverage: "complete", lastComplete: new Date(now + 2), refs: 4 });
  assert.equal(result.historicalRefs, 1);
  assert.equal(result.ageSeconds, 89);
  assert.deepEqual(result.verified, { refs: 4, ci: { passing: 1, failing: 1, pending: 1, unknown: 1 },
    readyCandidates: 1, draftPRs: 1, unknownDraft: 0, heldPRs: 1, unknownHold: 0, stalePRs: 0, unknownStaleness: 0, unresolvedPRs: 1, unknownResolution: 1 });
  assert.doesNotMatch(JSON.stringify(result), /private-branch/);
  await db.query("UPDATE shepherd_observations SET evidence=evidence-'isDraft' WHERE ref_key='pull:1'");
  const prior = (await read()).verified;
  assert.equal(prior && 'unknownDraft' in prior && prior.unknownDraft, 1);
  assert.equal(prior?.readyCandidates, 0);
  await db.query("UPDATE shepherd_observations SET evidence=(evidence-'mergeHold') || '{\"isDraft\":false}'::jsonb WHERE ref_key='pull:1'");
  const unlabelled = (await read()).verified;
  assert.equal(unlabelled && 'unknownHold' in unlabelled && unlabelled.unknownHold, 1);
  assert.equal((await read()).verified?.readyCandidates, 0);
  const legacy = (await observations(db,b,{})).items?.find(r => r.ref_key === "pull:1");
  assert.equal((legacy?.evidence as WatchItem).ready, false);
  for (const patch of [{ workspaceId: randomUUID() }, { userId: randomUUID() }, { repoId: "99" }, { workflow: "branches" as const }])
    assert.equal((await read({ ...b, ...patch })).coverage, "unknown");
  await batch(3, [item(6)], true, ["graphql_partial"]);
  assert.equal((await read()).verified, null);
  assert.deepEqual((await read()).lastComplete, new Date(now + 2));
  await batch(4, [], false, ["shepherd_repo_denied"]);
  assert.equal((await read()).coverage, "denied");
  await batch(5, []);
  assert.equal((await read()).verified?.refs, 0);
  assert.equal((await read()).historicalRefs, 6);
  await db.query("UPDATE shepherd_watch SET cursor=cursor-'firstVerifiedAt'");
  assert.equal((await read()).coverage, "unknown");
});

test("readiness summarizes large branch rotations and preserves null and historical evidence", async t => {
  const { db, b } = await setup(t);
  b.workflow = "branches";
  const read = async () => (await readinessBrief(db, b, new Date())).github;
  const item = (number: number) => ({
    key: "branch:review/" + number, branch: "review/" + number, head: "1".repeat(40), base: "2".repeat(40),
    ci: "passing" as const, failedChecks: [], requested: [], unresolved: null, stale: false, landed: false, ready: true, errors: [],
  });
  const now = Date.now();
  const batch = (n: number, items: WatchScan["items"]) => db.transaction(async tx =>
    saveBatch(tx, b, new Date(now + n), { scan: { items, next: {}, wrapped: true, errors: [] }, prior: await checkpoint(tx, b) }));
  await batch(-10, Array.from({ length: 1027 }, (_, n) => item(n)));
  assert.equal((await read()).verified?.refs, 1027);
  await batch(0, [item(1), { ...item(2), stale: true, ready: false }, { ...item(3), landed: true, ready: false },
    { ...item(4), landed: undefined, stale: null, ci: "unknown", ready: false }]);
  const result = await read();
  assert.equal(result.historicalRefs, 1023);
  assert.deepEqual(result.verified, { refs: 4, ci: { passing: 3, failing: 0, pending: 0, unknown: 1 },
    readyCandidates: 1, staleBranches: 1, unknownStaleness: 1, landedBranches: 1, unknownLanding: 1 });
  await db.query("UPDATE shepherd_observations SET evidence='null' WHERE ref_key='branch:review/1'");
  assert.equal((await read()).coverage, "unknown");
});

test("readiness rejects a clock rollback through catch-up and accepts real scan keys only after recovery", async t => {
  const { db, b } = await setup(t);
  const time = Date.now();
  const head = "a".repeat(40), base = "b".repeat(40);
  const page = (nodes: unknown[]) => ({ nodes, pageInfo: { hasNextPage: false, endCursor: null } });
  const commit = { oid: head, statusCheckRollup: { state: "SUCCESS", contexts: page([]) } };
  const pull = {
    number: 4, state: "OPEN", headRefName: "feature", headRefOid: head, baseRefOid: base, baseRef: { name: "main", target: { oid: base } },
    isDraft: false, mergeStateStatus: "CLEAN", mergeable: "MERGEABLE", reviewDecision: null,
    commits: { nodes: [{ commit }] }, labels: { ...page([]), totalCount: 0 }, reviewRequests: page([]), reviewThreads: page([]),
    latestOpinionatedReviews: page([{ state: "APPROVED", commit: { oid: head } }]),
  };
  const branch = { name: "review/one", prefix: "refs/heads/", target: commit,
    compare: { headTarget: { oid: base }, baseTarget: { oid: head }, aheadBy: 0, behindBy: 1 } };
  for (const workflow of ["pulls", "branches"] as const) {
    const scope = { ...b, workflow };
    const scan = await scanGithub({
      token: async () => "fixture",
      fetchImpl: async (_url, init) => Response.json(init?.body ?
        { data: { node: { id: "R_12", nameWithOwner: b.repo, main: { target: { oid: base } },
          changes: page([workflow === "pulls" ? pull : branch]) } } } :
        { id: 12, full_name: b.repo, node_id: "R_12" }),
    }, scope);
    assert.equal(scan.items[0]?.key, workflow === "pulls" ? "pull:4" : "branch:review/one");
    assert.equal(scan.items[0]?.base, base);
    const batch = async (n: number, items: WatchScan["items"] = [], wrapped = true) => {
      await db.transaction(async tx => saveBatch(tx, scope, new Date(time + n), {
        scan: { ...scan, items, wrapped, next: wrapped ? {} : { after: "next" } },
        prior: await checkpoint(tx, scope),
      }));
      return (await readinessBrief(db, scope, new Date(time + 200))).github;
    };
    assert.equal((await batch(100, scan.items)).verified?.readyCandidates, 1);
    assert.equal((await batch(90)).coverage, "unknown");
    assert.equal((await batch(95, [], false)).coverage, "partial");
    assert.equal((await batch(105)).coverage, "unknown");
    assert.equal((await batch(96)).coverage, "unknown");
    assert.equal((await batch(100)).coverage, "unknown"); // equal to a retained timestamp
    const recovered = await batch(106);
    assert.equal(recovered.verified?.refs, 0);
    assert.equal(recovered.historicalRefs, 1);
    assert.equal((await batch(107, scan.items)).verified?.readyCandidates, 1);
    await db.query(`UPDATE shepherd_observations SET evidence=evidence-'base' WHERE workflow=$1`, [workflow]);
    assert.equal((await readinessBrief(db, scope, new Date(time + 200))).github.coverage, "unknown");
  }
});

async function readinessFixture(t: TestContext, workflow: "pulls" | "branches") {
  const { db, b } = await setup(t);
  b.workflow = workflow;
  let clock = Date.now();
  const now = () => new Date(++clock);
  const head = "a".repeat(40), branch = "review/Exact";
  const item: WatchScan["items"][number] = {
    ...(workflow === "pulls" ? { key: "pull:4", number: 4, mergeHold: false } : { key: "branch:" + branch, landed: false }),
    branch, head, base: "b".repeat(40), ci: "passing", failedChecks: [], requested: [], unresolved: 0,
    stale: false, ready: true, errors: [],
  };
  const apply = (patch: Partial<typeof item> = {}, startedAt = now()) => db.transaction(async tx =>
    saveBatch(tx, b, now(), { startedAt, prior: await checkpoint(tx, b),
      scan: { items: [{ ...item, ...patch }], wrapped: true, next: {}, errors: [] } }));
  const proof: PullProof = { workspaceId: b.workspaceId, repoId: b.repoId, repo: b.repo, pullNumber: 4, head, branch, prState: "open" };
  const run = (input: unknown, live?: PullProof, startedAt = now()) =>
    db.transaction(tx => runLedger(tx, b, input, now(), live && { ...live, startedAt }));
  const created = await run({ action: "create", title: "Check", source: "issue", doneWhen: "checked",
    nextStep: "review", workKey: "test", branch, head, pullNumber: item.number, owner: { id: "worker", name: "worker" } });
  const taskId = (created.task as { id: string }).id;
  const get = async () => (await run({ action: "get", taskId })).task as {
    revision: number; state: string; ci_state: string | null;
    details: { approvalRef?: string; hold?: boolean; watchBlock?: { reasons: string[] }; reviewedBase?: string;
      reviewRequired?: boolean; dispatch: { id: string; state: string } };
  };
  const review = { pullNumber: 4, head, prState: "open", ciState: "passing", unresolvedFeedback: 0, source: "live-checks" };
  const check = { action: "check", taskId, note: "verified", nextStep: "check", head };
  const refresh = workflow === "pulls" ? { ...check, review } : { ...check, staleBranch: false };
  const close = { action: "close", taskId, outcome: "done", head, note: "reviewed", evidence: ["source"] };
  return { db, b, taskId, now, apply, run, get, proof, review, check, refresh, close };
}

test("same-head pull regressions fence completion until independent review without revision churn", async t => {
  const { now, apply, run, get, proof, review, refresh, close, taskId } = await readinessFixture(t, "pulls");
  const started = now();
  await run({ ...refresh, revision: 0, state: "review", approvalRef: "old" }, proof);
  await apply({ ci: "failing", errors: ["checks_invalid"] });
  await apply({ ci: "failing" }, started);
  assert.equal((await get()).revision, 1, "a late scan does not overwrite a concurrent edit");
  await assert.rejects(run({ ...close, revision: 1 }), /verification_blocked/);
  let revision = 1;
  for (const [patch, reason] of [
    [{ ci: "failing" }, "ci_failing"], [{ ci: "pending" }, "ci_pending"],
    [{ unresolved: 2 }, "unresolved_feedback"], [{ requested: ["reviewer"] }, "review_requested"],
    [{ mergeHold: true }, "merge_hold"], [{ mergeHold: null }, "labels_unverified"],
    [{ reviewDecision: "CHANGES_REQUESTED" }, "changes_requested"],
    [{ verdicts: ["CHANGES_REQUESTED@" + proof.head] }, "changes_requested"],
  ] as const) {
    const negative = { ...patch, ready: false } as Partial<WatchScan["items"][number]>;
    await apply(negative);
    const blocked = await get();
    assert.equal(blocked.revision, ++revision);
    assert.equal(blocked.state, "active");
    assert.equal(blocked.details.approvalRef, undefined);
    assert.equal(blocked.ci_state, null);
    assert.deepEqual(blocked.details.watchBlock?.reasons, [reason]);
    await apply(negative);
    assert.deepEqual(await get(), blocked);
    await assert.rejects(run({ ...close, revision: revision - 1 }), /revision_conflict/);
    await assert.rejects(run({ ...close, revision }), /verification_blocked/);
    await assert.rejects(run({ ...refresh, revision }, proof), /verification_blocked/);
    await apply();
    assert.deepEqual(await get(), blocked, "green evidence is not acceptance");
    await assert.rejects(run({ ...close, revision }), /verification_blocked/);
    await run({ ...refresh, revision: revision++, state: "review", approvalRef: "new" }, proof);
  }
  const history = (await run({ action: "history", taskId })).items as {action: string}[];
  assert.equal(history.filter(h => h.action === "github_readiness_blocked").length, 8);
  await apply({ unresolved: 1 });
  const merged = { ...review, prState: "merged" };
  await assert.rejects(run({ ...refresh, revision: ++revision, review: merged }, proof), /head_mismatch/);
  await run({ ...refresh, revision: revision++, review: merged }, { ...proof, prState: "merged" });
  await run({ ...close, revision });
  await apply({ ci: "failing" });
  assert.equal((await get()).state, "done");
});

test("branch review is bound to main and CI without releasing a hold or an uncertain assignment", async t => {
  const { apply, run, get, taskId, refresh, check, close } = await readinessFixture(t, "branches");
  await apply();
  await run({ action: "reserve_dispatch", taskId, revision: 0 });
  const dispatchId = (await get()).details.dispatch.id;
  await run({ action: "receipt", taskId, dispatchId, revision: 1, delivery: "uncertain", note: "lost receipt" });
  await run({ ...refresh, revision: 2, state: "blocked", approvalRef: "old" });
  const base = "c".repeat(40);
  await apply({ base });
  const held = await get();
  assert.equal(held.revision, 4);
  assert.equal(held.state, "blocked");
  assert.equal(held.details.hold, true);
  assert.equal(held.details.dispatch.state, "uncertain");
  assert.deepEqual(held.details.watchBlock?.reasons, ["base_changed"]);
  await apply({ base });
  assert.deepEqual(await get(), held);
  await assert.rejects(run({ ...close, revision: 4 }), /unresolved_dispatch/);
  await run({ action: "receipt", taskId, dispatchId, revision: 4, delivery: "failed", note: "confirmed absent" });
  await run({ ...refresh, revision: 5 });
  assert.equal((await get()).details.reviewedBase, base);
  await assert.rejects(run({ ...close, revision: 6 }), /verification_blocked/);
  await run({ ...check, revision: 6, state: "active" });
  await apply({ base, stale: true, ready: false });
  assert.deepEqual((await get()).details.watchBlock?.reasons, ["stale_branch"]);
  await assert.rejects(run({ ...refresh, revision: 8 }), /verification_blocked/);
  await apply({ base, ci: "failing", ready: false });
  await assert.rejects(run({ ...refresh, revision: 9 }), /verification_blocked/);
  await apply({ base, ci: "unknown", ready: false });
  await assert.rejects(run({ ...refresh, revision: 9 }), /verification_blocked/);
  await apply({ base });
  await assert.rejects(run({ ...close, revision: 9 }), /verification_blocked/);
  await run({ ...refresh, revision: 9 });
  await run({ ...close, revision: 10 });
  assert.equal((await get()).state, "done");
});

test("a late open-PR observation fences stale heads and reopened terminal reviews even after an unrelated edit", async t => {
  for (const prState of ["open", "closed"] as const) {
    const { now, apply, run, get, proof, review, refresh, check, close } = await readinessFixture(t, "pulls");
    const snapshot = { ...proof, prState };
    const verified = { ...refresh, review: { ...review, prState } };
    await run({ ...verified, revision: 0 }, snapshot);
    const started = now();
    await run({ ...check, revision: 1, note: "unrelated edit" });
    const head = prState === "open" ? "c".repeat(40) : proof.head;
    await apply({ ci: "failing", ready: false, head }, started);
    assert.equal((await get()).revision, 2, "do not clobber concurrent edits");
    await assert.rejects(run({ ...close, revision: 2 }), /verification_blocked/);
    // Even a clean scan of the different head or reopened PR is not a review.
    await apply({ head }, started);
    await assert.rejects(run({ ...close, revision: 2 }), /verification_blocked/);
    await run({ ...verified, revision: 2 }, snapshot);
    await run({ ...close, revision: 3 });
    assert.equal((await get()).state, "done", "new provider proof supersedes older open-only discovery");
  }
});

test("green scans cannot erase a late readiness regression missed by the task edit fence", async t => {
  for (const workflow of ["pulls", "branches"] as const) {
    const { now, apply, run, get, proof, refresh, check, close } = await readinessFixture(t, workflow);
    const live = workflow === "pulls" ? proof : undefined;
    await apply();
    await run({ ...refresh, revision: 0 }, live);
    let revision = 1;
    for (const patch of [{ ci: "failing" as const }, workflow === "pulls" ? { unresolved: 1 } : { base: "c".repeat(40) },
      { head: "d".repeat(40) }]) {
      const startedAt = now();
      await run({ ...check, revision: revision++, note: "unrelated edit" });
      const preflight = now();
      await apply(patch, startedAt);
      assert.equal((await get()).revision, revision);
      await apply();
      await apply();
      assert.equal((await get()).revision, revision, "retained regressions do not churn the task");
      await assert.rejects(run({ ...close, revision }), /verification_blocked/);
      if (live) await assert.rejects(run({ ...refresh, revision }, live, preflight), /verification_blocked/);
      await run({ ...refresh, revision: revision++ }, live);
    }
    await apply();
    await run({ ...close, revision });
    assert.equal((await get()).state, "done");
  }
});

test("a landed tip behind main still requires independent verification against the current base", async t => {
  const { apply, run, get, refresh, close } = await readinessFixture(t, "branches");
  const landed = { stale: true, landed: true, ready: false };
  await apply(landed);
  assert.equal((await get()).revision, 0);
  await assert.rejects(run({ ...close, revision: 0 }), /verification_blocked/);
  await run({ ...refresh, revision: 0 });
  await apply(landed);
  assert.equal((await get()).revision, 1);
  await apply({ ...landed, base: "c".repeat(40) });
  assert.deepEqual((await get()).details.watchBlock?.reasons, ["base_changed"]);
  await assert.rejects(run({ ...close, revision: 2 }), /verification_blocked/);
  await run({ ...refresh, revision: 2 });
  await run({ ...close, revision: 3 });
  assert.equal((await get()).state, "done");
});

test("a skipped CI failure needs passing evidence and retires approvals before review", async t => {
  for (const workflow of ["pulls", "branches"] as const) {
    const { now, apply, run, get, proof, refresh, check, close } = await readinessFixture(t, workflow);
    const live = workflow === "pulls" ? proof : undefined;
    await apply();
    await run({ ...refresh, revision: 0, approvalRef: "before" }, live);
    const started = now();
    await run({ ...check, revision: 1 });
    await apply({ ci: "failing", ready: false }, started);
    for (let i = 0; i < 2; i++) {
      await apply({ ci: "unknown", ready: false });
      await assert.rejects(run({ ...refresh, revision: 2 }, live), /verification_blocked/);
      await assert.rejects(run({ ...close, revision: 2 }), /verification_blocked/);
    }
    await apply();
    await run({ ...refresh, revision: 2 }, live);
    assert.equal((await get()).details.approvalRef, undefined);
    await run({ ...close, revision: 3 });
    assert.equal((await get()).state, "done");
  }
});

test("independent terminal observations fence prior reviews across edits and never complete work",async t=>{
  const {db,b,now,run,get,proof,review,refresh,close}=await readinessFixture(t,"pulls");
  const earlier=now();
  await run({...refresh,revision:0,state:"review",approvalRef:"old"},proof);
  const final="c".repeat(40);
  const receipt={key:"pull:4",number:4,mergeHold:false,branch:proof.branch,head:final,base:"d".repeat(40),
    terminal:{state:"merged" as const,closedAt:now().toISOString(),mergeCommit:"e".repeat(40)},
    ci:"unknown" as const,requested:[],failedChecks:[],unresolved:null,stale:null,ready:false,errors:[]};
  const record=(startedAt:Date,pending=false)=>db.transaction(async tx=>saveBatch(tx,b,now(),{
    startedAt,prior:await checkpoint(tx,b),scan:{items:[],wrapped:true,errors:[],next:{}},
    closures:{items:[receipt],checkpoint:{since:1,from:0,pending:pending?{after:"a",first:"b",until:2,tail:1,ties:[4],drift:false}:undefined}},
  }));
  await record(earlier,true);
  assert.equal((await get()).revision,1);
  assert.equal((await readinessBrief(db,b,now())).github.coverage,"partial");
  await assert.rejects(run({...close,revision:1}),/verification_blocked/);
  await assert.rejects(run({...refresh,revision:1},proof,earlier),/verification_blocked/);
  assert.equal(await record(now()),undefined);
  const brief=(await readinessBrief(db,b,now())).github;
  assert.equal(brief.coverage,"complete");
  assert.equal(brief.verified?.refs,0);
  assert.equal(brief.historicalRefs,1);
  const mergedProof={...proof,head:final,prState:"merged" as const};
  assert.equal((await get()).revision,2,"receipt replay repairs the skipped edit without another alert");
  const fresh={...refresh,head:final,review:{...review,head:final,prState:"merged"},revision:2};
  await run(fresh,mergedProof);
  assert.equal((await get()).details.approvalRef,undefined);
  assert.equal(await record(now()),undefined);
  await run({...close,head:final,revision:3});
  assert.equal((await get()).state,"done");
});

test("terminal discovery drops stale approval and schedules verification on a matching active claim",async t=>{
  const {apply,run,get,proof,refresh,close}=await readinessFixture(t,"pulls");
  await run({...refresh,revision:0,state:"review",approvalRef:"old"},proof);
  await apply({terminal:{state:"closed",closedAt:new Date().toISOString(),mergeCommit:null},
    ci:"unknown",ready:false,stale:null,unresolved:null});
  const changed=await get();
  assert.equal(changed.revision,2);
  assert.equal(changed.details.approvalRef,undefined);
  assert.equal(changed.details.reviewRequired,true);
  assert.deepEqual(changed.details.watchBlock?.reasons,["pull_closed"]);
  await assert.rejects(run({...close,revision:2}),/verification_blocked/);
});

test("a close and reopen on the same tip cannot revive a pre-close review after an edit race",async t=>{
  const {apply,run,get,proof,refresh,close,now}=await readinessFixture(t,"pulls");
  const started=now();
  await run({...refresh,revision:0,state:"review",approvalRef:"old"},proof);
  await apply({terminal:{state:"closed",closedAt:now().toISOString(),mergeCommit:null},
    ci:"unknown",ready:false,stale:null,unresolved:null},started);
  await apply();
  assert.equal((await get()).revision,1);
  await assert.rejects(run({...close,revision:1}),/verification_blocked/);
  await run({...refresh,revision:1},proof);
  assert.equal((await get()).details.approvalRef,undefined);
});

test("a same-sweep reopen changes the alert once even with an unchanged green head",async t=>{
  const {db,b}=await setup(t);
  const item={key:"pull:4",number:4,mergeHold:false,branch:"feature",head:"a".repeat(40),base:"b".repeat(40),
    ci:"passing" as const,failedChecks:[],requested:[],unresolved:0,stale:false,ready:true,errors:[]};
  const scan={items:[item],next:{},wrapped:true,errors:[]};
  const now=Date.now();
  const closure={...item,terminal:{state:"closed" as const,closedAt:new Date(now-60000).toISOString(),mergeCommit:null}};
  const apply=(n:number,closed:boolean)=>db.transaction(async tx=>saveBatch(tx,b,new Date(now+n),{
    prior:await checkpoint(tx,b),scan,
    closures:{items:closed?[closure]:[],checkpoint:{from:0,since:now+n}},
  }));
  await apply(0,false);
  assert.deepEqual((await apply(1,true))?.changed,["pull:4"]);
  assert.equal(await apply(2,false),undefined);
  assert.equal(await apply(3,true),undefined);
  const row=(await db.query<{evidence:{reopenedAfter:string;lastBlockedAt:number};changed_at:Date}>(
    "SELECT evidence,changed_at FROM shepherd_observations WHERE ref_key='pull:4'")).rows[0]!;
  assert.equal(+row.changed_at,now+1);
  assert.equal(row.evidence.reopenedAfter,closure.terminal.closedAt);
  assert.equal(row.evidence.lastBlockedAt,now+1);
});

test("a later same-head close invalidates a prior closed review even if the reopen was missed",async t=>{
  const {apply,run,get,proof,review,refresh,close,now}=await readinessFixture(t,"pulls");
  await apply();
  const started=now();
  const closed={...proof,prState:"closed" as const};
  await run({...refresh,revision:0,review:{...review,prState:"closed"},approvalRef:"old"},closed);
  const terminal={state:"closed" as const,closedAt:now().toISOString(),mergeCommit:null};
  await apply({terminal,ci:"unknown",ready:false,stale:null,unresolved:null},started);
  assert.equal((await get()).revision,1);
  await assert.rejects(run({...close,revision:1}),/verification_blocked/);
  await run({...refresh,revision:1,review:{...review,prState:"closed"}},closed);
  assert.equal((await get()).details.approvalRef,undefined);
});

test("fresh same-head reopen evidence supersedes a terminal receipt without a complete open scan",async t=>{
  const {apply,run,get,proof,refresh,close,now}=await readinessFixture(t,"pulls");
  await run({...refresh,revision:0,approvalRef:"old"},proof);
  const started=now();
  await apply({terminal:{state:"closed",closedAt:now().toISOString(),mergeCommit:null},
    ci:"unknown",ready:false,stale:null,unresolved:null});
  await apply({errors:["checks_truncated"]});
  await assert.rejects(run({...refresh,revision:2},proof,started),/verification_blocked/);
  await run({...refresh,revision:2},proof);
  assert.equal((await get()).details.approvalRef,undefined);
  await run({...close,revision:3});
});

test("discovering an independently verified final push later does not invalidate it",async t=>{
  const {apply,run,get,proof,review,refresh,close,now}=await readinessFixture(t,"pulls");
  await apply();
  const head="9".repeat(40);
  const terminal={state:"merged" as const,closedAt:now().toISOString(),mergeCommit:"8".repeat(40)};
  await run({...refresh,head,revision:0,review:{...review,head,prState:"merged"}},{...proof,head,prState:"merged"});
  await apply({terminal,head,ci:"unknown",ready:false,stale:null,unresolved:null});
  assert.equal((await get()).revision,1);
  await run({...close,head,revision:1});
});

test("a same-head reopen does not erase failing CI hidden by a concurrent task edit",async t=>{
  const {now,apply,run,proof,refresh,check,close}=await readinessFixture(t,"pulls");
  await apply();
  await run({...refresh,revision:0,approvalRef:"before"},proof);
  const started=now();
  await run({...check,revision:1});
  await apply({ci:"failing",ready:false},started);
  await apply({terminal:{state:"closed",closedAt:now().toISOString(),mergeCommit:null},
    ci:"unknown",ready:false,stale:null,unresolved:null});
  await assert.rejects(run({...refresh,revision:3},proof),/verification_blocked/);
  await apply();
  await run({...refresh,revision:3},proof);
  await run({...close,revision:4});
});

test("legacy open-only polling cannot erase a pending closure boundary",async t=>{
  const {db,b}=await setup(t);
  const now=new Date();
  const pending={until:+now-60_000,first:"anchor",after:"page",tail:+now-100_000,ties:[4],drift:false};
  const lower=+now-3600_000;
  const scan={items:[],wrapped:true,next:{},errors:[]};
  await db.transaction(tx=>saveBatch(tx,b,now,{scan,closures:{items:[],checkpoint:{since:lower,from:lower,pending}}}));
  const oldReader=await db.query(`SELECT completed_at,cursor->'firstVerifiedAt' AS boundary
    FROM shepherd_watch WHERE workflow='pulls'`);
  assert.deepEqual(oldReader.rows,[{completed_at:null,boundary:null}]);
  await db.query(`UPDATE shepherd_watch SET generation=generation+1,
    cursor=jsonb_build_object('firstVerifiedAt',$1::bigint),completed_at=checked_at WHERE workflow='pulls'`,[+now]);
  const oldWrite=await checkpoint(db,b);
  assert.equal(oldWrite?.closures?.since,lower);
  assert.deepEqual(oldWrite?.closures?.pending,pending);
  assert.equal(oldWrite?.closures?.lagging,true);
  assert.equal((await readinessBrief(db,b,now)).github.coverage,"partial");
});

test("staging CI intake deduplicates verified regressions without assigning workers or copying remote text",async t=>{
  const {db,b}=await setup(t);
  const {loadMcpOAuthConfig}=await import("../src/mcp/oauth/config.js");
  const {drainCiFailures,eligibleIntake}=await import("../src/shepherd/ci-intake.js");
  const flag=(env:string,enabled?:string)=>loadMcpOAuthConfig({
    SELFHOST_ENVIRONMENT:env,SELFHOST_SHEPHERD_CI_INTAKE_WORKSPACE:enabled,
  },()=>undefined).stagingCiIntake;
  assert.equal(flag("production",b.workspaceId),undefined);
  assert.equal(flag("staging"),undefined);
  assert.equal(flag("staging",b.workspaceId),b.workspaceId);
  let time=Date.now();
  for(const app of [false,true]){
    const slug=app?"relay-app":"relay-control";
    const pin={...b,repo:"AgentWorkforce/"+slug,repoId:app?"1455893451":"1450141592",
      workflow:app?"branches" as const:"pulls" as const,agentName:"gpt-repo-"+slug+"-shepherd",
      wakeSubscriptionIds:["sub_"+"a".repeat(32)]};
    const branch="review/untrusted";
    const item:WatchItem={key:app?"branch:"+branch:"pull:42",...(app?{landed:false}:{number:42}),
      branch,head:"1".repeat(40),base:"2".repeat(40),ci:"failing",failedChecks:["untrusted"],
      requested:[],unresolved:0,stale:false,ready:false,errors:[]};
    const submit=async (delta:Partial<WatchItem>,enabled=true,prior?:Awaited<ReturnType<typeof checkpoint>>)=>{
      const p=prior??await checkpoint(db,pin);
      await db.transaction(tx=>saveBatch(tx,pin,new Date(++time),{prior:p,stagingCiIntake:enabled?b.workspaceId:undefined,
        scan:{items:[{...item,...delta}],errors:[],wrapped:true,next:{}}}));
      if(enabled)await db.transaction(tx=>drainCiFailures(tx,pin,new Date(time),b.workspaceId));
      assert.equal(eligibleIntake(pin,randomUUID()),false);
    };
    const rows=async()=> (await db.query(`SELECT s.work_key,s.details,t.owner_agent_id,t.title
      FROM shepherd_tasks s JOIN relay_tasks t ON t.id=s.task_id WHERE s.repo_id=$1`,[pin.repoId])).rows;
    await submit({});
    await submit({ci:"passing"});
    await submit({},false);
    await submit({ci:"pending"});
    await submit({errors:["invalid"]});
    assert.equal((await rows()).length,0);
    const before=await checkpoint(db,pin);
    await submit({});
    await submit({head:"3".repeat(40)},true,before);
    await submit({});
    await submit({ci:"passing"});
    await submit({});
    const tasks=await rows();
    assert.equal(tasks.length,1);
    assert.equal(tasks[0]?.owner_agent_id,null);
    assert.doesNotMatch(JSON.stringify(tasks),/untrusted/);
    await submit({head:"4".repeat(40)});
    assert.equal((await rows()).length,1);
    if(app)await submit({head:"5".repeat(40),landed:true});
    assert.equal((await rows()).length,1);
    await submit(app?{key:"branch:review/new",branch:"review/new"}:{number:43,key:"pull:43"});
    assert.equal((await rows()).length,2);
    await db.transaction(tx=>runLedger(tx,pin,{action:"create",workKey:"incumbent",title:"Existing",
      source:"watch",doneWhen:"verified",nextStep:"review",owner:{id:"existing",name:"incumbent"},
      ...(app?{branch:"review/owned"}:{pullNumber:44})},new Date(++time)));
    await submit(app?{key:"branch:review/owned",branch:"review/owned"}:{number:44,key:"pull:44"});
    assert.equal((await rows()).length,3);
  }
});

test("failed CI intake preserves pending overflow and never advances a task after recovery",async t=>{
  const {db,b}=await setup(t);
  const {drainCiFailures}=await import("../src/shepherd/ci-intake.js");
  const pin={...b,repo:"AgentWorkforce/relay-control",repoId:"1450141592",agentName:"gpt-repo-relay-control-shepherd",
    wakeSubscriptionIds:["sub_"+"a".repeat(32)]};
  let time=Date.now();
  const save=async(items:WatchItem[])=>{
    const prior=await checkpoint(db,pin);
    await db.transaction(tx=>saveBatch(tx,pin,new Date(++time),{prior,stagingCiIntake:b.workspaceId,
      scan:{items,errors:[],wrapped:true,next:{}}}));
  };
  const drain=async (ws=b.workspaceId)=>db.transaction(tx=>drainCiFailures(tx,pin,new Date(time),ws));
  const count=async()=>Number((await db.query("SELECT count(*) AS n FROM shepherd_tasks")).rows[0]?.n);
  const items:WatchItem[]=Array.from({length:10},(_,n)=>({key:"pull:"+ (n+1),number:n+1,head:"a".repeat(40),
    base:"b".repeat(40),branch:"feature",ci:"failing",failedChecks:[],requested:[],unresolved:0,stale:false,ready:false,errors:[]}));
  await save([]);
  await save(items);
  await drain(randomUUID());
  assert.equal(await count(),0);
  await drain();
  assert.equal(await count(),8);
  const pending=(await db.query("SELECT ref_key FROM shepherd_observations WHERE evidence ? 'ciPending'")).rows;
  assert.equal(pending.length,2);
  const paused=await checkpoint(db,pin);
  await db.transaction(tx=>saveBatch(tx,pin,new Date(++time),{prior:paused,scan:{items,errors:[],wrapped:true,next:{}}}));
  assert.equal((await db.query("SELECT ref_key FROM shepherd_observations WHERE evidence ? 'ciPending'")).rows.length,2);
  await save(items.map(i=>i.key===pending[0]?.ref_key?{...i,ci:"passing"}:i));
  await drain();
  await drain();
  assert.equal(await count(),9);
  const page=async(scan:WatchScan)=>{
    const prior=await checkpoint(db,pin);
    await db.transaction(tx=>saveBatch(tx,pin,new Date(++time),{prior,stagingCiIntake:b.workspaceId,scan}));
    await drain();
  };
  await page({items:[{...items[0]!,head:"d".repeat(40)}],errors:["graphql_partial"],next:{},wrapped:true});
  assert.equal((await checkpoint(db,pin))?.fault,"incomplete_github_read");
  assert.equal(await count(),9);
  await page({items:[],errors:["shepherd_repo_denied"],next:{},wrapped:false});
  await page({items:[{...items[0]!,key:"pull:11",number:11,head:"c".repeat(40)}],errors:[],next:{after:"more"},wrapped:false});
  assert.equal(await count(),9);
  await page({items:[],errors:[],next:{},wrapped:true});
  await drain();
  assert.equal(await count(),10);
});

test("Work pages use the scoped watch generation and reject drift without leaking a new page", async t => {
  const { rotatingWakeFixture } = await import("./chatgpt-events.fixture.js");
  const f = await rotatingWakeFixture(t);
  const b = f.binding;
  b.workflow = "pulls";
  const status = async () => (await f.tool("shepherd_status", {}, "work")).github;
  const page = (args: Record<string, unknown>) => f.tool("shepherd_changes", args, "work");
  assert.equal((await status()).generation, null);
  const items = Array.from({length:21}, (_,i) => ({
    key:"pull:"+(i+1), number:i+1, branch:"feature", head:"1".repeat(40), base:"2".repeat(40),
    ci:"passing" as const, failedChecks:[], requested:[], unresolved:0,
    stale:i===0 ? null : i===1, ready:false, errors:[],
  }));
  const scan = {items, next:{}, wrapped:true, errors:[]};
  await f.database.transaction(tx=>saveBatch(tx,b,f.clock(),{scan}));
  const brief = await status();
  assert.equal(brief.generation, "1");
  assert.equal(brief.verified.stalePRs, 1);
  assert.equal(brief.verified.unknownStaleness, 1);
  const first = await page({});
  assert.equal(first.generation,brief.generation);
  assert.equal(first.nextOffset,20);
  const next = {expectedGeneration:first.generation,offset:first.nextOffset};
  const last = await page(next);
  assert.equal(last.items.length,1);
  assert.equal(last.nextOffset,null);
  await f.deny("peer","shepherd_changes",next);
  f.advance();
  await f.database.transaction(async tx=>saveBatch(tx,b,f.clock(),{
    prior:await checkpoint(tx,b),scan:{...scan,wrapped:false,next:{after:"private-cursor"}},
  }));
  const partial = await status();
  assert.equal(partial.generation,"2");
  assert.equal(partial.coverage,"partial");
  assert.equal(partial.verified,null);
  const stale = await f.rpc("tools/call",{name:"shepherd_changes",arguments:next},"work");
  assert.equal(stale.isError,true);
  assert.equal(stale.structuredContent.error,"watch_generation_changed");
  assert.equal(stale.structuredContent.items,undefined);
  assert.doesNotMatch(JSON.stringify(stale),/private-cursor/);
  assert.equal((await page({})).generation,"2");
  assert.equal((await observations(f.database,{...b,workflow:"branches"},next)).error,"watch_generation_changed");
  await f.database.query("UPDATE shepherd_watch SET generation=9007199254740993");
  assert.equal((await status()).generation,"9007199254740993");
  assert.equal((await page({expectedGeneration:"9007199254740993"})).items.length,20);
});

test("a partial held observation invalidates readiness without refreshing prior check evidence", async t => {
  const { db, b, apply, run, get, refresh, close, proof } = await readinessFixture(t, "pulls");
  await apply();
  await run({ ...refresh, revision: 0, state: "review", approvalRef: "old" }, proof);
  const read = async () => (await observations(db,b,{})).items![0]!;
  const before = await read();
  await apply({ ci:"unknown", mergeHold:true, errors:["checks_truncated"], ready:false });
  await assert.rejects(run({ ...close, revision: (await get()).revision }), /verification_blocked/);
  const held = await read();
  assert.deepEqual(held.verified_at,before.verified_at);
  assert.equal((held.evidence as WatchItem).mergeHold,true);
  assert.equal((held.evidence as WatchItem).ci,"passing");
  assert.equal((held.evidence as WatchItem).ready,false);
  assert.equal((await get()).ci_state,"passing");
  await apply({mergeHold:null,errors:["labels_unverified"],ready:false,head:"9".repeat(40)});
  const incomplete=await read();
  assert.deepEqual(incomplete.verified_at,before.verified_at);
  assert.equal((incomplete.evidence as WatchItem).mergeHold,true);
  assert.equal((incomplete.evidence as WatchItem).head,proof.head);
  assert.equal((await get()).details.approvalRef,undefined);
  await apply();
  await assert.rejects(run({ ...close, revision: (await get()).revision }), /verification_blocked/);
  await run({ ...refresh, revision: (await get()).revision, state:"review" }, proof);
  await run({ ...close, revision: (await get()).revision });
});

test("partial label evidence never reverts a newer live review head", async t => {
  const { apply, run, get, taskId, refresh, proof, review } = await readinessFixture(t,"pulls");
  await apply();
  const head = "e".repeat(40);
  await run({ ...refresh, head, review:{...review, head}, revision:0, state:"review", approvalRef:"newer" },
    { ...proof, head });
  await apply({ head, mergeHold:true, ready:false, errors:["checks_truncated"] });
  const task = await get();
  assert.equal((task.details as {head?:string}).head,head);
  assert.equal(task.details.approvalRef,undefined);
  assert.deepEqual(task.details.watchBlock?.reasons,["merge_hold"]);
  const history = (await run({action:"history",taskId})).items as {action:string}[];
  assert.equal(history.filter(h=>h.action==="github_head_changed").length,0);
});

test("the PR hold applies to a new live head until a clear watch verifies it", async t => {
  const { apply, run, refresh, proof, review, get } = await readinessFixture(t,"pulls");
  await apply({mergeHold:true,ready:false});
  const head = "9".repeat(40);
  const check={...refresh,head,review:{...review,head}, revision:(await get()).revision};
  await assert.rejects(run(check,{...proof,head}),/verification_blocked/);
  await apply({head,mergeHold:false});
  await run({...check,revision:(await get()).revision},{...proof,head});
});

test("a partial held reopen cannot hide behind a prior terminal observation", async t => {
  const { db, b, apply, run, refresh, proof, now, get } = await readinessFixture(t,"pulls");
  await apply({terminal:{state:"closed",closedAt:now().toISOString(),mergeCommit:null},
    ci:"unknown",ready:false,stale:null,unresolved:null});
  await apply({mergeHold:true,ready:false,errors:["checks_truncated"]});
  const historical=(await observations(db,b,{})).items![0]!.evidence as WatchItem;
  assert.equal(historical.terminal?.state,"closed");
  assert.deepEqual(historical.errors,[]);
  await assert.rejects(run({...refresh,revision:(await get()).revision},proof),/verification_blocked/);
});

test("independent adverse reviews remain recordable through partial held scans", async t => {
  const { apply, run, refresh, proof, review, get } = await readinessFixture(t,"pulls");
  await apply({mergeHold:true,ready:false,errors:["checks_truncated"]});
  await run({...refresh,revision:(await get()).revision,review:{...review,ciState:"failing"}},proof);
  assert.equal((await get()).ci_state,"failing");
  await assert.rejects(run({...refresh,revision:(await get()).revision},proof),/verification_blocked/);
});
