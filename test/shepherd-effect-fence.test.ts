import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { PostgresDatabase, type Database, type SqlExecutor } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { hashSecret } from "../src/crypto.js";
import { parseShepherds, type ShepherdBinding } from "../src/shepherd/bindings.js";
import { admitAssignment, recordVerifiedAssignment, advanceWriter, admitFollowUp, beginEffect, freezeWriter, installWriter, reserveEffect, settleEffect,
  requireDispatchWriter, recordVerifiedFollowUp, type Effect, type Writer } from "../src/shepherd/effect-fence.js";
import { allowLane, installer, writerFunctions } from "./support/shepherd-writer-functions.js";
import { PGliteDatabase } from "./support/harness.js";

const authorized = async () => true;
const workers = [{id:"worker-1",name:"worker"},{id:"other",name:"second"}];
function binding(): ShepherdBinding {
  return {
    workspaceId: randomUUID(), repoId: "123", repo: "acme/example", workflow: "pulls", mode: "lead",
    userId: randomUUID(), grantId: randomUUID(), participantId: randomUUID(), identityId: randomUUID(),
    agentId: "agent-1", agentName: "lead", automationIdentityIds: [], targets: [], slackChannelIds: [],
  };
}
function operation(): Effect {
  return { id: randomUUID(), taskId: randomUUID(), generation: 1, kind: "assignment",
    target: "worker-1", payloadHash: hashSecret("synthetic") };
}
async function setup(db: Database) {
  await migrate(db);
  const b = binding();
  const org = randomUUID();
  await db.query("INSERT INTO organizations(id,name) VALUES($1,'test')", [org]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES($1,$2,'test','rw','dummy')`, [b.workspaceId, org]);
  const w = { binding: b, epoch: "1" };
  const reserve = (e: Effect, writer: Writer = w) => db.transaction(tx => reserveEffect(tx, writer, e));
  const settle = (e: Effect, receipt: string, writer: Writer = w, outcome: "sent" | "not_sent" = "sent") =>
    db.transaction(tx => settleEffect(tx, writer, e, outcome, receipt));
  return { w, b, reserve, settle };
}

test("writer epochs are explicit primary lead config only, never a client dispatch option", async () => {
  const setup = {...binding(), wakeSubscriptionIds:["sub_"+"a".repeat(32)]};
  const parse = (extra:object) => parseShepherds(JSON.stringify([{...setup,...extra}]))[0]!;
  assert.equal(parse({}).writerEpoch,undefined);
  assert.equal(parse({writerEpoch:"1"}).writerEpoch,"1");
  for (const writerEpoch of ["", "0", "01", "-1", "9223372036854775808", 1, null]) {
    assert.throws(()=>parse({writerEpoch}),/Invalid/);
  }
  for (const patch of [{mode:"observe"}, {wakeSubscriptionIds:undefined}, {automationIdentityIds:[randomUUID()]},
    {targets:[{node:"host",harness:"test",cwd:"/test"}]}, {wakeOnlyIdentityId:setup.identityId}])
    assert.throws(()=>parse({...patch,writerEpoch:"1"}),/Invalid/);
  const wakeOnlyIdentityId = randomUUID();
  assert.equal(parse({writerEpoch:"1",wakeOnlyIdentityId}).wakeOnlyIdentityId,wakeOnlyIdentityId);
  assert.throws(()=>parse({wakeOnlyIdentityId}),/Invalid/);
  const { dispatchInput, runShepherdDispatch } = await import("../src/shepherd/dispatch.js");
  const input = {action:"status",taskId:randomUUID(),revision:0};
  assert.equal(dispatchInput.safeParse({...input,writerEpoch:"1"}).success,false);
  for (const action of ["spawn","status","release"])
    await assert.rejects(runShepherdDispatch({} as never,parse({writerEpoch:"1"}),{...input,action},new Date()),
      /writer_transport_disabled/);
});

test("writer RPCs reject absent, ambiguous and nonboolean decisions without falling back", async () => {
  const b = {...binding(),writerEpoch:"1",assignmentWorkers:workers};
  const writer = {binding:b,epoch:"1"};
  const e = {...operation(),kind:"follow_up" as const};
  for (const reply of [[],[false],[null],["true"],[1],[true,true]]) {
    const calls:string[] = [];
    const tx = {
      query: async <T>(sql:string) => {
        calls.push(sql);
        return { rows:reply.map(allowed=>({allowed}) as T) };
      },
      exec: async () => assert.fail("unexpected operator statement"),
    };
    await assert.rejects(requireDispatchWriter(tx,b,e.taskId),/writer_fenced/);
    await assert.rejects(admitFollowUp(tx,writer,e),/effect_denied/);
    await assert.rejects(recordVerifiedFollowUp(tx,writer,e,"42"),/effect_fenced/);
    const assignment = operation();
    await assert.rejects(admitAssignment(tx,writer,assignment),/effect_denied/);
    await assert.rejects(recordVerifiedAssignment(tx,writer,assignment,"43"),/effect_fenced/);
    assert.deepEqual(calls.map(sql=>sql.split("(")[0]),[
      "SELECT shepherd_dispatch.check_writer", "SELECT shepherd_dispatch.reserve_reminder",
      "SELECT shepherd_dispatch.record_verified", "SELECT shepherd_dispatch.reserve_assignment",
      "SELECT shepherd_dispatch.record_assignment",
    ]);
  }
});

test("a secondary wake transport is bound to the writer even with enrolled workers", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  const { b, reserve } = await setup(db);
  const primary = { ...b, assignmentWorkers: workers, writerEpoch: "1",
    wakeSubscriptionIds: ["sub_" + "b".repeat(32)] };
  const pinned = { ...primary, wakeOnlyIdentityId: randomUUID() };
  await installWriter(db, pinned);
  const w = { binding: pinned, epoch: "1" };
  const e = operation();
  for (const binding of [primary, { ...pinned, wakeOnlyIdentityId: randomUUID() }, { ...pinned, assignmentWorkers: undefined }])
    await assert.rejects(reserve(e, { ...w, binding }), /writer_fenced/);
  await reserve(e, w);
  await freezeWriter(db, w);
  assert.equal(await advanceWriter(db, w, primary), "2");
  await assert.rejects(reserve(operation(), { binding: pinned, epoch: "2" }), /writer_fenced/);
  await reserve(operation(), { binding: { ...primary, writerEpoch: "2" }, epoch: "2" });
});

test("effect fence refuses stale identities, changed intents and uncertain transfers", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  const { w, b, reserve, settle } = await setup(db);
  const e = operation();
  await assert.rejects(reserve(e), /writer_fenced/);
  await assert.rejects(installWriter(db, { ...b, mode: "observe" }), /writer_ineligible/);
  const mixed = { ...b, workspaceId: b.workspaceId.toUpperCase(), userId: b.userId.toUpperCase(),
    grantId: b.grantId.toUpperCase(), participantId: b.participantId.toUpperCase(), identityId: b.identityId.toUpperCase() };
  await installWriter(db, mixed);
  const originalPin = hashSecret(JSON.stringify(["writer-v1", b.workspaceId, b.repoId, b.repo, b.workflow,
    b.userId, b.grantId, b.participantId, b.identityId, b.agentId, b.agentName]));
  assert.equal((await db.query("SELECT writer_hash FROM shepherd_writers")).rows[0]!.writer_hash, originalPin);
  await assert.rejects(reserve(e,{...w,binding:{...b,assignmentWorkers:workers}}),/writer_fenced/);
  for (const key of ["agentId", "agentName", "repo"] as const) {
    const changed = { ...b, [key]: b[key].toUpperCase() };
    await assert.rejects(reserve(e, { ...w, binding: changed }), /writer_fenced/);
  }
  await assert.rejects(installWriter(db, b), /writer_exists/);
  await assert.rejects(advanceWriter(db, w, b), /writer_fenced/);
  for (const key of ["userId", "grantId", "participantId", "identityId", "workspaceId", "agentId", "agentName"]) {
    await assert.rejects(reserve(e, { ...w, binding: { ...b, [key]: randomUUID() } }), /writer_fenced/);
  }
  await assert.rejects(reserve(e, { ...w, binding: { ...b, repoId: "456" } }), /writer_fenced/);
  await assert.rejects(db.transaction(async tx => {
    await reserveEffect(tx, w, e);
    throw Error("ledger_rollback");
  }), /ledger_rollback/);
  await reserve(e);
  await assert.rejects(reserve(e), /effect_exists/);
  for (const patch of [{ taskId: randomUUID() }, { generation: 2 }, { target: "worker-2" },
    { payloadHash: hashSecret("other") }, { kind: "launch" as const }]) {
    await assert.rejects(beginEffect(db, w, { ...e, ...patch }, authorized), /effect_fenced/);
  }
  await assert.rejects(settle(e, "too-early"), /effect_fenced/);
  await assert.rejects(beginEffect(db, w, e, async () => false), /effect_denied/);
  await beginEffect(db, w, e, authorized);
  await assert.rejects(beginEffect(db, w, e, authorized), /effect_fenced/);
  const waiting = operation();
  await reserve(waiting);
  await freezeWriter(db, w);
  await assert.rejects(reserve(operation()), /writer_fenced/);
  await assert.rejects(beginEffect(db, w, waiting, authorized), /writer_fenced/);
  await assert.rejects(advanceWriter(db, w, { ...b, repoId: "456" }), /wrong_lane/);
  const next = { ...mixed, identityId: randomUUID() };
  await assert.rejects(advanceWriter(db, w, next), /unresolved_effect/);
  await assert.rejects(settle(e, "root-1", { binding: next, epoch: "1" }), /writer_fenced/);
  await settle(e, "root-1");
  await settle(e, "root-1");
  await assert.rejects(settle(e, "root-2"), /effect_fenced/);
  await assert.rejects(settle(e, "root-1", w, "not_sent"), /effect_fenced/);
  const w2 = { binding: next, epoch: await advanceWriter(db, w, next) };
  assert.equal(w2.epoch, "2");
  await assert.rejects(settle(e, "root-1"), /writer_fenced/);
  await assert.rejects(reserve(e, w2), /effect_exists/);
  await assert.rejects(reserve(waiting, w2), /effect_exists/);
  const second = operation();
  await reserve(second, w2);
  await beginEffect(db, w2, second, authorized);
  await assert.rejects(settle(second, "root-1", w2), /shepherd_effects_receipt/);
  await settle(second, "verified-refusal", w2, "not_sent");
  await freezeWriter(db, w2);
  assert.equal(await advanceWriter(db, w2, b), "3");
  await assert.rejects(reserve(operation()), /writer_fenced/);
  await reserve(operation(), { binding: b, epoch: "3" });
});

async function pendingTask(tx: SqlExecutor, b: ShepherdBinding, e: Effect) {
  await tx.query(`INSERT INTO relay_tasks(id,workspace_id,created_by_user_id,orchestrator_agent_id,title)
    VALUES ($1,$2,$3,$4,'Synthetic')`,[e.taskId,b.workspaceId,b.userId,b.agentId]);
  await tx.query(`INSERT INTO shepherd_tasks(task_id,repo_id,work_key,state,details)
    VALUES ($1,$2,'synthetic','active',$3)`,[e.taskId,b.repoId,JSON.stringify({generation:e.generation,pendingFollowUp:e.id})]);
}
async function receipt(tx: SqlExecutor, b: ShepherdBinding, e: Effect, message: string) {
  await tx.query("UPDATE shepherd_tasks SET details=details-'pendingFollowUp' WHERE task_id=$1",[e.taskId]);
  await tx.query(`INSERT INTO shepherd_history(task_id,actor_id,action,recorded_at,receipt_id,details)
    VALUES ($1,$2,'follow_up_sent',now(),$3,$4)`,[e.taskId,b.agentId,message,
    JSON.stringify({attempt:{id:e.id,generation:e.generation}})]);
}

async function assignmentTask(tx: SqlExecutor, b: ShepherdBinding, e: Effect) {
  await tx.query(`INSERT INTO relay_tasks(id,workspace_id,created_by_user_id,orchestrator_agent_id,title,
    owner_kind,owner_agent_id,owner_agent_name) VALUES ($1,$2,$3,$4,'Synthetic','agent',$5,'worker')`,
    [e.taskId,b.workspaceId,b.userId,b.agentId,e.target]);
  const dispatch = {kind:"manual",state:"sending",id:e.id,assignmentThread:"123",
    manualRoot:`Task ${e.taskId}, generation ${e.generation}, dispatch ${e.id}.`};
  await tx.query(`INSERT INTO shepherd_tasks(task_id,repo_id,work_key,state,details)
    VALUES ($1,$2,'assignment','waiting',$3)`, [e.taskId,b.repoId,JSON.stringify({generation:e.generation,dispatch})]);
  await tx.query(`INSERT INTO shepherd_history(task_id,actor_id,action,recorded_at,details)
    VALUES ($1,$2,'reserve_dispatch',now(),$3)`,[e.taskId,b.agentId,
    JSON.stringify({dispatchId:e.id,generation:e.generation,parentId:dispatch.assignmentThread,revision:0})]);
}

async function assignmentReceipt(tx: SqlExecutor, b: ShepherdBinding, e: Effect, messageId: string) {
  await tx.query(`UPDATE shepherd_tasks SET details=jsonb_set(details,'{dispatch}',(details->'dispatch') || $2::jsonb)
    WHERE task_id=$1`,[e.taskId,JSON.stringify({state:"sent",receipt:messageId,manualProof:hashSecret("proof")})]);
  await tx.query(`INSERT INTO shepherd_history(task_id,actor_id,action,recorded_at,receipt_id,details)
    VALUES ($1,$2,'receipt',now(),$3,$4)`,[e.taskId,b.agentId,messageId,
    JSON.stringify({dispatchId:e.id,generation:e.generation,delivery:"sent",messageId,revision:0})]);
}

test("assignment requires the persisted dispatch and its verified receipt even while frozen", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  const { b } = await setup(db);
  b.assignmentWorkers = workers;
  const writer = {binding:{...b,writerEpoch:"1"},epoch:"1"};
  await db.query("INSERT INTO users(id,email,name) VALUES($1,'synthetic@example.test','Synthetic')",[b.userId]);
  await db.transaction(tx=>writerFunctions(tx,b));
  await installWriter(db,b);
  const e = operation(), other = operation();
  const admit = (effect:Effect) => db.transaction(tx=>admitAssignment(tx,writer,effect));
  const settle = (effect:Effect,messageId:string,w=writer) =>
    db.transaction(tx=>recordVerifiedAssignment(tx,w,effect,messageId));
  await assignmentTask(db,b,e);
  await assignmentTask(db,b,other);
  const check = (assignmentWorkers?: typeof workers) => db.transaction(tx =>
    requireDispatchWriter(tx,{...writer.binding,assignmentWorkers},e.taskId));
  await check([...workers].reverse());
  for (const changed of [undefined, [], workers.slice(0,1),
    [...workers,{id:"extra",name:"third"}], workers.map(w=>({...w,name:w.name.toUpperCase()}))])
    await assert.rejects(check(changed),/writer_fenced/);
  await assert.rejects(db.transaction(tx => admitAssignment(tx,
    {...writer,binding:{...writer.binding,assignmentWorkers:undefined}},e)),/effect_denied/);
  for (const patch of [{id:randomUUID()},{generation:2},{target:"other"},{kind:"follow_up" as const}])
    await assert.rejects(admit({...e,...patch}),/effect_denied/);
  await assert.rejects(db.transaction(async tx=>{
    await tx.query("UPDATE shepherd_history SET details=details-'parentId' WHERE task_id=$1",[e.taskId]);
    await admitAssignment(tx,writer,e);
  }),/effect_denied/);
  await assert.rejects(db.transaction(async tx=>{
    await admitAssignment(tx,writer,e);
    throw Error("rollback");
  }),/rollback/);
  await admit(e);
  await assert.rejects(admit(e),/effect_denied/);
  await assert.rejects(db.transaction(tx=>requireDispatchWriter(tx,writer.binding,e.taskId)),/writer_fenced/);
  await assert.rejects(settle(e,"42"),/effect_fenced/);
  await freezeWriter(db,writer);
  await assert.rejects(admit(other),/effect_denied/);
  await assert.rejects(advanceWriter(db,writer,b),/unresolved_effect/);
  await assignmentReceipt(db,b,e,"42");
  for (const patch of [{id:randomUUID()},{generation:2},{target:"other"},{payloadHash:hashSecret("changed")}])
    await assert.rejects(settle({...e,...patch},"42"),/effect_fenced/);
  await assert.rejects(settle(e,"43"),/effect_fenced/);
  await assert.rejects(settle(e,"42",{...writer,binding:{...writer.binding,identityId:randomUUID()}}),/effect_fenced/);
  await db.exec("UPDATE shepherd_dispatch.lanes SET agent_id='replacement'");
  await assert.rejects(settle(e,"42"),/effect_fenced/);
  await db.query("UPDATE shepherd_dispatch.lanes SET agent_id=$1",[b.agentId]);
  await db.query("UPDATE relay_tasks SET revision=revision+1 WHERE id=$1",[e.taskId]);
  await assert.rejects(settle(e,"42"),/effect_fenced/);
  await db.query("UPDATE relay_tasks SET revision=revision-1 WHERE id=$1",[e.taskId]);
  await settle(e,"42");
  await assert.rejects(settle(e,"42"),/effect_fenced/);
  assert.equal(await advanceWriter(db,writer,b),"2");
});

const url = process.env.TEST_DATABASE_URL;
test("Postgres serializes competing starts, freezes, receipts and activation", { skip: !url }, async t => {
  const db = new PostgresDatabase(url!);
  t.after(() => db.close());
  assert.equal((await db.query("SELECT to_regclass('public.users') AS existing")).rows[0]!.existing,
    null, "TEST_DATABASE_URL must name a fresh disposable database");
  const { w, b, reserve, settle } = await setup(db);
  // Pause after taking the task-side locks. A concurrent freeze commits first,
  // so successful task authorization can no longer allow this network call.
  const other = { ...b, repoId: "456", repo: "acme/other" };
  const old = { binding: other, epoch: "1" };
  await installWriter(db, other);
  const late = operation();
  await reserve(late, old);
  let ready!: () => void;
  let resume!: () => void;
  const arrived = new Promise<void>(resolve => { ready = resolve; });
  const gate = new Promise<void>(resolve => { resume = resolve; });
  const delayed = beginEffect(db, old, late, async () => {
    ready();
    await gate;
    return true;
  });
  await arrived;
  try {
    await freezeWriter(db, old);
    assert.equal(await advanceWriter(db, old, other), "2");
  } finally {
    resume();
  }
  await assert.rejects(delayed, /writer_fenced/);
  const e = operation();
  async function oneWinner(jobs: Promise<unknown>[], failure: RegExp) {
    const results = await Promise.allSettled(jobs);
    assert.equal(results.filter(r => r.status === "fulfilled").length, 1);
    for (const r of results) if (r.status === "rejected") assert.match(String(r.reason), failure);
  }
  b.assignmentWorkers = workers;
  await oneWinner([installWriter(db, b), installWriter(db, b)], /writer_exists/);
  await db.query("INSERT INTO users(id,email,name) VALUES($1,'synthetic@example.test','Synthetic')",[b.userId]);
  await restrictedRuntime(db,b,other);
  await db.transaction(tx=>writerFunctions(tx,b));
  // A null-task check must protect its enrollment until the caller commits.
  await db.transaction(async tx => {
    await requireDispatchWriter(tx,{...b,writerEpoch:"1"});
    await assert.rejects(db.transaction(async otherTx => {
      await otherTx.exec("SET LOCAL lock_timeout='200ms'");
      await otherTx.exec("UPDATE shepherd_dispatch.lanes SET agent_id='replacement'");
    }),{code:"55P03"});
  });
  await db.exec("UPDATE shepherd_dispatch.lanes SET agent_id='replacement'");
  await assert.rejects(db.transaction(tx=>requireDispatchWriter(tx,{...b,writerEpoch:"1"})),/writer_fenced/);
  await db.query("UPDATE shepherd_dispatch.lanes SET agent_id=$1",[b.agentId]);
  const reminder = { ...operation(), kind: "follow_up" as const };
  const admit = (effect: Effect) => db.transaction(tx => admitFollowUp(tx,
    {binding:{...b,writerEpoch:"1"},epoch:"1"}, effect));
  await pendingTask(db,b,reminder);
  await oneWinner([admit(reminder), admit(reminder)], /effect_denied/);
  const winner = (await db.query<{effect_id:string}>(
    "SELECT effect_id FROM shepherd_effects WHERE task_id=$1 AND state='sending'", [reminder.taskId])).rows;
  assert.equal(winner.length,1);
  await db.transaction(async tx => {
    await receipt(tx,b,reminder,"42");
    await recordVerifiedFollowUp(tx, {binding:{...b,writerEpoch:"1"},epoch:"1"},reminder,"42");
  });
  const assignment = operation();
  await assignmentTask(db,b,assignment);
  const pinned = {binding:{...b,writerEpoch:"1"},epoch:"1"};
  const assign = () => db.transaction(tx=>admitAssignment(tx,pinned,assignment));
  await oneWinner([assign(),assign()],/effect_denied/);
  const confirm = (id:string) => db.transaction(async tx=>{
    await assignmentReceipt(tx,b,assignment,id);
    await recordVerifiedAssignment(tx,pinned,assignment,id);
  });
  await assert.rejects(confirm("42"),/shepherd_effects_receipt/); // already used for a reminder
  await confirm("44");
  await oneWinner([reserve(e), reserve(e)], /effect_exists/);
  let transportCalls = 0;
  const start = async () => { await beginEffect(db, w, e, authorized); transportCalls++; };
  await oneWinner([start(), start()], /effect_fenced/);
  assert.equal(transportCalls, 1);
  // Simulate loss of the sender after COMMIT. A new connection cannot retry.
  const restarted = new PostgresDatabase(url!);
  t.after(() => restarted.close());
  await assert.rejects(beginEffect(restarted, w, e, authorized), /effect_fenced/);
  const candidate = { ...b, identityId: randomUUID() };
  await freezeWriter(restarted, w);
  await assert.rejects(advanceWriter(db, w, candidate), /unresolved_effect/);
  await oneWinner([settle(e, "receipt-1"), settle(e, "receipt-2")], /effect_fenced/);
  await oneWinner([advanceWriter(db, w, candidate), advanceWriter(restarted, w, b)], /writer_fenced/);
  await assert.rejects(start(), /writer_fenced/);
  assert.equal(transportCalls, 1);
});

// Only after the empty database guard above. Roles, ACLs, functions and all
// fixture operations below exist in one transaction that never commits.
async function restrictedRuntime(db: Database, b: ShepherdBinding, other: ShepherdBinding) {
  const runtime = "fixture_api_" + randomUUID().replaceAll("-","");
  const owner = "fixture_fn_" + randomUUID().replaceAll("-","");
  const rollback = Error("end synthetic role proof");
  const pin = {...b,writerEpoch:"1"};
  const w = {binding:pin,epoch:"1"};
  const reminder = {...operation(),kind:"follow_up" as const};
  // Even the table owner is refused if the function contract is missing.
  await assert.rejects(db.transaction(tx=>requireDispatchWriter(tx,pin)),{code:"3F000"});
  await assert.rejects(db.transaction(async tx => {
    await tx.exec(`CREATE ROLE ${runtime} NOLOGIN NOINHERIT; CREATE ROLE ${owner} NOLOGIN NOINHERIT`);
    const second = {...operation(),kind:"follow_up" as const};
    const wrongRepo = {...operation(),kind:"follow_up" as const};
    const wrongAgent = {...operation(),kind:"follow_up" as const};
    const wrongUser = {...operation(),kind:"follow_up" as const};
    const wrongSpace = {...operation(),kind:"follow_up" as const};
    const userId = randomUUID();
    const workspaceId = randomUUID();
    await tx.query("INSERT INTO users(id,email,name) VALUES($1,'second@example.test','Another')",[userId]);
    await tx.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
      SELECT $1,organization_id,'second','rw2','dummy' FROM workspaces WHERE id=$2`,[workspaceId,b.workspaceId]);
    await pendingTask(tx,{...b,userId},wrongUser);
    await pendingTask(tx,{...b,workspaceId},wrongSpace);
    await pendingTask(tx,b,reminder);
    await pendingTask(tx,b,second);
    await pendingTask(tx,other,wrongRepo);
    await pendingTask(tx,{...b,agentId:"other"},wrongAgent);
    const asRuntime = async () => {
      await tx.exec(`SET LOCAL ROLE ${runtime}`);
      assert.equal((await tx.query("SELECT current_user AS actor")).rows[0]!.actor,runtime);
    };
    async function denied(work:()=>Promise<unknown>, code="42501") {
      await tx.exec("SAVEPOINT denied");
      await assert.rejects(work(),{code});
      await tx.exec("ROLLBACK TO SAVEPOINT denied; RELEASE SAVEPOINT denied");
    }
    await denied(()=>tx.exec(installer),"P0001"); // no preselected owner
    await tx.exec(`SAVEPOINT bad_owner; ALTER ROLE ${owner} LOGIN`);
    await denied(()=>writerFunctions(tx,b,owner),"P0001");
    await tx.exec(`ROLLBACK TO SAVEPOINT bad_owner; RELEASE SAVEPOINT bad_owner;
      SAVEPOINT defaults; ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO ${runtime}`);
    await denied(()=>writerFunctions(tx,b,owner),"P0001");
    await tx.exec("ROLLBACK TO SAVEPOINT defaults; RELEASE SAVEPOINT defaults");
    await writerFunctions(tx,b,owner);
    assert.deepEqual((await tx.query("SELECT * FROM shepherd_dispatch.lanes")).rows,[]);
    await denied(()=>tx.exec(installer),"P0001"); // existing schema cannot be replaced
    await tx.exec(`SET LOCAL ROLE ${owner}`);
    for (const sql of ["UPDATE public.shepherd_writers SET frozen=false",
      "DELETE FROM public.shepherd_effects","INSERT INTO shepherd_dispatch.lanes DEFAULT VALUES",
      "UPDATE shepherd_dispatch.lanes SET user_id=NULL", "UPDATE shepherd_dispatch.lanes SET agent_id='changed'",
      "CREATE TABLE shepherd_dispatch.extra(id int)","SELECT title FROM public.relay_tasks"])
      await denied(()=>tx.exec(sql));
    await tx.exec("RESET ROLE");
    await asRuntime();
    await denied(()=>requireDispatchWriter(tx,pin));
    // Rehearse an assignment-only lane independently of reminder and wake grants.
    const trialCheck = readFileSync(new URL("../scripts/check-shepherd-trial-access.sql",import.meta.url),"utf8");
    await tx.exec(`RESET ROLE; SAVEPOINT trial_access;
      GRANT USAGE ON SCHEMA shepherd_dispatch TO ${runtime}`);
    await asRuntime();
    await denied(()=>tx.exec(trialCheck),"P0001");
    await tx.exec(`RESET ROLE;
      GRANT EXECUTE ON FUNCTION shepherd_dispatch.check_writer(uuid,text,bigint,text,uuid,text,uuid),
        shepherd_dispatch.reserve_assignment(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text,text),
        shepherd_dispatch.record_assignment(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text,text,text) TO ${runtime}`);
    const trial = operation();
    await allowLane(tx,b);
    await assignmentTask(tx,b,trial);
    await asRuntime();
    await tx.exec(trialCheck);
    for (const change of [
      `REVOKE SELECT(revision) ON public.relay_tasks FROM ${owner}`,
      `REVOKE INSERT(epoch) ON public.shepherd_effects FROM ${owner}`,
      `REVOKE UPDATE(evidence_id) ON public.shepherd_effects FROM ${owner}`,
      `REVOKE UPDATE(lock_guard) ON shepherd_dispatch.lanes FROM ${owner}`,
      `GRANT UPDATE(user_id) ON shepherd_dispatch.lanes TO ${owner}`,
      `GRANT SELECT(details) ON public.shepherd_history TO ${owner} WITH GRANT OPTION`,
      `GRANT DELETE ON public.shepherd_effects TO ${owner}`,
      `ALTER ROLE ${owner} LOGIN`,
      `REVOKE EXECUTE ON FUNCTION shepherd_dispatch.check_writer FROM ${owner}`,
      "ALTER TABLE public.shepherd_history ENABLE ROW LEVEL SECURITY",
    ]) {
      await tx.exec(`RESET ROLE; SAVEPOINT definer_change; ${change}`);
      await asRuntime();
      await denied(()=>tx.exec(trialCheck),"P0001");
      await tx.exec("ROLLBACK TO SAVEPOINT definer_change; RELEASE SAVEPOINT definer_change");
    }
    await asRuntime();
    await tx.exec(trialCheck);
    await denied(()=>admitFollowUp(tx,w,reminder));
    await requireDispatchWriter(tx,pin,trial.taskId);
    await admitAssignment(tx,w,trial);
    await assert.rejects(admitAssignment(tx,w,trial),/effect_denied/);
    await tx.exec("RESET ROLE; UPDATE public.shepherd_writers SET frozen=true");
    await assignmentReceipt(tx,b,trial,"45");
    await asRuntime();
    await assert.rejects(requireDispatchWriter(tx,pin),/writer_fenced/);
    await recordVerifiedAssignment(tx,w,trial,"45");
    const version = (await tx.query("SHOW server_version_num")).rows[0]!.server_version_num;
    for (const grant of [
      `SELECT(epoch) ON public.shepherd_writers TO ${runtime}`,
      `EXECUTE ON FUNCTION shepherd_dispatch.reserve_reminder TO ${runtime}`,
      `CREATE ON SCHEMA shepherd_dispatch TO ${runtime}`,
      `USAGE ON SCHEMA shepherd_dispatch TO ${runtime} WITH GRANT OPTION`,
      `EXECUTE ON FUNCTION shepherd_dispatch.check_writer TO ${runtime} WITH GRANT OPTION`,
      "USAGE ON SCHEMA shepherd_dispatch TO PUBLIC",
      "EXECUTE ON FUNCTION shepherd_dispatch.check_writer TO PUBLIC",
      ...(Number(version)>=170000 ? [`MAINTAIN ON public.shepherd_writers TO ${runtime}`] : []),
    ]) {
      await tx.exec(`RESET ROLE; SAVEPOINT excess; GRANT ${grant}`);
      await asRuntime();
      await denied(()=>tx.exec(trialCheck),"P0001");
      await tx.exec("ROLLBACK TO SAVEPOINT excess; RELEASE SAVEPOINT excess");
    }
    await tx.exec("ROLLBACK TO SAVEPOINT trial_access; RELEASE SAVEPOINT trial_access");
    await asRuntime();
    await denied(()=>requireDispatchWriter(tx,pin));
    await tx.exec(`RESET ROLE; GRANT USAGE ON SCHEMA shepherd_dispatch TO ${runtime}`);
    await asRuntime();
    await denied(()=>requireDispatchWriter(tx,pin));
    await denied(()=>admitFollowUp(tx,w,reminder));
    await denied(()=>recordVerifiedFollowUp(tx,w,reminder,"42"));
    await tx.exec(`RESET ROLE;
      GRANT EXECUTE ON FUNCTION shepherd_dispatch.check_writer(uuid,text,bigint,text,uuid,text,uuid),
        shepherd_dispatch.reserve_reminder(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text),
        shepherd_dispatch.record_verified(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text,text) TO ${runtime}`);
    await asRuntime();
    for (const sql of [
      "SELECT * FROM public.shepherd_writers", "SELECT * FROM public.shepherd_effects",
      "UPDATE public.shepherd_writers SET frozen=false", "DELETE FROM public.shepherd_effects",
      "UPDATE public.shepherd_effects SET state='not_sent'", "SELECT * FROM shepherd_dispatch.lanes",
      "INSERT INTO public.shepherd_writers DEFAULT VALUES",
    ]) await denied(()=>tx.exec(sql));
    await denied(()=>reserveEffect(tx,w,reminder));
    await denied(()=>settleEffect(tx,w,reminder,"not_sent","caller-override"));
    await assert.rejects(requireDispatchWriter(tx,pin),/writer_fenced/);
    await assert.rejects(admitFollowUp(tx,w,reminder),/effect_denied/);
    await tx.exec("RESET ROLE");
    await allowLane(tx,b);
    for (const [user,agent] of [[randomUUID(),b.agentId],[b.userId,"changed-agent"]]) {
      await tx.exec("SAVEPOINT lane_drift");
      await tx.query("UPDATE shepherd_dispatch.lanes SET user_id=$1,agent_id=$2",[user,agent]);
      await asRuntime();
      await assert.rejects(requireDispatchWriter(tx,pin),/writer_fenced/);
      await assert.rejects(requireDispatchWriter(tx,pin,reminder.taskId),/writer_fenced/);
      await assert.rejects(admitFollowUp(tx,w,reminder),/effect_denied/);
      await tx.exec("ROLLBACK TO SAVEPOINT lane_drift; RELEASE SAVEPOINT lane_drift");
    }
    await asRuntime();
    for (const e of [wrongRepo,wrongAgent,wrongUser,wrongSpace,{...reminder,taskId:randomUUID()}]) {
      await assert.rejects(requireDispatchWriter(tx,pin,e.taskId),/writer_fenced/);
      await assert.rejects(admitFollowUp(tx,w,e),/effect_denied/);
    }
    for (const patch of [{generation:2},{id:randomUUID()}])
      await assert.rejects(admitFollowUp(tx,w,{...reminder,...patch}),/effect_denied/);
    await requireDispatchWriter(tx,pin);
    await requireDispatchWriter(tx,pin,reminder.taskId);
    for (const stale of [{...pin,identityId:randomUUID()}, {...pin,writerEpoch:"2"},
      {...other,writerEpoch:"2"}]) { // valid writer, outside the approved lane
      await assert.rejects(requireDispatchWriter(tx,stale),/writer_fenced/);
      await assert.rejects(admitFollowUp(tx,{binding:stale,epoch:stale.writerEpoch},reminder),/effect_denied/);
    }
    await assert.rejects(admitFollowUp(tx,w,operation()),/effect_denied/);
    // A reminder-only runtime cannot reserve or settle assignments.
    const assignment = operation();
    await denied(()=>admitAssignment(tx,w,assignment));
    await denied(()=>recordVerifiedAssignment(tx,w,assignment,"44"));
    await tx.exec("RESET ROLE; SAVEPOINT assignments");
    await assignmentTask(tx,b,assignment);
    await tx.exec(`GRANT EXECUTE ON FUNCTION
      shepherd_dispatch.reserve_assignment(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text,text),
      shepherd_dispatch.record_assignment(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text,text,text) TO ${runtime}`);
    await asRuntime();
    await admitAssignment(tx,w,assignment);
    await assert.rejects(recordVerifiedAssignment(tx,w,assignment,"44"),/effect_fenced/);
    await tx.exec("RESET ROLE");
    await assignmentReceipt(tx,b,assignment,"44");
    await asRuntime();
    await recordVerifiedAssignment(tx,w,assignment,"44");
    await tx.exec("ROLLBACK TO SAVEPOINT assignments; RELEASE SAVEPOINT assignments");
    await asRuntime();
    await tx.exec("SAVEPOINT ledger");
    await admitFollowUp(tx,w,reminder);
    await tx.exec("ROLLBACK TO SAVEPOINT ledger; RELEASE SAVEPOINT ledger");
    await admitFollowUp(tx,w,reminder);
    await assert.rejects(requireDispatchWriter(tx,pin,reminder.taskId),/writer_fenced/);
    await requireDispatchWriter(tx,pin,second.taskId);
    await assert.rejects(admitFollowUp(tx,w,{...reminder,id:randomUUID()}),/effect_denied/);
    await assert.rejects(recordVerifiedFollowUp(tx,w,reminder,"relay-reply:42"),/invalid/i);
    for (const patch of [{generation:2},{taskId:randomUUID()},{id:randomUUID()},{target:"other"},
      {payloadHash:hashSecret("other")}])
      await assert.rejects(recordVerifiedFollowUp(tx,w,{...reminder,...patch},"42"),/effect_fenced/);
    await assert.rejects(recordVerifiedFollowUp(tx,w,reminder,"42"),/effect_fenced/);
    await admitFollowUp(tx,w,second);
    await tx.exec("RESET ROLE");
    await receipt(tx,b,reminder,"42");
    await receipt(tx,b,{...reminder,id:randomUUID()},"98");
    await receipt(tx,{...b,agentId:"other"},reminder,"97");
    await receipt(tx,b,second,"42");
    await receipt(tx,b,second,"43");
    await tx.query("UPDATE public.shepherd_writers SET frozen=true WHERE workspace_id=$1 AND repo_id=$2",
      [b.workspaceId,b.repoId]);
    await asRuntime();
    await assert.rejects(requireDispatchWriter(tx,pin),/writer_fenced/);
    await assert.rejects(admitFollowUp(tx,w,{...operation(),kind:"follow_up"}),/effect_denied/);
    await assert.rejects(recordVerifiedFollowUp(tx,{...w,binding:{...pin,identityId:randomUUID()}},reminder,"42"),
      /effect_fenced/);
    await assert.rejects(recordVerifiedFollowUp(tx,{binding:{...pin,writerEpoch:"2"},epoch:"2"},reminder,"42"),
      /effect_fenced/);
    for (const messageId of ["99","98","97"])
      await assert.rejects(recordVerifiedFollowUp(tx,w,reminder,messageId),/effect_fenced/);
    await tx.exec("RESET ROLE; SAVEPOINT actor_change");
    await tx.exec("UPDATE shepherd_dispatch.lanes SET agent_id='replacement'");
    await asRuntime();
    await assert.rejects(recordVerifiedFollowUp(tx,w,reminder,"42"),/effect_fenced/);
    await tx.exec("ROLLBACK TO SAVEPOINT actor_change; RELEASE SAVEPOINT actor_change");
    await tx.exec("RESET ROLE; SAVEPOINT drift");
    await tx.query("UPDATE shepherd_tasks SET repo_id=$1 WHERE task_id=$2",[other.repoId,reminder.taskId]);
    await asRuntime();
    await assert.rejects(recordVerifiedFollowUp(tx,w,reminder,"42"),/effect_fenced/);
    await tx.exec("ROLLBACK TO SAVEPOINT drift; RELEASE SAVEPOINT drift");
    await asRuntime();
    await assert.rejects(recordVerifiedFollowUp(tx,w,{...reminder,target:"changed"},"42"),/effect_fenced/);
    await recordVerifiedFollowUp(tx,w,reminder,"42");
    await assert.rejects(recordVerifiedFollowUp(tx,w,reminder,"43"),/effect_fenced/);
    await denied(()=>recordVerifiedFollowUp(tx,w,second,"42"),"23505");
    await recordVerifiedFollowUp(tx,w,second,"43");
    await tx.exec("RESET ROLE");
    assert.deepEqual((await tx.query(`SELECT evidence_id FROM public.shepherd_effects
      WHERE state='sent' AND workspace_id=$1 AND repo_id=$2 ORDER BY evidence_id`,[b.workspaceId,b.repoId])).rows,
      [{evidence_id:"relay-reply:42"},{evidence_id:"relay-reply:43"}]);
    throw rollback;
  }),err=>err===rollback);
  assert.equal((await db.query("SELECT 1 FROM pg_roles WHERE rolname IN ($1,$2)",[owner,runtime])).rows.length,0);
}
