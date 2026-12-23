import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { PostgresDatabase, type Database } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { hashSecret } from "../src/crypto.js";
import { parseShepherds, type ShepherdBinding } from "../src/shepherd/bindings.js";
import { advanceWriter, admitFollowUp, beginEffect, freezeWriter, installWriter, reserveEffect, settleEffect,
  type Effect, type Writer } from "../src/shepherd/effect-fence.js";
import { PGliteDatabase } from "./support/harness.js";

const authorized = async () => true;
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
    {targets:[{node:"host",harness:"test",cwd:"/test"}]}, {wakeOnlyIdentityId:randomUUID()}])
    assert.throws(()=>parse({...patch,writerEpoch:"1"}),/Invalid/);
  const { dispatchInput, runShepherdDispatch } = await import("../src/shepherd/dispatch.js");
  const input = {action:"status",taskId:randomUUID(),revision:0};
  assert.equal(dispatchInput.safeParse({...input,writerEpoch:"1"}).success,false);
  for (const action of ["spawn","status","release"])
    await assert.rejects(runShepherdDispatch({} as never,parse({writerEpoch:"1"}),{...input,action},new Date()),
      /writer_transport_disabled/);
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

const url = process.env.TEST_DATABASE_URL;
test("Postgres serializes competing starts, freezes, receipts and activation", { skip: !url }, async t => {
  const db = new PostgresDatabase(url!);
  t.after(() => db.close());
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
  await oneWinner([installWriter(db, b), installWriter(db, b)], /writer_exists/);
  const reminder = { ...operation(), kind: "follow_up" as const };
  const admit = (effect: Effect) => db.transaction(tx => admitFollowUp(tx,
    {binding:{...b,writerEpoch:"1"},epoch:"1"}, effect));
  await oneWinner([admit(reminder), admit({...reminder,id:randomUUID()})], /unresolved_effect/);
  const winner = (await db.query<{effect_id:string}>(
    "SELECT effect_id FROM shepherd_effects WHERE task_id=$1 AND state='sending'", [reminder.taskId])).rows;
  assert.equal(winner.length,1);
  await settle({...reminder,id:winner[0]!.effect_id},"relay-reply:42");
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
