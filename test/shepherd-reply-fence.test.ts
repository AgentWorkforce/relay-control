import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { PostgresDatabase, type Database, type SqlExecutor } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { advanceWriter, freezeWriter, installWriter } from "../src/shepherd/effect-fence.js";
import type { ShepherdBinding } from "../src/shepherd/bindings.js";
import { PGliteDatabase } from "./support/harness.js";
import { allowLane, writerFunctions } from "./support/shepherd-writer-functions.js";

const event = () => "evt_" + randomUUID().replaceAll("-", "");
const intent = "a".repeat(64);
const receipt = "relay-reply:42";

async function fixture(db: Database) {
  await migrate(db);
  const b: ShepherdBinding = {
    workspaceId: randomUUID(), repoId: "123", repo: "acme/example", workflow: "pulls", mode: "lead",
    userId: randomUUID(), grantId: randomUUID(), participantId: randomUUID(), identityId: randomUUID(),
    agentId: "agent-1", agentName: "lead", automationIdentityIds: [], targets: [], slackChannelIds: [],
    writerEpoch: "1", wakeSubscriptionIds: ["sub_" + "a".repeat(32)],
  };
  const org = randomUUID();
  await db.query("INSERT INTO organizations(id,name) VALUES($1,'test')", [org]);
  await db.query("INSERT INTO workspaces(id,organization_id,name) VALUES($1,$2,'test')", [b.workspaceId, org]);
  await installWriter(db, b);
  const { rows } = await db.query<{writer_hash:string}>("SELECT writer_hash FROM shepherd_writers WHERE workspace_id=$1", [b.workspaceId]);
  const scope = [b.workspaceId, b.repoId, "1", rows[0]!.writer_hash, b.userId, b.agentId];
  return { b, scope, writer: { binding:b, epoch:"1" } };
}

async function call(tx: SqlExecutor, scope: string[], id: string, hash = intent, proof?: string) {
  const args = [...scope, id, hash];
  const sql = proof === undefined ? "SELECT shepherd_dispatch.reserve_wake_reply($1,$2,$3,$4,$5,$6,$7,$8) AS allowed"
    : "SELECT shepherd_dispatch.record_wake_reply($1,$2,$3,$4,$5,$6,$7,$8,$9) AS allowed";
  const { rows } = await tx.query(sql, proof === undefined ? args : [...args, proof]);
  return rows[0]!.allowed;
}

test("a pending wake blocks transfer and permits only the original verified receipt during a freeze", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  const { b, scope, writer } = await fixture(db);
  await db.transaction(tx => writerFunctions(tx,b));
  const first = event(), second = event();
  assert.equal(await call(db, scope, "evt_w" + first.slice(4)), false);
  assert.equal(await call(db, scope, first, "bad"), false);
  assert.equal(await call(db, scope, first, intent, receipt), false);
  await assert.rejects(db.transaction(async tx => {
    assert.equal(await call(tx, scope, first), true);
    throw Error("rollback");
  }), /rollback/);
  assert.equal(await call(db, scope, first), true);
  assert.equal(await call(db, scope, first), false);
  assert.equal(await call(db, scope, second), true);
  for (const [index, replacement] of [randomUUID(), "124", "2", "c".repeat(64), randomUUID(), "agent-2"].entries()) {
    const changed = scope.slice();
    changed[index] = replacement;
    assert.equal(await call(db, changed, event()), false);
    assert.equal(await call(db, changed, first, intent, receipt), false);
  }
  await freezeWriter(db, writer);
  assert.equal(await call(db, scope, event()), false);
  assert.equal(await call(db, scope, first, "b".repeat(64), receipt), false);
  assert.equal(await call(db, scope, first, intent, "relay-reply:0"), false);
  await assert.rejects(advanceWriter(db, writer, b), /unresolved_effect/);
  await assert.rejects(db.query("UPDATE shepherd_writers SET writer_hash=$1", ["b".repeat(64)]), /unresolved_effect/);
  await assert.rejects(db.exec("DELETE FROM shepherd_writers"), /unresolved_effect/);
  assert.equal(await call(db, scope, first, intent, receipt), true);
  assert.equal(await call(db, scope, first, intent, "relay-reply:43"), false);
  await assert.rejects(call(db, scope, second, intent, receipt), { code:"23505" });
  await assert.rejects(advanceWriter(db, writer, b), /unresolved_effect/);
  assert.equal(await call(db, scope, second, intent, "relay-reply:" + "1".repeat(21)), false);
  assert.equal(await call(db, scope, second, intent, "relay-reply:" + "1".repeat(20)), true);
  assert.equal(await advanceWriter(db, writer, b), "2");
  scope[2] = "2";
  assert.equal(await call(db, scope, first), false);
  assert.equal(await call(db, scope, event()), true);
});

async function restricted(db: Database) {
  const { b, scope } = await fixture(db);
  const owner = "fixture_fn_" + randomUUID().replaceAll("-", "");
  const api = "fixture_api_" + randomUUID().replaceAll("-", "");
  const rollback = Error("end synthetic role proof");
  await assert.rejects(db.transaction(async tx => {
    const denied = async (work: () => Promise<unknown>, code = "42501") => {
      await tx.exec("SAVEPOINT denied");
      await assert.rejects(work(), {code});
      await tx.exec("ROLLBACK TO SAVEPOINT denied; RELEASE SAVEPOINT denied");
    };
    await tx.exec(`CREATE ROLE ${owner} NOLOGIN NOINHERIT; CREATE ROLE ${api} NOLOGIN NOINHERIT`);
    await writerFunctions(tx,b,owner);
    await allowLane(tx,b);
    await tx.exec(`GRANT USAGE ON SCHEMA shepherd_dispatch TO ${api}; SET LOCAL ROLE ${api}`);
    const id = event();
    await denied(() => call(tx, scope, id));
    await denied(() => call(tx, scope, id, intent, receipt));
    await tx.exec(`RESET ROLE; GRANT EXECUTE ON FUNCTION
      shepherd_dispatch.reserve_wake_reply(uuid,text,bigint,text,uuid,text,text,text),
      shepherd_dispatch.record_wake_reply(uuid,text,bigint,text,uuid,text,text,text,text) TO ${api};
      SET LOCAL ROLE ${api}`);
    await denied(() => tx.exec("SELECT * FROM shepherd_dispatch.wake_replies"));
    await denied(() => tx.exec("DELETE FROM shepherd_dispatch.wake_replies"));
    await denied(() => tx.exec("UPDATE shepherd_dispatch.wake_replies SET receipt_id=NULL"));
    assert.equal(await call(tx, scope, id), true);
    const refused = event();
    const evidence = "operator-refused:" + "b".repeat(64);
    assert.equal(await call(tx, scope, refused), true);
    assert.equal(await call(tx, scope, refused, intent, evidence), false);
    await denied(() => tx.query("UPDATE shepherd_dispatch.wake_replies SET receipt_id=$1",[evidence]));
    await tx.exec("RESET ROLE; UPDATE shepherd_writers SET frozen=true");
    await tx.query("UPDATE shepherd_dispatch.wake_replies SET receipt_id=$1 WHERE event_id=$2 AND receipt_id IS NULL",
      [evidence,refused]);
    await denied(() => tx.exec("UPDATE shepherd_writers SET epoch=epoch+1"), "P0001");
    await tx.exec(`SET LOCAL ROLE ${api}`);
    assert.equal(await call(tx, scope, refused, intent, "relay-reply:81"), false);
    assert.equal(await call(tx, scope, id, intent, receipt), true);
    await tx.exec("RESET ROLE; UPDATE shepherd_writers SET epoch=epoch+1");
    throw rollback;
  }), err => err === rollback);
}

test("restricted wake functions enforce least privilege under a separate runtime role", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await restricted(db);
});

// Never share the effects suite's disposable database.
const url = process.env.TEST_DATABASE_URL;
test("Postgres restricted wake functions and competing reservations", {skip: !url}, async t => {
  const db = new PostgresDatabase(url!);
  t.after(() => db.close());
  assert.equal((await db.query("SELECT to_regclass('public.users') AS existing")).rows[0]!.existing, null);
  await restricted(db);
  const { b, scope } = await fixture(db);
  await db.transaction(tx => writerFunctions(tx,b));
  const id = event();
  const results = await Promise.all([call(db, scope, id), call(db, scope, id)]);
  assert.deepEqual(results.sort(), [false,true]);
  assert.equal(await call(db, scope, id, intent, receipt), true);
  await db.transaction(async tx => {
    assert.equal(await call(tx, scope, event()), true);
    await assert.rejects(db.transaction(async other => {
      await other.exec("SET LOCAL lock_timeout='200ms'");
      await other.query("UPDATE shepherd_writers SET epoch=epoch+1 WHERE workspace_id=$1", [b.workspaceId]);
    }), {code:"55P03"});
  });
  await assert.rejects(db.query("UPDATE shepherd_writers SET epoch=epoch+1 WHERE workspace_id=$1",
    [b.workspaceId]), /unresolved_effect/);
});
