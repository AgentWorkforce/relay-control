import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { randomUUID } from "node:crypto";
import { PostgresDatabase, type SqlExecutor } from "../src/database.js";
import { closeGrant, commitReceipt, type VerifiedActor } from "../src/response-policy/grant-transaction.js";

const url = process.env.TEST_DATABASE_URL;
const actor: VerifiedActor = { service: "cloud", person: "p", workspace: "w", kind: "owned-agent",
  subject: "agent", audience: "response-policy-control", capability: "close" };

for (const first of ["closure", "receipt"]) {
  test(first + " wins a confirmed PostgreSQL lock wait", { skip: !url, timeout: 20000 }, async () => {
    const observer = new PostgresDatabase(new pg.Pool({ connectionString: url, max: 1 }));
    const winnerPool = new pg.Pool({ connectionString: url, max: 1, application_name: "rp_test_winner" });
    const loser = new PostgresDatabase(new pg.Pool({ connectionString: url, max: 1, application_name: "rp_test_waiter" }));
    let signal!: () => void;
    let release!: () => void;
    const paused = new Promise<void>(r => { signal = r; });
    const resume = new Promise<void>(r => { release = r; });
    class PausedWinner extends PostgresDatabase {
      override transaction<T>(run: (tx: SqlExecutor) => Promise<T>) {
        return super.transaction(async tx => {
          const result = await run(tx);
          signal();
          await resume;
          return result;
        });
      }
    }
    const winner = new PausedWinner(winnerPool);
    const close = (db: PostgresDatabase) => closeGrant(db, actor, "g", "1", "op");
    const publish = (db: PostgresDatabase) => commitReceipt(db, { ...actor, capability: "publish" }, "g", "1", "r", "digest");
    // A unique private schema avoids interfering with other test data.
    const schema = "rp_test_" + randomUUID().replaceAll("-", "");
    try {
      await observer.exec("CREATE SCHEMA " + schema);
      for (const db of [observer, winner, loser]) await db.exec("SET search_path TO " + schema);
      await observer.exec(await readFile(new URL("./fixtures/response-policy-pg/schema.sql", import.meta.url), "utf8"));
      await observer.exec(`INSERT INTO rp_grant VALUES ('w','g','owned-agent','agent','1',false);
        INSERT INTO rp_binding VALUES ('w','g','owned-agent','agent','cloud','p','close',true),
        ('w','g','owned-agent','agent','cloud','p','publish',true)`);
      await assert.rejects(closeGrant(loser, { ...actor, kind: "self-person", person: "agent" }, "g", "1", "op"), /refused/);
      await assert.rejects(closeGrant(loser, { ...actor, person: "other" }, "g", "1", "op"), /refused/);
      await assert.rejects(closeGrant(loser, actor, "g", "old", "op"), /stale_generation/);
      const winning = first === "closure" ? close(winner) : publish(winner);
      await Promise.race([paused, winning]);
      const waiting = first === "closure" ? assert.rejects(publish(loser), /refused/) : close(loser);
      try {
        let blocked = false;
        for (let i = 0; i < 200 && !blocked; i++) {
          const result = await observer.query(`SELECT 1 FROM pg_stat_activity w, pg_stat_activity b
            WHERE w.application_name='rp_test_waiter' AND b.application_name='rp_test_winner'
            AND b.pid=ANY(pg_blocking_pids(w.pid)) AND w.datname=current_database() AND b.datname=w.datname`);
          blocked = result.rows.length > 0;
          if (!blocked) await delay(10);
        }
        assert.equal(blocked, true);
      } finally { release(); await Promise.all([winning, waiting]); }
      assert.deepEqual(await close(loser), { status: "closed", generation: "1", operationId: "op" });
      const counts = await observer.query(`SELECT (SELECT count(*)::int FROM rp_receipt) receipts,
        (SELECT count(*)::int FROM rp_outbox) outbox, (SELECT count(*)::int FROM rp_closure) closures`);
      const expected = first === "closure" ? 0 : 1;
      assert.deepEqual(counts.rows[0], { receipts: expected, outbox: expected, closures: 1 });
      await observer.exec("UPDATE rp_binding SET active=false WHERE capability='close'");
      await assert.rejects(close(loser), /refused/);
    } finally {
      release();
      await Promise.all([winner.close(), loser.close()]);
      try { await observer.exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE"); } finally { await observer.close(); }
    }
  });
}
