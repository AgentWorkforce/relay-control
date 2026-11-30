import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { checkClockAtDecision, type VerifiedClock } from "../src/response-policy/clock-fence.js";

const url = process.env.TEST_DATABASE_URL;
const bounds = { fromNs: 100n, untilNs: 200n };
const sample = (sequence: bigint, earliestNs: bigint, latestNs: bigint): VerifiedClock =>
  async challenge => ({ ...challenge, sequence, earliestNs, latestNs });

test("fresh challenges, restart ordering, half-open expiry and durable rollback refusal",
  { skip: !url }, async () => {
    const schema = "clock_" + randomUUID().replaceAll("-", "");
    const connect = () => new PostgresDatabase(new pg.Pool({ connectionString: url, max: 1, options: "-c search_path=" + schema }));
    let db = connect();
    const decide = (verify: VerifiedClock, validity = bounds) => db.transaction(async tx => {
      await tx.query("SELECT id FROM grant_stub WHERE id=1 FOR UPDATE");
      const decision = await checkClockAtDecision(tx, "policy", validity, verify);
      if (decision.allowed) await tx.query("INSERT INTO decision_stub DEFAULT VALUES");
      return decision;
    });
    const refused = async (verify: VerifiedClock, reason: string) =>
      assert.deepEqual(await decide(verify), { allowed: false, reason });
    try {
      await db.exec("CREATE SCHEMA " + schema);
      await db.exec(await readFile(new URL("./fixtures/response-policy-pg/clock.sql", import.meta.url), "utf8"));
      await db.exec("CREATE TABLE grant_stub(id integer PRIMARY KEY); INSERT INTO grant_stub VALUES(1); CREATE TABLE decision_stub(id serial)");
      await refused(sample(1n, 100n, 110n), "clock_unavailable");
      await db.exec("INSERT INTO rp_clock(domain, authority, epoch) VALUES ('policy','synthetic','epoch-a')");
      await refused(async () => null, "clock_unavailable");
      await refused(async challenge => ({ ...challenge, nonce: "old", sequence: 1n, earliestNs: 100n, latestNs: 110n }), "clock_unavailable");
      await refused(async challenge => ({ ...challenge, epoch: "other", sequence: 1n, earliestNs: 100n, latestNs: 110n }), "clock_unavailable");
      const shortLifetime = { fromNs: 100n, untilNs: 105n };
      const mutateAfterVerificationStarts: VerifiedClock = async challenge => {
        await Promise.resolve();
        shortLifetime.untilNs = 200n;
        return { ...challenge, sequence: 0n, earliestNs: 100n, latestNs: 105n };
      };
      assert.deepEqual(await decide(mutateAfterVerificationStarts, shortLifetime),
        { allowed: false, reason: "outside_validity" });
      assert.deepEqual(await decide(sample(1n, 105n, 110n)), { allowed: true });
      await db.close(); db = connect();
      await refused(sample(2n, 105n, 115n), "clock_order_unproven");
      assert.deepEqual(await decide(sample(3n, 115n, 199n)), { allowed: true });
      await refused(sample(4n, 199n, 200n), "outside_validity");
      await refused(sample(5n, 50n, 70n), "clock_rollback");
      await db.close(); db = connect();
      await refused(sample(6n, 201n, 202n), "clock_unavailable");
      assert.equal((await db.query("SELECT count(*)::int AS n FROM decision_stub")).rows[0]?.n, 2);
    } finally {
      try { await db.exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE"); } finally { await db.close(); }
    }
  });
