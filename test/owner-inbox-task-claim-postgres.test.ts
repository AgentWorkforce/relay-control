import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { claimTaskEvents } from "../src/human-inbox/task-ledger.js";
import { dueOwner, leaseOf, UNLEASED } from "./support/claim-owners.js";
import { taskLedgerFixture } from "./support/task-ledger-fixture.js";

// A claim against a member leaving on another connection. Needs a disposable database (scripts/test-postgres-suites.sh).
const url = process.env.TEST_DATABASE_URL;

test("claiming task events while an owner leaves the workspace, on PostgreSQL", { skip: url ? false : "set TEST_DATABASE_URL" }, async t => {
  const f = await taskLedgerFixture(t, new PostgresDatabase(url!)), ws = f.owner.workspaceId;
  // Stands in for the agent's credential row, which departure revokes after it removes the membership.
  await f.query("CREATE TABLE test_credential(id int PRIMARY KEY, revoked boolean NOT NULL)");
  await f.query("INSERT INTO test_credential VALUES (1,false)");
  const other = new pg.Client({ connectionString: url });
  await other.connect(); t.after(() => other.end());
  let entered = () => {}, gate: Promise<void> = Promise.resolve();
  const actor = (agentId: string) => ({ kind: "agent" as const, agentId, authMethod: "test", client: "test",
    authorize: async (tx: { query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[] }> }) => {
      const live = (await tx.query("SELECT id FROM test_credential WHERE id=1 AND NOT revoked FOR SHARE")).rows.length === 1;
      entered(); await gate; return live;
    } });
  const claim = (agentId: string) => claimTaskEvents(f.service.deps, ws, actor(agentId));
  const removal = (id: string) => [`DELETE FROM organization_memberships m USING workspaces w
    WHERE w.id=$1 AND m.organization_id=w.organization_id AND m.user_id=$2`, [ws, id]] as const;
  const backend = async (client: pg.Client) => (await client.query("SELECT pg_backend_pid() AS pid")).rows[0].pid as number;
  const otherPid = await backend(other);
  /** Resolves once some session waits for a lock that `other` holds, or `other` itself waits. */
  const waiting = async (who: "claim" | "other") => {
    for (let i = 0; i < 400; i++) {
      const { rows } = await f.query(who === "claim" ? "SELECT 1 FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid))"
        : "SELECT 1 WHERE cardinality(pg_blocking_pids($1::int)) > 0", [otherPid]);
      if (rows.length) return;
      await delay(25);
    }
    assert.fail(`${who} never waited for a lock`);
  };

  await t.test("departure in progress: the claim waits, does not deadlock, and dead-letters", async () => {
    const owner = await dueOwner(f, "leaving", true);
    await other.query("BEGIN");
    await other.query(...(removal(owner.id) as unknown as [string, unknown[]]));
    const claimed = claim("leaving"); claimed.catch(() => {});
    await waiting("claim");
    // Departure's second lock. A claim that already held the credential would deadlock here.
    await other.query("UPDATE test_credential SET revoked=false WHERE id=1");
    await other.query("COMMIT");
    const result = await claimed;
    assert.deepEqual(result.deliveries, []);
    assert.deepEqual(result.dead_lettered, [owner.delivery]);
  });

  await t.test("departure that also revokes the credential: the waiting claim gets 404 and leases nothing", async () => {
    const owner = await dueOwner(f, "revoked", true);
    await other.query("BEGIN");
    await other.query(...(removal(owner.id) as unknown as [string, unknown[]]));
    const claimed = claim("revoked"); claimed.catch(() => {});
    await waiting("claim");
    await other.query("UPDATE test_credential SET revoked=true WHERE id=1");
    await other.query("COMMIT");
    await assert.rejects(claimed, { code: "not_found", status: 404 });
    assert.deepEqual(await leaseOf(f, owner.delivery), UNLEASED);
    await f.query("UPDATE test_credential SET revoked=false WHERE id=1");
  });

  await t.test("claim in progress: departure waits until the claim commits", async () => {
    const owner = await dueOwner(f, "claiming", true);
    let open = () => {};
    const authorizing = new Promise<void>(resolve => { entered = resolve; });
    gate = new Promise<void>(resolve => { open = resolve; });
    const claimed = claim("claiming"); claimed.catch(() => {});
    await authorizing;
    const removed = other.query(...(removal(owner.id) as unknown as [string, unknown[]]));
    try { await waiting("other"); } finally { open(); gate = Promise.resolve(); }
    assert.deepEqual((await claimed).deliveries.map(row => row.delivery_id), [owner.delivery]);
    assert.equal((await removed).rowCount, 1);
  });

  await t.test("waiting for a membership does not use up the lease", async () => {
    const owner = await dueOwner(f, "patient", true);
    await other.query("BEGIN");
    await other.query("SELECT 1 FROM organization_memberships WHERE user_id=$1 FOR UPDATE", [owner.id]);
    const claimed = claim("patient"); claimed.catch(() => {});
    await waiting("claim");
    f.advance(90_000);
    await other.query("COMMIT");
    const result = await claimed;
    assert.deepEqual(result.deliveries.map(row => row.delivery_id), [owner.delivery]);
    assert.equal(result.lease_expires_at, new Date(f.clock().getTime() + 120_000).toISOString());
  });
});
