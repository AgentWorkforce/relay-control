import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { taskLedgerFixture } from "./support/task-ledger-fixture.js";

// Real concurrency that a single-connection PGlite cannot show. Runs only against a
// disposable database (scripts/test-postgres-suites.sh creates one per file).
const url = process.env.TEST_DATABASE_URL;
const pgTest = (name: string, fn: (t: test.TestContext) => Promise<void>) => test(name, { skip: url ? false : "set TEST_DATABASE_URL" }, fn);

pgTest("Task Ledger hooks on PostgreSQL: races, exclusive leases and a gap-free feed, including older writers committing past held newer ones", async t => {
  const f = await taskLedgerFixture(t, new PostgresDatabase(url!));
  const group = randomUUID();
  const linked = () => f.requestApproval("pg-agent", { idempotency_key: randomUUID(), task: { task_id: randomUUID(), task_group_id: group } });
  await f.grant("pg-reconciler", "reconciler", null);

  // A human confirmation and an auto-resolve racing on separate connections: exactly one wins.
  for (let i = 0; i < 12; i++) {
    const approval = await linked(), before = await f.approvalCount();
    const card = await f.prepare(approval.request_id, "approve");
    const results = await Promise.allSettled([f.confirm(approval.request_id, card),
      f.resolve("pg-reconciler", approval.request_id, { resolution: "auto_resolved", reason: "superseded", evidence_ref: "ledger:race",
        idempotency_key: randomUUID() })]);
    assert.equal(results.filter(result => result.status === "fulfilled").length, 1);
    const status = (await f.get(approval.request_id)).status;
    assert.equal(await f.approvalCount(), before + (status === "approved" ? 1 : 0));
    const events = (await f.feed("owner", { limit: 500 })).events.filter(event => event.event.request_id === approval.request_id);
    assert.equal(events.length, 1);
    assert.equal(events[0]!.event.type, status === "approved" ? "approval.decided" : "approval.resolved");
  }

  // Two consumers of one identity lease disjoint deliveries.
  for (const _ of Array.from({ length: 6 })) {
    const approval = await linked(); await f.decide(approval.request_id, "deny");
  }
  const [a, b] = await Promise.all([f.claim("pg-reconciler", { limit: 100 }), f.claim("pg-reconciler", { limit: 100 })]);
  const ids = [...a.deliveries, ...b.deliveries].map(delivery => delivery.delivery_id);
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(ids.length >= 6);

  // A transition held open in another transaction hides every later event from the feed until it commits.
  const head = (await f.feed("owner", { limit: 500 })).next_cursor;
  const held = await linked(), later = await linked();
  const client = new pg.Client({ connectionString: url });
  await client.connect(); t.after(() => client.end());
  await client.query("BEGIN");
  await client.query("UPDATE delegation_approval_requests SET status='denied', decided_at=clock_timestamp(), decided_auth_method='test' WHERE id=$1",
    [held.request_id]);
  await f.decide(later.request_id, "deny");
  const seqs = (await f.query("SELECT request_id, seq::text AS seq FROM human_inbox_events WHERE request_id = ANY($1::text[])",
    [[held.request_id, later.request_id]])).rows as Array<{ request_id: string; seq: string }>;
  assert.equal(seqs.length, 1, "the held transaction's event is not yet visible");
  assert.equal((await f.feed("owner", { after: head })).events.some(event => event.event.request_id === later.request_id), false,
    "a later commit stays behind the open writer's horizon");
  await client.query("COMMIT");
  const after = (await f.feed("owner", { after: head })).events.map(event => event.event.request_id);
  assert.deepEqual(after.filter(id => id === held.request_id || id === later.request_id).sort(), [held.request_id, later.request_id].sort());

  // Feed ordering under an older writer that commits past a held newer writer.
  {
    // Transaction ids are fixed at a transaction's first write, not at its event insert. Here A writes first (older id)
    // but inserts its event after B (newer id) inserted one and stays open: A's event has the higher seq and commits
    // first. Paging by seq alone would move the cursor past B's lower seq for good.
    await f.grant("pg-feed-reader", "reconciler", null);
    const start = { owner: (await f.feed("owner", { limit: 500 })).next_cursor, reader: (await f.feed("pg-feed-reader", { limit: 500 })).next_cursor };
    const first = await linked(), second = await linked();
    const a = new pg.Client({ connectionString: url }), b = new pg.Client({ connectionString: url });
    await a.connect(); await b.connect(); t.after(async () => { await a.end(); await b.end(); });
    const deny = (client: pg.Client, id: string) => client.query(
      "UPDATE delegation_approval_requests SET status='denied', decided_at=clock_timestamp(), decided_auth_method='test' WHERE id=$1", [id]);
    await a.query("BEGIN");
    const xa = BigInt((await a.query("SELECT pg_current_xact_id()::text AS x")).rows[0].x);
    await b.query("BEGIN");
    const xb = BigInt((await b.query("SELECT pg_current_xact_id()::text AS x")).rows[0].x);
    assert.ok(xa < xb, "A holds the older transaction id");
    await deny(b, second.request_id);
    await deny(a, first.request_id);
    const seq = async (client: pg.Client, id: string) => BigInt((await client.query(
      "SELECT seq::text AS seq FROM human_inbox_events WHERE request_id=$1", [id])).rows[0].seq);
    assert.ok(await seq(b, second.request_id) < await seq(a, first.request_id), "B's event has the lower seq");
    await a.query("COMMIT");

    for (const who of ["owner", "pg-feed-reader"] as const) {
      // While B is open, A is below the horizon and returned; B is not.
      const held = await f.feed(who, { after: who === "owner" ? start.owner : start.reader, limit: 500 });
      const ids = held.events.map(event => event.event.request_id);
      assert.equal(ids.includes(first.request_id), true, `${who}: A is returned once it commits`);
      assert.equal(ids.includes(second.request_id), false, `${who}: B is still open`);
      if (who === "owner") start.owner = held.next_cursor; else start.reader = held.next_cursor;
    }
    await b.query("COMMIT");
    for (const who of ["owner", "pg-feed-reader"] as const) {
      // Resuming from the cursor taken past A must still return B's lower-seq event, one page at a time.
      const seen: string[] = [];
      for (let cursor = who === "owner" ? start.owner : start.reader, more = true; more;) {
        const page = await f.feed(who, { after: cursor, limit: 1 });
        seen.push(...page.events.map(event => String(event.event.request_id))); cursor = page.next_cursor; more = page.more;
      }
      assert.deepEqual(seen.filter(id => id === first.request_id || id === second.request_id), [second.request_id],
        `${who}: B is returned exactly once after it commits and A is not repeated`);
    }
  }
});
