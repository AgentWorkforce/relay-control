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

pgTest("Task Ledger hooks on PostgreSQL: races, exclusive leases and a gap-free feed", async t => {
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
  const head = (await f.feed("owner", { limit: 500 })).next_seq;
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
  assert.equal((await f.feed("owner", { after_seq: head })).events.some(event => event.event.request_id === later.request_id), false,
    "a later commit stays behind the open writer's horizon");
  await client.query("COMMIT");
  const after = (await f.feed("owner", { after_seq: head })).events.map(event => event.event.request_id);
  assert.deepEqual(after.filter(id => id === held.request_id || id === later.request_id).sort(), [held.request_id, later.request_id].sort());
});
