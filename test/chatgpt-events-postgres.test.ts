import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { rotatingWakeFixture, verifyUnreadWake } from "./chatgpt-events.fixture.js";

// The PostgreSQL CI runner discovers whole files by TEST_DATABASE_URL.
// Keep these tests separate so it never reruns the PGlite event suite.
const postgresUrl = process.env.TEST_DATABASE_URL;

test("PostgreSQL wake unread wake recovery preserves the proof and delivered receipt across concurrency and restart",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyUnreadWake(t, postgresUrl));

test("PostgreSQL wake recovery rechecks a read committed while its reservation waits", {
  skip: !postgresUrl, timeout: 30_000,
}, async t => {
  const f = await rotatingWakeFixture(t, postgresUrl);
  const { canonical } = await f.deliver("read wins the row lock");
  f.advance(5 * 60_000);
  let release!: () => void;
  let locked!: () => void;
  const ready = new Promise<void>(resolve => { locked = resolve; });
  const gate = new Promise<void>(resolve => { release = resolve; });
  const reading = f.database.transaction(async tx => {
    await tx.query("UPDATE shepherd_wake_claims SET session_hash='v2:test-read' WHERE event_id=$1", [canonical]);
    await tx.query("UPDATE mcp_chat_events SET wake_read_at=$2 WHERE id=$1", [canonical, f.clock()]);
    locked();
    await gate;
  });
  await ready;
  const count = f.callbacks.length;
  const recovery = f.worker.recoverUnreadWakes();
  try {
    let waiting = false;
    for (let i = 0; i < 200 && !waiting; i++) {
      waiting = (await f.database.query(`SELECT 1 FROM pg_stat_activity
        WHERE wait_event_type='Lock' AND query LIKE 'UPDATE shepherd_wake_claims claim%'`)).rows.length > 0;
      if (!waiting) await delay(10);
    }
    assert.ok(waiting, "recovery is waiting on the uncommitted read receipt");
  } finally {
    release();
    await reading;
    await recovery;
  }
  assert.equal(f.callbacks.length, count);
  assert.equal((await f.database.query("SELECT recovery_attempted_at FROM shepherd_wake_claims WHERE event_id=$1", [canonical])).rows[0]!.recovery_attempted_at, null);
});

test("PostgreSQL wake recovery 410 waits for renewal's grant lock and preserves the new generation", {
  skip: !postgresUrl, timeout: 30_000,
}, async t => {
  const f = await rotatingWakeFixture(t, postgresUrl);
  const { alias } = await f.deliver("renewal wins over recovery refusal");
  f.advance(5 * 60_000);
  let release!: () => void;
  let locked!: () => void;
  const ready = new Promise<void>(resolve => { locked = resolve; });
  const gate = new Promise<void>(resolve => { release = resolve; });
  const renewing = f.database.transaction(async tx => {
    await tx.query("SELECT id FROM mcp_oauth_grants WHERE id=$1 FOR UPDATE", [f.binding.grantId]);
    locked();
    await gate;
    await tx.query("UPDATE mcp_chat_event_subscriptions SET renewal_id=$2 WHERE id=$1", [f.subscription.id, randomUUID()]);
  });
  await ready;
  f.callback.status = 410;
  const recovery = f.worker.recoverUnreadWakes();
  try {
    let waiting = false;
    for (let i = 0; i < 200 && !waiting; i++) {
      waiting = (await f.database.query(`SELECT 1 FROM pg_stat_activity
        WHERE wait_event_type='Lock' AND query LIKE 'SELECT id FROM mcp_oauth_grants%FOR UPDATE'`)).rows.length > 0;
      if (!waiting) await delay(10);
    }
    assert.ok(waiting, "recovery cancellation waits for the same grant lock as renewal");
  } finally {
    release();
    await renewing;
    await recovery;
  }
  assert.equal((await f.status(f.subscription.id)).status, "active");
  assert.equal((await f.get(alias, "renewed-receiver")).data.text, "renewal wins over recovery refusal");
});

test("PostgreSQL wake History times out a locked outbox without losing the read or holding the grant", {
  skip: !postgresUrl, timeout: 30_000,
}, async t => {
  const f = await rotatingWakeFixture(t, postgresUrl);
  const { alias } = await f.deliver("read while locked");
  f.binding.historySync = "activity";
  await f.database.transaction(async tx => {
    await tx.exec("LOCK TABLE shepherd_history_outbox IN ACCESS EXCLUSIVE MODE");
    const result = await Promise.race([
      f.get(alias, "fresh-wake"),
      delay(5000, undefined, { ref: false }).then(() => assert.fail("read blocked by outbox")),
    ]);
    assert.equal(result.data.text, "read while locked");
    // A separate connection avoids a deadlock between the lock holder
    // and the writer, which could otherwise make this pass by accident.
    await f.database.transaction(async probe => {
      await probe.exec("SET LOCAL lock_timeout='2s'");
      const grant = await probe.query("SELECT id FROM mcp_oauth_grants WHERE id=$1 FOR UPDATE", [f.binding.grantId]);
      assert.equal(grant.rows.length, 1);
    });
  });
  await f.get(alias, "fresh-wake");
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_history_outbox")).rows.length, 0);
});
