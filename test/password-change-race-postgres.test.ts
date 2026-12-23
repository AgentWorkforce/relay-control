import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { ApiTokenStore } from "../src/admin/api-tokens.js";
import { hashSecret } from "../src/crypto.js";
import { ControlPlaneStore } from "../src/store.js";
import { isolatedPostgresPool } from "./support/postgres.js";

// A password change (POST /api/v1/me/password) promises that every other
// session of the person ends. A device poll collecting an approval the person
// gave earlier can be issuing a session at that very moment: it holds the
// device_authorizations row lock and has inserted its (uncommitted) session.
// PGlite is single-connection, so this needs real, concurrent PostgreSQL
// connections. A test-only trigger parks the issuer right after it inserted
// its session; the test waits until the issuer is parked (pg_locks) and the
// change waits on its row lock (pg_stat_activity), so no step relies on timing.

const postgresUrl = process.env.TEST_DATABASE_URL;
const options = { skip: postgresUrl ? false : "TEST_DATABASE_URL is not set (password change race proof)", timeout: 90_000 };
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };

async function fixture(t: test.TestContext) {
  const admin = new pg.Pool({ connectionString: postgresUrl, max: 4 });
  const schema = `pwchange_race_${randomUUID().replaceAll("-", "")}`;
  await admin.query(`CREATE SCHEMA "${schema}"`);
  const pool = await isolatedPostgresPool(postgresUrl!, schema, 8);
  const database = new PostgresDatabase(pool);
  const barriers: pg.PoolClient[] = [];
  t.after(async () => {
    for (const barrier of barriers) { await barrier.query("SELECT pg_advisory_unlock_all()").catch(() => {}); barrier.release(); }
    try { await database.close(); } finally {
      try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
    }
  });
  await migrate(database);
  const store = new ControlPlaneStore(database, KEYRING, 0);
  const person = { userId: randomUUID(), organizationId: randomUUID(), workspaceId: randomUUID() };
  await database.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Person')", [person.userId, `p-${person.userId}@example.test`]);
  await database.query("INSERT INTO organizations(id,name) VALUES ($1,'Org')", [person.organizationId]);
  await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner')", [person.organizationId, person.userId]);
  await database.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Workspace',$3,'x')`, [person.workspaceId, person.organizationId, `rc-${person.workspaceId}`]);

  /** A device authorization the person approved earlier, not yet collected. */
  async function approvedDevice(): Promise<string> {
    const started = await store.startDeviceAuthorization("agent-relay-probe");
    await database.query(
      `UPDATE device_authorizations
          SET status = 'approved', approved_by_user_id = $2, organization_id = $3, workspace_id = $4, updated_at = now()
        WHERE user_code = $1`,
      [started.userCode, person.userId, person.organizationId, person.workspaceId],
    );
    return started.deviceCode;
  }

  /** Pauses whichever transaction fires `event` on `table` (matching `when`) until release(). */
  async function pauseAt(table: string, event: string, when: string) {
    const key = Math.floor(Math.random() * 1_000_000_000);
    const name = `pause_${randomUUID().replaceAll("-", "")}`;
    const barrier = await admin.connect();
    barriers.push(barrier);
    await barrier.query("SELECT pg_advisory_lock($1)", [key]);
    await database.exec(`CREATE FUNCTION ${name}() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN PERFORM pg_advisory_xact_lock(${key}); RETURN NEW; END $$;
      CREATE TRIGGER ${name} BEFORE ${event} ON ${table} FOR EACH ROW WHEN (${when}) EXECUTE FUNCTION ${name}();`);
    return {
      /** Resolves once a transaction is parked on this trigger's advisory lock. */
      reached: () => until(async () => (await admin.query(
        "SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND objid = $1", [key])).rows.length > 0),
      release: async () => { await barrier.query("SELECT pg_advisory_unlock($1)", [key]); },
    };
  }
  /** Resolves once some transaction waits on a row (tuple or transaction) lock. */
  const rowLockWaiter = () => until(async () => (await admin.query(
    "SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND wait_event IN ('transactionid', 'tuple')")).rows.length > 0);
  /** Pauses the poll after it inserted its session, before it marks the row consumed and commits. */
  const pausePollAfterIssuing = () => pauseAt("device_authorizations", "UPDATE OF status", "NEW.status = 'consumed'");

  const liveSessions = async () => Number((await database.query<{ count: string }>(
    "SELECT count(*)::text AS count FROM token_sessions WHERE user_id = $1 AND revoked_at IS NULL", [person.userId])).rows[0]!.count);
  /** A Desktop enrollment key bound to the person. Returns [id, secret]. */
  async function enrollmentKey(): Promise<[string, string]> {
    const id = randomUUID();
    const secret = `sh_ek_${randomUUID().replaceAll("-", "")}`;
    await database.query(
      `INSERT INTO workspace_api_tokens (id, workspace_id, label, purpose, scopes, token_hash, token_prefix, created_by_user_id, expires_at, user_id, max_uses)
       VALUES ($1, $2, 'k', 'desktop-enrollment', '{}', $3, $4, $5, now() + interval '1 day', $5, 5)`,
      [id, person.workspaceId, hashSecret(secret), secret.slice(0, 10), person.userId]);
    return [id, secret];
  }
  const exchangeKey = (key: string) => store.exchangeEnrollmentKey({ key, clientName: "Desktop", desktopHostName: "host", clientIp: "198.51.100.61" });
  return { database, store, person, approvedDevice, enrollmentKey, exchangeKey, pauseAt, pausePollAfterIssuing, rowLockWaiter, liveSessions };
}

/** Polls `condition` until it holds; fails after 20 s rather than hanging. */
async function until(condition: () => Promise<boolean>): Promise<void> {
  for (const deadline = Date.now() + 20_000; Date.now() < deadline; await delay(20)) {
    if (await condition()) return;
  }
  throw new Error("timed out waiting for the interleaving");
}

/** Whether a promise has settled yet. */
const settled = (promise: Promise<unknown>) =>
  Promise.race([promise.then(() => true, () => true), delay(0).then(() => false)]);

test("a device poll issuing a session while the password changes: that session ends too", options, async (t) => {
  const e = await fixture(t);
  const deviceCode = await e.approvedDevice();
  const pause = await e.pausePollAfterIssuing();
  const polling = e.store.pollDeviceAuthorization(deviceCode);
  await pause.reached();
  const changing = e.database.transaction((tx) => e.store.revokeForCredentialChange(tx, e.person.userId, "password_changed", null));
  // The change waits on the poll's row lock instead of committing past it.
  await e.rowLockWaiter();
  assert.equal(await settled(changing), false);
  await pause.release();
  const polled = await polling;
  assert.equal(polled.kind, "issued", "the poll had already issued before the change reached the row");
  const revoked = await changing;
  assert.ok(revoked.sessions >= 1);
  assert.equal(await e.liveSessions(), 0, "no session issued during the change survives it");
});

test("a Desktop handoff exchanged while the password changes: the exchanged session ends too", options, async (t) => {
  const e = await fixture(t);
  const handoff = await e.store.issueDesktopHandoff({ ...e.person, codeChallenge: "challenge" });
  const family = (await e.database.query<{ token_family_id: string }>(
    "SELECT token_family_id FROM token_sessions WHERE user_id = $1", [e.person.userId])).rows[0]!.token_family_id;
  // The exchange has locked and claimed the handoff row; pause it as it inserts the Desktop session.
  const pause = await e.pauseAt("token_sessions", "INSERT",
    `NEW.token_family_id = '${family}'::uuid AND NEW.desktop_exchange_challenge IS NULL`);
  const exchanging = e.store.exchangeDesktopHandoff(handoff.accessToken, (c) => c === "challenge");
  await pause.reached();
  const changing = e.database.transaction((tx) => e.store.revokeForCredentialChange(tx, e.person.userId, "password_changed", null));
  await e.rowLockWaiter();
  assert.equal(await settled(changing), false);
  await pause.release();
  assert.ok(await exchanging, "the exchange had claimed the handoff before the change reached it");
  await changing;
  assert.equal(await e.liveSessions(), 0, "the Desktop session the exchange issued does not survive the change");
});

test("an enrollment key exchanged while the password changes: its session ends and the key is revoked", options, async (t) => {
  const e = await fixture(t);
  const [keyId, secret] = await e.enrollmentKey();
  // The exchange holds the key row lock; pause it as it inserts the Desktop session.
  const pause = await e.pauseAt("token_sessions", "INSERT", `NEW.provisioned_by_token_id = '${keyId}'::uuid`);
  const exchanging = e.exchangeKey(secret);
  await pause.reached();
  const changing = e.database.transaction((tx) => e.store.revokeForCredentialChange(tx, e.person.userId, "password_changed", null));
  // The change waits on the key row instead of committing past the exchange.
  await e.rowLockWaiter();
  assert.equal(await settled(changing), false);
  await pause.release();
  assert.equal((await exchanging).ok, true, "the exchange had claimed the key before the change reached it");
  const revoked = await changing;
  assert.equal(revoked.enrollmentKeys, 1);
  assert.equal(await e.liveSessions(), 0, "the Desktop session the key minted does not survive the change");
  assert.equal((await e.exchangeKey(secret)).ok, false, "the key mints nothing after the change");
});

/** An explicit key revocation (ApiTokenStore.revokeIn) and a password change, racing on one key and its session. */
async function keyRevocationRace(t: test.TestContext, first: "revocation" | "change") {
  const e = await fixture(t);
  const [keyId, secret] = await e.enrollmentKey();
  assert.equal((await e.exchangeKey(secret)).ok, true, "the key provisioned a session");
  const tokens = new ApiTokenStore(e.database);
  const revokeKey = () => e.database.transaction((tx) => tokens.revokeIn(tx, {
    workspaceId: e.person.workspaceId, organizationId: e.person.organizationId, tokenId: keyId, actor: { kind: "bootstrap" } }));
  const changePassword = () => e.database.transaction((tx) => e.store.revokeForCredentialChange(tx, e.person.userId, "password_changed", null));
  // Pause the first side right after it locked the key row, as it starts on sessions.
  const reason = first === "revocation" ? "enrollment_key_revoked" : "password_changed";
  const pause = await e.pauseAt("token_sessions", "UPDATE OF revoked_at", `NEW.revoked_reason = '${reason}'`);
  const leading = first === "revocation" ? revokeKey() : changePassword();
  await pause.reached();
  const trailing = first === "revocation" ? changePassword() : revokeKey();
  // The other side waits on the key row instead of locking sessions first.
  await e.rowLockWaiter();
  assert.equal(await settled(trailing), false);
  await pause.release();
  // Neither side deadlocks (PostgreSQL would abort one with 40P01).
  const [a, b] = await Promise.all([leading, trailing]);
  assert.ok(a !== undefined && b !== undefined);
  const key = await e.database.query<{ revoked_at: Date | null }>("SELECT revoked_at FROM workspace_api_tokens WHERE id = $1", [keyId]);
  assert.ok(key.rows[0]!.revoked_at, "the key is revoked");
  assert.equal(await e.liveSessions(), 0, "no session of the person survives");
  assert.equal((await e.exchangeKey(secret)).ok, false);
}

test("an explicit key revocation in progress, then a password change: no deadlock, both consistent", options, (t) => keyRevocationRace(t, "revocation"));
test("a password change in progress, then an explicit key revocation: no deadlock, both consistent", options, (t) => keyRevocationRace(t, "change"));

test("a device poll that reaches the row after the change started is refused", options, async (t) => {
  const e = await fixture(t);
  const deviceCode = await e.approvedDevice();
  await e.database.transaction((tx) => e.store.revokeForCredentialChange(tx, e.person.userId, "password_changed", null));
  const polled = await e.store.pollDeviceAuthorization(deviceCode);
  assert.equal(polled.kind, "error");
  assert.equal(await e.liveSessions(), 0);
});

test("control: a single revocation pass (the reset path's order) leaves the racing session live", options, async (t) => {
  // Documents why the second pass exists; finishReset still uses one pass
  // (tracked in the shared follow-up issue).
  const e = await fixture(t);
  const deviceCode = await e.approvedDevice();
  const pause = await e.pausePollAfterIssuing();
  const polling = e.store.pollDeviceAuthorization(deviceCode);
  await pause.reached();
  const single = e.database.transaction(async (tx) => {
    await e.store.revokeAllForUser(tx, e.person.userId, "password_reset");
    await e.store.voidPendingAuthorizationsForUser(tx, e.person.userId);
  });
  await e.rowLockWaiter();
  assert.equal(await settled(single), false);
  await pause.release();
  await polling;
  await single;
  assert.equal(await e.liveSessions(), 1, "one pass cannot see a session inserted by a transaction it then waited for");
});
