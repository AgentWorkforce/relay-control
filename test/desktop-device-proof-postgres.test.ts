import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { s256Challenge } from "../src/auth/desktop-login.js";
import { hashSecret } from "../src/crypto.js";
import { ControlPlaneStore } from "../src/store.js";
import { isolatedPostgresPool } from "./support/postgres.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
const options = { skip: postgresUrl ? false : "TEST_DATABASE_URL not set (Desktop device proof lock waits)", timeout: 60_000 };
const verifier = Buffer.alloc(32, 23).toString("base64url");

async function fixture(t: test.TestContext) {
  const admin = new pg.Pool({ connectionString: postgresUrl, max: 2 });
  const schema = `desktop_proof_${randomUUID().replaceAll("-", "")}`;
  await admin.query(`CREATE SCHEMA "${schema}"`);
  const pool = await isolatedPostgresPool(postgresUrl!, schema, 4);
  const database = new PostgresDatabase(pool);
  const held: pg.PoolClient[] = [];
  t.after(async () => {
    for (const client of held) { await client.query("ROLLBACK").catch(() => {}); client.release(); }
    try { await database.close(); } finally {
      try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
    }
  });
  await migrate(database);
  const person = { userId: randomUUID(), organizationId: randomUUID(), workspaceId: randomUUID() };
  const email = `desktop-${person.userId}@fixture.test`;
  await database.query("INSERT INTO users(id,email,name) VALUES($1,$2,'Person')", [person.userId, email]);
  await database.query("INSERT INTO organizations(id,name) VALUES($1,'Fixture')", [person.organizationId]);
  await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES($1,$2,'owner')", [person.organizationId, person.userId]);
  await database.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES($1,$2,'Fixture',$3,'x')`, [person.workspaceId, person.organizationId, `rc-${person.workspaceId}`]);
  const store = new ControlPlaneStore(database, { active: { id: "test", key: Buffer.alloc(32, 5) } }, 0);
  const browser = await database.transaction(tx => store.issueBrowserSession(tx, { ...person, label: "Browser" }));
  const start = () => store.startDeviceAuthorization("Desktop", "fixture-host", {
    desktopProof: { challenge: s256Challenge(verifier), hostName: "fixture-host" } });
  const decide = (userCode: string) => store.decideDeviceAuthorization({ userCode, approve: true, ...person,
    sessionId: browser.sessionId, desktopBrowser: true, desktopBrowserCredentialHash: hashSecret(browser.accessToken),
    desktopConsentHost: "fixture-host" });
  let identityBlocker: number | undefined;
  const holdIdentity = async () => {
    const client = await pool.connect(); held.push(client);
    await client.query("BEGIN");
    identityBlocker = (await client.query<{ pid: number }>("SELECT pg_backend_pid() AS pid")).rows[0]!.pid;
    await client.query("SELECT pg_advisory_xact_lock(hashtext('email:' || $1::text))", [email]);
    return () => client.query("COMMIT");
  };
  const waitForBlocker = async (blocker: number) => {
    for (const until = Date.now() + 10_000; Date.now() < until; await delay(10)) {
      const result = await admin.query(`SELECT a.pid FROM pg_stat_activity a
        WHERE a.datname=current_database() AND a.wait_event_type='Lock'
          AND $1::int = ANY(pg_blocking_pids(a.pid))`, [blocker]);
      if (result.rows.length) return;
    }
    throw new Error("Desktop proof transaction never reached this fixture's blocker");
  };
  const waitForLock = () => {
    assert(identityBlocker !== undefined);
    return waitForBlocker(identityBlocker);
  };
  return { database, pool, store, person, browser, start, decide, holdIdentity, waitForLock, waitForBlocker };
}

for (const change of ["revoked", "expired", "scope", "rotated"]) {
  test(`Desktop approval rechecks ${change} browser authority after an identity-lock wait`, options, async t => {
    const e = await fixture(t);
    const started = await e.start();
    const release = await e.holdIdentity();
    const deciding = e.decide(started.userCode);
    await e.waitForLock();
    if (change === "rotated") {
      const refreshed = await e.store.refresh(e.browser.refreshToken);
      assert.equal(refreshed?.sessionId, e.browser.sessionId, "refresh rotates the credential on the same session row");
    } else {
      const mutation = change === "revoked" ? "revoked_at=clock_timestamp()"
        : change === "expired" ? "access_token_expires_at=clock_timestamp()-interval '1 second'"
        : "scopes=ARRAY['cli:auth']";
      await e.database.query(`UPDATE token_sessions SET ${mutation} WHERE id=$1`, [e.browser.sessionId]);
    }
    await release();
    assert.equal(await deciding, "session_revoked");
    assert.equal((await e.store.findDeviceAuthorization(started.userCode))!.status, "pending");
  });
}

test("parallel PostgreSQL exchanges mint one verified Desktop session", options, async t => {
  const e = await fixture(t);
  const started = await e.start();
  assert.equal(await e.decide(started.userCode), "approved");
  const results = await Promise.all(Array.from({ length: 3 }, () => e.store.pollDeviceAuthorization(started.deviceCode, "device", verifier)));
  assert.equal(results.filter(r => r.kind === "issued").length, 1);
  const rows = await e.database.query<{ n: string }>("SELECT count(*) AS n FROM token_sessions WHERE desktop_verified_at IS NOT NULL");
  assert.equal(Number(rows.rows[0]!.n), 1);
});

test("browser expiry while approval waits on the device row cannot use transaction-start time", options, async t => {
  const e = await fixture(t);
  const started = await e.start();
  const held = await e.pool.connect();
  try {
    await held.query("BEGIN");
    const blocker = (await held.query<{ pid: number }>("SELECT pg_backend_pid() AS pid")).rows[0]!.pid;
    await held.query("SELECT id FROM device_authorizations WHERE user_code=$1 FOR UPDATE", [started.userCode]);
    const expiry = (await e.database.query<{ access_token_expires_at: Date }>(
      `UPDATE token_sessions SET access_token_expires_at=clock_timestamp()+interval '10 seconds'
       WHERE id=$1 RETURNING access_token_expires_at`, [e.browser.sessionId])).rows[0]!.access_token_expires_at;
    const deciding = e.decide(started.userCode);
    // Observe the device-row wait, rather than assuming the transaction reached it.
    await e.waitForBlocker(blocker);
    while (Date.now() <= expiry.getTime()) await delay(20);
    await held.query("COMMIT");
    assert.equal(await deciding, "session_revoked");
    assert.equal((await e.store.findDeviceAuthorization(started.userCode))!.status, "pending");
  } finally { await held.query("ROLLBACK"); held.release(); }
});

test("membership departure committed while a Desktop collection waits prevents mint", options, async t => {
  const e = await fixture(t);
  const started = await e.start();
  assert.equal(await e.decide(started.userCode), "approved");
  const release = await e.holdIdentity();
  const collecting = e.store.pollDeviceAuthorization(started.deviceCode, "device", verifier);
  await e.waitForLock();
  await e.database.query("DELETE FROM organization_memberships WHERE user_id=$1 AND organization_id=$2", [e.person.userId, e.person.organizationId]);
  await release();
  const result = await collecting;
  assert.equal(result.kind === "error" && result.error, "invalid_grant");
  assert.equal(await e.store.findDeviceAuthorization(started.userCode), null,
    "membership deletion cascades to the approved device grant (migration 0002)");
  const rows = await e.database.query<{ n: string }>("SELECT count(*) AS n FROM token_sessions WHERE desktop_verified_at IS NOT NULL");
  assert.equal(Number(rows.rows[0]!.n), 0);
});
