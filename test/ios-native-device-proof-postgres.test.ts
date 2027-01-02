import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { copyFile, mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import pg from "pg";
import { setTimeout as delay } from "node:timers/promises";
import { createServer } from "node:http";
import { createApp } from "../src/app.js";
import { close, listen, request } from "./support/harness.js";
import { lockIdentity } from "../src/tenancy.js";
import { hashSecret } from "../src/crypto.js";
import type { SqlExecutor } from "../src/database.js";
import { PostgresDatabase } from "../src/database.js";
import { defaultMigrationsDirectory, migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { isolatedPostgresPool } from "./support/postgres.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
const options = { skip: postgresUrl ? false : "TEST_DATABASE_URL not set (native proof retirement)", timeout: 60_000 };
const verifier = "v".repeat(43);
const challenge = createHash("sha256").update(verifier).digest("base64url");
const repair = "0121_ios_native_session_retirement.sql";

async function fixture(t: test.TestContext, beforeRepair = false) {
  const admin = new pg.Pool({ connectionString: postgresUrl, max: 2 });
  const schema = `ios_proof_${randomUUID().replaceAll("-", "")}`;
  await admin.query(`CREATE SCHEMA "${schema}"`);
  const pool = await isolatedPostgresPool(postgresUrl!, schema, 4);
  const database = new PostgresDatabase(pool);
  t.after(async () => {
    try { await database.close(); } finally {
      try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
    }
  });
  if (beforeRepair) {
    const directory = await mkdtemp(join(tmpdir(), "ios-proof-before-repair-"));
    t.after(() => rm(directory, { recursive: true, force: true }));
    for (const name of await readdir(defaultMigrationsDirectory())) {
      if (name.endsWith(".sql") && name !== repair) {
        await copyFile(join(defaultMigrationsDirectory(), name), join(directory, name));
      }
    }
    await migrate(database, directory);
  } else await migrate(database);
  const person = { userId: randomUUID(), organizationId: randomUUID(), workspaceId: randomUUID() };
  await database.query("INSERT INTO users(id,email,name) VALUES($1,$2,'Person')", [person.userId, `ios-${person.userId}@fixture.test`]);
  await database.query("INSERT INTO organizations(id,name) VALUES($1,'Fixture')", [person.organizationId]);
  await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES($1,$2,'owner')", [person.organizationId, person.userId]);
  await database.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES($1,$2,'Fixture',$3,'x')`, [person.workspaceId, person.organizationId, `rc-${person.workspaceId}`]);
  const store = new ControlPlaneStore(database, { active: { id: "test", key: Buffer.alloc(32, 5) } }, 0);
  const browser = await database.transaction(tx => store.issueBrowserSession(tx, { ...person, label: "Browser" }));
  const start = () => store.startDeviceAuthorization(undefined, null,
    { iosChallenge: challenge, requestedWorkspaceId: person.workspaceId });
  const decide = (userCode: string) => store.decideDeviceAuthorization({ userCode, approve: true, ...person,
    sessionId: browser.sessionId, iosBrowserAccessToken: browser.accessToken });
  const collect = (deviceCode: string) => store.pollDeviceAuthorization(deviceCode, "device", undefined, verifier);
  // Expected constraint refusals run on checked-out clients and roll back.
  // pool.query(error) would discard an isolated, search-path-configured client.
  const query = (sql: string, params: unknown[] = []) => database.transaction(tx => tx.query(sql, params));
  const waitForBlocker = async (blocker: number) => {
    for (const until = Date.now() + 10_000; Date.now() < until; await delay(10)) {
      const waiting = await admin.query(`SELECT pid FROM pg_stat_activity
        WHERE datname=current_database() AND wait_event_type='Lock'
          AND $1::int=ANY(pg_blocking_pids(pid))`, [blocker]);
      if (waiting.rows.length) return;
    }
    throw new Error("Native transaction did not reach the expected PostgreSQL lock");
  };
  return { database, query, pool, store, person, browser, start, decide, collect, waitForBlocker };
}

test("forward native retirement migration preserves applied checksums, proof and replay refusal", options, async t => {
  const e = await fixture(t, true);
  const started = await e.start();
  assert.equal(await e.decide(started.userCode), "approved");
  const issued = await e.collect(started.deviceCode);
  assert.equal(issued.kind, "issued");
  if (issued.kind !== "issued") return;
  const ledger = () => e.query("SELECT name,checksum FROM control_schema_migrations ORDER BY name");
  const before = (await ledger()).rows;
  await assert.rejects(e.query("DELETE FROM token_sessions WHERE id=$1", [issued.tokens.sessionId]),
    { code: "23514", constraint: "device_authorizations_ios_proof_check" });
  await migrate(e.database);
  const after = (await ledger()).rows;
  assert.deepEqual(after.filter(row => row.name !== repair), before);
  assert.equal(after.filter(row => row.name === repair).length, 1);
  await migrate(e.database);
  assert.deepEqual((await ledger()).rows, after);
  const receiptState = async () => (await e.query(`SELECT status,client_kind,api_token_session_id,
    ios_consented_at,ios_verified_at FROM device_authorizations WHERE user_code=$1`, [started.userCode])).rows[0]!;
  const linked = await receiptState();
  for (const assignment of ["api_token_session_id=NULL", `api_token_session_id='${e.browser.sessionId}'`]) {
    await assert.rejects(e.query(`UPDATE device_authorizations SET ${assignment} WHERE user_code=$1`, [started.userCode]),
      { code: "23514", constraint: "device_authorizations_ios_consumed_session" });
    assert.deepEqual(await receiptState(), linked);
  }
  for (const assignment of ["status='approved'", "status='pending'", "status='denied'", "status='expired'",
    "client_kind=NULL", "client_kind='ordinary'"]) {
    await assert.rejects(e.query(`UPDATE device_authorizations SET ${assignment} WHERE user_code=$1`, [started.userCode]),
      { code: "23514", constraint: "device_authorizations_ios_consumed_terminal" });
    assert.deepEqual(await receiptState(), linked);
  }
  await e.query("DELETE FROM token_sessions WHERE id=$1", [issued.tokens.sessionId]);
  const receipt = await receiptState();
  assert.equal(receipt.status, "consumed");
  assert.equal(receipt.api_token_session_id, null);
  assert.ok(receipt.ios_consented_at);
  assert.ok(receipt.ios_verified_at);
  for (const sessionId of [e.browser.sessionId, issued.tokens.sessionId]) {
    await assert.rejects(e.query("UPDATE device_authorizations SET api_token_session_id=$2 WHERE user_code=$1",
      [started.userCode, sessionId]), { code: "23514", constraint: "device_authorizations_ios_consumed_session" });
    assert.deepEqual(await receiptState(), receipt);
  }
  for (const assignment of ["status='approved'", "client_kind=NULL"]) {
    await assert.rejects(e.query(`UPDATE device_authorizations SET ${assignment} WHERE user_code=$1`, [started.userCode]),
      { code: "23514", constraint: "device_authorizations_ios_consumed_terminal" });
    assert.deepEqual(await receiptState(), receipt);
  }
  for (const column of ["ios_consented_at", "ios_verified_at"]) {
    await assert.rejects(e.query(`UPDATE device_authorizations SET ${column}=NULL WHERE user_code=$1`, [started.userCode]),
      { code: "23514", constraint: "device_authorizations_ios_proof_check" });
  }
  const sessions = () => e.query("SELECT count(*)::int AS n FROM token_sessions");
  const beforeReplay = (await sessions()).rows;
  assert.deepEqual(await e.collect(started.deviceCode), { kind: "error", error: "invalid_grant", intervalSeconds: 0 });
  assert.deepEqual((await sessions()).rows, beforeReplay);
  assert.equal(await e.store.authenticateAccessToken(issued.tokens.accessToken), null);
});

test("native consumption requires atomic session linkage and verified proof; ordinary grants still retire", options, async t => {
  const e = await fixture(t);
  const started = await e.start();
  await assert.rejects(e.query("UPDATE device_authorizations SET status='approved' WHERE user_code=$1", [started.userCode]),
    { code: "23514", constraint: "device_authorizations_ios_proof_check" });
  assert.equal(await e.decide(started.userCode), "approved");
  await assert.rejects(e.query(`UPDATE device_authorizations SET status='consumed',ios_verified_at=clock_timestamp()
    WHERE user_code=$1`, [started.userCode]), { code: "23514", constraint: "device_authorizations_ios_session_at_consumption" });
  await assert.rejects(e.query(`INSERT INTO device_authorizations
    (id,device_code_hash,user_code,status,interval_seconds,expires_at,client_kind,ios_code_challenge,ios_consented_at,ios_verified_at)
    VALUES($1,$2,$3,'consumed',0,clock_timestamp()+interval '1 minute','ios_native',$4,clock_timestamp(),clock_timestamp())`,
  [randomUUID(), hashSecret(randomUUID()), randomUUID(), challenge]),
  { code: "23514", constraint: "device_authorizations_ios_session_at_consumption" });
  const tokenId = randomUUID();
  await assert.rejects(e.database.transaction(async tx => {
    await tx.query(`INSERT INTO token_sessions
      (id,token_family_id,user_id,organization_id,workspace_id,scopes,access_token_hash,refresh_token_hash,
       access_token_expires_at,refresh_token_expires_at)
      VALUES($1,$2,$3,$4,$5,ARRAY['cli:auth'],$6,$7,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`,
    [tokenId, randomUUID(), e.person.userId, e.person.organizationId, e.person.workspaceId,
      hashSecret(randomUUID()), hashSecret(randomUUID())]);
    await tx.query("UPDATE device_authorizations SET status='consumed',api_token_session_id=$2 WHERE user_code=$1", [started.userCode, tokenId]);
  }), { code: "23514", constraint: "device_authorizations_ios_proof_check" });
  assert.equal((await e.query("SELECT id FROM token_sessions WHERE id=$1", [tokenId])).rows.length, 0);
  assert.equal((await e.store.findDeviceAuthorization(started.userCode))!.status, "approved");
  assert.equal((await e.collect(started.deviceCode)).kind, "issued");

  const ordinary = await e.store.startDeviceAuthorization("Ordinary");
  assert.equal(await e.store.decideDeviceAuthorization({ userCode: ordinary.userCode, approve: true, ...e.person,
    sessionId: e.browser.sessionId }), "approved");
  assert.deepEqual(await e.collect(ordinary.deviceCode), { kind: "error", error: "invalid_grant", intervalSeconds: 0 });
  const plain = await e.store.pollDeviceAuthorization(ordinary.deviceCode);
  assert.equal(plain.kind, "issued");
  if (plain.kind === "issued") await e.query("DELETE FROM token_sessions WHERE id=$1", [plain.tokens.sessionId]);
});

test("initial native session linkage refuses another account, workspace or organization", options, async t => {
  const e = await fixture(t);
  const started = await e.start();
  assert.equal(await e.decide(started.userCode), "approved");
  const otherUser = randomUUID();
  await e.query("INSERT INTO users(id,email,name) VALUES($1,$2,'Other person')", [otherUser, `ios-${otherUser}@fixture.test`]);
  await e.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES($1,$2,'member')",
    [e.person.organizationId, otherUser]);
  const otherWorkspace = randomUUID();
  await e.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES($1,$2,'Other workspace',$3,'x')`, [otherWorkspace, e.person.organizationId, `rc-${otherWorkspace}`]);
  const otherOrganization = randomUUID();
  const foreignWorkspace = randomUUID();
  await e.query("INSERT INTO organizations(id,name) VALUES($1,'Other organization')", [otherOrganization]);
  await e.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES($1,$2,'owner')",
    [otherOrganization, e.person.userId]);
  await e.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES($1,$2,'Foreign workspace',$3,'x')`, [foreignWorkspace, otherOrganization, `rc-${foreignWorkspace}`]);
  const wrongIdentities = [
    { ...e.person, userId: otherUser },
    { ...e.person, workspaceId: otherWorkspace },
    { ...e.person, organizationId: otherOrganization, workspaceId: foreignWorkspace },
  ];
  for (const person of wrongIdentities) {
    const session = await e.database.transaction(tx => e.store.issueBrowserSession(tx, { ...person, label: "Wrong binding fixture" }));
    await assert.rejects(e.query(`UPDATE device_authorizations SET status='consumed',
      ios_verified_at=clock_timestamp(),api_token_session_id=$2 WHERE user_code=$1`, [started.userCode, session.sessionId]),
    { code: "23514", constraint: "device_authorizations_ios_session_binding" });
    await assert.rejects(e.query(`INSERT INTO device_authorizations
      (id,device_code_hash,user_code,status,interval_seconds,expires_at,client_kind,ios_code_challenge,
       ios_consented_at,ios_verified_at,approved_by_user_id,organization_id,workspace_id,api_token_session_id)
      VALUES($1,$2,$3,'consumed',0,clock_timestamp()+interval '1 minute','ios_native',$4,
        clock_timestamp(),clock_timestamp(),$5,$6,$7,$8)`,
    [randomUUID(), hashSecret(randomUUID()), randomUUID(), challenge, e.person.userId,
      e.person.organizationId, e.person.workspaceId, session.sessionId]),
    { code: "23514", constraint: "device_authorizations_ios_session_binding" });
    const grant = (await e.query(`SELECT status,api_token_session_id,ios_verified_at
      FROM device_authorizations WHERE user_code=$1`, [started.userCode])).rows[0]!;
    assert.deepEqual(grant, { status: "approved", api_token_session_id: null, ios_verified_at: null });
  }
  assert.equal((await e.collect(started.deviceCode)).kind, "issued");
});


test("password reset serialized before native collection leaves no live Inbox bearer", options, async t => {
  const e = await fixture(t);
  const started = await e.start();
  assert.equal(await e.decide(started.userCode), "approved");
  const reset = await e.pool.connect();
  const resetTx: SqlExecutor = { query: reset.query.bind(reset),
    exec: async sql => { await reset.query(sql); } };
  try {
    await reset.query("BEGIN");
    const pid = (await reset.query("SELECT pg_backend_pid() AS pid")).rows[0]!.pid;
    const email = (await reset.query("SELECT email FROM users WHERE id=$1", [e.person.userId])).rows[0]!.email;
    await lockIdentity(resetTx, email);
    const collecting = e.collect(started.deviceCode);
    await e.waitForBlocker(pid);
    // These are the same atomic revocations completeReset runs under lockIdentity.
    await e.store.revokeAllForUser(resetTx, e.person.userId, "password_reset");
    await e.store.voidPendingAuthorizationsForUser(resetTx, e.person.userId);
    await reset.query("COMMIT");
    assert.equal((await collecting).kind, "error");
    const live = await e.query("SELECT id FROM token_sessions WHERE user_id=$1 AND revoked_at IS NULL", [e.person.userId]);
    assert.equal(live.rows.length, 0);
  } finally { await reset.query("ROLLBACK"); reset.release(); }
});

test("native sign-out and token rotation serialize on the same PostgreSQL session", options, async t => {
  const e = await fixture(t);
  const started = await e.start();
  assert.equal(await e.decide(started.userCode), "approved");
  const issued = await e.collect(started.deviceCode);
  assert(issued.kind === "issued" && issued.ios);
  const original = issued.tokens;
  const held = await e.pool.connect();
  try {
    await held.query("BEGIN");
    const pid = (await held.query("SELECT pg_backend_pid() AS pid")).rows[0]!.pid;
    await held.query("SELECT id FROM token_sessions WHERE id = $1 FOR NO KEY UPDATE", [original.sessionId]);
    const refreshing = e.store.refresh(original.refreshToken);
    await e.waitForBlocker(pid);
    const revoking = e.store.revokeIosSession(issued.ios.revocationToken);
    await held.query("COMMIT");

    const [refreshed, revoked] = await Promise.all([refreshing, revoking]);
    assert.equal(revoked?.id, original.sessionId);
    assert.equal(await e.store.refresh(original.refreshToken), null);
    if (refreshed) {
      assert.equal(await e.store.authenticateAccessToken(refreshed.accessToken, { allowIosNative: true }), null);
      assert.equal(await e.store.refresh(refreshed.refreshToken), null);
    }
    assert.ok(await e.store.authenticateAccessToken(e.browser.accessToken));
  } finally { await held.query("ROLLBACK"); held.release(); }
});

test("native Inbox authorization racing membership removal never locks the child before the member", options, async t => {
  const e = await fixture(t);
  const started = await e.start();
  assert.equal(await e.decide(started.userCode), "approved");
  const issued = await e.collect(started.deviceCode);
  assert.equal(issued.kind, "issued");
  if (issued.kind !== "issued") return;
  const server = createServer();
  const origin = await listen(server);
  server.on("request", createApp({ store: e.store, config: {
    databaseUrl: "unused", publicBaseUrl: origin, dashboardUrl: origin + "/",
    relaycastUrl: "http://relaycast.invalid", relaycastPublicUrl: "https://relaycast.fixture.test",
    relayhistoryUrl: "http://history.invalid", relayhistoryPublicUrl: "https://history.fixture.test",
    sessionReadApi: { url: "http://history.invalid", publicUrl: "https://history.fixture.test", secret: "fixture-secret-".repeat(3) },
    bootstrapToken: "fixture-bootstrap-".repeat(3), encryptionKeyring: { active: { id: "test", key: Buffer.alloc(32, 5) } },
    internalServiceToken: null, oauthRedirectUrl: origin + "/callback", port: 0, host: "127.0.0.1",
    approvalsPageEnabled: true,
  } }));
  t.after(() => close(server));
  const removal = await e.pool.connect();
  try {
    await removal.query("BEGIN");
    const pid = (await removal.query("SELECT pg_backend_pid() AS pid")).rows[0]!.pid;
    // Hold the parent while initial (unlocked) HTTP authentication can still see it.
    await removal.query("SELECT user_id FROM organization_memberships WHERE user_id=$1 FOR UPDATE", [e.person.userId]);
    const inbox = request(origin, `/cloud/api/v1/workspaces/${e.person.workspaceId}/delegates/inbox?inbox_version=1`,
      { token: issued.tokens.accessToken });
    await e.waitForBlocker(pid);
    // The previous lock order deadlocked this cascade against the locked receipt/session.
    await removal.query("SET LOCAL lock_timeout='2s'");
    await removal.query("DELETE FROM organization_memberships WHERE user_id=$1", [e.person.userId]);
    await removal.query("COMMIT");
    const response = await inbox;
    assert.equal(response.status, 404, response.raw);
    assert.equal(await e.store.authenticateAccessToken(issued.tokens.accessToken), null);
  } finally { await removal.query("ROLLBACK"); removal.release(); }
});
