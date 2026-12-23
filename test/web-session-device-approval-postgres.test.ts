import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { approveDeviceForWebSession, PERSON_APPROVALS_PER_WINDOW } from "../src/auth/web-session-approval.js";
import { PostgresDatabase } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { createMcpOAuthProtocol } from "../src/mcp/oauth/protocol.js";
import { McpOAuthStore } from "../src/mcp/oauth/store.js";
import { revokeOrganizationMcpOAuthGrants } from "../src/mcp/oauth/revocations.js";
import { ControlPlaneStore, REFRESH_TOKEN_TTL_MS } from "../src/store.js";
import { isolatedPostgresPool } from "./support/postgres.js";

// approve_relay_device against real, concurrent PostgreSQL connections (port
// of cloud lib/auth/device-web-session-approval.postgres.test.ts). PGlite is
// single-connection, so it cannot show that a racing poll or approval waits on
// connector revocation (or the revocation on it), nor that two starts or two
// approvals serialize. A test-only trigger pauses one side on an advisory lock
// at a chosen statement, so each interleaving is deterministic.

const postgresUrl = process.env.TEST_DATABASE_URL;
const options = { skip: postgresUrl ? false : "TEST_DATABASE_URL is not set (device approval race proof)", timeout: 90_000 };
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const ORIGIN = "https://control.test";
const SHARED = "/api/v1/mcp/shared-sessions";

async function fixture(t: test.TestContext) {
  const admin = new pg.Pool({ connectionString: postgresUrl, max: 4 });
  const schema = `device_race_${randomUUID().replaceAll("-", "")}`;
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
  const oauth = new McpOAuthStore(database, { protocol: createMcpOAuthProtocol({ publicOrigin: ORIGIN, enabledResources: [SHARED] }),
    tenancyMode: "multi", isGrokRoutine: () => false });
  const person = { userId: randomUUID(), organizationId: randomUUID(), workspaceId: randomUUID() };
  await database.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Person')", [person.userId, `p-${person.userId}@example.test`]);
  await database.query("INSERT INTO organizations(id,name) VALUES ($1,'Org')", [person.organizationId]);
  // A plain member, with a separate owner, so the person can be removed from the organization.
  const ownerId = randomUUID();
  await database.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Owner')", [ownerId, `o-${ownerId}@example.test`]);
  await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner'),($1,$3,'member')",
    [person.organizationId, ownerId, person.userId]);
  await database.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Workspace',$3,'x')`, [person.workspaceId, person.organizationId, `rc-${person.workspaceId}`]);
  const clientId = `mcpc_${randomUUID()}`;
  await database.query("INSERT INTO mcp_oauth_clients(client_id,redirect_uris) VALUES ($1,$2)", [clientId, ["https://claude.ai/api/mcp/auth_callback"]]);
  const grantId = randomUUID();
  await database.query(`INSERT INTO mcp_oauth_grants(id,client_id,user_id,organization_id,workspace_id,agent_name,scopes,resource,token_family_id)
    VALUES ($1,$2,$3,$4,$5,'claude-web-01d7pth7qd',$6,$7,$8)`,
  [grantId, clientId, person.userId, person.organizationId, person.workspaceId, ["relay:mcp"], `${ORIGIN}${SHARED}`, randomUUID()]);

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
    return { release: async () => { await barrier.query("SELECT pg_advisory_unlock($1)", [key]); } };
  }
  const approve = (userCode: string, webSessionId: string) => approveDeviceForWebSession(database,
    { userCode, webSessionId, ...person, oauthGrantId: grantId, signedInWindowMs: REFRESH_TOKEN_TTL_MS });
  const start = (webSessionId: string) => store.startDeviceAuthorization("agent-relay-probe", null, { webSessionId });
  const status = async (userCode: string) =>
    (await database.query<{ status: string }>("SELECT status FROM device_authorizations WHERE user_code = $1", [userCode])).rows[0]?.status;
  const liveSessions = async () => Number((await database.query<{ count: string }>(
    "SELECT count(*)::text AS count FROM token_sessions WHERE revoked_at IS NULL")).rows[0]!.count);
  const revoke = () => oauth.revokeMcpOAuthGrant(grantId, "user_revoked");
  // Organization departure as DELETE /organizations/:id/memberships/:user runs it:
  // user and org locks, the membership row, then the person's OAuth grants.
  const depart = () => store.deleteMembership(person.organizationId, person.userId,
    (tx, member) => revokeOrganizationMcpOAuthGrants(tx, member, new Date()));
  const pauseRevoker = () => pauseAt("mcp_oauth_grants", "UPDATE OF revoked_at", `OLD.id = '${grantId}'::uuid`);
  async function rejoin() {
    await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')",
      [person.organizationId, person.userId]);
    const freshGrant = randomUUID();
    await database.query(`INSERT INTO mcp_oauth_grants(id,client_id,user_id,organization_id,workspace_id,agent_name,scopes,resource,token_family_id)
      VALUES ($1,$2,$3,$4,$5,'claude-web-rejoined',$6,$7,$8)`,
    [freshGrant, clientId, person.userId, person.organizationId, person.workspaceId, ["relay:mcp"], `${ORIGIN}${SHARED}`, randomUUID()]);
    return (userCode: string, webSessionId: string) => approveDeviceForWebSession(database,
      { userCode, webSessionId, ...person, oauthGrantId: freshGrant, signedInWindowMs: REFRESH_TOKEN_TTL_MS });
  }
  return { database, person, store, approve, start, status, liveSessions, revoke, depart, rejoin, pauseAt, pauseRevoker };
}

/** Whether a promise settles within the window; a statement waiting on a lock does not. */
const settlesWithin = (promise: Promise<unknown>, ms = 400) =>
  Promise.race([promise.then(() => true, () => true), delay(ms).then(() => false)]);

test("two starts racing for one web session leave both contested", options, async (t) => {
  const e = await fixture(t);
  const [a, b] = await Promise.all([e.start("cse_01RACESTARTSESSION"), e.start("cse_01RACESTARTSESSION")]);
  assert.deepEqual(await e.approve(a.userCode, "cse_01RACESTARTSESSION"), { kind: "refused", reason: "web_session_contested" });
  assert.deepEqual(await e.approve(b.userCode, "cse_01RACESTARTSESSION"), { kind: "refused", reason: "web_session_contested" });
});

test("two approvals racing past the per-person cap: the second waits and is refused", options, async (t) => {
  const e = await fixture(t);
  for (let i = 0; i < PERSON_APPROVALS_PER_WINDOW - 1; i += 1) {
    const started = await e.start(`cse_01PERSONFILL${i}`);
    assert.equal((await e.approve(started.userCode, `cse_01PERSONFILL${i}`)).kind, "approved");
  }
  const first = await e.start("cse_01PERSONRACEA");
  const second = await e.start("cse_01PERSONRACEB");
  const pause = await e.pauseAt("device_authorizations", "UPDATE OF status", `NEW.approved_via IS NOT NULL AND NEW.user_code = '${first.userCode}'`);
  const firstApproval = e.approve(first.userCode, "cse_01PERSONRACEA");
  await delay(200);
  const secondApproval = e.approve(second.userCode, "cse_01PERSONRACEB");
  assert.equal(await settlesWithin(secondApproval), false);
  await pause.release();
  assert.equal((await firstApproval).kind, "approved");
  assert.deepEqual(await secondApproval, { kind: "refused", reason: "person_limit" });
});

test("an approval arriving while connector revocation runs waits for it and is refused", options, async (t) => {
  const e = await fixture(t);
  const started = await e.start("cse_01REVOKEFIRSTA");
  const pause = await e.pauseRevoker();
  const revoking = e.revoke();
  await delay(200);
  const approving = e.approve(started.userCode, "cse_01REVOKEFIRSTA");
  assert.equal(await settlesWithin(approving), false);
  await pause.release();
  await revoking;
  assert.deepEqual(await approving, { kind: "refused", reason: "connector_revoked" });
  assert.equal(await e.status(started.userCode), "pending");
});

test("an approval in flight when revocation starts finishes first, and the revocation then voids it", options, async (t) => {
  const e = await fixture(t);
  const started = await e.start("cse_01APPROVEFIRST");
  const pause = await e.pauseAt("device_authorizations", "UPDATE OF status", `NEW.approved_via IS NOT NULL AND NEW.user_code = '${started.userCode}'`);
  const approving = e.approve(started.userCode, "cse_01APPROVEFIRST");
  await delay(200);
  const revoking = e.revoke();
  assert.equal(await settlesWithin(revoking), false);
  await pause.release();
  assert.equal((await approving).kind, "approved");
  await revoking;
  assert.equal(await e.status(started.userCode), "denied");
  const polled = await e.store.pollDeviceAuthorization(started.deviceCode);
  assert.equal(polled.kind === "error" && polled.error, "access_denied");
});

test("a poll arriving while revocation runs waits for it and mints nothing", options, async (t) => {
  const e = await fixture(t);
  const started = await e.start("cse_01POLLAFTERREVOKE");
  assert.equal((await e.approve(started.userCode, "cse_01POLLAFTERREVOKE")).kind, "approved");
  const pause = await e.pauseRevoker();
  const revoking = e.revoke();
  await delay(200);
  const polling = e.store.pollDeviceAuthorization(started.deviceCode);
  assert.equal(await settlesWithin(polling), false);
  await pause.release();
  await revoking;
  const polled = await polling;
  assert.equal(polled.kind === "error" && polled.error, "access_denied");
  assert.equal(await e.liveSessions(), 0);
});

test("a poll in flight when revocation starts mints first, and the revocation then revokes it", options, async (t) => {
  const e = await fixture(t);
  const started = await e.start("cse_01POLLBEFOREREVOKE");
  assert.equal((await e.approve(started.userCode, "cse_01POLLBEFOREREVOKE")).kind, "approved");
  const pause = await e.pauseAt("token_sessions", "INSERT", "true");
  const polling = e.store.pollDeviceAuthorization(started.deviceCode);
  await delay(200);
  const revoking = e.revoke();
  assert.equal(await settlesWithin(revoking), false);
  await pause.release();
  assert.equal((await polling).kind, "issued");
  await revoking;
  assert.equal(await e.liveSessions(), 0);
});

test("a poll arriving while the person leaves the organization waits and mints nothing (no deadlock)", options, async (t) => {
  const e = await fixture(t);
  const started = await e.start("cse_01POLLDURINGDEPARTURE");
  assert.equal((await e.approve(started.userCode, "cse_01POLLDURINGDEPARTURE")).kind, "approved");
  // Departure paused inside its grant revocation: membership deleted, grant locked.
  const pause = await e.pauseRevoker();
  const departing = e.depart();
  await delay(200);
  const polling = e.store.pollDeviceAuthorization(started.deviceCode);
  assert.equal(await settlesWithin(polling), false);
  await pause.release();
  assert.equal(await departing, true);
  const polled = await polling;
  assert.equal(polled.kind, "error");
  assert.equal(polled.error, "invalid_grant");
  assert.equal(await e.liveSessions(), 0);
});

test("a poll in flight when the person leaves the organization mints first, and departure then revokes it (no deadlock)", options, async (t) => {
  const e = await fixture(t);
  const started = await e.start("cse_01POLLBEFOREDEPARTURE");
  assert.equal((await e.approve(started.userCode, "cse_01POLLBEFOREDEPARTURE")).kind, "approved");
  const pause = await e.pauseAt("token_sessions", "INSERT", "true");
  const polling = e.store.pollDeviceAuthorization(started.deviceCode);
  await delay(200);
  const departing = e.depart();
  assert.equal(await settlesWithin(departing), false);
  await pause.release();
  assert.equal((await polling).kind, "issued");
  assert.equal(await departing, true);
  assert.equal(await e.liveSessions(), 0);
});

test("approval rechecks expiry after the device row lock wait", options, async t => {
  const e = await fixture(t);
  const session = "cse_01EXPIRESWHILEWAITING";
  const started = await e.start(session);
  let approval!: ReturnType<typeof e.approve>;
  await e.database.transaction(async tx => {
    const lock = await tx.query<{ pid: number }>("SELECT pg_backend_pid() AS pid FROM device_authorizations WHERE user_code = $1 FOR UPDATE", [started.userCode]);
    approval = e.approve(started.userCode, session);
    const end = Date.now() + 10_000;
    for (;;) {
      const waits = await e.database.query("SELECT 1 FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid))", [lock.rows[0]!.pid]);
      if (waits.rows.length) break;
      assert.ok(Date.now() < end, "approval must wait for the device lock");
      await delay(20);
    }
    await tx.query("UPDATE device_authorizations SET expires_at = clock_timestamp() WHERE user_code = $1", [started.userCode]);
  });
  assert.deepEqual(await approval, { kind: "refused", reason: "expired" });
  assert.equal(await e.status(started.userCode), "pending");
  assert.equal((await e.database.query("SELECT 1 FROM admin_audit_events WHERE action = 'device.approve_from_web_session'")).rows.length, 0);
});

test("membership removal and rejoin preserve same-session refusals and the daily person cap", options, async t => {
  const e = await fixture(t);
  const manual = "cse_01MANUALREJOIN";
  const hand = await e.start(manual);
  assert.equal(await e.store.decideDeviceAuthorization({ userCode: hand.userCode, userId: e.person.userId,
    workspaceId: e.person.workspaceId, approve: true }), "approved");
  for (let i = 0; i < PERSON_APPROVALS_PER_WINDOW; i++) {
    const name = `cse_01BEFOREDEPARTURE${i}`;
    const code = await e.start(name);
    assert.equal((await e.approve(code.userCode, name)).kind, "approved");
  }
  assert.equal(await e.depart(), true);
  assert.equal((await e.database.query("SELECT 1 FROM device_authorizations")).rows.length, 0);
  const again = await e.rejoin();
  for (const name of ["cse_01BEFOREDEPARTURE0", manual]) {
    const code = await e.start(name);
    assert.deepEqual(await again(code.userCode, name), { kind: "refused", reason: "web_session_signed_in" });
  }
  const next = "cse_01AFTERDEPARTURE";
  const pending = await e.start(next);
  assert.deepEqual(await again(pending.userCode, next), { kind: "refused", reason: "person_limit" });
  await e.database.query(`UPDATE admin_audit_events SET created_at = clock_timestamp() - interval '25 hours'
    WHERE action IN ('device.approve_from_web_session', 'device.approve_bound_manually')`);
  assert.equal((await again(pending.userCode, next)).kind, "approved");
  const manualRetry = await e.database.query<{ user_code: string }>(
    "SELECT user_code FROM device_authorizations WHERE web_session_id = $1 AND status = 'pending'", [manual]);
  assert.deepEqual(await again(manualRetry.rows[0]!.user_code, manual), { kind: "refused", reason: "web_session_signed_in" });
});
