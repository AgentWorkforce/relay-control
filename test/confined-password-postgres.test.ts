import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { CredentialChanged, PasswordStore } from "../src/identity/password/store.js";
import { IdentityStore } from "../src/identity/store.js";
import { ControlPlaneStore, SourceSessionEnded } from "../src/store.js";
import { loadTenancyConfig } from "../src/tenancy.js";
import { isolatedPostgresPool } from "./support/postgres.js";

// A password an organization's invite or reset link set is confined to that
// organization (migration 0112): a membership anywhere else deletes it and
// revokes every session of the person. Here a real membership writer
// (ControlPlaneStore.putMembership, an operator adding the person to
// organization B) races a real password sign-in on two PostgreSQL
// connections, in both commit orders. PGlite is single-connection, so this
// needs a server. A test-only trigger parks one side mid-transaction, so each
// interleaving is deterministic.

const postgresUrl = process.env.TEST_DATABASE_URL;
const options = { skip: postgresUrl ? false : "TEST_DATABASE_URL is not set (confined password race proof)", timeout: 90_000 };
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const EMAIL = "e@acme.test";
const HASH = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$confinedconfinedconfined";

async function fixture(t: test.TestContext) {
  const admin = new pg.Pool({ connectionString: postgresUrl, max: 4 });
  const schema = `confined_${randomUUID().replaceAll("-", "")}`;
  const barriers: pg.PoolClient[] = [];
  let opened: PostgresDatabase | null = null;
  // Registered before any setup step, so a failing step (schema, pool,
  // migration) still releases the connections and drops the schema.
  t.after(async () => {
    for (const barrier of barriers) { await barrier.query("SELECT pg_advisory_unlock_all()").catch(() => {}); barrier.release(); }
    try { await opened?.close(); } finally {
      try { await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await admin.end(); }
    }
  });
  await admin.query(`CREATE SCHEMA "${schema}"`);
  const pool = await isolatedPostgresPool(postgresUrl!, schema, 8);
  // Registered for teardown before anything else can fail.
  const database = new PostgresDatabase(pool);
  opened = database;
  // The backend PIDs of this fixture's own connections (the pool keeps all
  // eight open), so the barriers below never count another test's backends.
  // Every client checked out here is released, even when one checkout or
  // query fails.
  const checkouts = await Promise.allSettled(Array.from({ length: 8 }, () => pool.connect()));
  const held = checkouts.flatMap((checkout) => checkout.status === "fulfilled" ? [checkout.value] : []);
  const pids: number[] = [];
  try {
    const failed = checkouts.find((checkout) => checkout.status === "rejected");
    if (failed) throw failed.reason;
    for (const client of held) pids.push((await client.query<{ pid: number }>("SELECT pg_backend_pid() AS pid")).rows[0]!.pid);
  } finally {
    for (const client of held) client.release();
  }
  await migrate(database);
  const control = new ControlPlaneStore(database, KEYRING, 0, { tenancy: "multi" });
  const identity = new IdentityStore(database, KEYRING, {
    inviteTtlMs: 60_000,
    autoJoinDomains: [],
    tenancy: loadTenancyConfig({ SELFHOST_TENANCY: "multi" }),
    provisioner: { async create() { return { id: `rc-${randomUUID()}`, apiKey: "rk_live_race" }; }, async remove() {} },
    issueSession: (tx, session) => control.issueBrowserSession(tx, session),
  });
  const passwords = new PasswordStore(database);
  const orgA: string = randomUUID();
  const orgB: string = randomUUID();
  for (const org of [orgA, orgB]) {
    await database.query("INSERT INTO organizations (id, name) VALUES ($1, $2)", [org, `Org ${org.slice(0, 4)}`]);
    const workspace = randomUUID();
    await database.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
      VALUES ($1, $2, 'W', $3, 'x')`, [workspace, org, `rc-${workspace}`]);
  }
  const userId = randomUUID();
  await database.query("INSERT INTO users (id, email, name) VALUES ($1, $2, 'E')", [userId, EMAIL]);
  await database.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'member')", [orgA, userId]);
  // The password organization A's invite link set: unproven, confined to A.
  await database.query(`INSERT INTO password_credentials (user_id, password_hash, params, address_proven, confined_organization_id)
    VALUES ($1, $2, 'm=19456,t=2,p=1', false, $3)`, [userId, HASH, orgA]);

  /** A password sign-in with P, as POST /api/v1/auth/password/login runs it. */
  const passwordSignIn = () => identity.signIn({
    email: EMAIL, name: null, inviteTokenHash: null, method: "password", emailVerified: false, openInvites: false,
    onSignedIn: (tx, id) => passwords.assertCredentialUnchanged(tx, id, HASH),
  });
  /** The operator adds the person to organization B (a membership writer without a sign-in). */
  const addToB = () => control.putMembership({ organizationId: orgB, email: EMAIL, name: "E", role: "member", operator: true });
  /** An emailed sign-in link (mailbox proof). */
  const mailboxSignIn = () => identity.signIn({ email: EMAIL, name: null, inviteTokenHash: null, method: "email" });

  /** Parks whichever transaction fires `event` on `table` (matching `when`) until release(). */
  async function pauseAt(table: string, event: string, when: string) {
    const key = Math.floor(Math.random() * 1_000_000_000);
    const name = `pause_${randomUUID().replaceAll("-", "")}`;
    const barrier = await admin.connect();
    barriers.push(barrier);
    await barrier.query("SELECT pg_advisory_lock($1)", [key]);
    await database.exec(`CREATE FUNCTION ${name}() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN PERFORM pg_advisory_xact_lock(${key}); RETURN NEW; END $$;
      CREATE TRIGGER ${name} BEFORE ${event} ON ${table} FOR EACH ROW WHEN (${when}) EXECUTE FUNCTION ${name}();`);
    /** The fixture backend parked on this pause's key. */
    const parked = async () => (await admin.query<{ pid: number }>(
      "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND objid = $1 AND pid = ANY($2::int[])",
      [key, pids])).rows[0]?.pid ?? null;
    return {
      reached: () => until(async () => (await parked()) !== null),
      /**
       * Resolves once another of this fixture's backends waits on a lock the
       * parked transaction holds (pg_blocking_pids): the overlap each race
       * test claims, never satisfied by an unrelated test's backends.
       */
      blocking: () => until(async () => {
        const pid = await parked();
        if (pid === null) return false;
        return (await admin.query(
          "SELECT 1 FROM unnest($2::int[]) AS waiter(pid) WHERE waiter.pid <> $1 AND $1 = ANY(pg_blocking_pids(waiter.pid))",
          [pid, pids])).rows.length > 0;
      }),
      release: async () => { await barrier.query("SELECT pg_advisory_unlock($1)", [key]); },
    };
  }
  const liveSessions = async () => (await database.query<{ organization_id: string }>(
    "SELECT organization_id FROM token_sessions WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at", [userId])).rows.map((row) => row.organization_id);
  const credential = async () => (await database.query("SELECT 1 FROM password_credentials WHERE user_id = $1", [userId])).rows.length === 1;
  const memberOfB = async () => (await database.query(
    "SELECT 1 FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [orgB, userId])).rows.length === 1;
  const workspaceA = (await database.query<{ id: string }>("SELECT id FROM workspaces WHERE organization_id = $1", [orgA])).rows[0]!.id;
  /** The dashboard's device approval (POST /api/v1/auth/device/approve) from the session `sessionId`. */
  const approveFrom = (userCode: string, sessionId: string) =>
    control.decideDeviceAuthorization({ userCode, approve: true, userId, workspaceId: workspaceA, sessionId });
  const deviceStatus = async (userCode: string) => (await database.query<{ status: string }>(
    "SELECT status FROM device_authorizations WHERE user_code = $1", [userCode])).rows[0]!.status;
  return {
    userId, orgA, orgB, workspaceA, control, identity, passwords, database, passwordSignIn, addToB, mailboxSignIn, approveFrom, deviceStatus,
    pauseAt, liveSessions, credential, memberOfB,
  };
}

async function until(condition: () => Promise<boolean>): Promise<void> {
  for (const deadline = Date.now() + 20_000; Date.now() < deadline; await delay(20)) {
    if (await condition()) return;
  }
  throw new Error("timed out waiting for the interleaving");
}

const settled = (promise: Promise<unknown>) =>
  Promise.race([promise.then(() => true, () => true), delay(0).then(() => false)]);

test("password sign-in commits first, the membership in B second: the trigger revokes that session", options, async (t) => {
  const e = await fixture(t);
  // Park the sign-in as it inserts its session (it holds the identity lock).
  const pause = await e.pauseAt("token_sessions", "INSERT", `NEW.user_id = '${e.userId}'::uuid`);
  const signingIn = e.passwordSignIn();
  await pause.reached();
  const adding = e.addToB();
  await pause.blocking(); // the parked sign-in, and the writer waiting for it
  assert.equal(await settled(adding), false, "the membership writer waits for the sign-in");
  await pause.release();
  const signedIn = await signingIn;
  assert.equal(signedIn.organizationId, e.orgA, "P signed in to A before the person joined B");
  await adding;
  assert.equal(await e.memberOfB(), true);
  assert.equal(await e.credential(), false, "joining B deleted the confined password");
  assert.deepEqual(await e.liveSessions(), [], "the session P started is revoked, so it cannot switch into B");
  await assert.rejects(e.passwordSignIn(), CredentialChanged, "P signs in nowhere now");
  const proven = await e.mailboxSignIn();
  assert.ok([e.orgA, e.orgB].includes(proven.organizationId), "a mailbox-proven sign-in still works");
  assert.equal((await e.liveSessions()).length, 1);
});

test("the membership in B commits first, the password sign-in second: the sign-in is refused", options, async (t) => {
  const e = await fixture(t);
  // Park the writer inside the trigger, after it deleted the password and as it revokes sessions.
  const pause = await e.pauseAt("token_sessions", "UPDATE OF revoked_at", "NEW.revoked_reason = 'confined_password_ended'");
  // A session P started earlier, so the trigger has one to revoke.
  const earlier = await e.passwordSignIn();
  assert.equal(earlier.organizationId, e.orgA);
  const adding = e.addToB();
  await pause.reached();
  const signingIn = e.passwordSignIn();
  await pause.blocking(); // the parked writer, and the sign-in waiting for it
  assert.equal(await settled(signingIn), false, "the sign-in waits for the membership writer");
  await pause.release();
  await adding;
  await assert.rejects(signingIn, CredentialChanged, "the sign-in finds no credential and rolls back");
  assert.equal(await e.memberOfB(), true);
  assert.equal(await e.credential(), false);
  assert.deepEqual(await e.liveSessions(), [], "neither the earlier session nor the refused one is live");
  const proven = await e.mailboxSignIn();
  assert.ok([e.orgA, e.orgB].includes(proven.organizationId), "a mailbox-proven sign-in still works");
});

test("while the person belongs only to the confining organization, the password signs in there", options, async (t) => {
  const e = await fixture(t);
  const signedIn = await e.passwordSignIn();
  assert.equal(signedIn.organizationId, e.orgA);
  assert.equal(await e.credential(), true);
  assert.deepEqual(await e.liveSessions(), [e.orgA]);
});

test("a device approval commits first, the membership in B second: the trigger expires the approval", options, async (t) => {
  const e = await fixture(t);
  const signedIn = await e.passwordSignIn();
  const started = await e.control.startDeviceAuthorization("relay-cli");
  // Park the approval as it writes the decision (it holds the identity lock).
  const pause = await e.pauseAt("device_authorizations", "UPDATE", "NEW.status = 'approved'");
  const approving = e.approveFrom(started.userCode, signedIn.tokens.sessionId);
  await pause.reached();
  const adding = e.addToB();
  await pause.blocking(); // the parked approval, and the writer waiting for it
  assert.equal(await settled(adding), false, "the membership writer waits for the approval");
  await pause.release();
  assert.equal(await approving, "approved");
  await adding;
  assert.equal(await e.deviceStatus(started.userCode), "expired", "the trigger expired the approval nobody collected");
  const polled = await e.control.pollDeviceAuthorization(started.deviceCode);
  assert.notEqual(polled.kind, "issued", "the device gets no session");
  assert.deepEqual(await e.liveSessions(), []);
});

test("the membership in B commits first, a device approval second: the approval sees its session revoked", options, async (t) => {
  const e = await fixture(t);
  const signedIn = await e.passwordSignIn();
  const started = await e.control.startDeviceAuthorization("relay-cli");
  // Park the writer inside the trigger, as it revokes sessions.
  const pause = await e.pauseAt("token_sessions", "UPDATE OF revoked_at", "NEW.revoked_reason = 'confined_password_ended'");
  const adding = e.addToB();
  await pause.reached();
  const approving = e.approveFrom(started.userCode, signedIn.tokens.sessionId);
  await pause.blocking(); // the parked writer, and the approval waiting for it
  assert.equal(await settled(approving), false, "the approval waits for the membership writer");
  await pause.release();
  await adding;
  assert.equal(await approving, "session_revoked");
  assert.equal(await e.deviceStatus(started.userCode), "pending", "nothing was approved");
  const polled = await e.control.pollDeviceAuthorization(started.deviceCode);
  assert.notEqual(polled.kind, "issued");
  assert.deepEqual(await e.liveSessions(), []);
});

test("a workspace switch and a membership in B: the switch waits for the identity lock instead of deadlocking", options, async (t) => {
  const e = await fixture(t);
  const signedIn = await e.passwordSignIn();
  // Park the writer after it has locked the users row (upsertUser), as it inserts the membership.
  const pause = await e.pauseAt("organization_memberships", "INSERT", `NEW.organization_id = '${e.orgB}'::uuid`);
  const adding = e.addToB();
  await pause.reached();
  // Before the fix the switch locked its session row, then waited on that
  // users row, while the trigger then waited on the session row: a cycle.
  const switching = e.control.switchAccountSession({ sessionId: signedIn.tokens.sessionId, userId: e.userId, workspaceId: e.workspaceA });
  await pause.blocking(); // the parked writer, and the switch waiting for it
  assert.equal(await settled(switching), false, "the switch waits for the membership writer");
  await pause.release();
  await adding;
  assert.equal(await switching, null, "the switch finds its session revoked by the trigger");
  assert.equal(await e.memberOfB(), true);
  assert.deepEqual(await e.liveSessions(), []);
});

test("a Desktop session issued from a session commits first, the membership in B second: the trigger revokes it too", options, async (t) => {
  const e = await fixture(t);
  const signedIn = await e.passwordSignIn();
  const family = (await e.database.query<{ token_family_id: string }>(
    "SELECT token_family_id FROM token_sessions WHERE id = $1", [signedIn.tokens.sessionId])).rows[0]!.token_family_id;
  // Park the issuance as it inserts the derived session (it holds the identity lock).
  const pause = await e.pauseAt("token_sessions", "INSERT", `NEW.user_id = '${e.userId}'::uuid`);
  const issuing = e.control.issueDesktopSession({
    userId: e.userId, organizationId: e.orgA, workspaceId: e.workspaceA, tokenFamilyId: family, sourceSessionId: signedIn.tokens.sessionId,
  });
  await pause.reached();
  const adding = e.addToB();
  await pause.blocking(); // the parked issuance, and the writer waiting for it
  assert.equal(await settled(adding), false, "the membership writer waits for the issuance");
  await pause.release();
  const issued = await issuing;
  await adding;
  assert.equal(await e.control.authenticateAccessToken(issued.accessToken), null, "the derived Desktop session was revoked by the trigger");
  assert.deepEqual(await e.liveSessions(), []);
});

test("the membership in B commits first, a Desktop session issued from a session second: refused (SourceSessionEnded)", options, async (t) => {
  const e = await fixture(t);
  const signedIn = await e.passwordSignIn();
  const family = (await e.database.query<{ token_family_id: string }>(
    "SELECT token_family_id FROM token_sessions WHERE id = $1", [signedIn.tokens.sessionId])).rows[0]!.token_family_id;
  const pause = await e.pauseAt("token_sessions", "UPDATE OF revoked_at", "NEW.revoked_reason = 'confined_password_ended'");
  const adding = e.addToB();
  await pause.reached();
  // A request authenticated before the join, now choosing a workspace in B.
  const workspaceB = (await e.database.query<{ id: string }>("SELECT id FROM workspaces WHERE organization_id = $1", [e.orgB])).rows[0]!.id;
  const issuing = e.control.issueDesktopSession({
    userId: e.userId, organizationId: e.orgB, workspaceId: workspaceB, tokenFamilyId: family, sourceSessionId: signedIn.tokens.sessionId,
  });
  await pause.blocking(); // the parked writer, and the issuance waiting for it
  assert.equal(await settled(issuing), false, "the issuance waits for the membership writer");
  await pause.release();
  await adding;
  await assert.rejects(issuing, SourceSessionEnded);
  assert.deepEqual(await e.liveSessions(), [], "no session reached B");
});

test("reset-link creation and a concurrent removal serialize on the organization lock instead of deadlocking", options, async (t) => {
  const e = await fixture(t);
  // Park the creation as it writes the token: it holds the membership share lock by then.
  const pause = await e.pauseAt("password_reset_tokens", "INSERT", `NEW.user_id = '${e.userId}'::uuid`);
  const creating = e.passwords.createResetForUser(e.userId, e.orgA);
  await pause.reached();
  const removing = e.control.deleteMembership(e.orgA, e.userId);
  await pause.blocking(); // the parked creation, and the removal waiting for it
  assert.equal(await settled(removing), false, "the removal waits for the creation");
  await pause.release();
  assert.ok(await creating, "the link was created while the person was still a member");
  assert.equal(await removing, true, "then the removal went through");
  const member = await e.database.query("SELECT 1 FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [e.orgA, e.userId]);
  assert.equal(member.rows.length, 0);
});

test("a sign-out (store.revoke) of the source commits first, Desktop issuance second: nothing is minted", options, async (t) => {
  const e = await fixture(t);
  const signedIn = await e.passwordSignIn();
  const family = (await e.database.query<{ token_family_id: string }>(
    "SELECT token_family_id FROM token_sessions WHERE id = $1", [signedIn.tokens.sessionId])).rows[0]!.token_family_id;
  // Park the revocation holding the source row (no identity lock on this path).
  const pause = await e.pauseAt("token_sessions", "UPDATE OF revoked_at", "NEW.revoked_reason = 'user_requested'");
  const revoking = e.control.revoke(signedIn.tokens.accessToken);
  await pause.reached();
  const issuing = e.control.issueDesktopSession({
    userId: e.userId, organizationId: e.orgA, workspaceId: e.workspaceA, tokenFamilyId: family, sourceSessionId: signedIn.tokens.sessionId,
  });
  await pause.blocking(); // the parked revocation, and the issuance waiting on the source row
  assert.equal(await settled(issuing), false, "the issuance waits for the revocation");
  await pause.release();
  assert.equal(await revoking, true);
  await assert.rejects(issuing, SourceSessionEnded, "the re-read finds the source revoked");
  assert.deepEqual(await e.liveSessions(), [], "no session was minted from the revoked source");
});

test("Desktop issuance commits first, a sign-out (store.revoke) of the source second: the derived session came from a live source", options, async (t) => {
  const e = await fixture(t);
  const signedIn = await e.passwordSignIn();
  const family = (await e.database.query<{ token_family_id: string }>(
    "SELECT token_family_id FROM token_sessions WHERE id = $1", [signedIn.tokens.sessionId])).rows[0]!.token_family_id;
  // Park the issuance as it inserts the derived session, holding the source row.
  const pause = await e.pauseAt("token_sessions", "INSERT", `NEW.user_id = '${e.userId}'::uuid`);
  const issuing = e.control.issueDesktopSession({
    userId: e.userId, organizationId: e.orgA, workspaceId: e.workspaceA, tokenFamilyId: family, sourceSessionId: signedIn.tokens.sessionId,
  });
  await pause.reached();
  const revoking = e.control.revoke(signedIn.tokens.accessToken);
  await pause.blocking(); // the parked issuance, and the revocation waiting on the source row
  assert.equal(await settled(revoking), false, "the revocation waits for the issuance");
  await pause.release();
  const issued = await issuing;
  assert.equal(await revoking, true, "then the source is revoked");
  assert.equal(await e.control.authenticateAccessToken(signedIn.tokens.accessToken), null);
  assert.ok(await e.control.authenticateAccessToken(issued.accessToken), "the Desktop session was issued while its source was live");
});

test("a device approval and a concurrent removal from that organization serialize on the organization lock instead of deadlocking", options, async (t) => {
  const e = await fixture(t);
  const signedIn = await e.passwordSignIn();
  const started = await e.control.startDeviceAuthorization("relay-cli");
  // Park the approval as it writes the decision: it holds the membership share lock by then.
  const pause = await e.pauseAt("device_authorizations", "UPDATE", "NEW.status = 'approved'");
  const approving = e.approveFrom(started.userCode, signedIn.tokens.sessionId);
  await pause.reached();
  const removing = e.control.deleteMembership(e.orgA, e.userId);
  await pause.blocking(); // the removal waits on the parked approval
  assert.equal(await settled(removing), false);
  await pause.release();
  assert.equal(await approving, "approved", "the approval committed while the person was a member");
  assert.equal(await removing, true, "then the removal went through");
  const polled = await e.control.pollDeviceAuthorization(started.deviceCode);
  assert.notEqual(polled.kind, "issued", "the removed person's approval issues nothing");
});

test("Desktop issuance from a session and a concurrent removal of its membership serialize instead of deadlocking", options, async (t) => {
  const e = await fixture(t);
  const signedIn = await e.passwordSignIn();
  const family = (await e.database.query<{ token_family_id: string }>(
    "SELECT token_family_id FROM token_sessions WHERE id = $1", [signedIn.tokens.sessionId])).rows[0]!.token_family_id;
  // Park the issuance as it inserts the derived session: it holds the source row by then.
  const pause = await e.pauseAt("token_sessions", "INSERT", `NEW.user_id = '${e.userId}'::uuid`);
  const issuing = e.control.issueDesktopSession({
    userId: e.userId, organizationId: e.orgA, workspaceId: e.workspaceA, tokenFamilyId: family, sourceSessionId: signedIn.tokens.sessionId,
  });
  await pause.reached();
  const removing = e.control.deleteMembership(e.orgA, e.userId);
  await pause.blocking(); // the removal waits on the parked issuance
  assert.equal(await settled(removing), false);
  await pause.release();
  const issued = await issuing;
  assert.equal(await removing, true, "then the removal went through");
  assert.equal(await e.control.authenticateAccessToken(issued.accessToken), null, "the removal took the new session with it");
  assert.deepEqual(await e.liveSessions(), []);
});

test("a password change and a concurrent removal that revokes the person's enrollment keys serialize on the user lock instead of deadlocking", options, async (t) => {
  const e = await fixture(t);
  await e.passwordSignIn();
  const key = randomUUID();
  await e.database.query(
    `INSERT INTO workspace_api_tokens (id, workspace_id, label, purpose, scopes, token_hash, token_prefix, user_id, max_uses)
     VALUES ($1, $2, 'enrol', 'desktop-enrollment', '{}', $3, 'sh_ek_', $4, 1)`,
    [key, e.workspaceA, `hash-${key}`, e.userId],
  );
  // Park the change on the key row it revokes (only the change sets
  // revoked_by_user_id): before the fix it held no user lock yet.
  const pause = await e.pauseAt("workspace_api_tokens", "UPDATE", "NEW.revoked_by_user_id IS NOT NULL");
  const changing = e.database.transaction((tx) => e.control.revokeForCredentialChange(tx, e.userId, "password_changed", null));
  await pause.reached();
  // A removal whose hook revokes the person's enrollment keys, as the membership route's does.
  const removing = e.control.deleteMembership(e.orgA, e.userId, async (tx) => {
    await tx.query("UPDATE workspace_api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL", [e.userId]);
  });
  await pause.blocking(); // the removal waits on the parked change
  assert.equal(await settled(removing), false);
  await pause.release();
  const changed = await changing;
  assert.equal(changed.enrollmentKeys, 1);
  assert.equal(await removing, true);
});

test("a sign-in and a Cloud bridge sign-in of the same person serialize on the user lock instead of deadlocking", options, async (t) => {
  const e = await fixture(t);
  await e.database.query(
    "INSERT INTO cloud_bridge_organizations (organization_id, closes_at, set_by) VALUES ($1, now() + interval '1 hour', 'test')", [e.orgA]);
  // Park the sign-in in upsertUser, after it has row-locked the users row
  // (only the upsert leaves last_organization_id unchanged). Before the fix
  // it held no user lock yet and took it after this row lock.
  const pause = await e.pauseAt("users", "UPDATE", "NEW.last_organization_id IS NOT DISTINCT FROM OLD.last_organization_id");
  const signingIn = e.mailboxSignIn();
  await pause.reached();
  // The bridge holds the user lock while it updates that users row (last_*):
  // before the fix it took the lock, then waited on the row while the parked
  // sign-in waited on the lock.
  const bridging = e.identity.bridgeSignIn({
    userId: e.userId, organizationId: e.orgA, workspaceId: null, authTime: Math.floor(Date.now() / 1_000), authMethod: null,
    jti: randomUUID(), maxAuthAgeSeconds: 300, skewSeconds: 60,
  });
  await pause.blocking(); // the bridge waits on the parked sign-in
  assert.equal(await settled(bridging), false);
  await pause.release();
  await signingIn;
  const bridged = await bridging;
  assert.equal(bridged.organizationId, e.orgA);
});
