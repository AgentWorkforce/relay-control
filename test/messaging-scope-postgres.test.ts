import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { PostgresDatabase, type Database, type SqlExecutor } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import {
  grantMessagingGuest, personMessagingScope, revokeMessagingGuest, setPersonMessagingScope,
} from "../src/messaging/messaging-scope.js";
import { isolatedPostgresPool } from "./support/postgres.js";

// Lock order for the messaging scope settings (docs/messaging-scope.md,
// "Generation"): membership rows, then policy rows, then scope and grant rows,
// for API writers and the membership trigger alike. PGlite has one connection,
// so only a real server can show that two such transactions do not deadlock.

const postgresUrl = process.env.TEST_DATABASE_URL;
const options = { skip: postgresUrl ? false : "TEST_DATABASE_URL is not set (messaging scope lock order proof)", timeout: 90_000 };
const POLICY_LOCK = "FROM workspace_messaging_policy WHERE workspace_id = $1 FOR UPDATE";

async function setup(t: TestContext) {
  const admin = new pg.Pool({ connectionString: postgresUrl, max: 2 });
  const schema = `messaging_scope_${randomUUID().replaceAll("-", "")}`;
  await admin.query(`CREATE SCHEMA "${schema}"`);
  const database = new PostgresDatabase(await isolatedPostgresPool(postgresUrl!, schema, 6));
  t.after(async () => {
    try { await database.close(); } finally {
      try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
    }
  });
  await migrate(database);
  const store = new ControlPlaneStore(database, { active: { id: "test", key: Buffer.alloc(32, 5) } }, 0, { tenancy: "multi" });
  const org = await store.createOrganization({ name: "Tenant", ownerEmail: "owner@example.test", ownerName: "Owner" });
  const workspace = await store.createWorkspace({ organizationId: org.id, name: "Alpha", relaycastApiKey: "fake-alpha" });
  const person = async (email: string, role: "member" | "guest" = "member") =>
    String((await store.putMembership({ organizationId: org.id, email, name: email, role, operator: true })).userId);

  /** A database whose transactions stop right after taking the policy row lock, until released. */
  const pausedAtPolicyLock = () => {
    let reached!: () => void;
    let release!: () => void;
    const atLock = new Promise<void>((resolve) => { reached = resolve; });
    const released = new Promise<void>((resolve) => { release = resolve; });
    const paused: Database = {
      query: database.query.bind(database), exec: database.exec.bind(database), close: async () => {},
      transaction: (run) => database.transaction((tx) => run({
        exec: tx.exec.bind(tx),
        query: async <T extends Record<string, unknown>>(sql: string, params?: unknown[]) => {
          const result = await tx.query<T>(sql, params);
          if (sql.includes(POLICY_LOCK)) { reached(); await released; }
          return result;
        },
      } satisfies SqlExecutor)),
    };
    return { paused, atLock, release };
  };

  /** Resolves once some other session of this database is waiting on a lock. */
  const someoneWaitsOnALock = async () => {
    for (let attempt = 0; attempt < 200; attempt++) {
      const { rows } = await admin.query<{ waiting: string }>(
        `SELECT count(*)::text AS waiting FROM pg_stat_activity
          WHERE datname = current_database() AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()`,
      );
      if (Number(rows[0]!.waiting) > 0) return;
      await delay(25);
    }
    throw new Error("no session started waiting on a lock");
  };

  return { database, store, admin, org, workspace, person, pausedAtPolicyLock, someoneWaitsOnALock };
}

// The store's removal and demotion lock the organization row first (and the
// settings writes take it FOR KEY SHARE first); the raw statements, as an
// import or repair might run them, take no such lock and rely on the
// membership trigger bumping policy rows before it touches scope rows.
const changes = ["removed", "made a guest", "deleted by a raw statement", "made a guest by a raw role update"] as const;
for (const change of changes) {
  test(`real Postgres: V saves their scope while U, on V's list, is ${change}; both commit`, options, async (t) => {
    const env = await setup(t);
    const v = await env.person("v@example.test");
    const u = await env.person("u@example.test");
    const w = await env.person("w@example.test");
    const input = { workspaceId: env.workspace.id, organizationId: env.org.id, userId: v, scope: "only" as const };
    await setPersonMessagingScope(env.database, { ...input, allow: [u] });

    // V holds the policy row and is about to write their own scope row.
    const { paused, atLock, release } = env.pausedAtPolicyLock();
    const saving = setPersonMessagingScope(paused, { ...input, allow: [u, w] });
    await atLock;
    // U's membership change: its trigger must wait for the policy row before it
    // touches V's scope row (stripping U from V's list).
    const changing = change === "removed" ? env.store.deleteMembership(env.org.id, u)
      : change === "made a guest"
        ? env.store.putMembership({ organizationId: env.org.id, email: "u@example.test", name: "u", role: "guest", operator: true })
        : change === "deleted by a raw statement"
          ? env.database.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [env.org.id, u])
          : env.database.query("UPDATE organization_memberships SET role = 'guest' WHERE organization_id = $1 AND user_id = $2", [env.org.id, u]);
    await env.someoneWaitsOnALock();
    release();
    const [saved, changed] = await Promise.allSettled([saving, changing]);
    assert.equal(saved.status, "fulfilled", saved.status === "rejected" ? String(saved.reason) : "");
    assert.equal(changed.status, "fulfilled", changed.status === "rejected" ? String(changed.reason) : "");
    // U's change ran after V's commit, so it took U off V's new list too.
    assert.deepEqual((await personMessagingScope(env.database, env.workspace.id, v)).allow, [w]);
  });
}

test("real Postgres: revoking a grant while its person is made a guest by a role update; both commit", options, async (t) => {
  const env = await setup(t);
  const guest = await env.person("g@example.test", "guest");
  const p = await env.person("p@example.test");
  const grant = { workspaceId: env.workspace.id, organizationId: env.org.id, guestId: guest, personId: p,
    actor: { kind: "bootstrap" as const } };
  await grantMessagingGuest(env.database, grant);

  const { paused, atLock, release } = env.pausedAtPolicyLock();
  const revoking = revokeMessagingGuest(paused, grant);
  await atLock;
  const demoting = env.database.query(
    "UPDATE organization_memberships SET role = 'guest' WHERE organization_id = $1 AND user_id = $2", [env.org.id, p]);
  await env.someoneWaitsOnALock();
  release();
  const [revoked, demoted] = await Promise.allSettled([revoking, demoting]);
  assert.equal(revoked.status, "fulfilled", revoked.status === "rejected" ? String(revoked.reason) : "");
  assert.equal(demoted.status, "fulfilled", demoted.status === "rejected" ? String(demoted.reason) : "");
  assert.equal(revoked.status === "fulfilled" && revoked.value, true);
});

test("real Postgres: the pre-fix trigger order (scope rows before policy rows) does deadlock, so the proof above can fail", options, async (t) => {
  const env = await setup(t);
  // The membership trigger as it was before the fix: strip allow lists, then bump.
  await env.database.exec(`
    CREATE OR REPLACE FUNCTION messaging_scope_membership_changed() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF TG_OP = 'DELETE' THEN
        UPDATE workspace_messaging_scopes
           SET allow_user_ids = array_remove(allow_user_ids, OLD.user_id), updated_at = now()
         WHERE organization_id = OLD.organization_id AND OLD.user_id = ANY (allow_user_ids);
        PERFORM bump_workspace_messaging_generations(OLD.organization_id);
      END IF;
      RETURN NULL;
    END
    $$`);
  const v = await env.person("v@example.test");
  const u = await env.person("u@example.test");
  const w = await env.person("w@example.test");
  const input = { workspaceId: env.workspace.id, organizationId: env.org.id, userId: v, scope: "only" as const };
  await setPersonMessagingScope(env.database, { ...input, allow: [u] });
  const { paused, atLock, release } = env.pausedAtPolicyLock();
  const saving = setPersonMessagingScope(paused, { ...input, allow: [u, w] });
  await atLock;
  const removing = env.database.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [env.org.id, u]);
  await env.someoneWaitsOnALock();
  release();
  const results = await Promise.allSettled([saving, removing]);
  const failures = results.filter((result): result is PromiseRejectedResult => result.status === "rejected");
  assert.equal(failures.length, 1, JSON.stringify(results.map((result) => result.status)));
  assert.equal((failures[0]!.reason as { code?: string }).code, "40P01");
});
