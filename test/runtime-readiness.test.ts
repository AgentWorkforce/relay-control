import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { grantRuntimeDatabaseRole, migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { PGliteDatabase } from "./support/harness.js";

const keyring = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const role = "readiness_runtime";

async function runtime(t: TestContext, options: { missingColumn?: boolean; organizations?: number } = {}) {
  const database = new PGliteDatabase();
  t.after(async () => {
    try { await database.exec("RESET ROLE"); } finally { await database.close(); }
  });
  await migrate(database);
  if (options.missingColumn) {
    await database.exec("ALTER TABLE users DROP COLUMN last_workspace_id");
  }
  for (let n = 0; n < (options.organizations ?? 0); n += 1) {
    await database.query(
      "INSERT INTO organizations(id,name) VALUES($1,$2)",
      [`00000000-0000-4000-8000-${String(n + 1).padStart(12, "0")}`, `Fixture ${n + 1}`],
    );
  }
  await database.exec(`CREATE ROLE ${role} LOGIN NOINHERIT`);
  await grantRuntimeDatabaseRole(database, role);
  await database.exec(`SET ROLE ${role}`);
  return database;
}

test("a runtime role is ready without permission to read migration metadata", async (t) => {
  const database = await runtime(t);
  assert.equal((await database.query<{ current_user: string }>("SELECT current_user")).rows[0]?.current_user, role);
  await assert.rejects(database.query("SELECT name FROM control_schema_migrations"),
    (error: unknown) => error instanceof Error && "code" in error && error.code === "42501");
  assert.deepEqual(await new ControlPlaneStore(database, keyring).readiness(), { ready: true });
});

test("readiness refuses an incomplete multi-tenant schema for the runtime role", async (t) => {
  const database = await runtime(t, { missingColumn: true });
  assert.deepEqual(await new ControlPlaneStore(database, keyring).readiness(), {
    ready: false, reason: "schema", message: "Database migrations are not applied",
  });
});

test("runtime readiness keeps single versus multi organization checks", async (t) => {
  const database = await runtime(t, { organizations: 2 });
  const single = new ControlPlaneStore(database, keyring, 0, { tenancy: "single" });
  const multi = new ControlPlaneStore(database, keyring, 0, { tenancy: "multi" });
  const refused = await single.readiness();
  assert.equal(refused.ready, false);
  assert.equal(!refused.ready && refused.reason, "tenancy_mismatch");
  assert.deepEqual(await multi.readiness(), { ready: true });
});

test("the runtime rechecks rollout schema and effective privileges on every readiness probe", async t => {
  const db = await runtime(t);
  const store = new ControlPlaneStore(db, keyring);
  for (const change of [
    "ALTER TABLE human_inbox_dedupe_replays DROP COLUMN terms_fingerprint",
    "ALTER TABLE relay_task_loop_state DROP COLUMN nudge_count",
    "ALTER TABLE relay_task_loop_actions DROP COLUMN recipient",
    "ALTER TABLE relay_task_outbox_cursors DROP COLUMN xact_id",
    "DROP INDEX human_inbox_dedupe_replays_created",
    "DROP INDEX human_inbox_dedupe_replays_created; CREATE INDEX human_inbox_dedupe_replays_created ON human_inbox_dedupe_replays(request_id)",
    "DROP INDEX human_inbox_dedupe_replays_created; CREATE INDEX human_inbox_dedupe_replays_created ON human_inbox_dedupe_replays USING hash (created_at)",
    "ALTER TABLE approval_preference_observations DROP COLUMN features",
    "ALTER TABLE approval_preference_shadow DROP COLUMN explanation",
    "ALTER TABLE approval_preference_cursors DROP COLUMN updated_at",
    `REVOKE INSERT ON human_inbox_dedupe_replays FROM ${role}`,
    "ALTER TABLE mcp_chat_event_deliveries DROP COLUMN callback_started_at",
    "ALTER TABLE mcp_chat_event_deliveries DROP COLUMN callback_accepted_at",
    "DROP TABLE ios_session_revocation_credentials",
    `REVOKE INSERT ON ios_session_revocation_credentials FROM ${role}`,
    "DROP TABLE linear_plugin_comment_bindings",
    "ALTER TABLE linear_plugin_comment_bindings DROP COLUMN custody_token",
    "ALTER TABLE linear_plugin_installs DROP COLUMN runner_hash",
    `REVOKE DELETE ON linear_plugin_user_opt_outs FROM ${role}`,
    `REVOKE UPDATE ON linear_plugin_issue_intake FROM ${role}`,
  ]) {
    assert.equal(await store.ready(), true);
    await db.exec(`BEGIN; RESET ROLE; ${change}; SET ROLE ${role}`);
    try { assert.equal(await store.ready(), false, change); }
    finally { await db.exec("ROLLBACK"); }
  }
  assert.equal(await store.ready(), true);
});
