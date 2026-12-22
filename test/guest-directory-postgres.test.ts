import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { PostgresDatabase, type Database, type SqlExecutor } from "../src/database.js";
import { WorkspaceGroupDirectory } from "../src/group-directory/store.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { isolatedPostgresPool } from "./support/postgres.js";

// Guests are never directory members (docs/workspace-group-directory.md). A
// directory write that checked the role before a demotion committed must not
// leave the new guest enrolled.

const postgresUrl = process.env.TEST_DATABASE_URL;
const options = { skip: postgresUrl ? false : "TEST_DATABASE_URL is not set (guest demotion vs directory write proof)",
  timeout: 90_000 };

test("real Postgres: a group add already past its guest check cannot enroll someone being made a guest", options, async t => {
  const admin = new pg.Pool({ connectionString: postgresUrl, max: 1 });
  const schema = `guest_directory_${randomUUID().replaceAll("-", "")}`;
  await admin.query(`CREATE SCHEMA "${schema}"`);
  const database = new PostgresDatabase(await isolatedPostgresPool(postgresUrl!, schema, 5));
  t.after(async () => {
    try { await database.close(); } finally {
      try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
    }
  });
  await migrate(database);
  const store = new ControlPlaneStore(database, { active: { id: "test", key: Buffer.alloc(32, 5) } }, 0, { tenancy: "multi" });
  const org = await store.createOrganization({ name: "Tenant", ownerEmail: "owner@example.test", ownerName: "Owner" });
  const alpha = await store.createWorkspace({ organizationId: org.id, name: "Alpha", relaycastApiKey: "fake-alpha" });
  const person = (role: "member" | "guest") =>
    store.putMembership({ organizationId: org.id, email: "member@example.test", name: "M", role, operator: true });
  const userId = String((await person("member")).userId);

  // Pause the add right after it has seen a non-guest role, holding the head lock.
  let checked!: () => void;
  let resume!: () => void;
  const atCheck = new Promise<void>(resolve => { checked = resolve; });
  const released = new Promise<void>(resolve => { resume = resolve; });
  const paused: Database = {
    query: database.query.bind(database), exec: database.exec.bind(database), close: async () => {},
    transaction: run => database.transaction(tx => run({
      exec: tx.exec.bind(tx),
      query: async <T extends Record<string, unknown>>(sql: string, params?: unknown[]) => {
        const result = await tx.query<T>(sql, params);
        if (sql.includes("m.role <> 'guest'")) { checked(); await released; }
        return result;
      },
    } satisfies SqlExecutor)),
  };
  const directory = new WorkspaceGroupDirectory(database, alpha.id);
  const group = await directory.createNamedGroup("Founders");
  const adding = new WorkspaceGroupDirectory(paused, alpha.id).addMembers(group.id, [userId]);
  await atCheck;

  let demotedAt: number | null = null;
  const demotion = person("guest").then(() => { demotedAt = Date.now(); });
  await delay(300);
  // Release the paused add before asserting, so a failure cannot hold the pool.
  const waited = demotedAt === null;
  resume();
  await adding;
  await demotion;
  assert.ok(waited, "the demotion waits for the directory write it would race");

  assert.equal((await database.query(
    "SELECT 1 FROM workspace_directory_members WHERE user_id = $1", [userId])).rows.length, 0);
  assert.deepEqual(await directory.listMembers(group.id), []);
  assert.deepEqual((await directory.snapshot()).members, []);
});
