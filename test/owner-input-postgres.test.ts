import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { copyFile, mkdtemp, readdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import pg from "pg";
import { PostgresDatabase, type Database, type SqlExecutor } from "../src/database.js";
import { defaultMigrationsDirectory, grantRuntimeDatabaseRole, migrate } from "../src/migrations.js";

const url = process.env.TEST_DATABASE_URL;
const permissionDenied = (error: unknown) => error instanceof Error && "code" in error && error.code === "42501";

test("owner input PostgreSQL: restricted old runtime cannot observe a trigger before its grants; failed grants roll back schema", {
  skip: url ? false : "TEST_DATABASE_URL is not set (restricted-role rolling migration proof)", timeout: 60_000,
}, async t => {
  const database = new PostgresDatabase(url!);
  const actor = new pg.Client({ connectionString: url });
  const role = `pin_runtime_${randomUUID().replaceAll("-", "").slice(0, 16)}`;
  const prior = await mkdtemp(join(tmpdir(), "owner-input-prior-"));
  let roleCreated = false;
  t.after(async () => {
    try { await actor.end(); } finally {
      try {
        if (roleCreated) {
          await database.exec(`DROP OWNED BY "${role}"`);
          await database.exec(`DROP ROLE "${role}"`);
        }
      } finally { await database.close(); await rm(prior, { recursive: true, force: true }); }
    }
  });
  assert.equal((await database.query<{ table: string | null }>("SELECT to_regclass('public.users')::text AS table")).rows[0]!.table,
    null, "TEST_DATABASE_URL must be a fresh disposable database");
  for (const name of await readdir(defaultMigrationsDirectory())) {
    if (name.endsWith(".sql") && name < "0111_owner_input_pin_time.sql") {
      await copyFile(join(defaultMigrationsDirectory(), name), join(prior, name));
    }
  }
  await migrate(database, prior);
  await database.exec(`CREATE ROLE "${role}" NOLOGIN NOINHERIT`);
  roleCreated = true;
  await database.exec("REVOKE CREATE ON SCHEMA public FROM PUBLIC");
  await grantRuntimeDatabaseRole(database, role);
  const owner = randomUUID(), org = randomUUID(), workspace = randomUUID(), grant = randomUUID();
  await database.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Synthetic owner')", [owner, `${owner}@example.test`]);
  await database.query("INSERT INTO organizations(id,name) VALUES ($1,'Synthetic org')", [org]);
  await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner')", [org, owner]);
  await database.query("INSERT INTO workspaces(id,organization_id,name) VALUES ($1,$2,'Synthetic workspace')", [workspace, org]);
  await database.query("INSERT INTO mcp_oauth_clients(client_id,client_name,redirect_uris) VALUES ('synthetic-client','Synthetic',$1)",
    [["https://client.example.test/callback"]]);
  await actor.connect();
  await actor.query(`SET ROLE "${role}"`);
  assert.equal((await actor.query("SELECT current_user AS role")).rows[0].role, role);
  await actor.query(`INSERT INTO public.mcp_oauth_grants
    (id,client_id,user_id,organization_id,workspace_id,agent_name,agent_remote_id,scopes,resource,token_family_id)
    VALUES ($1,'synthetic-client',$2,$3,$4,'synthetic-agent','legacy-before',$5,'https://control.example.test/cloud/api/v1/mcp/shared-sessions',$6)`,
    [grant, owner, org, workspace, ["relay:mcp"], randomUUID()]);

  // A failure in the grants phase must also roll back the new table, trigger
  // and migration ledger, leaving the old runtime's write path usable.
  await assert.rejects(migrate(database, undefined, { runtimeRole: `missing_${randomUUID().replaceAll("-", "")}` }));
  assert.equal((await database.query<{ table: string | null }>(
    "SELECT to_regclass('public.mcp_oauth_owner_input_senders')::text AS table")).rows[0]!.table, null);
  assert.equal((await database.query("SELECT name FROM control_schema_migrations WHERE name='0111_owner_input_pin_time.sql'")).rows.length, 0);
  await actor.query("UPDATE public.mcp_oauth_grants SET agent_remote_id='legacy-before' WHERE id=$1", [grant]);

  let entered!: () => void, release!: () => void;
  const beforeGrants = new Promise<void>(resolve => { entered = resolve; });
  const released = new Promise<void>(resolve => { release = resolve; });
  const intercepted: Database = {
    query: database.query.bind(database), exec: database.exec.bind(database), close: async () => {},
    transaction: run => database.transaction(tx => {
      const wrapped: SqlExecutor = {
        exec: tx.exec.bind(tx),
        query: async <T extends Record<string, unknown>>(sql: string, params?: unknown[]) => {
          if (sql === "SELECT current_user AS current_user") { entered(); await released; }
          return tx.query<T>(sql, params);
        },
      };
      return run(wrapped);
    }),
  };
  const migrating = migrate(intercepted, undefined, { runtimeRole: role })
    .then(value => ({ value }), error => ({ error }));
  try {
    await Promise.race([beforeGrants, migrating.then(result => {
      if ("error" in result) throw result.error;
      throw new Error("missing before-grants boundary");
    })]);
    // 0111 has run on the migration connection, but its table and trigger
    // remain invisible to this restricted connection before grants commit.
    assert.equal((await actor.query("SELECT to_regclass('public.mcp_oauth_owner_input_senders') AS table")).rows[0].table, null);
    await actor.query("BEGIN");
    await actor.query("SET LOCAL lock_timeout='150ms'");
    await assert.rejects(actor.query("UPDATE public.mcp_oauth_grants SET agent_remote_id='legacy-after' WHERE id=$1", [grant]),
      (error: unknown) => error instanceof Error && "code" in error && error.code === "55P03");
  } finally {
    await actor.query("ROLLBACK").catch(() => {});
    release();
    await migrating;
  }
  const result = await migrating;
  if ("error" in result) throw result.error;
  assert.equal(result.value[0], "0111_owner_input_pin_time.sql");
  await actor.query("UPDATE public.mcp_oauth_grants SET agent_remote_id='legacy-after' WHERE id=$1", [grant]);
  assert.deepEqual((await actor.query("SELECT agent_remote_id FROM public.mcp_oauth_owner_input_senders ORDER BY agent_remote_id")).rows,
    [{ agent_remote_id: "legacy-after" }, { agent_remote_id: "legacy-before" }]);
  await assert.rejects(actor.query("SELECT * FROM public.control_schema_migrations"), permissionDenied);
});
