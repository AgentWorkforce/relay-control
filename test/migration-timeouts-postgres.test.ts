import assert from "node:assert/strict";
import test from "node:test";
import { mkdir, mkdtemp, readdir, readFile, writeFile, rm } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import pg from "pg";
import { ControlPlaneStore } from "../src/store.js";
import { PostgresDatabase } from "../src/database.js";
import { defaultMigrationsDirectory, migrate } from "../src/migrations.js";
import { prepareMigrationTimeouts } from "../src/migration-timeouts.js";

// This suite creates roles and commits a full schema. Never inherit the
// generic URL used by other suites; require an explicitly disposable target.
const url = process.env.MIGRATION_TIMEOUT_TEST_DATABASE_URL;
if (process.env.REQUIRE_MIGRATION_PG17 === "true" && !url) {
  throw new Error("Required PG17 verification needs MIGRATION_TIMEOUT_TEST_DATABASE_URL");
}
const stagingCount = 167;
const pending = [
  "0172_human_inbox_dedupe_replays.sql",
  "0177_relay_task_loop_closure.sql",
  "0178_human_inbox_dedupe_replays_created.sql",
  "0179_approval_preference_shadow.sql",
  "0180_linear_pipeline_plugin.sql",
  "0181_all_teams.sql",
  "0182_mcp_chat_callback_timing.sql",
  "0183_support_status_grants.sql",
  "0184_ios_session_revocation_credentials.sql",
  "0184_muse_polling.sql",
  "0185_muse_assistant_provider.sql",
  "0186_mcp_chat_grant_default.sql",
  "0188_hosted_identity_restore_operations.sql",
];

test("bounded migration batch: PostgreSQL 17 contention, rollback and exact staging upgrade", {skip:!url, timeout:90_000}, async t => {
  const observer = new pg.Client({connectionString:url});
  await observer.connect();
  const runtimeRole="bounds_runtime_"+randomUUID().replaceAll("-", "");
  let roleCreated=false;
  t.after(async () => {
    try { if(roleCreated) {await observer.query(`DROP OWNED BY "${runtimeRole}"`); await observer.query(`DROP ROLE "${runtimeRole}"`);} }
    finally {await observer.end();}
  });
  const version = await observer.query("SHOW server_version_num");
  if (Number(version.rows[0]!.server_version_num) < 170000) {
    assert.notEqual(process.env.REQUIRE_MIGRATION_PG17, "true", "The required PostgreSQL 17 lane must not silently skip");
    t.skip("transaction_timeout needs PostgreSQL 17; the dedicated required CI step runs it");
    return;
  }
  const existing=await observer.query("SELECT count(*)::int AS objects FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'");
  assert.equal(existing.rows[0]!.objects,0,"Migration timeout suite requires an empty disposable database");
  const directory = await mkdtemp(join(tmpdir(), "control-migration-bounds-"));
  t.after(() => rm(directory, {recursive:true, force:true}));
  const baseline = join(directory, "baseline");
  await mkdir(baseline);
  const files = (await readdir(defaultMigrationsDirectory())).filter(name => /^\d+.*\.sql$/.test(name));
  assert.equal(files.length, stagingCount + pending.length, "Refresh the explicit staging baseline if the source batch changes");
  for (const name of files.filter(name => !pending.includes(name))) {
    await writeFile(join(baseline,name), await readFile(join(defaultMigrationsDirectory(),name)));
  }
  await observer.query(`CREATE ROLE "${runtimeRole}" NOLOGIN`);
  roleCreated=true;
  const initial = new PostgresDatabase(url!);
  try { assert.equal((await migrate(initial, baseline, {runtimeRole})).length,stagingCount); } finally { await initial.close(); }
  const runtimeUrl = new URL(url!);
  runtimeUrl.searchParams.set("options", `-c role=${runtimeRole}`);
  const runtime = new PostgresDatabase(runtimeUrl.href);
  t.after(() => runtime.close());
  const store = new ControlPlaneStore(runtime, {active: {id:"test", key:Buffer.alloc(32,7)}});
  assert.equal((await runtime.query("SELECT current_user")).rows[0]?.current_user, runtimeRole);
  await assert.rejects(runtime.query("SELECT name FROM control_schema_migrations"), {code:"42501"});

  await t.test("the 167-file runtime cannot start API listeners or workers before the upgrade", async () => {
    assert.deepEqual(await store.readiness(), { ready:false, reason:"schema", message:"Database migrations are not applied" });
    await assert.rejects(promisify(execFile)(process.execPath, ["--import", "tsx", "src/server.ts"], {
      env: {
        PATH: process.env.PATH, HOST:"127.0.0.1", PORT:"18952",
        DATABASE_URL:runtimeUrl.href, SELFHOST_PUBLIC_URL:"https://control.internal.example",
        RELAYCAST_URL:"http://127.0.0.1:1", RELAYCAST_PUBLIC_URL:"https://relaycast.selfhosted.company",
        SESSION_READ_API_URL:"http://127.0.0.1:1", SESSION_READ_API_PUBLIC_URL:"https://history.selfhosted.company",
        SESSION_READ_API_SECRET:randomUUID(), RELAYCONTROL_INTROSPECT_SECRET:randomUUID(),
        SELFHOST_BOOTSTRAP_TOKEN:randomUUID(), SELFHOST_ENCRYPTION_KEY_ID:"test-key",
        SELFHOST_ENCRYPTION_KEY:Buffer.alloc(32,7).toString("hex"),
      }, timeout:15_000,
    }), (err: unknown) => {
      const failure = err as {code:number;stdout:string;stderr:string};
      assert.equal(failure.code,1);
      assert.match(failure.stderr, /Control startup refused .*Database migrations are not applied/);
      assert.doesNotMatch(failure.stdout, /selfhost-api. listening|hosted MCP OAuth active/);
      return true;
    });
  });

  const timingColumns = async () => (await observer.query(`SELECT column_name, is_nullable, data_type
    FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'mcp_chat_event_deliveries'
    AND column_name IN ('callback_started_at', 'callback_accepted_at') ORDER BY column_name`)).rows;
  const assertUnchanged = async () => {
    assert.equal(await store.ready(), false);
    const r = await observer.query("SELECT count(*)::int AS n FROM control_schema_migrations");
    assert.equal(r.rows[0]!.n,stagingCount);
    assert.deepEqual((await observer.query(`SELECT is_nullable, data_type FROM information_schema.columns
      WHERE table_schema='public' AND table_name='mcp_oauth_grants' AND column_name IN ('chat_identity_default','chat_identity_tombstones') ORDER BY column_name`)).rows,
      []);
    assert.deepEqual(await timingColumns(), []);
    const relations = await observer.query("SELECT to_regclass('human_inbox_dedupe_replays') AS replay, to_regclass('relay_task_loop_state') AS loop, to_regclass('linear_plugin_installs') AS linear, to_regclass('hosted_identity_restore_operations') AS restore");
    assert.equal(relations.rows[0]!.replay,null);
    assert.equal(relations.rows[0]!.loop,null);
    assert.equal(relations.rows[0]!.linear,null);
    assert.equal(relations.rows[0]!.restore,null);
  };

  await t.test("advisory lock wait times out and changes no schema or ledger", async () => {
    await observer.query("BEGIN");
    await observer.query("SELECT pg_advisory_xact_lock(1947182641)");
    const completedInTransaction: string[]=[];
    const db=new PostgresDatabase(url!, {beforeBegin:async tx => {
      await prepareMigrationTimeouts(tx);
      const query=tx.query.bind(tx);
      tx.query=async <T extends Record<string,unknown>>(sql:string,params:unknown[]=[]) => {
        const result=await query<T>(sql,params);
        if(sql.startsWith("INSERT INTO control_schema_migrations") && typeof params[0]==="string") completedInTransaction.push(params[0]);
        return result;
      };
    }});
    try { await assert.rejects(migrate(db), {code:"55P03"}); }
    finally { await observer.query("ROLLBACK"); await db.close(); }
    assert.deepEqual(completedInTransaction,[]);
    await assertUnchanged();
  });

  await t.test("later FK contention rolls back the earlier new table and ledger entry", async () => {
    // 0172 can complete. 0177 later needs SHARE ROW EXCLUSIVE on relay_tasks.
    // A writer's ROW EXCLUSIVE blocks it, proving rollback after partial work.
    await observer.query("BEGIN");
    await observer.query("LOCK TABLE relay_tasks IN ROW EXCLUSIVE MODE");
    const completedInTransaction: string[]=[];
    const db=new PostgresDatabase(url!, {beforeBegin:async tx => {
      await prepareMigrationTimeouts(tx);
      const query=tx.query.bind(tx);
      tx.query=async <T extends Record<string,unknown>>(sql:string,params:unknown[]=[]) => {
        const result=await query<T>(sql,params);
        if(sql.startsWith("INSERT INTO control_schema_migrations") && typeof params[0]==="string") completedInTransaction.push(params[0]);
        return result;
      };
    }});
    try { await assert.rejects(migrate(db), {code:"55P03"}); }
    finally { await observer.query("ROLLBACK"); await db.close(); }
    assert.deepEqual(completedInTransaction,[pending[0]]);
    await assertUnchanged();
  });

  await t.test("statement and transaction deadlines are effective on the exact transaction connection", async () => {
    const db=new PostgresDatabase(url!, {beforeBegin:async tx => {
      await tx.query("SELECT set_config('statement_timeout', '50ms', false)");
      const settings=await prepareMigrationTimeouts(tx);
      assert.equal(settings.statement_timeout,50);
    }});
    let statementPartial=false;
    try { await assert.rejects(db.transaction(async tx => {
      await tx.exec("CREATE TABLE bounds_statement_partial (id integer)");
      await tx.query("INSERT INTO control_schema_migrations(name,checksum) VALUES ('qa_statement.sql','qa')");
      statementPartial=true;
      await tx.query("SELECT pg_sleep(1)");
    }), {code:"57014"}); }
    finally { await db.close(); }
    assert.equal(statementPartial,true);
    const txDb=new PostgresDatabase(url!, {beforeBegin:async tx => {
      await tx.query("SELECT set_config('transaction_timeout', '500ms', false)");
      const settings=await prepareMigrationTimeouts(tx);
      assert.equal(settings.transaction_timeout,500);
    }});
    let transactionPartial=false;
    try { await assert.rejects(txDb.transaction(async tx => {
      await tx.exec("CREATE TABLE bounds_transaction_partial (id integer)");
      await tx.query("INSERT INTO control_schema_migrations(name,checksum) VALUES ('qa_transaction.sql','qa')");
      transactionPartial=true;
      await tx.query("SELECT pg_sleep(2)");
    }), {code:"25P04"}); }
    finally { await txDb.close(); }
    assert.equal(transactionPartial,true);
    await assertUnchanged();
    const partials=await observer.query("SELECT to_regclass('bounds_statement_partial') AS statement, to_regclass('bounds_transaction_partial') AS transaction");
    assert.equal(partials.rows[0]!.statement,null);
    assert.equal(partials.rows[0]!.transaction,null);
  });

  await t.test("actual CLI flag commits exactly the pending files without a retry", async () => {
    const child=await promisify(execFile)(process.execPath,["--import","tsx","src/migrate-cli.ts","--bounded-timeouts"], {
      env:{...process.env,DATABASE_MIGRATIONS_URL:url!,SELFHOST_RUNTIME_DATABASE_ROLE:runtimeRole},
      timeout:40_000,
    });
    const lines=child.stdout.trim().split("\n").map(line => JSON.parse(line));
    assert.deepEqual(lines,[{migration_timeouts_ms:{lock_timeout:1000,statement_timeout:10000,transaction_timeout:30000}},{applied:pending}]);
    const result=await observer.query("SELECT count(*)::int AS n FROM control_schema_migrations");
    assert.equal(result.rows[0]!.n,stagingCount + pending.length);
    assert.deepEqual((await observer.query(`SELECT is_nullable, data_type FROM information_schema.columns
      WHERE table_schema='public' AND table_name='mcp_oauth_grants' AND column_name IN ('chat_identity_default','chat_identity_tombstones') ORDER BY column_name`)).rows,
      [{is_nullable:"YES",data_type:"jsonb"},{is_nullable:"YES",data_type:"jsonb"}]);
    assert.deepEqual(await timingColumns(), [
      { column_name: "callback_accepted_at", is_nullable: "YES", data_type: "timestamp with time zone" },
      { column_name: "callback_started_at", is_nullable: "YES", data_type: "timestamp with time zone" },
    ]);
    const index=await observer.query("SELECT indisvalid AND indisready AS ready FROM pg_index WHERE indexrelid='human_inbox_dedupe_replays_created'::regclass");
    assert.equal(index.rows[0]!.ready,true);
    const linear = await observer.query("SELECT to_regclass('linear_plugin_comment_bindings') AS bindings");
    assert.equal(linear.rows[0]!.bindings,"linear_plugin_comment_bindings");
    const privileges=await observer.query("SELECT has_table_privilege($1,'human_inbox_dedupe_replays','SELECT,INSERT,UPDATE,DELETE') AS runtime_writes, has_table_privilege($1,'control_schema_migrations','SELECT') AS ledger_read",[runtimeRole]);
    assert.equal(privileges.rows[0]!.runtime_writes,true);
    assert.equal((await observer.query("SELECT has_table_privilege($1,'hosted_identity_restore_operations','SELECT,INSERT,UPDATE,DELETE') AS allowed", [runtimeRole])).rows[0]!.allowed, true);
    assert.equal(privileges.rows[0]!.ledger_read,false);
    assert.deepEqual(await store.readiness(), {ready:true});
    await assert.rejects(runtime.query("SELECT name FROM control_schema_migrations"), {code:"42501"});
  });
});
