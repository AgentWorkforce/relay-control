import assert from "node:assert/strict";
import test from "node:test";
import type pg from "pg";
import { EventEmitter } from "node:events";
import { PostgresDatabase, type SqlExecutor } from "../src/database.js";
import { migrationTimeoutsEnabled, prepareMigrationTimeouts } from "../src/migration-timeouts.js";

test("migration timeout mode is explicit and rejects misspellings", () => {
  assert.equal(migrationTimeoutsEnabled([]), false);
  assert.equal(migrationTimeoutsEnabled(["--bounded-timeouts"]), true);
  for (const args of [["true"], ["--bounded-timeouts=true"], [" --bounded-timeouts"], ["--bounded-timeouts", "--bounded-timeouts"]]) {
    assert.throws(() => migrationTimeoutsEnabled(args), /optional --bounded-timeouts flag/);
  }
});

function connection(settings: Record<string, number>, ignoreWrites = false): SqlExecutor {
  return {
    async query<T extends Record<string, unknown>>(sql: string, params: unknown[] = []) {
      if (sql.startsWith("SELECT set_config")) {
        if (!ignoreWrites) settings[String(params[0])] = Number(String(params[1]).replace(/ms$/, ""));
        return { rows: [] as T[] };
      }
      return { rows: Object.entries(settings).map(([name, value]) => ({ name, setting: String(value), unit: "ms" })) as unknown as T[] };
    },
    async exec() { throw new Error("not used"); },
  };
}

test("unlimited settings become finite; stricter settings are preserved", async () => {
  assert.deepEqual(await prepareMigrationTimeouts(connection({lock_timeout:0, statement_timeout:0, transaction_timeout:0})),
    {lock_timeout:1000, statement_timeout:10000, transaction_timeout:30000});
  assert.deepEqual(await prepareMigrationTimeouts(connection({lock_timeout:5, statement_timeout:700, transaction_timeout:2000})),
    {lock_timeout:5, statement_timeout:700, transaction_timeout:2000});
});

test("missing PostgreSQL 17 setting or ineffective configuration refuses before migration", async () => {
  await assert.rejects(prepareMigrationTimeouts(connection({lock_timeout:0, statement_timeout:0})), /PostgreSQL 17/);
  await assert.rejects(prepareMigrationTimeouts(connection({lock_timeout:0, statement_timeout:0, transaction_timeout:0}, true)), /did not take effect/);
});

test("setup and verification run on the transaction connection before BEGIN, then discard it", async () => {
  const statements: string[] = [], releases: boolean[] = [];
  const client = Object.assign(new EventEmitter(), {async query(sql: string) { statements.push(sql); return {rows:[]}; }, release(value: boolean) { releases.push(value); }});
  const db = new PostgresDatabase({connect:async () => client} as unknown as pg.Pool, {
    beforeBegin: async tx => { await tx.query("configure"); await tx.query("verify"); },
  });
  await db.transaction(tx => tx.query("migration"));
  assert.deepEqual(statements, ["configure", "verify", "BEGIN", "migration", "COMMIT"]);
  assert.deepEqual(releases, [true]);
});

test("failed setup never begins a transaction or invokes migrations, and discards the connection", async () => {
  const statements: string[] = [], releases: boolean[] = [];
  const client = Object.assign(new EventEmitter(), {async query(sql: string) { statements.push(sql); return {rows:[]}; }, release(value: boolean) { releases.push(value); }});
  const db = new PostgresDatabase({connect:async () => client} as unknown as pg.Pool, {
    beforeBegin: async () => { throw new Error("setup refused"); },
  });
  await assert.rejects(db.transaction(tx => tx.query("unexpected migration")), /setup refused/);
  assert(!statements.includes("BEGIN"));
  assert(!statements.includes("unexpected migration"));
  assert.deepEqual(releases, [true]);
});

test("a prepared connection terminated between queries fences later SQL without an uncaught event", async () => {
  const statements: string[] = [], releases: boolean[] = [];
  const client = Object.assign(new EventEmitter(), {async query(sql: string) { statements.push(sql); return {rows:[]}; }, release(value: boolean) { releases.push(value); }});
  const db=new PostgresDatabase({connect:async () => client} as unknown as pg.Pool, {beforeBegin:async () => {}});
  const error=Object.assign(new Error("transaction expired"), {code:"25P04", severity:"FATAL"});
  await assert.rejects(db.transaction(async tx => {client.emit("error",error); await tx.query("must not run");}), error);
  assert.deepEqual(statements,["BEGIN"]);
  assert.deepEqual(releases,[true]);
  assert.equal(client.listenerCount("error"),0);
});
