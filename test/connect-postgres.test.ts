import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { ConnectStore } from "../src/connect/store.js";
import { PostgresDatabase, type Database, type SqlExecutor } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { isolatedPostgresPool } from "./support/postgres.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
const options = { skip: postgresUrl ? false : "TEST_DATABASE_URL is not set (concurrent Connect read proof)",
  timeout: 90_000 };

test("real Postgres: opt-out waits for a paused live or saved page before erasing", options, async t => {
  const admin = new pg.Pool({ connectionString: postgresUrl, max: 1 });
  const schema = `connect_read_${randomUUID().replaceAll("-", "")}`;
  await admin.query(`CREATE SCHEMA "${schema}"`);
  const database = new PostgresDatabase(await isolatedPostgresPool(postgresUrl!, schema, 5));
  t.after(async () => {
    try { await database.close(); } finally {
      try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
    }
  });
  await migrate(database);
  const userId = randomUUID(), organizationId = randomUUID(), workspaceId = randomUUID();
  await database.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Host')", [userId, `host-${userId}@example.test`]);
  await database.query("INSERT INTO organizations(id,name) VALUES ($1,'Org')", [organizationId]);
  await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner')",
    [organizationId, userId]);
  await database.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Workspace',$3,'x')`, [workspaceId, organizationId, `rc-${workspaceId}`]);
  const writer = new ConnectStore(database);

  for (const mode of ["live", "saved"] as const) {
    const binding = `host-${mode}-${randomUUID()}`;
    const room = await writer.create({ organizationId, workspaceId, userId, binding,
      task: `Private ${mode} task`, name: "host", minutes: 60, origin: "https://example.test" });
    await writer.send(room.connect_id, { binding }, `Private ${mode} message`);

    let opened!: () => void;
    let resume!: () => void;
    const atRoomLock = new Promise<void>(resolve => { opened = resolve; });
    const released = new Promise<void>(resolve => { resume = resolve; });
    const paused: Database = {
      query: database.query.bind(database), exec: database.exec.bind(database), close: async () => {},
      transaction: run => database.transaction(tx => {
        const wrapped: SqlExecutor = { exec: tx.exec.bind(tx), query: async <T extends Record<string, unknown>>(
          sql: string, params?: unknown[]) => {
          const result = await tx.query<T>(sql, params);
          if (sql.includes("relay_connect_rooms WHERE id = $1 FOR SHARE")) { opened(); await released; }
          return result;
        } };
        return run(wrapped);
      }),
    };
    const reader = new ConnectStore(paused);
    const reading = mode === "live"
      ? reader.liveMessages(room.connect_id, { binding })
      : reader.readSaved(room.connect_id, userId, workspaceId);
    const readOutcome = reading.then(value => ({ value }), error => ({ error }));
    try {
      await Promise.race([atRoomLock, readOutcome.then(outcome => {
        if ("error" in outcome) throw outcome.error;
        throw new Error("read ended before the shared room lock");
      })]);
      const erasing = writer.optOut(room.connect_id, { binding });
      const eraseOutcome = erasing.then(value => ({ value }), error => ({ error }));
      assert.equal(await Promise.race([eraseOutcome.then(() => true), delay(80).then(() => false)]), false,
        `${mode} read holds opt-out until its page is complete`);
      resume();
      const readResult = await readOutcome;
      if ("error" in readResult) throw readResult.error;
      assert.match(JSON.stringify(readResult.value), new RegExp(`Private ${mode} message`));
      const eraseResult = await eraseOutcome;
      if ("error" in eraseResult) throw eraseResult.error;
      assert.equal((await writer.readSaved(room.connect_id, userId, workspaceId)).messages.length, 0);
      assert.equal((await writer.liveMessages(room.connect_id, { binding })).messages.length, 0,
        "an already delivered live message is gone after opt-out");
      assert.equal((await database.query<{ n: string }>(`SELECT count(*)::text AS n FROM relay_connect_saved_messages
        WHERE room_id=$1`, [room.connect_id])).rows[0]?.n, "0");
    } finally { resume(); }
  }
});
