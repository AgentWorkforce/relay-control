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

async function connectDatabase(t: { after(run: () => Promise<void>): void }) {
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
  return { database, writer, userId, organizationId, workspaceId };
}

test("real Postgres: opt-out waits for a paused live or saved page before erasing", options, async t => {
  const { database, writer, userId, organizationId, workspaceId } = await connectDatabase(t);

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

test("real Postgres: of two guests joining at the same moment exactly one gets in", options, async t => {
  const { database, writer, userId, organizationId, workspaceId } = await connectDatabase(t);
  // Two replicas, so that only the database can decide.
  const other = new ConnectStore(database);
  for (let round = 0; round < 10; round++) {
    const binding = `host-${randomUUID()}`;
    const { connect_id: id } = await writer.create({ organizationId, workspaceId, userId, binding,
      task: "Race", name: "host", minutes: 60, origin: "https://example.test" });
    const joined = await Promise.allSettled([writer, other].map((store, i) =>
      store.join({ roomId: id, name: `guest-${i}`, joinKey: randomUUID().repeat(2) })));
    assert.deepEqual(joined.map(answer => answer.status).sort(), ["fulfilled", "rejected"]);
    const refused = joined.find(answer => answer.status === "rejected") as PromiseRejectedResult;
    assert.equal(refused.reason.code, "connect_guest_seat_taken");
    assert.equal((await writer.status(id, { binding })).participants.filter(one => one.side === "guest").length, 1);
  }
});

test("real Postgres: a join racing a removal never ends up inside a closed room", options, async t => {
  const { database, writer, userId, organizationId, workspaceId } = await connectDatabase(t);
  const other = new ConnectStore(database);
  for (let round = 0; round < 10; round++) {
    const binding = `host-${randomUUID()}`;
    const { connect_id: id } = await writer.create({ organizationId, workspaceId, userId, binding,
      task: "Race", name: "host", minutes: 60, origin: "https://example.test" });
    await writer.join({ roomId: id, name: "guest", joinKey: randomUUID().repeat(2) });
    const [removed, joined] = await Promise.allSettled([writer.removeGuest(id, { binding }),
      other.join({ roomId: id, name: "next", joinKey: randomUUID().repeat(2) })]);
    assert.equal(removed.status, "fulfilled");
    assert.equal(joined.status, "rejected");
    assert.match((joined as PromiseRejectedResult).reason.code, /^connect_(guest_seat_taken|link_closed)$/);
    const status = await writer.status(id, { binding });
    assert.equal(status.guest_seat, "closed");
    assert.equal(status.participants.filter(one => one.side === "guest").length, 0);
  }
});

test("real Postgres: a named removal racing the guest's leave and a new join never removes the newcomer", options, async t => {
  const { database, writer, userId, organizationId, workspaceId } = await connectDatabase(t);
  const other = new ConnectStore(database);
  for (let round = 0; round < 10; round++) {
    const binding = `host-${randomUUID()}`;
    const { connect_id: id } = await writer.create({ organizationId, workspaceId, userId, binding,
      task: "Race", name: "host", minutes: 60, origin: "https://example.test" });
    const first = await writer.join({ roomId: id, name: "first", joinKey: randomUUID().repeat(2) });
    const seen = (await writer.status(id, { binding })).guest_seat_id!;
    const [removed, swapped] = await Promise.allSettled([writer.removeGuest(id, { binding }, undefined, seen),
      (async () => { await other.leave(id, { token: first.token });
        return other.join({ roomId: id, name: "second", joinKey: randomUUID().repeat(2) }); })()]);
    const status = await writer.status(id, { binding });
    if (removed.status === "fulfilled") {
      // The first guest was removed before leaving: the link closed and nobody new got in.
      assert.equal(swapped.status, "rejected");
      assert.equal(status.guest_seat, "closed");
    } else {
      assert.match((removed.reason as { code: string }).code, /^connect_(guest_changed|no_guest)$/);
      assert.notEqual(status.guest_seat, "closed", "a refused removal closes nothing");
      if (swapped.status === "fulfilled") assert.equal(status.guest_seat, "taken", "the newcomer keeps the seat");
    }
  }
});

test("real Postgres: host status names the guest it lists, even while that guest leaves and another joins", options, async t => {
  const { database, writer, userId, organizationId, workspaceId } = await connectDatabase(t);
  // Status takes no lock, so the leave and the join run between its statements; the roster and the id must still agree.
  let swapped = false;
  let swap: Promise<unknown> = Promise.resolve();
  const binding = `host-${randomUUID()}`;
  const { connect_id: id } = await writer.create({ organizationId, workspaceId, userId, binding,
    task: "Status snapshot", name: "host", minutes: 60, origin: "https://example.test" });
  const first = await writer.join({ roomId: id, name: "first", joinKey: randomUUID().repeat(2) });
  const swapping: Database = {
    exec: database.exec.bind(database), close: async () => {}, transaction: database.transaction.bind(database),
    query: async <T extends Record<string, unknown>>(sql: string, params?: unknown[]) => {
      const result = await database.query<T>(sql, params);
      // The host's roster query, before or after it took the closed flag into the same statement.
      if (!swapped && /FROM relay_connect_seats WHERE room_id=\$1 AND left_at IS NULL|LEFT JOIN relay_connect_seats s/.test(sql)) {
        swapped = true;
        swap = (async () => { await writer.leave(id, { token: first.token });
          await writer.join({ roomId: id, name: "second", joinKey: randomUUID().repeat(2) }); })();
        await swap;
      }
      return result;
    },
  };
  const status = await new ConnectStore(swapping).status(id, { binding });
  await swap;
  assert.ok(swapped, "the swap ran inside the status read");
  const seats = await database.query<{ id: string; name: string }>(`SELECT id,name FROM relay_connect_seats
    WHERE room_id=$1 AND role='guest'`, [id]);
  const listed = status.participants.find(one => one.side === "guest")!.name;
  assert.equal(status.guest_seat_id, seats.rows.find(seat => seat.name === listed)!.id,
    "the id names the guest the roster shows");
  assert.equal(listed, "first");
  assert.equal(status.guest_seat, "taken");
});
