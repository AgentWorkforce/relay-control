import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { WorkspaceGroupDirectory } from "../src/group-directory/store.js";
import { migrate } from "../src/migrations.js";
import { renewWorkspaceDirectories } from "../src/sessions/directory-renewal.js";

const url = process.env.TEST_DATABASE_URL;

test("a timed-out directory lock wait ends on PostgreSQL before its renewal slot is freed", {
  skip: url ? false : "TEST_DATABASE_URL is not set (requires a throwaway PostgreSQL database)",
  timeout: 20_000,
}, async t => {
  const admin = new PostgresDatabase(url!);
  const slow = new PostgresDatabase(new pg.Pool({ connectionString: url, max: 1, idleTimeoutMillis: 0 }));
  const healthy = new PostgresDatabase(new pg.Pool({ connectionString: url, max: 1, idleTimeoutMillis: 0 }));
  const holder = new pg.Client({ connectionString: url });
  await holder.connect();
  t.after(async () => {
    await holder.query("ROLLBACK").catch(() => undefined);
    await holder.end();
    await Promise.all([admin.close(), slow.close(), healthy.close()]);
  });
  await migrate(admin);
  const org = randomUUID(), lockedWorkspace = randomUUID(), healthyWorkspace = randomUUID();
  await admin.query("INSERT INTO organizations(id,name) VALUES ($1,'renewal fixture')", [org]);
  for (const workspace of [lockedWorkspace, healthyWorkspace]) {
    await admin.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
      VALUES ($1,$2,'workspace',$3,'fixture')`, [workspace, org, workspace]);
    await new WorkspaceGroupDirectory(admin, workspace).enable();
  }
  const { rows: [backend] } = await slow.query<{ pid: number }>("SELECT pg_backend_pid()::int AS pid");
  await holder.query("BEGIN");
  await holder.query("SELECT version FROM workspace_directory_heads WHERE workspace_id=$1 FOR UPDATE", [lockedWorkspace]);

  const publish = async (snapshot: { directoryVersion: number }) =>
    ({ outcome: "ok" as const, groups: [], directoryVersion: snapshot.directoryVersion });
  const blocked = renewWorkspaceDirectories({
    workspaceIds: [lockedWorkspace], timeoutMs: 1_500,
    snapshot: id => new WorkspaceGroupDirectory(slow, id).snapshot({ queryTimeoutMs: 800 }),
    publish,
  });
  let waiting = false;
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const state = await admin.query<{ wait_event_type: string | null }>(
      "SELECT wait_event_type FROM pg_stat_activity WHERE pid=$1", [backend!.pid]);
    if (state.rows[0]?.wait_event_type === "Lock") { waiting = true; break; }
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.equal(waiting, true, "the renewal actually waited on the held head lock");

  const independent = await renewWorkspaceDirectories({
    workspaceIds: [healthyWorkspace], timeoutMs: 1_500,
    snapshot: id => new WorkspaceGroupDirectory(healthy, id).snapshot({ queryTimeoutMs: 800 }),
    publish,
  });
  assert.deepEqual(independent, { renewed: [healthyWorkspace], failed: [] });
  assert.deepEqual(await blocked, { renewed: [], failed: [lockedWorkspace] });
  const state = await admin.query<{ state: string; wait_event_type: string | null }>(
    "SELECT state, wait_event_type FROM pg_stat_activity WHERE pid=$1", [backend!.pid]);
  assert.equal(state.rows[0]?.state, "idle", "the blocked transaction rolled back before renewal completed");
  assert.notEqual(state.rows[0]?.wait_event_type, "Lock");
});
