import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { setWorkspaceAudienceSettings, workspaceAudienceSettings } from "../src/teams/directory-sync.js";
import { backfillTeamSync, type TeamSyncBackfillResult } from "../src/teams/team-sync-backfill.js";

/**
 * The team-sync backfill against real PostgreSQL (docs/team-scoped-sessions.md,
 * "Backfilling existing workspaces"): several replicas at once switch each
 * unset workspace exactly once, an owner's choice in flight wins, and a
 * workspace being deleted is skipped without waiting on it.
 */

const url = process.env.TEST_DATABASE_URL;
const skip = url ? false : "TEST_DATABASE_URL is not set (requires a throwaway PostgreSQL database)";

async function setup(t: test.TestContext) {
  const admin = new PostgresDatabase(url!);
  t.after(() => admin.close());
  await migrate(admin);
  const org = randomUUID();
  await admin.query("INSERT INTO organizations(id,name) VALUES ($1,'backfill fixture')", [org]);
  const workspace = async () => {
    const id = randomUUID();
    await admin.query(
      `INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
       VALUES ($1,$2,'workspace',$3,'fixture')`,
      [id, org, id],
    );
    return id;
  };
  const historyCount = async (id: string) =>
    Number((await admin.query<{ n: string }>(
      "SELECT count(*)::text AS n FROM workspace_session_audience_history WHERE workspace_id = $1", [id],
    )).rows[0]!.n);
  const client = async () => {
    const c = new pg.Client({ connectionString: url });
    await c.connect();
    t.after(async () => {
      await c.query("ROLLBACK").catch(() => undefined);
      await c.end();
    });
    return c;
  };
  return { admin, org, workspace, historyCount, client };
}

/** Until a backend is blocked on a lock. */
async function waitForLockWait(admin: PostgresDatabase, pid: number): Promise<boolean> {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const { rows } = await admin.query<{ wait_event_type: string | null }>(
      "SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1", [pid]);
    if (rows[0]?.wait_event_type === "Lock") return true;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  return false;
}

test("concurrent passes on several replicas switch each unset workspace exactly once", { skip, timeout: 60_000 }, async (t) => {
  const s = await setup(t);
  const unset: string[] = [];
  for (let i = 0; i < 40; i += 1) unset.push(await s.workspace());
  const off = await s.workspace();
  await setWorkspaceAudienceSettings(s.admin, off, { teamSync: false });
  const on = await s.workspace();
  await setWorkspaceAudienceSettings(s.admin, on, { teamSync: true });
  const replicas = Array.from({ length: 4 }, () => {
    const db = new PostgresDatabase(new pg.Pool({ connectionString: url, max: 2 }));
    t.after(() => db.close());
    return db;
  });

  const results: TeamSyncBackfillResult[] = [];
  let busy = 0;
  // Rounds of every replica at once, until a round finds nothing left.
  for (let round = 0; round < 20; round += 1) {
    const roundResults = await Promise.all(replicas.map((db) => backfillTeamSync(db, { batchSize: 3 })));
    results.push(...roundResults);
    busy += roundResults.filter((result) => result.busy).length;
    if (roundResults.every((result) => !result.busy && result.switched.length === 0)) break;
  }
  const switched = results.flatMap((result) => result.switched);
  assert.equal(switched.length, unset.length, "no workspace was switched twice");
  assert.deepEqual([...new Set(switched)].sort(), [...unset].sort());
  assert.ok(results.every((result) => result.syncFailed.length === 0));
  for (const id of unset) {
    assert.equal(await s.historyCount(id), 1, id);
    assert.deepEqual(await workspaceAudienceSettings(s.admin, id), { teamSync: true, defaultAudience: "single_team" });
  }
  assert.deepEqual(await workspaceAudienceSettings(s.admin, off), { teamSync: false, defaultAudience: "single_team" });
  assert.equal(await s.historyCount(off), 1);
  assert.equal(await s.historyCount(on), 1);
  // Directory sync ran once per switched workspace: one members group each.
  const { rows: [groups] } = await s.admin.query<{ n: string }>(
    "SELECT count(*)::text AS n FROM workspace_member_directory_groups WHERE workspace_id = ANY($1::uuid[])", [unset]);
  assert.equal(Number(groups!.n), unset.length);
  t.diagnostic(`busy passes: ${busy}`);
});

test("an owner's explicit choice in flight wins over the backfill", { skip, timeout: 30_000 }, async (t) => {
  const s = await setup(t);
  const contested = await s.workspace();
  const other = await s.workspace();
  const owner = await s.client();
  const replica = new PostgresDatabase(new pg.Pool({ connectionString: url, max: 1, idleTimeoutMillis: 0 }));
  t.after(() => replica.close());
  const { rows: [backend] } = await replica.query<{ pid: number }>("SELECT pg_backend_pid()::int AS pid");

  // The owner's PATCH {"teamSync": false}, not yet committed: the backfill cannot see its row.
  await owner.query("BEGIN");
  await owner.query(
    "INSERT INTO workspace_session_audience (workspace_id, team_sync, default_audience) VALUES ($1, false, 'single_team')",
    [contested],
  );
  const pass = backfillTeamSync(replica);
  assert.equal(await waitForLockWait(s.admin, backend!.pid), true, "the backfill waited on the in-flight row");
  await owner.query("COMMIT");
  const result = await pass;
  const want = [other];
  assert.deepEqual(result.switched, want);
  assert.deepEqual(await workspaceAudienceSettings(s.admin, contested), { teamSync: false, defaultAudience: "single_team" });
  assert.equal(await s.historyCount(contested), 1);
});

test("a workspace being deleted is skipped without waiting, and never written once gone", { skip, timeout: 30_000 }, async (t) => {
  const s = await setup(t);
  const doomed = await s.workspace();
  const kept = await s.workspace();
  const deleter = await s.client();
  // deleteWorkspace holds the organization's workspace rows FOR UPDATE until it commits.
  await deleter.query("BEGIN");
  await deleter.query("SELECT id FROM workspaces WHERE organization_id = $1 AND id = $2 FOR UPDATE", [s.org, doomed]);
  const started = Date.now();
  const first = await backfillTeamSync(s.admin);
  assert.ok(Date.now() - started < 4_000, "the pass did not wait for the deletion");
  assert.deepEqual(first.switched, [kept]);
  await deleter.query("DELETE FROM workspaces WHERE id = $1", [doomed]);
  await deleter.query("COMMIT");
  const second = await backfillTeamSync(s.admin);
  assert.deepEqual(second.switched, []);
  assert.equal(await s.historyCount(doomed), 0);
});
