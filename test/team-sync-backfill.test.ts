import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { loadTeamSyncBackfill } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { decideAsOf } from "../src/sessions/audience-decision.js";
import {
  directoryRenewalWorkspaceIds,
  setWorkspaceAudienceSettings,
  teamGroupsFor,
  workspaceAudienceSettings,
} from "../src/teams/directory-sync.js";
import { OrganizationTeams } from "../src/teams/store.js";
import { backfillTeamSync, TEAM_SYNC_BACKFILL_ACTOR, teamSyncBackfill } from "../src/teams/team-sync-backfill.js";
import { insertWorkspace } from "../src/workspace-create.js";
import { PGliteDatabase } from "./support/harness.js";

/**
 * The opt-in team-sync backfill (docs/team-scoped-sessions.md, "Backfilling
 * existing workspaces"): a workspace with no session-audience row is switched
 * on and directory-synced, as the owner's PATCH would; a workspace with a row,
 * either way, is never touched. The real-PostgreSQL concurrency and deletion
 * cases are in team-sync-backfill-postgres.test.ts.
 */

const actor = { kind: "bootstrap" } as const;
const tick = () => new Promise((resolve) => setTimeout(resolve, 5));

async function world(t: test.TestContext) {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const org = randomUUID();
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'fixture')", [org]);
  const people: Record<string, string> = {};
  for (const [name, role] of [["dana", "member"], ["solo", "member"], ["multi", "member"], ["owner", "owner"]] as const) {
    const id = randomUUID();
    people[name] = id;
    await db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,$3)", [id, `${name}@example.test`, name]);
    await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,$3)", [org, id, role]);
  }
  const teams = new OrganizationTeams(db);
  const design = await teams.create({ organizationId: org, name: "Design", actor });
  const finance = await teams.create({ organizationId: org, name: "Finance", actor });
  await teams.assign({ organizationId: org, teamId: design.id, userId: people.dana!, actor });
  await teams.assign({ organizationId: org, teamId: design.id, userId: people.multi!, actor });
  await db.query(
    "INSERT INTO organization_team_access_members(organization_id,team_id,user_id) VALUES ($1,$2,$3)",
    [org, finance.id, people.multi!],
  );
  /** Made before team sync was on by default: no audience row. */
  const unset = async () => {
    const id = randomUUID();
    await db.query(
      `INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
       VALUES ($1,$2,'existing',$3,'fixture')`,
      [id, org, id],
    );
    return id;
  };
  const created = async () => {
    const id = randomUUID();
    await db.transaction((tx) => insertWorkspace(tx, {
      id, organizationId: org, name: "new", relaycastWorkspaceId: id, relaycastApiKeyCiphertext: "fixture",
    }, { teamSync: true }));
    return id;
  };
  const history = async (workspaceId: string) =>
    (await db.query<{ team_sync: boolean; default_audience: string }>(
      "SELECT team_sync, default_audience FROM workspace_session_audience_history WHERE workspace_id = $1 ORDER BY id",
      [workspaceId],
    )).rows;
  const row = async (workspaceId: string) =>
    (await db.query<{ team_sync: boolean; default_audience: string; updated_at: Date }>(
      "SELECT team_sync, default_audience, updated_at FROM workspace_session_audience WHERE workspace_id = $1",
      [workspaceId],
    )).rows[0] ?? null;
  const hasDirectory = async (workspaceId: string) =>
    (await db.query("SELECT 1 FROM workspace_directory_heads WHERE workspace_id = $1", [workspaceId])).rows.length > 0;
  const decide = (workspaceId: string, userId: string, at = new Date()) =>
    decideAsOf(db, { orgId: org, workspaceId, userId, at });
  return { db, org, people, design, finance, unset, created, history, row, hasDirectory, decide };
}

test("an unset workspace is switched on, recorded at that instant, and directory-synced", async (t) => {
  const w = await world(t);
  const ws = await w.unset();
  const result = await backfillTeamSync(w.db);
  assert.deepEqual(result, { busy: false, switched: [ws], syncFailed: [], more: false });
  assert.deepEqual(await workspaceAudienceSettings(w.db, ws), { teamSync: true, defaultAudience: "single_team" });
  assert.deepEqual(await w.history(ws), [{ team_sync: true, default_audience: "single_team" }]);
  // Synced now, as the PATCH does: the directory, the members group and a group per live team.
  assert.equal(await w.hasDirectory(ws), true);
  const groups = await teamGroupsFor(w.db, ws);
  assert.deepEqual([...groups.keys()].sort(), [w.design.id, w.finance.id].sort());
  assert.ok((await directoryRenewalWorkspaceIds(w.db)).includes(ws));
});

test("an explicit false is never changed", async (t) => {
  const w = await world(t);
  const ws = await w.unset();
  await setWorkspaceAudienceSettings(w.db, ws, { teamSync: false });
  const before = await w.row(ws);
  const result = await backfillTeamSync(w.db);
  assert.deepEqual(result.switched, []);
  assert.deepEqual(await w.row(ws), before);
  assert.deepEqual(await w.history(ws), [{ team_sync: false, default_audience: "single_team" }]);
  assert.equal(await w.hasDirectory(ws), false);
});

test("a row written only for the default audience (sync still off) is never changed", async (t) => {
  const w = await world(t);
  const ws = await w.unset();
  await setWorkspaceAudienceSettings(w.db, ws, { defaultAudience: "private" });
  const before = await w.row(ws);
  assert.deepEqual((await backfillTeamSync(w.db)).switched, []);
  assert.deepEqual(await w.row(ws), before);
  assert.deepEqual(await workspaceAudienceSettings(w.db, ws), { teamSync: false, defaultAudience: "private" });
});

test("an explicit true is never rewritten", async (t) => {
  const w = await world(t);
  const fresh = await w.created();
  const patched = await w.unset();
  await setWorkspaceAudienceSettings(w.db, patched, { teamSync: true, defaultAudience: "workspace" });
  const rows = [await w.row(fresh), await w.row(patched)];
  await tick();
  assert.deepEqual((await backfillTeamSync(w.db)).switched, []);
  assert.deepEqual([await w.row(fresh), await w.row(patched)], rows);
  assert.deepEqual(await w.history(fresh), [{ team_sync: true, default_audience: "single_team" }]);
  assert.deepEqual(await w.history(patched), [{ team_sync: true, default_audience: "workspace" }]);
});

test("with the flag off the pass does nothing and never touches the database", async (t) => {
  const w = await world(t);
  const ws = await w.unset();
  assert.equal(loadTeamSyncBackfill({}), false);
  const touched: string[] = [];
  const watched = Object.create(w.db) as typeof w.db;
  watched.query = ((sql: string, params?: unknown[]) => { touched.push(sql); return w.db.query(sql, params); }) as typeof w.db.query;
  watched.transaction = ((run: Parameters<typeof w.db.transaction>[0]) => { touched.push("transaction"); return w.db.transaction(run); }) as typeof w.db.transaction;
  const logs: string[] = [];
  const pass = teamSyncBackfill({ database: watched, enabled: loadTeamSyncBackfill({}), sessionAccess: true, log: (event) => logs.push(event) });
  pass.start();
  assert.equal(await pass.run(), null);
  await pass.stop();
  assert.deepEqual(touched, []);
  assert.deepEqual(logs, []);
  assert.equal(await w.row(ws), null);
});

test("enabled without per-session access it refuses to run and says why", async (t) => {
  const w = await world(t);
  const ws = await w.unset();
  const logs: Array<[string, Record<string, unknown>]> = [];
  const pass = teamSyncBackfill({ database: w.db, enabled: true, sessionAccess: false, log: (event, fields) => logs.push([event, fields]) });
  pass.start();
  assert.equal(await pass.run(), null);
  await pass.stop();
  assert.equal(logs.length, 1);
  assert.equal(logs[0]![0], "team-sync backfill not started");
  assert.equal(await w.row(ws), null);
});

test("enabled, the startup pass switches and logs the count under the system actor", async (t) => {
  const w = await world(t);
  const [a, b] = [await w.unset(), await w.unset()];
  const logs: Array<[string, Record<string, unknown>]> = [];
  const pass = teamSyncBackfill({ database: w.db, enabled: true, sessionAccess: true, log: (event, fields) => logs.push([event, fields]) });
  pass.start();
  // The pass start() began; run() while it is in flight joins it rather than starting another.
  const started = await pass.run();
  await pass.stop();
  assert.deepEqual(started?.switched, [a, b].sort());
  assert.equal(await w.hasDirectory(a), true);
  assert.equal(await w.hasDirectory(b), true);
  assert.deepEqual(logs, [["team-sync backfill", { actor: TEAM_SYNC_BACKFILL_ACTOR, switched: 2, syncFailed: 0, busy: false, more: false }]]);
  // A stopped pass starts no further batch.
  assert.equal(await pass.run(), null);
});

test("running twice is a no-op the second time", async (t) => {
  const w = await world(t);
  const ws = await w.unset();
  assert.deepEqual((await backfillTeamSync(w.db)).switched, [ws]);
  const row = await w.row(ws);
  const version = (await w.db.query<{ version: string }>("SELECT version::text FROM workspace_directory_heads WHERE workspace_id = $1", [ws])).rows[0];
  await tick();
  assert.deepEqual(await backfillTeamSync(w.db), { busy: false, switched: [], syncFailed: [], more: false });
  assert.deepEqual(await w.row(ws), row);
  assert.equal((await w.history(ws)).length, 1);
  assert.deepEqual(
    (await w.db.query<{ version: string }>("SELECT version::text FROM workspace_directory_heads WHERE workspace_id = $1", [ws])).rows[0],
    version,
  );
});

test("it is batched and bounded: a pass stops at its batch limit, the next one goes on", async (t) => {
  const w = await world(t);
  const ids: string[] = [];
  for (let i = 0; i < 7; i++) ids.push(await w.unset());
  ids.sort();
  const first = await backfillTeamSync(w.db, { batchSize: 2, maxBatches: 2 });
  assert.deepEqual(first.switched, ids.slice(0, 4));
  assert.equal(first.more, true);
  const second = await backfillTeamSync(w.db, { batchSize: 2, maxBatches: 2 });
  assert.deepEqual(second.switched, ids.slice(4));
  assert.equal(second.more, false);
  for (const id of ids) assert.equal((await w.history(id)).length, 1);
});

test("a session accepted before the switch keeps its prior audience; later ones get the team-sync default", async (t) => {
  const w = await world(t);
  const ws = await w.unset();
  await tick();
  const before = new Date();
  await tick();
  await backfillTeamSync(w.db);
  await tick();
  for (const person of ["dana", "solo", "multi"]) {
    const earlier = await w.decide(ws, w.people[person]!, before);
    assert.equal(earlier.decision, "private", person);
    assert.equal(earlier.decision === "private" && earlier.reason, "no_setting_history", person);
  }
  // From now on: one team gets that team, no team the workspace, several teams private.
  const dana = await w.decide(ws, w.people.dana!);
  assert.equal(dana.decision === "teams" && dana.teamId, w.design.id);
  const solo = await w.decide(ws, w.people.solo!);
  assert.equal(solo.decision, "workspace");
  assert.equal(solo.inputs.reason, "no_team");
  const multi = await w.decide(ws, w.people.multi!);
  assert.equal(multi.decision === "private" && multi.reason, "several_teams");
});

test("a failed directory sync is reported but the switch stands (the renewal syncs it)", async (t) => {
  const w = await world(t);
  const ws = await w.unset();
  const failing = Object.create(w.db) as typeof w.db;
  let batches = 0;
  failing.transaction = ((run: Parameters<typeof w.db.transaction>[0]) => {
    batches += 1;
    // The first transaction is the batch; the next is the directory sync.
    if (batches > 1) return Promise.reject(new Error("sync down"));
    return w.db.transaction(run);
  }) as typeof w.db.transaction;
  const result = await backfillTeamSync(failing);
  assert.deepEqual(result, { busy: false, switched: [ws], syncFailed: [ws], more: false });
  assert.equal((await workspaceAudienceSettings(w.db, ws)).teamSync, true);
  assert.ok((await directoryRenewalWorkspaceIds(w.db)).includes(ws));
});

test("setWorkspaceAudienceSettings with onlyIfUnset writes only a workspace without a row", async (t) => {
  const w = await world(t);
  const ws = await w.unset();
  assert.deepEqual(
    await setWorkspaceAudienceSettings(w.db, ws, { teamSync: true }, { onlyIfUnset: true }),
    { teamSync: true, defaultAudience: "single_team" },
  );
  await setWorkspaceAudienceSettings(w.db, ws, { teamSync: false });
  assert.equal(await setWorkspaceAudienceSettings(w.db, ws, { teamSync: true }, { onlyIfUnset: true }), null);
  assert.deepEqual(await workspaceAudienceSettings(w.db, ws), { teamSync: false, defaultAudience: "single_team" });
});
