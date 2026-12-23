import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { WorkspaceGroupDirectory } from "../src/group-directory/store.js";
import { migrate } from "../src/migrations.js";
import { decideAsOf } from "../src/sessions/audience-decision.js";
import { renewalQueue } from "../src/sessions/directory-renewal.js";
import {
  directoryRenewalWorkspaceIds,
  setWorkspaceAudienceSettings,
  syncTeamDirectory,
  teamGroupsFor,
  workspaceAudienceSettings,
} from "../src/teams/directory-sync.js";
import { OrganizationTeams } from "../src/teams/store.js";
import { IdentityStore } from "../src/identity/store.js";
import { ControlPlaneStore } from "../src/store.js";
import { insertWorkspace } from "../src/workspace-create.js";
import { PGliteDatabase } from "./support/harness.js";

/**
 * Team sync on by default (docs/team-scoped-sessions.md, "Team sync is on for
 * new workspaces"): where per-session access is configured, a workspace created
 * now has an explicit row with sync on, recorded in history at creation. A workspace made before has no row, stays
 * off and private, and is switched on only by an explicit PATCH, which widens
 * nothing accepted before it.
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
  for (const [name, role] of [["dana", "member"], ["solo", "member"], ["owner", "owner"], ["guest", "guest"]] as const) {
    const id = randomUUID();
    people[name] = id;
    await db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,$3)", [id, `${name}@example.test`, name]);
    await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,$3)", [org, id, role]);
  }
  const teams = new OrganizationTeams(db);
  const design = await teams.create({ organizationId: org, name: "Design", actor });
  await teams.assign({ organizationId: org, teamId: design.id, userId: people.dana!, actor });
  // A guest's team row never enrols them anywhere.
  await db.query(
    "INSERT INTO organization_team_access_members(organization_id,team_id,user_id) VALUES ($1,$2,$3)",
    [org, design.id, people.guest!],
  );

  /** Created the way every product path creates one where per-session access is configured. */
  const newWorkspace = async (options: { teamSync?: boolean } = { teamSync: true }) => {
    const id = randomUUID();
    await db.transaction((tx) => insertWorkspace(tx, {
      id, organizationId: org, name: "new", relaycastWorkspaceId: id, relaycastApiKeyCiphertext: "fixture",
    }, options));
    return id;
  };
  /** Made before this change: a bare row with no audience setting. */
  const existingWorkspace = async () => {
    const id = randomUUID();
    await db.query(
      `INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
       VALUES ($1,$2,'existing',$3,'fixture')`,
      [id, org, id],
    );
    return id;
  };
  const decide = (workspaceId: string, userId: string, at = new Date()) =>
    decideAsOf(db, { orgId: org, workspaceId, userId, at });
  const history = async (workspaceId: string) =>
    (await db.query<{ team_sync: boolean; default_audience: string }>(
      "SELECT team_sync, default_audience FROM workspace_session_audience_history WHERE workspace_id = $1 ORDER BY id",
      [workspaceId],
    )).rows;
  const directoryPeople = async (workspaceId: string) =>
    (await db.query<{ user_id: string }>(
      "SELECT user_id FROM workspace_directory_members WHERE workspace_id = $1 ORDER BY user_id",
      [workspaceId],
    )).rows.map((row) => row.user_id);
  return { db, org, people, teams, design, newWorkspace, existingWorkspace, decide, history, directoryPeople };
}

test("a new workspace has team sync on, recorded in history at creation, and is picked up by renewal", async (t) => {
  const w = await world(t);
  const ws = await w.newWorkspace();
  assert.deepEqual(await workspaceAudienceSettings(w.db, ws), { teamSync: true, defaultAudience: "single_team" });
  assert.deepEqual(await w.history(ws), [{ team_sync: true, default_audience: "single_team" }]);
  // No directory yet, but the renewal visits it, and its first sync makes one.
  assert.equal((await w.db.query("SELECT 1 FROM workspace_directory_heads WHERE workspace_id = $1", [ws])).rows.length, 0);
  assert.ok((await directoryRenewalWorkspaceIds(w.db)).includes(ws));
});

test("a new workspace's first sync makes the members group and the team groups, and never enrols a guest", async (t) => {
  const w = await world(t);
  const ws = await w.newWorkspace();
  const result = await syncTeamDirectory(w.db, ws);
  assert.equal(result.synced, true);
  assert.ok(result.memberGroupId);
  const directory = new WorkspaceGroupDirectory(w.db, ws);
  const internal = [w.people.dana!, w.people.solo!, w.people.owner!].sort();
  assert.deepEqual((await directory.listMembers(result.memberGroupId!))?.sort(), internal);
  const designGroup = (await teamGroupsFor(w.db, ws)).get(w.design.id)!;
  assert.deepEqual(await directory.listMembers(designGroup), [w.people.dana!]);
  assert.ok(!(await w.directoryPeople(ws)).includes(w.people.guest!));
});

test("a session accepted in a new workspace gets the uploader's one team, the workspace with none; a guest's stays private", async (t) => {
  const w = await world(t);
  const ws = await w.newWorkspace();
  await tick();
  const dana = await w.decide(ws, w.people.dana!);
  assert.equal(dana.decision, "teams");
  assert.equal(dana.decision === "teams" && dana.teamId, w.design.id);
  const guest = await w.decide(ws, w.people.guest!);
  assert.equal(guest.decision, "private");
  assert.equal(guest.decision === "private" && guest.reason, "guest");
  // No team: the whole workspace (internal members), so sessions are shared
  // without anyone making a team.
  const solo = await w.decide(ws, w.people.solo!);
  assert.equal(solo.decision, "workspace");
  assert.equal(solo.inputs.reason, "no_team");
});

test("without per-session access a new workspace gets no row: off, not synced, private", async (t) => {
  const w = await world(t);
  for (const options of [{}, { teamSync: false }]) {
    const ws = await w.newWorkspace(options);
    assert.deepEqual(await w.history(ws), []);
    assert.deepEqual(await workspaceAudienceSettings(w.db, ws), { teamSync: false, defaultAudience: "single_team" });
    assert.ok(!(await directoryRenewalWorkspaceIds(w.db)).includes(ws));
    await tick();
    const decision = await w.decide(ws, w.people.solo!);
    assert.equal(decision.decision === "private" && decision.reason, "no_setting_history");
  }
});

test("the stores pass the new-workspace option through; without it nothing changes", async (t) => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const keyring = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
  for (const [options, want] of [[undefined, false], [{ teamSync: true }, true]] as const) {
    const store = new ControlPlaneStore(db, keyring, 0, { tenancy: "multi", ...(options ? { newWorkspace: options } : {}) });
    const org = await store.createOrganization({ name: "Org", ownerEmail: `${randomUUID()}@example.test`, ownerName: "Owner" });
    const ws = await store.createWorkspace({ organizationId: org.id, name: "W", relaycastApiKey: `key-${randomUUID()}` });
    assert.equal((await workspaceAudienceSettings(db, ws.id)).teamSync, want);
    assert.equal((await directoryRenewalWorkspaceIds(db)).includes(ws.id), want);
  }
});

test("an existing workspace without a row stays off and private, and is not synced", async (t) => {
  const w = await world(t);
  const ws = await w.existingWorkspace();
  assert.deepEqual(await workspaceAudienceSettings(w.db, ws), { teamSync: false, defaultAudience: "single_team" });
  assert.ok(!(await directoryRenewalWorkspaceIds(w.db)).includes(ws));
  assert.deepEqual(await syncTeamDirectory(w.db, ws), { synced: false, teamGroups: 0, retiredGroups: 0, memberGroupId: null });
  const decision = await w.decide(ws, w.people.dana!);
  assert.equal(decision.decision === "private" && decision.reason, "no_setting_history");
  // Changing only the default audience writes the row with sync still off.
  await setWorkspaceAudienceSettings(w.db, ws, { defaultAudience: "workspace" });
  assert.deepEqual(await workspaceAudienceSettings(w.db, ws), { teamSync: false, defaultAudience: "workspace" });
  await tick();
  const after = await w.decide(ws, w.people.dana!);
  assert.equal(after.decision === "private" && after.reason, "team_sync_off");
});

test("an operator switching on an existing workspace widens only sessions accepted afterwards", async (t) => {
  const w = await world(t);
  const ws = await w.existingWorkspace();
  await tick();
  const before = new Date();
  await tick();
  await setWorkspaceAudienceSettings(w.db, ws, { teamSync: true });
  assert.deepEqual(await w.history(ws), [{ team_sync: true, default_audience: "single_team" }]);
  await syncTeamDirectory(w.db, ws);
  await tick();
  const earlier = await w.decide(ws, w.people.dana!, before);
  assert.equal(earlier.decision, "private");
  assert.equal(earlier.decision === "private" && earlier.reason, "no_setting_history");
  assert.equal((await w.decide(ws, w.people.dana!)).decision, "teams");
  assert.equal((await w.decide(ws, w.people.guest!)).decision, "private");
  assert.ok(!(await w.directoryPeople(ws)).includes(w.people.guest!));
});

test("a new workspace turned off explicitly stays off: its groups retire and later sessions are private", async (t) => {
  const w = await world(t);
  const ws = await w.newWorkspace();
  await syncTeamDirectory(w.db, ws);
  await tick();
  const whileOn = new Date();
  await tick();
  await setWorkspaceAudienceSettings(w.db, ws, { teamSync: false });
  const result = await syncTeamDirectory(w.db, ws);
  assert.equal(result.synced, false);
  assert.ok(result.retiredGroups >= 2);
  assert.equal((await teamGroupsFor(w.db, ws)).size, 0);
  assert.deepEqual(await workspaceAudienceSettings(w.db, ws), { teamSync: false, defaultAudience: "single_team" });
  assert.deepEqual((await w.history(ws)).map((row) => row.team_sync), [true, false]);
  await tick();
  const later = await w.decide(ws, w.people.dana!);
  assert.equal(later.decision === "private" && later.reason, "team_sync_off");
  // History is not rewritten: the instant it was on still reads as on.
  assert.equal((await w.decide(ws, w.people.dana!, whileOn)).decision, "teams");
  // Still renewed (its directory exists), but the sync stays a no-op.
  assert.deepEqual(await syncTeamDirectory(w.db, ws), { synced: false, teamGroups: 0, retiredGroups: 0, memberGroupId: null });
});

test("the renewal queue runs at most its limit at once, never one workspace twice, and refills at once", async () => {
  const gates = new Map<string, () => void>();
  const started: string[] = [];
  let running = 0;
  let peak = 0;
  const queue = renewalQueue(2, (id) => new Promise<void>((resolve) => {
    started.push(id);
    running += 1;
    peak = Math.max(peak, running);
    gates.set(id, () => { running -= 1; resolve(); });
  }));
  queue.enqueue(["a", "b", "c", "d"]);
  assert.deepEqual(started, ["a", "b"]);
  assert.equal(queue.waiting, 2);
  // A tick while a and b run queues nothing twice.
  queue.enqueue(["a", "b", "c", "d", "e"]);
  assert.equal(queue.waiting, 3);
  gates.get("a")!();
  await tick();
  // The freed slot is refilled at once, first come first served.
  assert.deepEqual(started, ["a", "b", "c"]);
  // a is done, so the next tick queues it again, behind d and e.
  queue.enqueue(["a"]);
  for (const id of ["b", "c", "d", "e"]) {
    gates.get(id)!();
    await tick();
  }
  gates.get("a")!();
  await tick();
  assert.deepEqual(started, ["a", "b", "c", "d", "e", "a"]);
  assert.equal(peak, 2);
  assert.equal(queue.active, 0);
});

test("a failed renewal frees its slot", async () => {
  const started: string[] = [];
  const queue = renewalQueue(1, async (id) => {
    started.push(id);
    if (id === "bad") throw new Error("boom");
  });
  queue.enqueue(["bad", "good"]);
  await tick();
  assert.deepEqual(started, ["bad", "good"]);
  assert.equal(queue.active, 0);
});

test("the identity store passes the new-workspace option through; without it nothing changes", async (t) => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const keyring = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
  const control = new ControlPlaneStore(db, keyring, 0, { tenancy: "multi" });
  for (const [options, want] of [[undefined, false], [{ teamSync: true }, true]] as const) {
    const org = await control.createOrganization({ name: "Org", ownerEmail: `${randomUUID()}@example.test`, ownerName: "Owner" });
    const identity = new IdentityStore(db, keyring, {
      inviteTtlMs: 60_000,
      autoJoinDomains: [],
      issueSession: (tx, session) => control.issueBrowserSession(tx, session),
      ...(options ? { newWorkspace: options } : {}),
    });
    const ws = await identity.insertBootstrapWorkspace({
      organizationId: org.id, name: "Default", relaycastWorkspaceId: randomUUID(), relaycastApiKey: `key-${randomUUID()}`,
    });
    assert.ok(ws);
    assert.equal((await workspaceAudienceSettings(db, ws.id)).teamSync, want);
  }
});

test("the renewal's backstop signal reaches the sync and snapshot transactions", async (t) => {
  const w = await world(t);
  const ws = await w.newWorkspace();
  const seen: Array<AbortSignal | undefined> = [];
  const watched = Object.create(w.db) as typeof w.db;
  watched.transaction = ((run: Parameters<typeof w.db.transaction>[0], signal?: AbortSignal) => {
    seen.push(signal);
    return w.db.transaction(run);
  }) as typeof w.db.transaction;
  const signal = AbortSignal.timeout(60_000);
  await syncTeamDirectory(watched, ws, { signal });
  await new WorkspaceGroupDirectory(watched, ws).snapshot({ signal });
  assert.ok(seen.length >= 2);
  assert.ok(seen.every((s) => s === signal));
});
