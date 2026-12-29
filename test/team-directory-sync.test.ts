import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { WorkspaceGroupDirectory } from "../src/group-directory/store.js";
import { migrate } from "../src/migrations.js";
import {
  currentTeamsOf,
  setWorkspaceAudienceSettings,
  syncedGroupIds,
  syncTeamDirectory,
  teamGroupsFor,
  workspaceAudienceSettings,
} from "../src/teams/directory-sync.js";
import { OrganizationTeams } from "../src/teams/store.js";
import { PGliteDatabase } from "./support/harness.js";

/**
 * Team → directory sync (docs/team-scoped-sessions.md): one group per team per
 * workspace, created once and never reused; primary and extra members; guests
 * never enrolled; archive retires; removal and demotion drop; administrator
 * groups untouched; a no-op sync does not advance the directory version.
 */

const actor = { kind: "bootstrap" } as const;

async function world(t: test.TestContext) {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const org = randomUUID();
  const ws = randomUUID();
  const otherWs = randomUUID();
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'fixture')", [org]);
  for (const id of [ws, otherWs]) {
    await db.query(
      `INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
       VALUES ($1,$2,'workspace',$3,'fixture')`,
      [id, org, id],
    );
  }
  const people: Record<string, string> = {};
  for (const [name, role] of [["dana", "member"], ["dev", "member"], ["finn", "member"], ["dual", "member"], ["nora", "member"], ["admin", "admin"], ["guest", "guest"]] as const) {
    const id = randomUUID();
    people[name] = id;
    await db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,$3)", [id, `${name}@example.test`, name]);
    await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,$3)", [org, id, role]);
  }
  const teams = new OrganizationTeams(db);
  const design = await teams.create({ organizationId: org, name: "Design", actor });
  const finance = await teams.create({ organizationId: org, name: "Finance", actor });
  const assign = (team: string, user: string) => teams.assign({ organizationId: org, teamId: team, userId: user, actor });
  await assign(design.id, people.dana!);
  await assign(design.id, people.dev!);
  await assign(finance.id, people.finn!);
  await assign(design.id, people.dual!);
  await teams.addAccessMember({ organizationId: org, teamId: finance.id, userId: people.dual!, actor });
  const directory = new WorkspaceGroupDirectory(db, ws);
  const membersOf = async (groupId: string) => (await directory.listMembers(groupId))?.sort() ?? null;
  const version = async () => Number((await db.query<{ version: string }>("SELECT version FROM workspace_directory_heads WHERE workspace_id = $1", [ws])).rows[0]?.version ?? -1);
  return { db, org, ws, otherWs, people, teams, design, finance, directory, membersOf, version };
}

test("team sync is off by default and does nothing", async (t) => {
  const w = await world(t);
  assert.deepEqual(await workspaceAudienceSettings(w.db, w.ws), { teamSync: false, defaultAudience: "single_team" });
  assert.deepEqual(await syncTeamDirectory(w.db, w.ws), { synced: false, teamGroups: 0, retiredGroups: 0, memberGroupId: null });
  assert.equal(await w.version(), -1);
});

test("a synced workspace gets one group per team with primary and extra members, and no guests", async (t) => {
  const w = await world(t);
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true });
  const result = await syncTeamDirectory(w.db, w.ws);
  assert.equal(result.synced, true);
  assert.equal(result.teamGroups, 2);
  const groups = await teamGroupsFor(w.db, w.ws);
  const designGroup = groups.get(w.design.id)!;
  const financeGroup = groups.get(w.finance.id)!;
  assert.ok(designGroup && financeGroup && designGroup !== financeGroup);
  assert.deepEqual(await w.membersOf(designGroup), [w.people.dana, w.people.dev, w.people.dual].sort());
  assert.deepEqual(await w.membersOf(financeGroup), [w.people.finn, w.people.dual].sort());
  // Every internal member, never the guest.
  const internal = (await w.membersOf(result.memberGroupId!))!;
  assert.deepEqual(internal, [w.people.dana, w.people.dev, w.people.finn, w.people.dual, w.people.nora, w.people.admin].sort());
  assert.equal(internal.includes(w.people.guest!), false);
  const snapshot = await w.directory.snapshot();
  assert.equal(snapshot.members.some((m) => m.userId === w.people.guest), false);
  // The other workspace in the same organization is untouched.
  assert.deepEqual((await teamGroupsFor(w.db, w.otherWs)).size, 0);
  assert.deepEqual(await syncedGroupIds(w.db, w.ws), new Set([designGroup, financeGroup, result.memberGroupId!]));
  assert.deepEqual(await currentTeamsOf(w.db, w.ws, w.people.dual!), [w.design.id, w.finance.id].sort());
  assert.deepEqual(await currentTeamsOf(w.db, w.ws, w.people.guest!), []);
});

test("a second sync with nothing to change keeps the directory version", async (t) => {
  const w = await world(t);
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true });
  await syncTeamDirectory(w.db, w.ws);
  const before = await w.version();
  const again = await syncTeamDirectory(w.db, w.ws);
  assert.equal(again.synced, true);
  assert.equal(await w.version(), before);
});

test("removal, moving teams, demotion to guest and archive all drop access, and a group is never reused", async (t) => {
  const w = await world(t);
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true });
  await syncTeamDirectory(w.db, w.ws);
  const groups = await teamGroupsFor(w.db, w.ws);
  const designGroup = groups.get(w.design.id)!;
  const financeGroup = groups.get(w.finance.id)!;

  // Dev moves to Finance: out of Design, into Finance.
  await w.teams.assign({ organizationId: w.org, teamId: w.finance.id, userId: w.people.dev!, actor });
  // Dual's extra Finance membership is removed.
  assert.equal(await w.teams.removeAccessMember({ organizationId: w.org, teamId: w.finance.id, userId: w.people.dual!, actor }), true);
  // Dana is demoted to guest (the membership row is re-created).
  await w.db.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [w.org, w.people.dana]);
  await w.db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'guest')", [w.org, w.people.dana]);
  const before = await w.version();
  await syncTeamDirectory(w.db, w.ws);
  assert.ok((await w.version()) > before);
  assert.deepEqual(await w.membersOf(designGroup), [w.people.dual]);
  assert.deepEqual(await w.membersOf(financeGroup), [w.people.finn, w.people.dev].sort());
  const snapshot = await w.directory.snapshot();
  assert.equal(snapshot.members.some((m) => m.userId === w.people.dana), false);

  // Archive Design: its group is retired, stays mapped, and a new team gets a different group.
  await w.teams.archive({ organizationId: w.org, teamId: w.design.id, actor });
  const archived = await syncTeamDirectory(w.db, w.ws);
  assert.equal(archived.retiredGroups, 1);
  const retired = await w.directory.snapshot();
  assert.deepEqual(retired.groups.find((g) => g.groupId === designGroup), { groupId: designGroup, state: "tombstoned" });
  assert.equal((await teamGroupsFor(w.db, w.ws)).has(w.design.id), false);
  const again = await w.teams.create({ organizationId: w.org, name: "Design", actor });
  await syncTeamDirectory(w.db, w.ws);
  const fresh = (await teamGroupsFor(w.db, w.ws)).get(again.id)!;
  assert.ok(fresh && fresh !== designGroup);
});

test("groups an administrator made are left alone", async (t) => {
  const w = await world(t);
  await w.directory.enable();
  const manual = await w.directory.createNamedGroup("Founders", [w.people.nora!]);
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true });
  await syncTeamDirectory(w.db, w.ws);
  assert.deepEqual(await w.membersOf(manual.id), [w.people.nora]);
  assert.equal((await syncedGroupIds(w.db, w.ws)).has(manual.id), false);
});

test("extra access membership refuses guests, archived teams and the primary team", async (t) => {
  const w = await world(t);
  await assert.rejects(
    w.teams.addAccessMember({ organizationId: w.org, teamId: w.design.id, userId: w.people.guest!, actor }),
    /not a member/,
  );
  assert.deepEqual(await w.teams.addAccessMember({ organizationId: w.org, teamId: w.design.id, userId: w.people.dana!, actor }), { added: false });
  assert.deepEqual(await w.teams.addAccessMember({ organizationId: w.org, teamId: w.finance.id, userId: w.people.dual!, actor }), { added: false });
  await w.teams.archive({ organizationId: w.org, teamId: w.finance.id, actor });
  await assert.rejects(
    w.teams.addAccessMember({ organizationId: w.org, teamId: w.finance.id, userId: w.people.nora!, actor }),
    /archived/,
  );
});

test("settings default to the single-team audience and accept only known values", async (t) => {
  const w = await world(t);
  assert.deepEqual(await setWorkspaceAudienceSettings(w.db, w.ws, { defaultAudience: "private" }), { teamSync: false, defaultAudience: "private" });
  assert.deepEqual(await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true }), { teamSync: true, defaultAudience: "private" });
  await assert.rejects(setWorkspaceAudienceSettings(w.db, w.ws, { defaultAudience: "everyone" as never }), /check/i);
});

test("a new session's default audience: one team; no team, the workspace; several, private; never a union; guests private", async (t) => {
  const w = await world(t);
  const { defaultAudienceFor } = await import("../src/sessions/audience.js");
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, w.people.dana!), { audience: "private" }, "sync off");
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true });
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, w.people.dana!), { audience: "teams", teamIds: [w.design.id] });
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, w.people.dual!), { audience: "private" }, "two teams");
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, w.people.nora!), { audience: "workspace" }, "no team");
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, w.people.guest!), { audience: "private" }, "a guest in no team");
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, randomUUID()), { audience: "private" }, "not a member");
  await setWorkspaceAudienceSettings(w.db, w.ws, { defaultAudience: "workspace" });
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, w.people.nora!), { audience: "workspace" });
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, w.people.guest!), { audience: "private" });
  await setWorkspaceAudienceSettings(w.db, w.ws, { defaultAudience: "private" });
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, w.people.dana!), { audience: "private" });
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, w.people.nora!), { audience: "private" }, "no team, default private");
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: false, defaultAudience: "single_team" });
  assert.deepEqual(await defaultAudienceFor(w.db, w.ws, w.people.nora!), { audience: "private" }, "no team, sync off");
});

test("turning team sync off retires its groups, and turning it back on makes new ones", async (t) => {
  const w = await world(t);
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true });
  const first = await syncTeamDirectory(w.db, w.ws);
  const before = await teamGroupsFor(w.db, w.ws);
  const designGroup = before.get(w.design.id)!;
  assert.ok(designGroup && first.memberGroupId);

  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: false });
  const off = await syncTeamDirectory(w.db, w.ws);
  assert.equal(off.synced, false);
  assert.equal(off.retiredGroups, 3);
  assert.equal((await syncedGroupIds(w.db, w.ws)).size, 0);
  // Retired: no members, so a session shared with the team loses that read.
  assert.deepEqual((await w.membersOf(designGroup)) ?? [], []);
  const active = (await w.directory.listGroups()).filter((group) => group.state === "active").map((group) => group.id);
  assert.ok(!active.includes(designGroup) && !active.includes(first.memberGroupId!));
  // A second sync with sync off has nothing left to do.
  assert.equal((await syncTeamDirectory(w.db, w.ws)).retiredGroups, 0);

  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true });
  const again = await syncTeamDirectory(w.db, w.ws);
  const after = await teamGroupsFor(w.db, w.ws);
  assert.notEqual(after.get(w.design.id), designGroup);
  assert.notEqual(again.memberGroupId, first.memberGroupId);
  assert.deepEqual(await w.membersOf(after.get(w.design.id)!), [w.people.dana, w.people.dev, w.people.dual].sort());
});

test("a live team whose group was retired gets a new group, never the old one back", async (t) => {
  const w = await world(t);
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true });
  const first = await syncTeamDirectory(w.db, w.ws);
  const designGroup = (await teamGroupsFor(w.db, w.ws)).get(w.design.id)!;
  assert.ok(await w.directory.removeGroup(designGroup));
  assert.ok(await w.directory.removeGroup(first.memberGroupId!));
  const second = await syncTeamDirectory(w.db, w.ws);
  const replacement = (await teamGroupsFor(w.db, w.ws)).get(w.design.id)!;
  assert.ok(replacement && replacement !== designGroup);
  assert.ok(second.memberGroupId && second.memberGroupId !== first.memberGroupId);
  assert.deepEqual(await w.membersOf(replacement), [w.people.dana, w.people.dev, w.people.dual].sort());
});

test("team sync removes a guest from every group, manual ones too, and advances the version", async (t) => {
  const w = await world(t);
  await w.directory.enable();
  const manual = await w.directory.createNamedGroup("Founders", [w.people.nora!, w.people.dana!]);
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true });
  await syncTeamDirectory(w.db, w.ws);
  // A role change that reached no directory write (a stray row).
  await w.db.query("UPDATE organization_memberships SET role = 'guest' WHERE organization_id = $1 AND user_id = $2", [w.org, w.people.dana]);
  const before = await w.version();
  await syncTeamDirectory(w.db, w.ws);
  assert.ok((await w.version()) > before);
  assert.deepEqual(await w.membersOf(manual.id), [w.people.nora]);
  assert.equal((await w.db.query("SELECT 1 FROM workspace_directory_members WHERE user_id = $1", [w.people.dana])).rows.length, 0);
  const snapshot = await w.directory.snapshot();
  assert.equal(snapshot.members.some((m) => m.userId === w.people.dana), false);
});

test("named audience requires owned membership, excludes workspace group and rejects ambiguity", async t => {
  const w = await world(t);
  const { setOwnedTeamAudience } = await import("../src/sessions/audience.js");
  const prior = process.env.CONTROL_TEAM_TAGGING;
  t.after(() => { if (prior === undefined) delete process.env.CONTROL_TEAM_TAGGING; else process.env.CONTROL_TEAM_TAGGING = prior; });
  const userId = w.people.dana!;
  await w.directory.enable();
  const manual = await w.directory.createNamedGroup("Projects", [userId]);
  await w.directory.createNamedGroup("Outside", [w.people.dev!]);
  let writes = 0;
  let remove = false;
  const deps: import("../src/sessions/audience.js").AudienceDeps = {
    db: w.db, workspaceId: w.ws, userId, members: async () => [],
    snapshot: async () => {
      const snapshot = await w.directory.snapshot();
      if (remove) snapshot.members = [];
      return snapshot;
    },
    publish: async s => ({ outcome: "ok", directoryVersion: s.directoryVersion,
      groups: s.groups.map((g,i) => ({ ...g, gid: 1000001 + i })) }),
    send: async r => {
      if (r.method === "PATCH") writes++;
      return { kind: "response", status: 200, body: { actor: "owner", runtime: true,
        access: { sessionId: "test-session", mode: "600", gid: 7, acl: [], users: [], label: null,
          version: 1, updatedAt: "2026-01-01T00:00:00.000Z" } } };
    },
  };
  const set = (...names: string[]) => setOwnedTeamAudience(deps, "test-session", names, 1);
  process.env.CONTROL_TEAM_TAGGING = "false";
  assert.notEqual((await set("Projects")).outcome, "ok");
  process.env.CONTROL_TEAM_TAGGING = "true";
  assert.notEqual((await set("Outside")).outcome, "ok");
  remove = true;
  assert.notEqual((await set("Projects")).outcome, "ok");
  remove = false;
  assert.equal(writes, 0);
  assert.equal((await set("Projects")).outcome, "ok");
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: true });
  await syncTeamDirectory(w.db, w.ws);
  assert.equal((await set("Design", "Projects")).outcome, "ok");
  await w.directory.renameGroup(manual.id, "Design");
  assert.notEqual((await set("Design")).outcome, "ok");
  const { memberGroups } = await import("../src/sessions/member-groups.js");
  assert.equal((await memberGroups(w.db, w.ws, userId, true)).length, 2);
  assert.equal(writes, 2);
});
