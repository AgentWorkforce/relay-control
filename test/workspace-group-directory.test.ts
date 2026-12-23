import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { groupDirectorySource, WorkspaceGroupDirectory, type WorkspaceDirectory } from "../src/group-directory/store.js";
import { migrate } from "../src/migrations.js";
import { PGliteDatabase } from "./support/harness.js";

// T99 consumer model only: a person or an existing agent resolves to the
// Control user ID on every read. A numeric gid cached at registration is stale.
function fixtureRead(
  snapshot: WorkspaceDirectory,
  session: { workspaceId: string; readGid: number },
  actor: { userId: string } | { agentId: string; ownerUserId: string },
  groupGids: ReadonlyMap<string, number>,
  now: number,
) {
  if (snapshot.workspaceId !== session.workspaceId || now < Date.parse(snapshot.issuedAt)
    || now >= Date.parse(snapshot.validUntil)) return false;
  const ownerUserId = "agentId" in actor ? actor.ownerUserId : actor.userId;
  const member = snapshot.members.find(m => m.userId === ownerUserId && m.state === "active");
  return member?.groupRefs.some(ref =>
    snapshot.groups.some(g => g.groupId === ref && g.state === "active")
    && groupGids.get(ref) === session.readGid) ?? false;
}

test("T98 directory publication, isolation, expiry and removal", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const org = randomUUID(), workspace = randomUUID(), sibling = randomUUID();
  const alice = randomUUID(), bob = randomUUID(), stranger = randomUUID();
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'fixture')", [org]);
  for (const id of [workspace, sibling]) {
    await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
      VALUES ($1,$2,'workspace',$3,'fixture')`, [id, org, id]);
  }
  for (const user of [alice, bob, stranger]) {
    await db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'fixture')", [user, user + "@example.test"]);
    if (user !== stranger) await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')", [org,user]);
  }
  const dir = new WorkspaceGroupDirectory(db, workspace);
  const other = new WorkspaceGroupDirectory(db, sibling);
  await assert.rejects(dir.snapshot(), /unavailable/);
  await dir.enable();
  await other.enable();
  const retired = await dir.createGroup();
  await dir.removeGroup(retired); // v1–2: retired fixture group
  const founders = await dir.createGroup();
  const siblingGroup = await other.createGroup();
  await dir.setMemberGroups(alice, [founders]);
  await dir.setMemberGroups(bob, []);
  await assert.rejects(dir.setMemberGroups(stranger, [founders]), /foreign key/i);
  await assert.rejects(dir.setMemberGroups(alice, [siblingGroup]), /foreign key/i);
  const first = await dir.snapshot();
  const siblingSnapshot = await other.snapshot();
  assert.deepEqual(first.groups.filter(g => g.state === "active"), [{ groupId: founders, state: "active" }]);
  assert.deepEqual(first.groups.filter(g => g.state === "tombstoned"), [{ groupId: retired, state: "tombstoned" }]);
  assert.deepEqual(first.members.find(m => m.userId === bob)?.groupRefs, []);
  assert.deepEqual(siblingSnapshot.members, []);
  await dir.setMemberGroups(alice, [founders]);
  assert.deepEqual(await new WorkspaceGroupDirectory(db, workspace).snapshot(), first);

  assert.equal(first.directoryVersion, 7);
  const person = { userId: alice };
  const registeredAgent = { agentId: "existing-agent", ownerUserId: alice };
  const sensitiveSession = { workspaceId: workspace, readGid: 7101 };
  const groupGids = new Map([[founders, 7101]]);
  const now = Date.parse(first.issuedAt);
  assert.equal(fixtureRead(first, sensitiveSession, { userId: bob }, groupGids, now), false);
  assert.ok(fixtureRead(first, sensitiveSession, registeredAgent, groupGids, now));
  assert.equal(fixtureRead(first, { ...sensitiveSession, workspaceId: sibling }, person, groupGids, now), false);
  assert.equal(fixtureRead(first, sensitiveSession, person, groupGids, now + 60_000), false);
  await dir.setMemberGroups(alice, []);
  const next = await dir.snapshot();
  assert.ok(next.directoryVersion > first.directoryVersion);
  for (const actor of [person, registeredAgent]) assert.equal(fixtureRead(next, sensitiveSession, actor, groupGids, Date.parse(next.issuedAt)), false);
  assert.deepEqual(await other.snapshot(), siblingSnapshot);

  await dir.setMemberGroups(alice, [founders]);
  const restored = await dir.snapshot();
  await db.query("DELETE FROM organization_memberships WHERE organization_id=$1 AND user_id=$2", [org, alice]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')", [org,alice]);
  const rejoined = await dir.snapshot();
  assert.ok(rejoined.directoryVersion > restored.directoryVersion);
  assert.ok(!rejoined.members.some(m => m.userId === alice));
  await dir.removeMember(bob);
  await dir.removeGroup(founders);
  assert.notEqual(await dir.createGroup(), founders);
  const last = await dir.snapshot();
  assert.deepEqual(last.members, []);
  await assert.rejects(dir.setMemberGroups(bob, [founders]), /foreign key/i);
  assert.deepEqual(await dir.snapshot(), last);
  const payload = await groupDirectorySource([other, dir]);
  assert.equal(payload.schema, "v1");
  assert.deepEqual(payload.workspaces.map(ws => ws.workspaceId), [workspace, sibling].sort());
  assert.deepEqual(last.groups.find(g => g.groupId === founders), { groupId: founders, state: "tombstoned" });
  // Backdate the synthetic head to exercise both sides of the renewal window.
  await db.query("UPDATE workspace_directory_heads SET issued_at=now()-interval '15 seconds' WHERE workspace_id=$1", [workspace]);
  const stable = await dir.snapshot();
  assert.equal(stable.directoryVersion, last.directoryVersion);
  assert.equal(JSON.stringify(await dir.snapshot()), JSON.stringify(stable));
  const prior = await db.query<{ issued_at: Date }>(
    "UPDATE workspace_directory_heads SET issued_at=now()-interval '35 seconds' WHERE workspace_id=$1 RETURNING issued_at", [workspace],
  );
  const previousExpiry = new Date(prior.rows[0]!.issued_at).getTime() + 60_000;
  const renewed = await dir.snapshot();
  assert.equal(renewed.directoryVersion, last.directoryVersion + 1);
  assert.ok(Date.parse(renewed.issuedAt) < previousExpiry);
  assert.deepEqual(renewed.groups, last.groups);
  assert.equal(JSON.stringify(await dir.snapshot()), JSON.stringify(renewed));
  assert.equal(Date.parse(renewed.validUntil) - Date.parse(renewed.issuedAt), 60_000);
});

test("name-only rename preserves raw head; retiring an empty group invalidates it", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const org = randomUUID(), workspace = randomUUID();
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'fixture')", [org]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'workspace',$3,'fixture')`, [workspace, org, workspace]);
  const directory = new WorkspaceGroupDirectory(db, workspace);
  const group = await directory.createNamedGroup("Readers");
  const first = await directory.snapshot();
  const head = async () => (await db.query<{ version: string; issued_at: Date | null }>(
    "SELECT version, issued_at FROM workspace_directory_heads WHERE workspace_id = $1", [workspace],
  )).rows[0]!;
  const before = await head();
  assert.ok(before.issued_at);
  await directory.renameGroup(group.id, "Editors");
  const renamed = await head();
  assert.equal(renamed.version, before.version);
  assert.equal(new Date(renamed.issued_at!).toISOString(), new Date(before.issued_at!).toISOString());
  assert.deepEqual(await directory.snapshot(), first);
  assert.equal((await directory.getGroup(group.id))?.display_name, "Editors");
  assert.equal((await db.query("SELECT 1 FROM workspace_directory_assignments WHERE workspace_id = $1", [workspace])).rows.length, 0);
  assert.equal(await directory.removeGroup(group.id), true);
  const retired = await head();
  assert.equal(Number(retired.version), Number(before.version) + 1);
  assert.equal(retired.issued_at, null);
  const next = await directory.snapshot();
  assert.equal(next.groups.find(row => row.groupId === group.id)?.state, "tombstoned");
  assert.equal((await directory.getGroup(group.id))?.display_name, "Editors");
});

test("legacy group ID fallback reserves its displayed name until retirement", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const org = randomUUID(), workspace = randomUUID();
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'fixture')", [org]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'workspace',$3,'fixture')`, [workspace, org, workspace]);
  const directory = new WorkspaceGroupDirectory(db, workspace);
  await directory.enable();
  const legacyId = await directory.createGroup();
  await assert.rejects(directory.createNamedGroup(legacyId.toUpperCase()), /already exists/);
  const named = await directory.createNamedGroup("Editors");
  await assert.rejects(directory.renameGroup(named.id, legacyId), /already exists/);
  assert.equal(await directory.removeGroup(legacyId), true);
  assert.equal((await directory.renameGroup(named.id, legacyId.toUpperCase()))?.display_name, legacyId.toUpperCase());
});
