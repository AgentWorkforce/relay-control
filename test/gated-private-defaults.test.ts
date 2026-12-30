import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { createApp } from "../src/app.js";
import { loadConfig, type SelfhostConfig } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { defaultAudienceFor } from "../src/sessions/audience.js";
import { sessionAudienceEngine } from "../src/sessions/audience-runtime.js";
import { newWorkspaceOptions, teamlessAudience, teamSyncBackfillScope } from "../src/sessions/gated-organizations.js";
import { acceptSessionCreated, type SessionCreatedEvent } from "../src/sessions/session-created.js";
import { ControlPlaneStore } from "../src/store.js";
import { setWorkspaceAudienceSettings, syncTeamDirectory, workspaceAudienceSettings } from "../src/teams/directory-sync.js";
import { OrganizationTeams } from "../src/teams/store.js";
import { backfillTeamSync, teamSyncBackfill } from "../src/teams/team-sync-backfill.js";
import { insertWorkspace } from "../src/workspace-create.js";
import { close, listen, PGliteDatabase } from "./support/harness.js";

/** What sessions of a gated organization start as (docs/gated-organizations.md). Every value is a fake test fixture. */
const INTAKE = "intake-secret-that-is-at-least-32-bytes-long";
const tick = () => new Promise((resolve) => setTimeout(resolve, 5));

/** One listed organization and one that isn't, each with a member in no team (solo) and one in a team (dana). */
async function intakeWorld(t: TestContext) {
  const database = new PGliteDatabase();
  await migrate(database);
  // Stands in for both readers. No directory is ever published, so no default is written.
  const reader = createServer((_req, res) => { res.statusCode = 503; res.end("{}"); });
  const readerOrigin = await listen(reader);
  const apps: Array<ReturnType<typeof createServer>> = [];
  t.after(async () => {
    await Promise.all([reader, ...apps].map(close));
    await database.close();
  });
  const tenant = async () => {
    const org = randomUUID(), ws = randomUUID(), solo = randomUUID(), dana = randomUUID();
    await database.query("INSERT INTO organizations(id,name) VALUES ($1,'fixture')", [org]);
    for (const id of [solo, dana]) {
      await database.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'person')", [id, `${id}@example.test`]);
      await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')", [org, id]);
    }
    const teams = new OrganizationTeams(database);
    const design = await teams.create({ organizationId: org, name: "Design", actor: { kind: "bootstrap" } });
    await teams.assign({ organizationId: org, teamId: design.id, userId: dana, actor: { kind: "bootstrap" } });
    // A workspace from before team sync, with no setting.
    await database.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
      VALUES ($1,$2,'existing',$3,'fixture')`, [ws, org, ws]);
    return { org, ws, solo, dana };
  };
  const listed = await tenant();
  const other = await tenant();
  const config: SelfhostConfig = loadConfig({
    DATABASE_URL: "postgres://unused:unused@postgres/unused", SELFHOST_PUBLIC_URL: "https://control.internal.example",
    RELAYCAST_URL: "http://127.0.0.1:9", RELAYCAST_PUBLIC_URL: "https://relaycast.selfhosted.company",
    SESSION_READ_API_URL: readerOrigin, SESSION_READ_API_PUBLIC_URL: "https://history.selfhosted.company", SESSION_READ_API_SECRET: "s".repeat(32),
    RELAYCONTROL_INTROSPECT_SECRET: "i".repeat(32), SELFHOST_BOOTSTRAP_TOKEN: "b".repeat(32),
    SELFHOST_ENCRYPTION_KEY_ID: "test-key", SELFHOST_ENCRYPTION_KEY: "00".repeat(32),
    SELFHOST_SESSION_GATE_ORGANIZATIONS: listed.org, SESSION_GATE_READ_API_URL: readerOrigin.replace("127.0.0.1", "localhost"), SESSION_GATE_READ_API_PUBLIC_URL: "https://gate-history.selfhosted.company",
    SESSION_AUDIENCE_FENCES_ENABLED: "true", SESSION_CREATED_INTAKE_ENABLED: "true", SESSION_CREATED_INTAKE_SECRET: INTAKE,
    RELAYGATE_SESSION_RECOVERY_SECRET: "r".repeat(32), RELAYGATE_SESSION_DEFAULTS_SECRET: "d".repeat(32),
  });
  const serve = async (configured: SelfhostConfig) => {
    const app = createServer(createApp({ config: configured, store: new ControlPlaneStore(database, configured.encryptionKeyring, 0, { tenancy: "multi" }) }));
    const origin = await listen(app);
    apps.push(app);
    return async (e: SessionCreatedEvent) => (await fetch(`${origin}/internal/v1/events/session-created`, {
      method: "POST", headers: { authorization: `Bearer ${INTAKE}`, "content-type": "application/json", "idempotency-key": e.event_id }, body: JSON.stringify(e),
    })).json() as Promise<{ outcome: string; decision?: string }>;
  };
  const send = await serve(config);
  const create = async (org: string, configured = config) => {
    const id = randomUUID();
    await database.transaction((tx) => insertWorkspace(tx, {
      id, organizationId: org, name: "new", relaycastWorkspaceId: id, relaycastApiKeyCiphertext: "fixture",
    }, newWorkspaceOptions(configured)));
    return id;
  };
  const event = (org: string, ws: string, user: string): SessionCreatedEvent => ({
    type: "session.created.v1", event_id: randomUUID(), org_id: org, workspace_id: ws, harness: "claude", canonical_session_id: `s-${randomUUID()}`,
    creator_user_id: user, attribution: "verified", source: "live", accepted_at: new Date().toISOString(),
  });
  const intent = async (e: SessionCreatedEvent) => (await database.query<{ state: string; decision: string; reason: string | null }>(
    "SELECT state, decision, reason FROM session_audience_init WHERE canonical_session_id = $1", [e.canonical_session_id])).rows[0]!;
  return { database, config, listed, other, create, event, send, serve, intent };
}

test("a listed organization's new and backfilled workspaces share with the uploader's groups, and with nobody else", async (t) => {
  const before = process.env.CONTROL_ALL_TEAMS;
  t.after(() => { if (before === undefined) delete process.env.CONTROL_ALL_TEAMS; else process.env.CONTROL_ALL_TEAMS = before; });
  process.env.CONTROL_ALL_TEAMS = "true";
  const w = await intakeWorld(t);
  const fresh = await w.create(w.listed.org);
  assert.deepEqual(await workspaceAudienceSettings(w.database, fresh), { teamSync: true, defaultAudience: "all_teams" });
  // The server's own pass: the listed organization's workspace that never chose, and no other.
  const pass = teamSyncBackfill({ database: w.database, enabled: true, sessionAccess: true, ...teamSyncBackfillScope(w.config), log: () => {} });
  assert.deepEqual((await pass.run())!.switched, [w.listed.ws]);
  assert.deepEqual(await workspaceAudienceSettings(w.database, w.listed.ws), { teamSync: true, defaultAudience: "all_teams" });
  await syncTeamDirectory(w.database, fresh);
  await tick();
  const teamless = teamlessAudience(w.config, w.listed.org);
  for (const ws of [fresh, w.listed.ws]) {
    assert.equal((await w.send(w.event(w.listed.org, ws, w.listed.dana))).decision, "teams");
    assert.equal((await defaultAudienceFor(w.database, ws, w.listed.dana, teamless)).audience, "groups");
    assert.equal((await w.send(w.event(w.listed.org, ws, w.listed.solo))).decision, "private");
    assert.deepEqual(await defaultAudienceFor(w.database, ws, w.listed.solo, teamless), { audience: "private" });
  }
  // An owner's own sessions stay private, and nothing is shared where the feature is off.
  await w.database.query("UPDATE organization_memberships SET role='owner' WHERE user_id=$1", [w.listed.dana]);
  await tick();
  assert.equal((await w.send(w.event(w.listed.org, fresh, w.listed.dana))).decision, "private");
  await w.database.query("UPDATE organization_memberships SET role='member' WHERE user_id=$1", [w.listed.dana]);
  delete process.env.CONTROL_ALL_TEAMS;
  await tick();
  assert.equal((await w.send(w.event(w.listed.org, fresh, w.listed.dana))).decision, "private");
});

test("a listed workspace already on single_team keeps team sharing and stops sharing a teamless person's sessions", async (t) => {
  const w = await intakeWorld(t);
  await setWorkspaceAudienceSettings(w.database, w.listed.ws, { teamSync: true, defaultAudience: "single_team" });
  await syncTeamDirectory(w.database, w.listed.ws);
  await tick();
  const teamless = teamlessAudience(w.config, w.listed.org);
  const solo = w.event(w.listed.org, w.listed.ws, w.listed.solo);
  assert.equal((await w.send(solo)).decision, "private");
  assert.deepEqual(await w.intent(solo), { state: "private", decision: "private", reason: "no_team" });
  assert.deepEqual(await defaultAudienceFor(w.database, w.listed.ws, w.listed.solo, teamless), { audience: "private" });
  assert.equal((await w.send(w.event(w.listed.org, w.listed.ws, w.listed.dana))).decision, "teams");
  assert.equal((await defaultAudienceFor(w.database, w.listed.ws, w.listed.dana, teamless)).audience, "teams");
  // Someone's explicit choice still stands.
  await setWorkspaceAudienceSettings(w.database, w.listed.ws, { defaultAudience: "workspace" });
  await tick();
  assert.equal((await w.send(w.event(w.listed.org, w.listed.ws, w.listed.solo))).decision, "workspace");
});

test("a workspace default decided earlier but not sent ends private once the organization is listed", async (t) => {
  const w = await intakeWorld(t);
  const writes: string[] = [];
  const engine = sessionAudienceEngine(w.config, w.database, { writers: { writeDefault: async (id: string) => { writes.push(id); return { kind: "lost", why: "test" }; } } as never })!;
  for (const [who, sent] of [[w.listed, false], [w.other, true]] as const) {
    await setWorkspaceAudienceSettings(w.database, who.ws, { teamSync: true, defaultAudience: "single_team" });
    await syncTeamDirectory(w.database, who.ws);
    await tick();
    const e = w.event(who.org, who.ws, who.solo);
    // As a release before this one decided it.
    const answer = await acceptSessionCreated(w.database, e);
    assert.equal(answer.body.decision, "workspace");
    // Its redelivery and its write both arrive after the switch.
    assert.equal((await acceptSessionCreated(w.database, e, teamlessAudience(w.config, who.org))).body.outcome, "duplicate");
    await engine.driveDefault(answer.armed!);
    const after = await w.intent(e);
    if (sent) assert.equal(after.state, "applying");
    else assert.deepEqual([after.state, after.reason], ["private", "no_team"]);
  }
  assert.deepEqual(writes, []);
});

test("an unlisted organization, and an installation gated as a whole, behave exactly as before", async (t) => {
  const w = await intakeWorld(t);
  // Unlisted beside a list: no row, no backfill, and its events are ignored.
  assert.deepEqual(await workspaceAudienceSettings(w.database, await w.create(w.other.org)), { teamSync: false, defaultAudience: "single_team" });
  assert.equal((await w.send(w.event(w.other.org, w.other.ws, w.other.solo))).outcome, "ignored");
  assert.equal(teamlessAudience(w.config, w.other.org), "workspace");
  // Behind relaygate as a whole, with no list: single_team, and the workspace for someone in no team.
  const whole: SelfhostConfig = { ...w.config, sessionGate: null, sessionReadApi: { ...w.config.sessionReadApi, mintReaderKind: true }, sessionReadMcpReads: true };
  const send = await w.serve(whole);
  for (const who of [w.other, w.listed]) {
    const ws = await w.create(who.org, whole);
    assert.deepEqual(await workspaceAudienceSettings(w.database, ws), { teamSync: true, defaultAudience: "single_team" });
    await tick();
    assert.equal((await send(w.event(who.org, ws, who.solo))).decision, "workspace");
    assert.equal((await send(w.event(who.org, ws, who.dana))).decision, "teams");
    assert.deepEqual(await defaultAudienceFor(w.database, ws, who.solo, teamlessAudience(whole, who.org)), { audience: "workspace" });
  }
  assert.deepEqual(teamSyncBackfillScope(whole), {});
  await backfillTeamSync(w.database, teamSyncBackfillScope(whole));
  assert.deepEqual(await workspaceAudienceSettings(w.database, w.other.ws), { teamSync: true, defaultAudience: "single_team" });
});
