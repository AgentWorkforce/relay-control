import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { configFingerprint, loadConfig } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { sessionGateRefusal } from "../src/sessions/gate-every-organization.js";
import { configForOrganization, expectedHistoryOrigin, newWorkspaceOptions, organizationGated, sessionAccessForOrganization, teamlessAudience, teamSyncBackfillScope } from "../src/sessions/gated-organizations.js";
import { backfillTeamSync } from "../src/teams/team-sync-backfill.js";
import { insertWorkspace } from "../src/workspace-create.js";
import { PGliteDatabase } from "./support/harness.js";

/** SELFHOST_SESSION_GATE_ORGANIZATIONS=* (docs/gated-organizations.md, "Every organization"). Every value is a fake test fixture. */
const GATE = "https://gate-history.selfhosted.company", DIRECT = "https://history.selfhosted.company";
const KEPT = randomUUID();
const env = {
  DATABASE_URL: "postgres://unused:unused@postgres/unused", SELFHOST_PUBLIC_URL: "https://control.internal.example",
  RELAYCAST_URL: "http://127.0.0.1:9", RELAYCAST_PUBLIC_URL: "https://relaycast.selfhosted.company",
  SESSION_READ_API_URL: "http://reader.internal:8080", SESSION_READ_API_PUBLIC_URL: DIRECT, SESSION_READ_API_SECRET: "s".repeat(32),
  RELAYCONTROL_INTROSPECT_SECRET: "i".repeat(32), SELFHOST_BOOTSTRAP_TOKEN: "b".repeat(32),
  SELFHOST_ENCRYPTION_KEY_ID: "test-key", SELFHOST_ENCRYPTION_KEY: "00".repeat(32),
  SESSION_GATE_READ_API_URL: "http://gate.internal:8081", SESSION_GATE_READ_API_PUBLIC_URL: GATE,
};
const every = (except = "") => loadConfig({ ...env, SELFHOST_SESSION_GATE_ORGANIZATIONS: "*", SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS: except });
const listing = (ids: string) => loadConfig({ ...env, SELFHOST_SESSION_GATE_ORGANIZATIONS: ids });

test("* gates an organization nobody named, and only the exceptions keep the direct reader", () => {
  const config = every(` ${KEPT.toUpperCase()} `);
  const unknown = randomUUID();
  assert.equal(organizationGated(config, unknown), true);
  assert.equal(sessionAccessForOrganization(config, unknown), true);
  assert.equal(expectedHistoryOrigin(config, unknown, DIRECT), GATE);
  assert.equal(teamlessAudience(config, unknown), "private");
  assert.equal(organizationGated(config, KEPT), false);
  assert.equal(configForOrganization(config, KEPT), config);
  assert.equal(expectedHistoryOrigin(config, KEPT, null), DIRECT);
  assert.equal(teamlessAudience(config, KEPT), "workspace");
  assert.notEqual(configFingerprint(config), configFingerprint(every()));
});

test("a malformed list or exception stops startup", () => {
  assert.throws(() => listing(`*,${KEPT}`), /UUIDs, or \* alone/);
  assert.throws(() => every("acme"), /EXCEPT_ORGANIZATIONS must be/);
  assert.throws(() => every("*"), /EXCEPT_ORGANIZATIONS must be/);
  assert.throws(() => loadConfig({ ...env, SELFHOST_SESSION_GATE_ORGANIZATIONS: KEPT, SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS: KEPT }), /needs SELFHOST_SESSION_GATE_ORGANIZATIONS=\*/);
  assert.throws(() => loadConfig({ ...env, SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS: KEPT }), /needs/);
});

async function database(t: test.TestContext) {
  const db = new PGliteDatabase();
  await migrate(db);
  t.after(() => db.close());
  return db;
}

test("a new organization's workspace starts with its groups in the transaction that makes it; the backfill leaves exceptions alone", async (t) => {
  const db = await database(t);
  const config = every(KEPT);
  const setting = async (id: string) => (await db.query<{ default_audience: string }>("SELECT default_audience FROM workspace_session_audience WHERE workspace_id = $1 AND team_sync", [id])).rows[0]?.default_audience ?? null;
  const make = async (organizationId: string, options = newWorkspaceOptions(config)) => {
    const id = randomUUID();
    await db.query("INSERT INTO organizations(id,name) VALUES ($1,'fixture') ON CONFLICT DO NOTHING", [organizationId]);
    await db.transaction((tx) => insertWorkspace(tx, { id, organizationId, name: id, relaycastWorkspaceId: id, relaycastApiKeyCiphertext: "fixture" }, options));
    return id;
  };
  assert.equal(await setting(await make(randomUUID())), "all_teams");
  const kept = await make(KEPT);
  assert.equal(await setting(kept), null);
  const older = await make(randomUUID(), {});
  assert.deepEqual((await backfillTeamSync(db, teamSyncBackfillScope(config))).switched, [older]);
  assert.equal(await setting(older), "all_teams");
  assert.equal(await setting(kept), null);
});

test("once every organization was gated, startup refuses to send one back unless told so", async (t) => {
  const db = await database(t);
  const other = randomUUID();
  const refusal = (config: ReturnType<typeof loadConfig>, ended = false) => sessionGateRefusal(db, config, ended);
  // Nothing changes for an installation that never used *.
  assert.equal(await refusal(listing(KEPT)), null);
  assert.equal(await refusal(loadConfig(env)), null);
  assert.equal((await db.query("SELECT 1 FROM admin_audit_events")).rows.length, 0);

  assert.equal(await refusal(every(`${KEPT},${other}`)), null);
  assert.equal(await refusal(every(`${other},${KEPT}`)), null);
  assert.equal((await db.query("SELECT 1 FROM admin_audit_events")).rows.length, 1);
  assert.equal(await refusal(every(KEPT)), null);
  // Gated a moment ago: an exception again would open its sessions to every member.
  assert.match((await refusal(every(`${KEPT},${other}`)))!, /adds 1 organization/);
  for (const back of [listing(other), loadConfig(env)]) assert.match((await refusal(back))!, /direct reader/);
  assert.equal(await refusal(every(KEPT)), null);

  assert.equal(await refusal(listing(other), true), null);
  assert.equal(await refusal(listing(other)), null);
  assert.equal(await refusal(every()), null);
  assert.match((await refusal(listing(other)))!, /direct reader/);
});
