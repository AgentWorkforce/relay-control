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

test("an ending setting nobody defined, or everyone-direct next to a list, stops startup", () => {
  const ended = (value: string, organizations: string) =>
    loadConfig({ ...env, SELFHOST_SESSION_GATE_EVERY_ENDED: value, SELFHOST_SESSION_GATE_ORGANIZATIONS: organizations });
  for (const organizations of ["", "*", KEPT]) {
    for (const value of ["TRUE", "true ", "1", "false", "everyone"]) assert.throws(() => ended(value, organizations), /must be true or everyone-direct/);
  }
  for (const organizations of ["*", KEPT]) assert.throws(() => ended("everyone-direct", organizations), /must be empty/);
  assert.equal(ended("everyone-direct", " ").sessionGate, null);
  assert.equal(ended("", KEPT).sessionGate!.unlistedUnavailable, undefined);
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

type Ended = "true" | "everyone-direct";
const targets = async (db: PGliteDatabase) =>
  (await db.query<{ target: string }>("SELECT target FROM admin_audit_events WHERE action = 'installation.session_gate' ORDER BY created_at")).rows.map((row) => row.target);

test("once every organization was gated, startup refuses to send one back unless told so", async (t) => {
  const db = await database(t);
  const [A, B, C] = [KEPT, randomUUID(), randomUUID()];
  const start = (config: ReturnType<typeof loadConfig>, ended?: Ended) => sessionGateRefusal(db, config, { ended, record: true });
  // Nothing changes for an installation that never gated anyone.
  assert.equal(await start(loadConfig(env)), null);
  assert.deepEqual(await targets(db), []);

  assert.equal(await start(every(`${A},${B}`)), null);
  assert.equal(await start(every(`${B},${A}`)), null);
  assert.equal((await targets(db)).length, 1);
  assert.equal(await start(every(A)), null);
  // Gated a moment ago: an exception again would open its sessions to every member.
  assert.match((await start(every(`${A},${B}`)))!, /names 1 organization/);
  for (const back of [listing(B), loadConfig(env)]) assert.match((await start(back))!, /direct reader/);
  assert.equal(await start(every(A)), null);

  // Ending the gate on purpose, for everyone: the record starts afresh.
  assert.equal(await start(loadConfig(env), "everyone-direct"), null);
  assert.deepEqual((await targets(db)).at(-1), "list");
  assert.equal(await start(listing(`${B},${C}`)), null);
  // And the way back up is checked against that list.
  assert.match((await start(every(B)))!, /names 1 organization/);
  assert.equal(await start(every()), null);
  assert.match((await start(listing(B)))!, /direct reader/);
});

test("* stays recorded under a list, so taking the setting away never opens the direct reader", async (t) => {
  const db = await database(t);
  const [excepted, B, C] = [KEPT, randomUUID(), randomUUID()];
  const start = (config: ReturnType<typeof loadConfig>, ended?: Ended) => sessionGateRefusal(db, config, { ended, record: true });
  assert.equal(await start(every(`${excepted},${C}`)), null);
  for (const list of [`${B},${excepted}`, B]) assert.equal(await start(listing(list), "true"), null);
  for (const back of [listing(B), listing(`${B},${excepted}`), loadConfig(env)]) assert.match((await start(back))!, /direct reader/);
  assert.match((await start(listing(B)))!, /keep it set/);
  // It was on the list meanwhile, so it is an exception no longer. The other one still may be.
  assert.match((await start(every(`${excepted},${C}`)))!, /names 1 organization/);
  assert.equal(await start(every(C)), null);
  assert.deepEqual((await targets(db)).at(-1), `every except ${C}`);
});

test("a blank list opens nothing and leaves the record alone, with the setting or without it", async (t) => {
  const db = await database(t);
  const listed = randomUUID();
  const blank = (record: boolean, ended?: Ended) => sessionGateRefusal(db, listing(" "), { ended, record });
  // Nobody was ever gated: a leftover setting is harmless.
  assert.equal(await blank(true, "true"), null);
  assert.deepEqual(await targets(db), []);
  for (const [config, ended, recorded] of [[listing(listed), "true", `list ${listed}`], [every(), undefined, "every"], [listing(listed), "true", "every"]] as const) {
    assert.equal(await sessionGateRefusal(db, config, { ended, record: true }), null);
    for (const record of [false, true]) {
      for (const setting of [undefined, "true"] as const) assert.match((await blank(record, setting))!, /direct reader|read all their sessions/);
      assert.match((await blank(record))!, /everyone-direct for one start/);
    }
    assert.deepEqual((await targets(db)).at(-1), recorded);
  }
  assert.equal(await blank(true, "everyone-direct"), null);
  // Ended on purpose: nothing is left to open, so neither value matters any more.
  for (const ended of [undefined, "true", "everyone-direct"] as const) assert.equal(await blank(true, ended), null);
  assert.deepEqual((await targets(db)).at(-1), "list");
});

test("an installation that only ever used a list: shortening it works, losing it does not, ending it takes everyone-direct", async (t) => {
  const db = await database(t);
  const [A, B] = [randomUUID(), randomUUID()];
  const start = (config: ReturnType<typeof loadConfig>, ended?: Ended) => sessionGateRefusal(db, config, { ended, record: true });
  // Never gated anyone: starts, and records nothing.
  for (const config of [loadConfig(env), listing("")]) assert.equal(await start(config), null);
  assert.deepEqual(await targets(db), []);
  const recorded = `list ${[A, B].sort().join(",")}`;
  for (const list of [`${A},${B}`, A, B]) assert.equal(await start(listing(list)), null);
  for (const config of [loadConfig(env), listing(""), listing(" ")]) assert.match((await start(config))!, /is empty, but 2 organization\(s\)/);
  assert.deepEqual(await targets(db), [recorded]);
  assert.equal(await start(loadConfig(env), "everyone-direct"), null);
  assert.deepEqual(await targets(db), [recorded, "list"]);
  // Once is enough: the next start needs no setting.
  assert.equal(await start(loadConfig(env)), null);
});

test("an organization that was listed cannot become an exception to *, even after it left the list", async (t) => {
  const db = await database(t);
  const [listed, dropped, never] = [randomUUID(), randomUUID(), randomUUID()];
  const start = (config: ReturnType<typeof loadConfig>, ended?: Ended) => sessionGateRefusal(db, config, { ended, record: true });
  assert.equal(await start(listing(`${listed},${dropped}`)), null);
  // Taking one off a list stays the operator's own step, as before.
  assert.equal(await start(listing(listed)), null);
  for (const id of [listed, dropped]) assert.match((await start(every(`${id},${never}`)))!, /names 1 organization/);
  assert.deepEqual(await targets(db), [`list ${[listed, dropped].sort().join(",")}`]);
  assert.equal(await start(every(never)), null);
  assert.deepEqual((await targets(db)).at(-1), `every except ${never}`);
});

test("asking without recording leaves nothing behind, so the configuration before it still starts", async (t) => {
  const db = await database(t);
  assert.equal(await sessionGateRefusal(db, every(), { record: false }), null);
  assert.deepEqual(await targets(db), []);
  assert.equal(await sessionGateRefusal(db, listing(KEPT), { record: true }), null);
  assert.match((await sessionGateRefusal(db, every(KEPT), { record: false }))!, /names 1 organization/);
});

test("a replica that waited for another's record sorts after it", async (t) => {
  const db = await database(t);
  // PGlite has one connection, so what the other replica commits during the wait is written by the lock query itself.
  const waited = { transaction: (run: Parameters<PGliteDatabase["transaction"]>[0]) => db.transaction((tx) => run({
    query: async (sql: string, params?: unknown[]) => {
      const result = await tx.query(sql, params);
      if (sql.includes("pg_advisory_xact_lock")) {
        await tx.query("SELECT pg_sleep(0.02)");
        await tx.query(`INSERT INTO admin_audit_events (id, actor_kind, actor_id, action, target, created_at)
          VALUES ($1, 'service', 'relay-control', 'installation.session_gate', $2, clock_timestamp())`, [randomUUID(), `every except ${KEPT}`]);
      }
      return result;
    },
  } as typeof tx)) } as unknown as PGliteDatabase;
  assert.equal(await sessionGateRefusal(waited, every(), { record: true }), null);
  assert.deepEqual(await targets(db), [`every except ${KEPT}`, "every"]);
  assert.match((await sessionGateRefusal(db, every(KEPT), { record: true }))!, /names 1 organization/);
});
