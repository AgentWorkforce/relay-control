import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { updateMessagingPolicy } from "../src/messaging/messaging-scope.js";
import {
  syncWorkspaceMessagingPolicy, type EnginePushResult, type MessagingPolicyEngine, type MessagingPolicyPushBody,
} from "../src/messaging/messaging-policy-sync.js";
import { isolatedPostgresPool } from "./support/postgres.js";

// The sync worker's replica lease (docs/messaging-scope.md, "Sync to the
// engine"): two Control replicas checking one workspace at once push it once.
// PGlite has one connection, so only a real server shows the claim is atomic.

const postgresUrl = process.env.TEST_DATABASE_URL;
const options = { skip: postgresUrl ? false : "TEST_DATABASE_URL is not set (messaging policy sync lease)", timeout: 90_000 };

async function setup(t: TestContext) {
  const admin = new pg.Pool({ connectionString: postgresUrl, max: 1 });
  const schema = `messaging_sync_${randomUUID().replaceAll("-", "")}`;
  await admin.query(`CREATE SCHEMA "${schema}"`);
  const database = new PostgresDatabase(await isolatedPostgresPool(postgresUrl!, schema, 6));
  t.after(async () => {
    try { await database.close(); } finally {
      try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
    }
  });
  await migrate(database);
  const store = new ControlPlaneStore(database, { active: { id: "test", key: Buffer.alloc(32, 5) } }, 0, { tenancy: "multi" });
  const org = await store.createOrganization({ name: "Tenant", ownerEmail: "owner@example.test", ownerName: "Owner" });
  const workspace = await store.createWorkspace({ organizationId: org.id, name: "Alpha", relaycastApiKey: "fake-alpha", relaycastWorkspaceId: "rw_alpha" });
  return { database, org, workspace };
}

test("real Postgres: two replicas syncing one workspace at once push it once", options, async (t) => {
  const env = await setup(t);
  await updateMessagingPolicy(env.database, {
    workspaceId: env.workspace.id, organizationId: env.org.id, actor: { kind: "bootstrap" }, mode: "audit",
  });
  const pushed: MessagingPolicyPushBody[] = [];
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const engine: MessagingPolicyEngine = {
    async put(_id, body): Promise<EnginePushResult> {
      pushed.push(body);
      await held;
      return { kind: "ok", generation: body.generation, replayed: false };
    },
    async get() { return { kind: "ok", generation: pushed.at(-1)?.generation ?? 0, mode: pushed.at(-1)?.mode ?? "off" }; },
    async workspaceForKey() { return { kind: "ok", relaycastWorkspaceId: "rw_alpha" }; },
  };
  const deps = {
    database: env.database, engine, gateOnly: false,
    binding: async () => ({ relaycastWorkspaceId: "rw_alpha", relaycastApiKey: "fake-alpha" }),
  };
  const first = syncWorkspaceMessagingPolicy(deps, env.workspace.id);
  // Wait until the first replica holds the lease and is inside the engine call.
  for (let i = 0; i < 200 && pushed.length === 0; i++) await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(pushed.length, 1);
  const second = await syncWorkspaceMessagingPolicy(deps, env.workspace.id);
  assert.equal(second, "busy");
  release();
  assert.equal(await first, "pushed");
  assert.equal(pushed.length, 1);
  const { rows: [row] } = await env.database.query<{ acked_generation: string; lease_until: Date | null }>(
    "SELECT acked_generation::text AS acked_generation, lease_until FROM workspace_messaging_policy_sync WHERE workspace_id = $1",
    [env.workspace.id],
  );
  assert.equal(Number(row!.acked_generation), pushed[0]!.generation);
  assert.equal(row!.lease_until, null);
  // Nothing changed since: a later check is current, with no further push.
  assert.equal(await syncWorkspaceMessagingPolicy(deps, env.workspace.id), "current");
  assert.equal(pushed.length, 1);
});

test("real Postgres: a write from a replica whose lease was taken over is refused", options, async (t) => {
  const env = await setup(t);
  await updateMessagingPolicy(env.database, {
    workspaceId: env.workspace.id, organizationId: env.org.id, actor: { kind: "bootstrap" }, mode: "enforce",
  });
  let entered!: () => void;
  const inside = new Promise<void>((resolve) => { entered = resolve; });
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const engine: MessagingPolicyEngine = {
    async put(_id, body): Promise<EnginePushResult> {
      entered();
      await held;
      return { kind: "ok", generation: body.generation, replayed: false };
    },
    async get() { return { kind: "ok", generation: 0, mode: "off" }; },
    async workspaceForKey() { return { kind: "ok", relaycastWorkspaceId: "rw_alpha" }; },
  };
  const deps = {
    database: env.database, engine, gateOnly: false,
    binding: async () => ({ relaycastWorkspaceId: "rw_alpha", relaycastApiKey: "fake-alpha" }),
  };
  const slow = syncWorkspaceMessagingPolicy(deps, env.workspace.id);
  await inside;
  // The lease ran out and another replica holds the workspace now.
  const other = randomUUID();
  await env.database.query(
    "UPDATE workspace_messaging_policy_sync SET lease_id = $2, lease_until = now() + interval '1 minute' WHERE workspace_id = $1",
    [env.workspace.id, other]);
  release();
  await slow;
  const { rows: [row] } = await env.database.query<{ acked_generation: string | null; lease_id: string }>(
    "SELECT acked_generation::text AS acked_generation, lease_id::text AS lease_id FROM workspace_messaging_policy_sync WHERE workspace_id = $1",
    [env.workspace.id]);
  assert.equal(row!.acked_generation, null, "the stale holder's acknowledgement is not written");
  assert.equal(row!.lease_id, other, "nor is the new holder's lease released");
});
