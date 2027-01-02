import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import pg from "pg";
import { PostgresDatabase, type SqlExecutor } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { queueMemberLaunchRetirementsIn } from "../src/mcp/launch-retirement.js";
import { settleLaunchesForNode } from "../src/mcp/relay-spawn.js";
import { isolatedPostgresPool } from "./support/postgres.js";

const postgresUrl = process.env.TEST_DATABASE_URL;

// A Desktop receipt read records readiness for an unpolled launch while its
// launcher's membership is being removed. Removal deletes the membership row
// and then queues the launch's retirement (a key-share lock on the launch).
// Settlement locked the launch first and the membership second, so the two
// could deadlock and PostgreSQL could roll the removal back. Settlement now
// takes the membership first: the removal waits for it, then commits.
test("settling a launch on a receipt read never deadlocks a concurrent membership removal",
  { skip: !postgresUrl, timeout: 60_000 }, async t => {
    const admin = new pg.Pool({ connectionString: postgresUrl, max: 1 });
    const schema = `receipt_settle_${randomUUID().replaceAll("-", "")}`;
    await admin.query(`CREATE SCHEMA "${schema}"`);
    const pool = await isolatedPostgresPool(postgresUrl!, schema, 4);
    const database = new PostgresDatabase(pool);
    t.after(async () => {
      try { await database.close(); } finally {
        try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
      }
    });
    await migrate(database);
    const person = { userId: randomUUID(), organizationId: randomUUID(), workspaceId: randomUUID() };
    const owner = randomUUID();
    for (const id of [person.userId, owner]) {
      await database.query("INSERT INTO users(id,email,name) VALUES($1,$2,'Fixture')", [id, `${id}@fixture.test`]);
    }
    await database.query("INSERT INTO organizations(id,name) VALUES($1,'Fixture')", [person.organizationId]);
    await database.query(`INSERT INTO organization_memberships(organization_id,user_id,role) VALUES($1,$2,'owner'),($1,$3,'member')`,
      [person.organizationId, owner, person.userId]);
    await database.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
      VALUES($1,$2,'Fixture','relay-test','x')`, [person.workspaceId, person.organizationId]);
    const spawnId = randomUUID();
    const invocation = `inv_${randomUUID()}`;
    await database.query(`INSERT INTO relay_spawns
      (id,workspace_id,user_id,authority_hash,relaycast_workspace_id,actor_id,idempotency_hash,request_hash,
        agent_name,cli,node_id,state,invocation_id,audit)
      VALUES ($1,$2,$3,'private','relay-test','launcher',$4,'request','worker','codex','node','accepted',$5,'[]')`,
    [spawnId, person.workspaceId, person.userId, randomUUID(), invocation]);

    // Settlement pauses once it holds the launch row, so the removal runs in between.
    let release!: () => void, locked!: () => void, paused = false;
    const gate = new Promise<void>(resolve => { release = resolve; });
    const holding = new Promise<void>(resolve => { locked = resolve; });
    const gated = {
      query: database.query.bind(database),
      transaction: <T>(run: (tx: SqlExecutor) => Promise<T>) => database.transaction(tx => run({
        exec: sql => tx.exec(sql),
        query: async <R extends Record<string, unknown>>(sql: string, parameters?: unknown[]) => {
          const result = await tx.query<R>(sql, parameters);
          if (!paused && sql.includes("FOR UPDATE OF s")) {
            paused = true;
            locked();
            await gate;
          }
          return result;
        },
      })),
    };
    const settling = settleLaunchesForNode({
      database: gated,
      client: {
        getRelayInvocation: async () => ({ id: invocation, status: "completed", callerId: "launcher", requesterAgentId: null,
          requesterName: null, nodeId: "node", name: "worker", spawned: true, ready: true, taskUnconfirmed: false,
          errorCode: null, errorDetailsCode: null }),
        getSpawnedAgent: async () => ({ id: "worker-id", name: "worker", address: "worker@node", status: "online", kind: "agent",
          persona: null, lastSeen: null, metadata: { fleet: { invocation_id: invocation, node_id: "node" } },
          originNodeId: "node" }) as never,
      } as never,
      workspaceKey: "rk_test",
      scope: { workspaceId: person.workspaceId, userId: person.userId, relaycastWorkspaceId: "relay-test" },
      nodeId: "node",
      invocations: [invocation],
    });
    await holding;

    const store = new ControlPlaneStore(database, { active: { id: "test", key: Buffer.alloc(32, 5) } }, 0);
    const removal = store.deleteMembership(person.organizationId, person.userId,
      (tx, member) => queueMemberLaunchRetirementsIn(tx, member)).then(() => "committed", (error: Error) => error.message);
    // The removal is now waiting on a lock settlement holds.
    for (let i = 0; ; i++) {
      const waiting = (await admin.query<{ n: string }>("SELECT count(*) AS n FROM pg_locks WHERE NOT granted")).rows[0]!.n;
      if (Number(waiting) > 0) break;
      assert.ok(i < 200, "the removal never waited on settlement");
      await delay(25);
    }
    // Let it wait past nothing: settlement then asks for what it still needs.
    await delay(200);
    release();

    assert.equal(await removal, "committed");
    await settling;
    const member = await database.query("SELECT 1 FROM organization_memberships WHERE organization_id=$1 AND user_id=$2",
      [person.organizationId, person.userId]);
    assert.equal(member.rows.length, 0, "the membership removal committed");
    assert.equal((await database.query("SELECT 1 FROM relay_spawn_retirements WHERE spawn_id=$1", [spawnId])).rows.length, 1,
      "the launch is queued for retirement");
  });
