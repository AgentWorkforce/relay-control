import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { PostgresDatabase, type SqlExecutor } from "../src/database.js";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { request, type JsonResponse } from "./support/harness.js";
import { isolatedPostgresPool } from "./support/postgres.js";

const postgresUrl = process.env.TEST_DATABASE_URL;

test("claim completion refuses when a concurrent policy disable commits first", {
  skip: !postgresUrl && "TEST_DATABASE_URL is not set (claim completion uses independent PostgreSQL connections)",
  timeout: 60_000,
}, async (t) => {
  const admin = new pg.Pool({ connectionString: postgresUrl, max: 1 });
  const schema = `claim_race_${randomUUID().replaceAll("-", "")}`;
  let pauseCommit: ((tx: SqlExecutor) => Promise<void>) | undefined;

  class ClaimRaceDatabase extends PostgresDatabase {
    override transaction<T>(run: (tx: SqlExecutor) => Promise<T>, signal?: AbortSignal): Promise<T> {
      const pause = pauseCommit;
      pauseCommit = undefined;
      return super.transaction(async (tx) => {
        const result = await run(tx);
        await pause?.(tx);
        return result;
      }, signal);
    }
  }

  const env = await (async () => {
    try {
      await admin.query(`CREATE SCHEMA "${schema}"`);
      const pool = await isolatedPostgresPool(postgresUrl!, schema, 2);
      return await copilotDesktopSetup(t, {}, undefined, {}, new ClaimRaceDatabase(pool));
    } finally {
      t.after(async () => {
        try {
          await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
        } finally {
          await admin.end();
        }
      });
    }
  })();

  const cookie = await env.browserSession();
  const base = `/api/v1/workspaces/${env.workspaceId}/delegates`;
  const browser = (suffix: string, method: string, body: object) =>
    request(env.origin, `/cloud${base}/${suffix}`, { method, body, cookie, headers: { origin: env.origin } });
  const started = await browser("claims", "POST", {});
  assert.equal(started.status, 201, started.raw);
  const agent = env.world.addAgent("claim-race-agent");
  const claim = async () => (await env.database.query(
    "SELECT * FROM delegation_claims WHERE id = $1", [started.body.claim_id],
  )).rows[0];
  const pendingClaim = await claim();
  assert.ok(pendingClaim);

  let paused!: (pid: number) => void;
  const policyWritten = new Promise<number>(resolve => { paused = resolve; });
  let resume!: () => void;
  const mayCommit = new Promise<void>(resolve => { resume = resolve; });
  pauseCommit = async (tx) => {
    const { rows } = await tx.query<{ pid: number }>("SELECT pg_backend_pid() AS pid");
    paused(rows[0]!.pid);
    await mayCommit;
  };

  const disabling = browser("policy", "PUT", { delegation_enabled: false });
  let completing: Promise<JsonResponse> | undefined;
  try {
    const policyPid = await Promise.race([
      policyWritten,
      disabling.then(response => { throw new Error(`Policy request returned before the commit barrier: ${response.raw}`); }),
    ]);
    completing = request(env.origin, `${base}/claims/complete`, {
      method: "POST",
      body: { code: started.body.code, agent_id: agent.id, agent_token: agent.token },
    });
    // Confirm the real completion transaction is waiting for the policy
    // writer's row lock before allowing the disabling transaction to commit.
    let blocked = false;
    for (let attempt = 0; attempt < 200 && !blocked; attempt += 1) {
      const { rows } = await admin.query<{ blocked: boolean }>(
        `SELECT EXISTS (
           SELECT 1 FROM pg_stat_activity
            WHERE datname = current_database() AND wait_event_type = 'Lock'
              AND query LIKE 'SELECT delegation_enabled,%'
              AND $1::int = ANY(pg_blocking_pids(pid))
         ) AS blocked`,
        [policyPid],
      );
      blocked = rows[0]!.blocked;
      if (!blocked) await delay(25);
    }
    assert.equal(blocked, true, "claim completion must wait on the disabling policy writer");
  } finally {
    resume();
    await Promise.allSettled(completing ? [disabling, completing] : [disabling]);
  }

  const disabled = await disabling;
  assert.equal(disabled.status, 200, disabled.raw);
  assert.equal(disabled.body.delegation_enabled, false);
  assert.ok(completing);
  const refused = await completing;
  assert.equal(refused.status, 403, refused.raw);
  assert.deepEqual(refused.body, { error: "Delegation is off for this workspace", code: "not_enabled" });
  assert.deepEqual(await claim(), pendingClaim);
  assert.deepEqual((await env.database.query(
    "SELECT delegation_enabled FROM delegation_policies WHERE workspace_id = $1", [env.workspaceId],
  )).rows, [{ delegation_enabled: false }]);
  assert.deepEqual((await env.database.query(
    "SELECT agent_id FROM delegation_agent_bindings WHERE workspace_id = $1", [env.workspaceId],
  )).rows, []);
  assert.deepEqual((await env.database.query(
    "SELECT event FROM delegation_audit_events WHERE workspace_id = $1 ORDER BY id", [env.workspaceId],
  )).rows, [{ event: "policy.updated" }]);
});
