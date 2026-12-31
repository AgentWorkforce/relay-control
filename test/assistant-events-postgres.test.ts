import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import pg from "pg";
import { HostedAssistants } from "../src/assistants/hosted.js";
import type { AssistantInboxes } from "../src/assistants/inbox.js";
import { encryptSecret } from "../src/crypto.js";
import { PostgresDatabase } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { isolatedPostgresPool } from "./support/postgres.js";
import { ASSISTANT_RETENTION_MS, purgeAssistantRequests, retainedRequest } from "../src/assistants/retention.js";

const postgresUrl = process.env.TEST_DATABASE_URL;

test("real Postgres: retention is exactly 720 elapsed hours across daylight-saving changes",
  { skip: postgresUrl ? false : "TEST_DATABASE_URL is not set" }, async t => {
    const pool = new pg.Pool({ connectionString: postgresUrl, max: 1 });
    t.after(() => pool.end());
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      for (const zone of ["UTC", "America/New_York"]) {
        await client.query("SELECT set_config('TimeZone',$1,true)", [zone]);
        for (const clock of ["2026-11-20T17:00:00Z", "2026-03-20T16:00:00Z"]) {
          const cutoff = Date.parse(clock) - ASSISTANT_RETENTION_MS;
          // Substitute only the transaction clock, leaving the production cutoff
          // expression intact so this exercises historical DST transitions.
          const predicate = retainedRequest("r").replace("now()", "$1::timestamptz");
          const result = await client.query(`SELECT ${predicate} AS retained FROM
            (VALUES ($2::timestamptz),($3::timestamptz),($4::timestamptz)) r(created_at)`,
          [clock, new Date(cutoff - 1_800_000), new Date(cutoff), new Date(cutoff + 1)]);
          assert.deepEqual(result.rows.map(row => row.retained), [false, false, true], `${zone}, ${clock}`);
        }
      }
    } finally {
      await client.query("ROLLBACK");
      client.release();
    }
  });

test("real Postgres: retention workers partition bounded batches and retain recent content",
  { skip: postgresUrl ? false : "TEST_DATABASE_URL is not set", timeout: 90_000 }, async t => {
    const admin = new pg.Pool({ connectionString: postgresUrl, max: 1 });
    const schema = `assistant_retention_${randomUUID().replaceAll("-", "")}`;
    await admin.query(`CREATE SCHEMA "${schema}"`);
    const database = new PostgresDatabase(await isolatedPostgresPool(postgresUrl!, schema, 8));
    t.after(async () => {
      try { await database.close(); } finally {
        try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
      }
    });
    await migrate(database);
    const connection = randomUUID();
    await database.query(`INSERT INTO assistant_connections(scope,id,provider,binding_id,address)
      VALUES ('synthetic',$1,'grok-bot','test','synthetic@local')`, [connection]);
    await database.query(`INSERT INTO assistant_requests(scope,id,connection_id,thread_id,request_key,fingerprint,expires_at,question,created_at)
      SELECT 'synthetic',gen_random_uuid(),$1,$1,n::text,'synthetic',now()-interval '1 day','old synthetic text',now()-interval '31 days'
      FROM generate_series(1,1001) n`, [connection]);
    const fresh = randomUUID();
    await database.query(`INSERT INTO assistant_requests(scope,id,connection_id,thread_id,request_key,fingerprint,expires_at,question)
      VALUES ('synthetic',$1,$2,$1,'fresh','synthetic',now()+interval '1 hour','recent synthetic text')`, [fresh, connection]);
    const counts = await Promise.all([purgeAssistantRequests(database), purgeAssistantRequests(database), purgeAssistantRequests(database)]);
    assert.equal(counts.reduce((a, b) => a + b, 0), 1001);
    assert.ok(counts.every(count => count <= 500));
    assert.deepEqual((await database.query("SELECT id,question FROM assistant_requests")).rows,
      [{ id: fresh, question: "recent synthetic text" }]);
    // now() is stable in this transaction: prove the exact boundary is exclusive.
    await database.transaction(async tx => {
      await tx.query("UPDATE assistant_requests SET created_at=now()-interval '30 days' WHERE id=$1", [fresh]);
      assert.equal((await tx.query(`SELECT 1 FROM assistant_requests WHERE ${retainedRequest()}`)).rows.length, 0);
    });
    assert.equal(await purgeAssistantRequests(database), 1);
    assert.equal(await purgeAssistantRequests(database), 0);
  });

test("real Postgres: two replicas share the webhook outbox without duplicates or early expiry",
  { skip: postgresUrl ? false : "TEST_DATABASE_URL is not set (concurrent outbox proof)", timeout: 90_000 }, async t => {
    const admin = new pg.Pool({ connectionString: postgresUrl, max: 1 });
    const schema = `assistant_events_${randomUUID().replaceAll("-", "")}`;
    await admin.query(`CREATE SCHEMA "${schema}"`);
    const database = new PostgresDatabase(await isolatedPostgresPool(postgresUrl!, schema, 8));
    t.after(async () => {
      try { await database.close(); } finally {
        try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
      }
    });
    await migrate(database);
    const user = randomUUID(), org = randomUUID(), workspace = randomUUID(), app = randomUUID();
    const active = { id: "test-key", key: Buffer.alloc(32, 7) }, secret = `whsec_${Buffer.alloc(32, 3).toString("base64")}`;
    await database.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Owner')", [user, `${user}@example.test`]);
    await database.query("INSERT INTO organizations(id,name) VALUES ($1,'Org')", [org]);
    await database.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
      VALUES ($1,$2,'W',$3,'x')`, [workspace, org, `rc-${workspace}`]);
    await database.query(`INSERT INTO assistant_apps(id,organization_id,workspace_id,created_by,name,environment,key_hash,webhook_ciphertext)
      VALUES ($1,$2,$3,$4,'CRM','test','hash',$5)`,
    [app, org, workspace, user, encryptSecret(JSON.stringify({ url: "https://hooks.test/x", secret }), active)]);
    for (let index = 0; index < 65; index++) {
      const id = randomUUID();
      await database.query(`INSERT INTO assistant_events(id,app_id,type,subject_id,payload,next_attempt_at)
        VALUES ($1,$2,'request.expired',$1,$3,now()+make_interval(secs => $4))`, [id, app, JSON.stringify({ id }), index < 60 ? -1 : 3600]);
    }
    const sent: string[] = [];
    const replica = () => new HostedAssistants({ database, keyring: { active }, publicOrigin: "https://control.test", pageOrigin: "https://control.test",
      inboxes: {} as AssistantInboxes, webhookOrigins: ["https://hooks.test"], partnerWorkspaces: [workspace],
      fetchImpl: (async (_url: string, init: RequestInit) => {
        sent.push(new Headers(init.headers).get("webhook-id")!);
        await new Promise(resolve => setTimeout(resolve, 5));
        return new Response(null, { status: 204 });
      }) as unknown as typeof fetch });
    const replicas = [replica(), replica(), replica()];
    for (let round = 0; round < 8 && sent.length < 60; round++) await Promise.all(replicas.map(item => item.deliver()));
    assert.equal(sent.length, 60);
    assert.equal(new Set(sent).size, 60);
    assert.equal((await Promise.all(replicas.map(item => item.deliver()))).reduce((a, b) => a + b), 0);
  });
