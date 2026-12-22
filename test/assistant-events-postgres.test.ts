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

const postgresUrl = process.env.TEST_DATABASE_URL;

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
      inboxes: {} as AssistantInboxes, webhookOrigins: ["https://hooks.test"],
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
