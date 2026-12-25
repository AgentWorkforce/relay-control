import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { deliveryFixture, verifyDeliveryAttempts, verifyDeliveryDeferral, verifyDeliveryRebinding, verifyParticipantReprovision } from "./claude-chat-delivery-attempts.fixture.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
test("PostgreSQL certain non-delivery backs off without ACK and fences the old attempt",
  {skip:!postgresUrl?"TEST_DATABASE_URL is not set":false},t=>verifyDeliveryDeferral(t,postgresUrl));
test("PostgreSQL Claude delivery concurrent claims and restart never repeat an uncertain dispatch",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyDeliveryAttempts(t, postgresUrl));
test("PostgreSQL Claude delivery receipts remain fenced across association generations",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyDeliveryRebinding(t, postgresUrl));
test("PostgreSQL Claude delivery fences survive participant deletion and same-actor reprovision",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyParticipantReprovision(t, postgresUrl));

test("PostgreSQL retains every Claude route invalidation trigger and limits updates to authority columns",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, async t => {
    const f = await deliveryFixture(t, postgresUrl);
    await t.test("0176 restores the caller's lock timeout before subsequent migrations and grants", async () => {
      const sql = await readFile(new URL("../migrations/0176_claude_chat_delivery_attempts.sql", import.meta.url), "utf8");
      await f.database.transaction(async tx => {
        // Replay only 0176 against empty copies of its dependencies, without touching the fixture's routes.
        const schema = "claude_replay_" + randomUUID().replaceAll("-", "");
        await tx.exec("SAVEPOINT replay");
        await tx.exec(`CREATE SCHEMA ${schema}`);
        for (const table of ["users", "workspaces", "hosted_relay_participants", "mcp_oauth_grants",
          "mcp_chat_identities", "organization_memberships"]) {
          await tx.exec(`CREATE TABLE ${schema}.${table} (LIKE ${table} INCLUDING INDEXES)`);
        }
        await tx.exec(`SET LOCAL search_path TO ${schema}`);
        await tx.exec("SAVEPOINT before_0176");
        for (const prior of ["0", "735ms", "30s"]) {
          await tx.query("SELECT set_config('lock_timeout', $1, true)", [prior]);
          const expected=prior==="0"||prior==="30s"?"1s":prior;
          await tx.exec(sql.replace("CREATE TABLE claude_chat_delivery_attempts",`IF current_setting('lock_timeout') <> '${expected}' THEN
            RAISE EXCEPTION '0176 effective lock timeout was not capped correctly'; END IF;
            CREATE TABLE claude_chat_delivery_attempts`));
          assert.equal((await tx.query("SHOW lock_timeout")).rows[0]!.lock_timeout, prior);
          await tx.exec("ROLLBACK TO SAVEPOINT before_0176");
        }
        await tx.exec("ROLLBACK TO SAVEPOINT replay");
      });
    });
    assert.equal((await f.database.query("SELECT 1 FROM pg_indexes WHERE schemaname=current_schema() AND indexname='claude_chat_delivery_attempts_participant_idx'")).rows.length,1);
    assert.equal((await f.database.query("SELECT 1 FROM pg_indexes WHERE schemaname=current_schema() AND indexname IN ('claude_chat_delivery_attempts_workspace_idx','claude_chat_routes_workspace_idx')")).rows.length,2);
    const rows = (await f.database.query<{ tgname: string; definition: string }>(
      `SELECT t.tgname, pg_get_triggerdef(t.oid) AS definition
         FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
        WHERE c.relnamespace = current_schema()::regnamespace
          AND NOT t.tgisinternal AND starts_with(t.tgname, 'claude_route_')
        ORDER BY t.tgname`)).rows;
    assert.deepEqual(rows.map(row => row.tgname), ["claude_route_clear_push_secret", "claude_route_grant_change",
      "claude_route_identity_change", "claude_route_membership_change", "claude_route_participant_change", "claude_route_workspace_change"]);
    for (const row of rows.filter(row => row.tgname !== "claude_route_clear_push_secret")) {
      assert.match(row.definition, /UPDATE OF/);
      assert.doesNotMatch(row.definition, /updated_at/);
    }
  });
