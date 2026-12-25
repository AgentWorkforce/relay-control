import assert from "node:assert/strict";
import test from "node:test";
import { deliveryFixture, verifyDeliveryAttempts, verifyDeliveryRebinding, verifyParticipantReprovision } from "./claude-chat-delivery-attempts.fixture.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
test("PostgreSQL Claude delivery concurrent claims and restart never repeat an uncertain dispatch",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyDeliveryAttempts(t, postgresUrl));
test("PostgreSQL Claude delivery receipts remain fenced across association generations",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyDeliveryRebinding(t, postgresUrl));
test("PostgreSQL Claude delivery fences survive participant deletion and same-actor reprovision",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyParticipantReprovision(t, postgresUrl));

test("PostgreSQL retains every Claude route invalidation trigger and limits updates to authority columns",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, async t => {
    const f = await deliveryFixture(t, postgresUrl);
    const rows = (await f.database.query<{ tgname: string; definition: string }>(
      "SELECT tgname,pg_get_triggerdef(oid) AS definition FROM pg_trigger WHERE NOT tgisinternal AND tgname LIKE 'claude_route_%' ORDER BY tgname")).rows;
    assert.deepEqual(rows.map(row => row.tgname), ["claude_route_clear_push_secret", "claude_route_grant_change",
      "claude_route_identity_change", "claude_route_membership_change", "claude_route_participant_change", "claude_route_workspace_change"]);
    for (const row of rows.filter(row => row.tgname !== "claude_route_clear_push_secret")) {
      assert.match(row.definition, /UPDATE OF/);
      assert.doesNotMatch(row.definition, /updated_at/);
    }
  });
