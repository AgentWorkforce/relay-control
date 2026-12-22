import assert from "node:assert/strict";
import test from "node:test";
import { providerEventDeliveredToGrant } from "../src/mcp/chatgpt-events/provider-read.js";
import { PGliteDatabase } from "./support/harness.js";

test("provider read fallback pins event and subscription to the same grant, user and workspace", async t => {
  const database = new PGliteDatabase();
  t.after(() => database.close());
  await database.exec(`
    CREATE TABLE workspaces (id text, organization_id text, relaycast_workspace_id text);
    INSERT INTO workspaces VALUES ('workspace','org','relay');
    CREATE TABLE mcp_oauth_grants (id text, user_id text, workspace_id text, revoked_at timestamptz, chatgpt_events boolean, agent_remote_id text, organization_id text DEFAULT 'org');
    CREATE TABLE hosted_relay_participants (id text, user_id text, workspace_id text, relaycast_workspace_id text, agent_remote_id text, chat_grant_id text);
    CREATE TABLE mcp_chat_events (id text, grant_id text, participant_id text, payload jsonb, provider_relay_workspace_id text, relay_workspace_id text, withheld_after_move_at timestamptz, provider_delivered_at timestamptz);
    CREATE TABLE mcp_chat_event_subscriptions (id text, grant_id text, participant_id text, event_name text);
    CREATE TABLE mcp_chat_event_deliveries (event_id text, subscription_id text, attempts int DEFAULT 1, disposition text,
      send_started_at timestamptz DEFAULT now(), status text DEFAULT 'pending');
    INSERT INTO mcp_oauth_grants VALUES ('grant-A','user','workspace',NULL,true,'remote'), ('grant-B','user','workspace',NULL,true,'remote');
    INSERT INTO hosted_relay_participants VALUES ('actor','user','workspace','relay','remote',NULL);
    INSERT INTO mcp_chat_event_subscriptions VALUES ('sub-A','grant-A','actor','github.issue'), ('sub-B','grant-B','actor','github.issue');
    INSERT INTO mcp_chat_events VALUES ('provider','grant-A','actor','{"name":"github.issue"}','relay'),
      ('dm','grant-A','actor','{"name":"relay.message"}',NULL), ('channel','grant-A','actor','{"name":"relay.channel_message"}',NULL),
      ('unselected','grant-A','actor','{"name":"github.branch"}',NULL);
    INSERT INTO mcp_chat_event_deliveries (event_id,subscription_id) VALUES ('provider','sub-A'), ('dm','sub-A'), ('channel','sub-A');
  `);
  const scope = { grantId: "grant-A", userId: "user", workspaceId: "workspace", relayWorkspaceId: "relay" };
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), true);
  await database.query("UPDATE mcp_chat_events SET provider_relay_workspace_id = NULL WHERE id = 'provider'");
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), false, "an unknown original Relay workspace is not inferred from a mutable participant");
  await database.query("UPDATE mcp_chat_events SET provider_relay_workspace_id = 'relay' WHERE id = 'provider'");
  await database.query("UPDATE mcp_chat_event_deliveries SET send_started_at = NULL WHERE event_id = 'provider'");
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), false, "inherited attempts without this row's dispatch open nothing");
  await database.query("UPDATE mcp_chat_event_deliveries SET status = 'delivered' WHERE event_id = 'provider'");
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), true, "legacy delivered status is independent positive send evidence");
  await database.query("UPDATE mcp_chat_event_deliveries SET disposition = 'handed_over' WHERE event_id = 'provider'");
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), false, "a handover marker cannot become a send receipt");
  await database.query("UPDATE mcp_chat_event_deliveries SET disposition = NULL WHERE event_id = 'provider'");
  for (const patch of ["chat_grant_id = 'grant-A'", "agent_remote_id = 'sibling'"]) {
    await database.query(`UPDATE hosted_relay_participants SET ${patch}`);
    assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), false, "only the event's approved default addressee qualifies");
    await database.query("UPDATE hosted_relay_participants SET chat_grant_id = NULL, agent_remote_id = 'remote'");
  }
  await database.query("UPDATE mcp_oauth_grants SET agent_remote_id = NULL WHERE id = 'grant-A'");
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), false, "an unknown approved agent opens nothing");
  await database.query("UPDATE mcp_oauth_grants SET agent_remote_id = 'remote' WHERE id = 'grant-A'");
  await database.query("UPDATE mcp_chat_event_deliveries SET status = 'pending', send_started_at = now() WHERE event_id = 'provider'");
  await database.query("UPDATE mcp_chat_event_deliveries SET attempts = 0 WHERE event_id = 'provider'");
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), false, "an unattempted queue row never opens an event");
  await database.query("UPDATE mcp_chat_event_deliveries SET attempts = 1, disposition = 'handed_over' WHERE event_id = 'provider'");
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), false, "handed-over attempts never open an event");
  await database.query("UPDATE mcp_chat_event_deliveries SET disposition = NULL WHERE event_id = 'provider'");
  await database.query("UPDATE mcp_chat_event_subscriptions SET participant_id = 'moved' WHERE id = 'sub-A'");
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), false, "a moved subscription cannot open its former inbox's event");
  await database.query("UPDATE mcp_chat_event_subscriptions SET participant_id = 'actor' WHERE id = 'sub-A'");
  for (const event of ["dm", "channel", "unselected", "missing"]) assert.equal(await providerEventDeliveredToGrant(database, event, scope), false);
  for (const changed of [{ grantId: "grant-B" }, { userId: "other" }, { workspaceId: "other" }, { relayWorkspaceId: "other" }]) {
    assert.equal(await providerEventDeliveredToGrant(database, "provider", { ...scope, ...changed }), false);
  }
  await database.query("UPDATE mcp_chat_event_deliveries SET subscription_id = 'sub-B' WHERE event_id = 'provider'");
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), false, "a subscription on a second connection never satisfies the join");
  await database.query("UPDATE mcp_chat_event_deliveries SET subscription_id = 'sub-A' WHERE event_id = 'provider'");
  await database.query("UPDATE hosted_relay_participants SET workspace_id = 'other' WHERE id = 'actor'");
  assert.equal(await providerEventDeliveredToGrant(database, "provider", scope), false, "event participant is pinned independently of the subscription");
});
