import type { Database } from "../../src/database.js";

/** Recreate the actual pre-0161 schema around a populated, fully migrated fixture. */
export async function beforeWorkspaceIsolation(database: Database) {
  await database.exec(`DROP TRIGGER mcp_relay_workspace_wake_fence ON workspaces;
    DROP FUNCTION mcp_relay_workspace_wake_fence();
    ALTER TABLE workspaces DROP COLUMN mcp_relay_last_workspace_id, DROP COLUMN mcp_relay_wake_after;
    ALTER TABLE mcp_chat_event_subscriptions DROP COLUMN relay_workspace_id, DROP COLUMN relay_rebound_at, DROP COLUMN relay_left_at;
    ALTER TABLE mcp_chat_events DROP COLUMN relay_workspace_id, DROP COLUMN withheld_after_move_at, DROP COLUMN provider_delivered_at;
    ALTER TABLE grok_bot_routines DROP COLUMN relay_workspace_id, DROP COLUMN relay_rebound_at, DROP COLUMN relay_left_at;
    ALTER TABLE grok_bot_events DROP COLUMN relay_workspace_id, DROP COLUMN withheld_after_move_at;
    DELETE FROM control_schema_migrations WHERE name='0161_mcp_event_workspace_isolation.sql'`);
}
