-- Immutable routing snapshots. Unknown historical origins are not inferred from mutable participants.
ALTER TABLE mcp_chat_event_subscriptions ADD COLUMN relay_workspace_id text;
ALTER TABLE mcp_chat_events ADD COLUMN relay_workspace_id text;
-- Durable across subscription deletion; a successful delivery elsewhere still permits the provider fact to reopen.
ALTER TABLE mcp_chat_events ADD COLUMN withheld_after_move_at timestamptz;
ALTER TABLE grok_bot_routines ADD COLUMN relay_workspace_id text;
ALTER TABLE grok_bot_events ADD COLUMN relay_workspace_id text;
-- Only set on a refresh that changes an existing realm; older inbox history does not become a fresh wake.
ALTER TABLE mcp_chat_event_subscriptions ADD COLUMN relay_rebound_at timestamptz;
ALTER TABLE grok_bot_routines ADD COLUMN relay_rebound_at timestamptz;
ALTER TABLE grok_bot_events ADD COLUMN withheld_after_move_at timestamptz;
-- Successful provider delivery survives subscription cleanup; a failed or merely started attempt never sets it.
ALTER TABLE mcp_chat_events ADD COLUMN provider_delivered_at timestamptz;

-- Record an observed departure without erasing the setup realm. A return starts a fresh inbox wake window.
ALTER TABLE mcp_chat_event_subscriptions ADD COLUMN relay_left_at timestamptz;
ALTER TABLE grok_bot_routines ADD COLUMN relay_left_at timestamptz;
