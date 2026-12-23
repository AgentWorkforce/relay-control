-- Preserve the original provider fact's Relay workspace even if its participant is rebound.
-- Unknown legacy origins are not inferred from mutable current routing.
ALTER TABLE mcp_chat_events ADD COLUMN provider_relay_workspace_id text;
