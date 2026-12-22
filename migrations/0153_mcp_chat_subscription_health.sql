-- Additive subscription health survives journal retention and process restarts.
ALTER TABLE mcp_chat_event_subscriptions ADD COLUMN last_error text;
ALTER TABLE mcp_chat_event_subscriptions ADD COLUMN last_delivery_at timestamptz;
ALTER TABLE mcp_chat_event_subscriptions ADD COLUMN delivery_revision bigint NOT NULL DEFAULT 0;
