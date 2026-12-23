-- Additive, bounded by the event journal's existing retention and grant cascade.
CREATE TABLE mcp_chat_event_failures (
  event_id text PRIMARY KEY REFERENCES mcp_chat_events(id) ON DELETE CASCADE,
  first_failed_at timestamptz NOT NULL
);
