-- Per-connection progress for manual/stream reads. The worker's shared actor
-- cursor must not hide retained inbox rows from a different OAuth connection.
CREATE TABLE mcp_chat_event_pull_positions (
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  participant_id uuid NOT NULL REFERENCES hosted_relay_participants(id) ON DELETE CASCADE,
  last_seq bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (grant_id, participant_id)
);

-- Manual history remains readable without becoming a new wake on cursor replay.
ALTER TABLE mcp_chat_events ADD COLUMN history_only boolean NOT NULL DEFAULT false;
