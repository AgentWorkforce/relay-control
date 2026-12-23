-- A callback proof never becomes a named chat identity. Its lifecycle is
-- bounded by the underlying delivery, even on grant deletion and retention.
CREATE TABLE shepherd_wake_claims (
  token_hash text PRIMARY KEY,
  event_id text NOT NULL,
  subscription_id text NOT NULL,
  attempt integer NOT NULL,
  audience_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  session_hash text,
  replied_at timestamptz,
  UNIQUE(event_id,subscription_id),
  FOREIGN KEY(event_id,subscription_id)
    REFERENCES mcp_chat_event_deliveries(event_id,subscription_id) ON DELETE CASCADE
);
CREATE INDEX shepherd_wake_session ON shepherd_wake_claims(session_hash) WHERE session_hash IS NOT NULL;

-- Event retention must never upgrade a claimed session to a general chat.
CREATE TABLE shepherd_wake_sessions (
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  session_hash text NOT NULL,
  PRIMARY KEY (grant_id, session_hash)
);
