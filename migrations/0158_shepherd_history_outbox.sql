-- One immutable record per delivery. Delete encrypted text on terminal settlement.
CREATE TABLE shepherd_history_outbox (
  identity_id uuid NOT NULL REFERENCES mcp_chat_identities(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  participant_id uuid NOT NULL REFERENCES hosted_relay_participants(id) ON DELETE CASCADE,
  repo_id text NOT NULL,
  event_id text NOT NULL,
  capture_mode text NOT NULL CHECK (capture_mode IN ('activity','messages')),
  payload_ciphertext text,
  created_at timestamptz NOT NULL,
  due_at timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','delivered','refused','failed','admitted')),
  attempts integer NOT NULL DEFAULT 0,
  token_hash text UNIQUE,
  expires_at timestamptz,
  gate_checked_at timestamptz,
  consumed_at timestamptz,
  audience text,
  body_digest text,
  body_bytes integer,
  settled_at timestamptz,
  PRIMARY KEY(identity_id,event_id)
);
CREATE INDEX shepherd_history_pending ON shepherd_history_outbox(due_at) WHERE status='pending';
