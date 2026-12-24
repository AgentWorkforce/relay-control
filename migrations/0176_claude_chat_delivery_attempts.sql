-- Delivery receipts only. These rows never confer a Relay sender or a native
-- Desktop identity. An attempt that might have reached Claude cannot be
-- reclaimed automatically, even after its dispatch deadline expires.
CREATE TABLE claude_chat_delivery_attempts (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  participant_id uuid NOT NULL REFERENCES hosted_relay_participants(id) ON DELETE CASCADE,
  relay_workspace_id text NOT NULL,
  relay_agent_id text NOT NULL,
  message_id text NOT NULL CHECK (message_id ~ '^[1-9][0-9]{0,29}$'),
  native_organization_id uuid NOT NULL,
  native_session_id text NOT NULL CHECK (native_session_id ~ '^cse_[A-Za-z0-9]{10,128}$'),
  desktop_source_id text NOT NULL CHECK (length(desktop_source_id) BETWEEN 1 AND 200),
  attempt_id uuid NOT NULL,
  state text NOT NULL CHECK (state IN ('claimed', 'dispatching', 'delivered', 'uncertain', 'refused')),
  lease_expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (participant_id, relay_workspace_id, relay_agent_id, message_id)
);
CREATE INDEX claude_chat_delivery_attempts_grant_idx ON claude_chat_delivery_attempts(grant_id);
