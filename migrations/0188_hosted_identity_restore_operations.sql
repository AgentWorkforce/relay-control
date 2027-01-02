-- Additive operator journal. No existing identity, subscription or history is rewritten.
CREATE TABLE hosted_identity_restore_operations (
  id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  relaycast_workspace_id text NOT NULL,
  manifest jsonb NOT NULL,
  manifest_digest text NOT NULL,
  remote_digest text NOT NULL,
  before_state jsonb NOT NULL,
  participant_ids uuid[] NOT NULL,
  chat_identity_ids uuid[] NOT NULL,
  handoff_ciphertext text NOT NULL,
  credentials_ciphertext text,
  phase text NOT NULL CHECK (phase IN ('planned','prepared','attached','active','cancelled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX hosted_identity_restore_operations_grant_idx ON hosted_identity_restore_operations(grant_id);
