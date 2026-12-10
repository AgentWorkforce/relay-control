-- Canonical provider authorization remains in relay-control.
ALTER TABLE integration_connections ADD COLUMN IF NOT EXISTS authorization_revision bigint NOT NULL DEFAULT 0;

CREATE TABLE flow_repository_allowlists (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  host text NOT NULL CHECK (host IN ('github', 'gitlab')),
  repository text NOT NULL,
  repository_id bigint NOT NULL,
  connection_id uuid NOT NULL,
  authorization_revision bigint NOT NULL,
  workflows boolean NOT NULL DEFAULT false,
  allowed_by uuid REFERENCES users(id) ON DELETE SET NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, host, repository)
);

CREATE TABLE flow_repository_tokens (
  id uuid PRIMARY KEY,
  -- Keep revocation work available even after canonical workspace deletion.
  workspace_id uuid NOT NULL,
  run_id uuid NOT NULL,
  token_ciphertext text NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  cleanup_required boolean NOT NULL DEFAULT false
);
CREATE INDEX flow_repository_tokens_cleanup_idx ON flow_repository_tokens (expires_at) WHERE revoked_at IS NULL AND cleanup_required;
CREATE INDEX flow_repository_tokens_run_idx ON flow_repository_tokens (run_id) WHERE revoked_at IS NULL;

-- A late mint must not recreate authority after a terminal revocation was delivered.
CREATE TABLE flow_repository_run_revocations (
  run_id uuid PRIMARY KEY,
  revoked_at timestamptz NOT NULL DEFAULT now()
);
