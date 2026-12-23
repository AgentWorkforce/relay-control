-- Existing approvals remain pending and use normal priority unless specified.
ALTER TABLE delegation_approval_requests ADD COLUMN IF NOT EXISTS severity text NOT NULL DEFAULT 'normal';
-- Enforce severity on new writes without scanning the existing approval queue.
ALTER TABLE delegation_approval_requests ADD CONSTRAINT delegation_approval_requests_severity_check
  CHECK (severity IN ('blocking', 'urgent', 'normal')) NOT VALID;
ALTER TABLE delegation_approval_requests ADD COLUMN IF NOT EXISTS request_fingerprint text;

-- Read-only inbox access is separately enabled by the owner of a live OAuth connection.
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS owner_inbox_read boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS human_inbox_questions (
  id text PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  requester_agent_id text NOT NULL,
  requester_agent_name text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('blocking', 'urgent', 'normal')),
  question text NOT NULL,
  idempotency_key text NOT NULL,
  answer text,
  created_at timestamptz NOT NULL,
  answered_at timestamptz,
  UNIQUE (workspace_id, owner_user_id, requester_agent_id, idempotency_key),
  CHECK ((answer IS NULL) = (answered_at IS NULL))
);

CREATE INDEX IF NOT EXISTS human_inbox_questions_owner_idx
  ON human_inbox_questions (workspace_id, owner_user_id, created_at, id) WHERE answered_at IS NULL;
