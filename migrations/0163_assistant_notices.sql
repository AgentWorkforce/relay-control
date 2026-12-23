-- Expand only: one email per person and workspace when connected apps are waiting on them
-- (docs/assistant-partner-api.md). No question, application or partner detail is stored here.
CREATE TABLE assistant_notices (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email_off boolean NOT NULL DEFAULT false,
  due_at timestamptz,
  sent_at timestamptz,
  attempts integer NOT NULL DEFAULT 0,
  PRIMARY KEY (workspace_id, user_id)
);
CREATE INDEX assistant_notices_due ON assistant_notices(due_at) WHERE due_at IS NOT NULL;
