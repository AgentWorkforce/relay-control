-- Expand only. Version 0 deadlines remain unchanged; version 1 is an explicit caller opt-in.
ALTER TABLE delegation_approval_requests ADD COLUMN cancelled_at timestamptz;
ALTER TABLE delegation_approval_requests ADD COLUMN inbox_expired_at timestamptz;
ALTER TABLE delegation_approval_requests ADD COLUMN inbox_version integer NOT NULL DEFAULT 0;
ALTER TABLE human_inbox_questions ADD COLUMN cancelled_at timestamptz;
ALTER TABLE human_inbox_questions ADD COLUMN inbox_expired_at timestamptz;
ALTER TABLE human_inbox_questions ADD COLUMN inbox_version integer NOT NULL DEFAULT 0;

CREATE TABLE human_inbox_confirmations (
  id text PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  request_id text NOT NULL,
  client_binding text NOT NULL,
  action_digest text NOT NULL,
  decision text NOT NULL CHECK (decision IN ('approve','deny','answer')),
  answer text,
  token_hash text NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '5 minutes'),
  CHECK ((decision = 'answer') = (answer IS NOT NULL))
);
CREATE INDEX human_inbox_confirmations_request_idx ON human_inbox_confirmations(workspace_id,owner_user_id,request_id);
CREATE TABLE human_inbox_quota_locks (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (workspace_id,owner_user_id)
);
CREATE TABLE human_inbox_outbox (
  id text PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  request_id text NOT NULL,
  destination text NOT NULL CHECK (destination IN ('desktop','mobile')),
  created_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  settled_at timestamptz,
  attempts integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  transport_scope_id text,
  transport_expires_at timestamptz,
  UNIQUE (workspace_id,owner_user_id,request_id,destination)
);
CREATE INDEX human_inbox_outbox_pending_idx ON human_inbox_outbox(next_attempt_at,id) WHERE delivered_at IS NULL AND settled_at IS NULL;

-- Server-only provisioning: no agent, reviewer or owner decision route exposes
-- these encrypted enqueue credentials. Existing credential encryption keys apply.
CREATE TABLE human_inbox_alert_producers (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scope_id text NOT NULL,
  gateway_origin text NOT NULL,
  encrypted_credential text NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  PRIMARY KEY (workspace_id,owner_user_id)
);
