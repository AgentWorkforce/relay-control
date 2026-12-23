-- Expand only: hosted partner applications for the personal assistant API
-- (docs/assistant-partner-api.md). New tables; no existing object changes.
CREATE TABLE assistant_apps (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  created_by uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name text NOT NULL,
  environment text NOT NULL CHECK (environment IN ('test','live')),
  key_hash text NOT NULL UNIQUE,
  return_origins text[] NOT NULL DEFAULT '{}',
  webhook_ciphertext text,
  disabled_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX assistant_apps_by_workspace ON assistant_apps(workspace_id, created_at);

-- One Relay owner per partner customer. A different owner is refused, never merged.
CREATE TABLE assistant_links (
  id uuid PRIMARY KEY,
  scope text NOT NULL UNIQUE,
  app_id uuid NOT NULL REFERENCES assistant_apps(id) ON DELETE CASCADE,
  external_organization_id text NOT NULL,
  external_user_id text NOT NULL,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX assistant_links_by_owner ON assistant_links(user_id, workspace_id);

-- A short-lived setup attempt. Only the hash of its secret is stored.
CREATE TABLE assistant_connect_sessions (
  id uuid PRIMARY KEY,
  app_id uuid NOT NULL REFERENCES assistant_apps(id) ON DELETE CASCADE,
  external_organization_id text NOT NULL,
  external_user_id text NOT NULL,
  secret_hash text NOT NULL,
  return_url text,
  expires_at timestamptz NOT NULL,
  link_id uuid REFERENCES assistant_links(id) ON DELETE CASCADE,
  connection_id uuid,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX assistant_connect_sessions_by_app ON assistant_connect_sessions(app_id, created_at);

-- The owner's private inbox. Partners never see its name, token or messages.
CREATE TABLE assistant_inboxes (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  relaycast_workspace_id text NOT NULL,
  agent_name text NOT NULL,
  agent_remote_id text NOT NULL,
  token_ciphertext text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, user_id)
);

-- Transactional webhook outbox. Payloads hold identifiers only, never answer text.
CREATE TABLE assistant_events (
  id uuid PRIMARY KEY,
  app_id uuid NOT NULL REFERENCES assistant_apps(id) ON DELETE CASCADE,
  type text NOT NULL,
  subject_id uuid NOT NULL,
  payload jsonb NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  failed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (app_id, type, subject_id)
);
CREATE INDEX assistant_events_due ON assistant_events(next_attempt_at)
  WHERE delivered_at IS NULL AND failed_at IS NULL;
