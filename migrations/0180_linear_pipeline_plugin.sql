-- First-party Linear integration. Installation and live writes require explicit configuration.
CREATE TABLE linear_plugin_installs (
  workspace_id uuid PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  provider_org_id uuid NOT NULL,
  provider_actor_id uuid NOT NULL,
  encrypted_credentials text NOT NULL,
  runner_hash text NOT NULL UNIQUE,
  webhook_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  team_ids uuid[] NOT NULL CHECK (cardinality(team_ids) BETWEEN 1 AND 50),
  enabled boolean NOT NULL DEFAULT false,
  dry_run boolean NOT NULL DEFAULT true,
  suggestions boolean NOT NULL DEFAULT true,
  opted_out_teams text[] NOT NULL DEFAULT '{}',
  opted_out_issues uuid[] NOT NULL DEFAULT '{}'
);

CREATE TABLE linear_plugin_user_opt_outs (
  workspace_id uuid NOT NULL REFERENCES linear_plugin_installs(workspace_id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (workspace_id, user_id)
);

CREATE TABLE linear_plugin_issue_intake (
  workspace_id uuid NOT NULL REFERENCES linear_plugin_installs(workspace_id) ON DELETE CASCADE,
  issue_id uuid NOT NULL,
  issue_key text,
  title text,
  observed_at timestamptz NOT NULL,
  CHECK ((issue_key IS NULL) = (title IS NULL)),
  PRIMARY KEY (workspace_id, issue_id)
);

CREATE TABLE linear_plugin_comment_bindings (
  workspace_id uuid NOT NULL REFERENCES linear_plugin_installs(workspace_id) ON DELETE CASCADE,
  comment_id uuid NOT NULL UNIQUE,
  issue_id uuid NOT NULL,
  retired boolean NOT NULL DEFAULT false,
  custody_token uuid,
  erased boolean NOT NULL DEFAULT false CHECK (NOT erased OR retired),
  PRIMARY KEY (workspace_id, comment_id)
);
