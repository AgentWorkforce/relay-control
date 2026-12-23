-- Bounded repository reconciliation, separate from the canonical task tree.
-- A scan never closes work or changes a worker assignment.
CREATE TABLE shepherd_watch (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  repo_id text NOT NULL,
  workflow text NOT NULL,
  generation bigint NOT NULL DEFAULT 0,
  cursor jsonb NOT NULL DEFAULT '{}',
  checked_at timestamptz,
  completed_at timestamptz,
  fault text,
  PRIMARY KEY(workspace_id,user_id,repo_id,workflow)
);
CREATE TABLE shepherd_observations (
  workspace_id uuid NOT NULL,
  user_id uuid NOT NULL,
  repo_id text NOT NULL,
  workflow text NOT NULL,
  ref_key text NOT NULL,
  verified_at timestamptz NOT NULL,
  changed_at timestamptz NOT NULL,
  fingerprint text NOT NULL,
  evidence jsonb NOT NULL,
  PRIMARY KEY(workspace_id,user_id,repo_id,workflow,ref_key),
  FOREIGN KEY(workspace_id,user_id,repo_id,workflow)
    REFERENCES shepherd_watch(workspace_id,user_id,repo_id,workflow) ON DELETE CASCADE
);
CREATE INDEX shepherd_observation_changes ON shepherd_observations(workspace_id,user_id,repo_id,workflow,changed_at DESC,ref_key);
