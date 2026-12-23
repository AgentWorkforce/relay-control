-- Inert until explicitly initialized. Owner-only during offline rehearsal.
CREATE TABLE shepherd_writers (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  repo_id text NOT NULL CHECK (repo_id ~ '^[1-9][0-9]{0,19}$'),
  epoch bigint NOT NULL CHECK (epoch > 0),
  writer_hash text NOT NULL CHECK (writer_hash ~ '^[a-f0-9]{64}$'),
  frozen boolean NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (workspace_id, repo_id)
);

-- Each logical operation retains its original dispatch/reservation UUID across
-- retries and ownership changes. No request body or transport credential.
CREATE TABLE shepherd_effects (
  workspace_id uuid NOT NULL,
  repo_id text NOT NULL,
  effect_id uuid NOT NULL,
  epoch bigint NOT NULL CHECK (epoch > 0),
  task_id uuid NOT NULL,
  generation integer NOT NULL CHECK (generation > 0),
  kind text NOT NULL CHECK (kind IN ('assignment','follow_up','launch')),
  intent_hash text NOT NULL CHECK (intent_hash ~ '^[a-f0-9]{64}$'),
  state text NOT NULL CHECK (state IN ('reserved','sending','sent','not_sent','cancelled')),
  evidence_id text CHECK (length(evidence_id) BETWEEN 1 AND 256),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (workspace_id, repo_id, effect_id),
  FOREIGN KEY (workspace_id, repo_id) REFERENCES shepherd_writers(workspace_id, repo_id) ON DELETE CASCADE,
  CHECK ((state IN ('sent','not_sent')) = (evidence_id IS NOT NULL))
);
CREATE INDEX shepherd_effects_pending ON shepherd_effects(workspace_id, repo_id)
  WHERE state IN ('reserved','sending');
CREATE UNIQUE INDEX shepherd_effects_receipt ON shepherd_effects(workspace_id, evidence_id)
  WHERE state = 'sent';
