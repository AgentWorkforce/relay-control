-- Relay Tasks remain the task tree and launch journal. These extensions only
-- track the shepherd-specific workflow and immutable evidence for each task.
CREATE TABLE shepherd_tasks (
  task_id uuid PRIMARY KEY REFERENCES relay_tasks(id) ON DELETE CASCADE,
  repo_id text NOT NULL,
  work_key text NOT NULL,
  state text NOT NULL CHECK (state IN ('open','active','waiting','blocked','review','done','dropped','failed')),
  next_check_at timestamptz,
  next_wake_at timestamptz,
  details jsonb NOT NULL
);
CREATE INDEX shepherd_due ON shepherd_tasks (repo_id, next_wake_at, task_id)
  WHERE next_check_at IS NOT NULL;
CREATE TABLE shepherd_claims (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  repo_id text NOT NULL,
  resource text NOT NULL,
  task_id uuid NOT NULL REFERENCES shepherd_tasks(task_id) ON DELETE CASCADE,
  PRIMARY KEY(workspace_id, repo_id, resource)
);
CREATE INDEX shepherd_claims_task ON shepherd_claims(task_id);
CREATE TABLE shepherd_history (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  task_id uuid NOT NULL REFERENCES shepherd_tasks(task_id) ON DELETE CASCADE,
  actor_id text NOT NULL,
  action text NOT NULL,
  recorded_at timestamptz NOT NULL,
  receipt_id text,
  details jsonb NOT NULL
);
CREATE UNIQUE INDEX shepherd_history_receipt ON shepherd_history(task_id, receipt_id)
  WHERE receipt_id IS NOT NULL;
CREATE INDEX shepherd_history_task ON shepherd_history(task_id, recorded_at DESC, id);
-- Memory follows the authorized repo/user across chat, grant and worker rotations.
-- The original agent is provenance, never an independent permission grant.
CREATE TABLE shepherd_memories (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  repo_id text NOT NULL,
  memory_key text NOT NULL,
  revision uuid NOT NULL DEFAULT gen_random_uuid(),
  category text NOT NULL,
  provenance text NOT NULL CHECK (provenance IN ('external','agent_report','verified_repository','owner_instruction')),
  source_ref text NOT NULL,
  summary text NOT NULL,
  tags text[] NOT NULL DEFAULT '{}',
  recorded_by text NOT NULL,
  recorded_at timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, user_id, repo_id, memory_key)
);
CREATE INDEX shepherd_memories_recent ON shepherd_memories (workspace_id, user_id, repo_id, recorded_at DESC, memory_key);
