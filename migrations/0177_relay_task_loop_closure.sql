-- Relay task loop closure (docs/relay-tasks.md, "Loop closure"): the quiet-period
-- stall sweep, bounded agent nudges, escalation, the task-event outbox consumer
-- and background pull request / CI sync. Mirrors Cloud's twin migration.
--
-- Additive (expand): three new tables and their indexes. No existing table,
-- column, constraint or row changes, and no index is built on an existing table.
CREATE TABLE relay_task_loop_state (
  task_id uuid PRIMARY KEY REFERENCES relay_tasks(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  -- Activity the loop observed that is not a task write: a pull request or CI
  -- change found by background sync, or a task-linked owner inbox event.
  activity_at timestamptz,
  -- The last-activity instant the current stall epoch is anchored to. Newer
  -- activity starts a new epoch, which resets nudges and escalation.
  epoch_at timestamptz NOT NULL,
  stalled_at timestamptz,
  -- Whether this stall's mark set relay_tasks.reconcile_state to 'stalled',
  -- and the value it replaced, restored when the task recovers.
  marked_stalled boolean NOT NULL DEFAULT false,
  prior_reconcile_state text,
  nudge_count integer NOT NULL DEFAULT 0,
  last_nudged_at timestamptz,
  next_action_at timestamptz,
  escalated_at timestamptz,
  escalation_request_id text,
  pr_synced_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT relay_task_loop_state_nudges CHECK (nudge_count >= 0)
);
CREATE INDEX relay_task_loop_state_due ON relay_task_loop_state (next_action_at) WHERE next_action_at IS NOT NULL;
CREATE INDEX relay_task_loop_state_workspace ON relay_task_loop_state (workspace_id);

-- One row per loop action: its id is the Relaycast / owner inbox idempotency
-- key, so a retried or concurrently repeated action is one DM or one card.
CREATE TABLE relay_task_loop_actions (
  id text PRIMARY KEY,
  task_id uuid NOT NULL REFERENCES relay_tasks(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  kind text NOT NULL CONSTRAINT relay_task_loop_actions_kind CHECK (kind IN ('nudge','escalation','resume_notice','retire_card')),
  -- The DM recipient's agent name; NULL for the owner inbox card.
  recipient text,
  -- What to send: text and address for a DM, the question and lineage for a card. Never a secret.
  detail jsonb NOT NULL DEFAULT '{}'::jsonb,
  attempts integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  sent_at timestamptz,
  outcome text,
  CONSTRAINT relay_task_loop_actions_attempts CHECK (attempts >= 0)
);
CREATE INDEX relay_task_loop_actions_task ON relay_task_loop_actions (task_id, created_at);

-- Gap-free position of each task-event outbox consumer in human_inbox_events,
-- ordered as the task-event feed: (xact_id, seq).
CREATE TABLE relay_task_outbox_cursors (
  consumer text PRIMARY KEY,
  xact_id xid8 NOT NULL DEFAULT '0'::xid8,
  seq bigint NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL DEFAULT now()
);
