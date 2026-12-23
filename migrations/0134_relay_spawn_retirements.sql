-- Agents whose launcher was removed from the organization, or made a guest
-- (docs/agent-launch.md, "When the person leaves"). A row is queued in the
-- membership transaction and worked off with the workspace key until the
-- agent is confirmed released, so a restart or an unreachable Relaycast only
-- delays it. Expand only.
CREATE TABLE IF NOT EXISTS relay_spawn_retirements (
  spawn_id uuid PRIMARY KEY REFERENCES relay_spawns(id) ON DELETE CASCADE,
  attempts integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz,
  completed_at timestamptz,
  outcome text,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT relay_spawn_retirements_outcome CHECK (outcome IN ('released','absent','never_started','workspace_mismatch'))
);

CREATE INDEX IF NOT EXISTS relay_spawn_retirements_pending
  ON relay_spawn_retirements (created_at, spawn_id) WHERE completed_at IS NULL;
-- Live launches by person, for queueing and for the check that a hosted actor still owns one.
CREATE INDEX IF NOT EXISTS relay_spawns_live
  ON relay_spawns (workspace_id, user_id) WHERE state NOT IN ('failed','released');
