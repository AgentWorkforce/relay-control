-- A Control rollback must never let a legacy Codex thread lookup select a
-- signed Claude session with the same UUID. Keep separate binding tables.
ALTER TABLE spawned_desktop_actors ADD COLUMN spawn_id uuid REFERENCES relay_spawns(id) ON DELETE CASCADE;
CREATE TABLE spawned_claude_actors (
  -- A replacement snapshot must not inherit a prior credential's rekey backup.
  id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  node_claim_id uuid NOT NULL REFERENCES fleet_node_owners(id) ON DELETE CASCADE,
  spawn_id uuid NOT NULL REFERENCES relay_spawns(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL,
  user_id uuid NOT NULL,
  relaycast_workspace_id text NOT NULL,
  source_id text NOT NULL,
  thread_id uuid NOT NULL,
  agent_id text NOT NULL,
  name text NOT NULL,
  address text NOT NULL,
  token_ciphertext text NOT NULL,
  PRIMARY KEY (workspace_id, user_id, source_id, thread_id),
  UNIQUE (relaycast_workspace_id, agent_id)
);
CREATE INDEX spawned_claude_actors_claim_idx ON spawned_claude_actors (node_claim_id);
