-- Scoped Codex worker bindings. Releasing the node claim clears its bindings.
CREATE TABLE spawned_desktop_actors (
  node_claim_id uuid NOT NULL REFERENCES fleet_node_owners(id) ON DELETE CASCADE,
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

CREATE INDEX spawned_desktop_actors_thread_idx ON spawned_desktop_actors (workspace_id, user_id, thread_id);
CREATE INDEX spawned_desktop_actors_claim_idx ON spawned_desktop_actors (node_claim_id);
