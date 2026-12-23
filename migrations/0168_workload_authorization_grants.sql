CREATE TABLE relay_workloads (
  issuer text NOT NULL,
  subject uuid NOT NULL,
  spawn_id uuid NOT NULL REFERENCES relay_spawns(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL,
  owner_id uuid NOT NULL,
  worker_id text NOT NULL,
  permission_tier text NOT NULL,
  scopes text[] NOT NULL,
  revoked_at timestamptz,
  PRIMARY KEY (issuer, subject),
  UNIQUE (issuer, spawn_id)
);

CREATE INDEX relay_workloads_spawn_idx ON relay_workloads (spawn_id);

-- One row both consumes the assertion and makes the resulting access token
-- discoverable. The assertion and raw access token never enter the database.
CREATE TABLE relay_workload_access (
  issuer text NOT NULL,
  jti text NOT NULL,
  subject uuid NOT NULL,
  kid text NOT NULL,
  token_hash text NOT NULL UNIQUE,
  audience text NOT NULL,
  scopes text[] NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (issuer, jti),
  FOREIGN KEY (issuer, subject) REFERENCES relay_workloads(issuer, subject) ON DELETE CASCADE
);

CREATE INDEX relay_workload_access_subject_idx ON relay_workload_access (issuer, subject);
CREATE INDEX relay_workload_access_expiration_idx ON relay_workload_access (expires_at);
