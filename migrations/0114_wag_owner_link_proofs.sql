CREATE TABLE relay_workload_owner_link_codes (
  id uuid PRIMARY KEY,
  code_hash text NOT NULL UNIQUE,
  registration_id uuid NOT NULL,
  registration_revision integer NOT NULL CHECK (registration_revision > 0),
  issuer text NOT NULL,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  relaycast_workspace_id text NOT NULL,
  cloud_origin text NOT NULL,
  owner_id uuid NOT NULL,
  challenge_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  redeemed_at timestamptz,
  UNIQUE (registration_id, registration_revision, challenge_hash)
);

CREATE INDEX relay_workload_owner_link_codes_workspace_idx ON relay_workload_owner_link_codes (workspace_id);
CREATE INDEX relay_workload_owner_link_codes_expiry_idx ON relay_workload_owner_link_codes (expires_at);
