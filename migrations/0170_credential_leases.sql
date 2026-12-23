-- Credential lease broker (relay-control#676; wire twin of cloud#7285, client relay#2536).
-- Additive only: two new tables. Neither ever holds a provider secret or a leased
-- token: upstream_ref is the provider's own non-secret identifier (a token id, a
-- service account email, a key id), used to revoke and to audit.

-- Pre-approval rules: a lease whose target, agent and machine match a live rule is
-- issued without an owner tap, up to the rule's max_ttl_seconds. Rules only ever
-- pre-approve read scopes; write scopes always need a Tier O owner approval.
CREATE TABLE credential_lease_policies (
  id text PRIMARY KEY CHECK (id ~ '^clp_[A-Za-z0-9]{8,64}$'),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  target_pattern text NOT NULL CHECK (length(target_pattern) BETWEEN 5 AND 200),
  agent_pattern text NOT NULL CHECK (length(agent_pattern) BETWEEN 1 AND 200),
  machine_pattern text NOT NULL CHECK (length(machine_pattern) BETWEEN 1 AND 200),
  max_ttl_seconds integer NOT NULL CHECK (max_ttl_seconds BETWEEN 60 AND 43200),
  note text CHECK (length(note) <= 280),
  created_by_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  revoked_by_user_id uuid REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX credential_lease_policies_live ON credential_lease_policies (workspace_id) WHERE revoked_at IS NULL;

-- The lease ledger: one row per issued lease.
CREATE TABLE credential_leases (
  id text PRIMARY KEY CHECK (id ~ '^cls_[A-Za-z0-9]{8,64}$'),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  agent_id text NOT NULL CHECK (length(agent_id) BETWEEN 1 AND 200),
  machine_id text NOT NULL CHECK (length(machine_id) BETWEEN 1 AND 200),
  provider text NOT NULL CHECK (provider IN ('gcp', 'cloudflare', 'azure', 'posthog')),
  env text NOT NULL CHECK (env ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
  scope text NOT NULL CHECK (scope ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
  decision text NOT NULL CHECK (decision IN ('policy', 'owner_approval')),
  policy_id text REFERENCES credential_lease_policies(id) ON DELETE SET NULL,
  approval_id text CHECK (approval_id ~ '^apv_[A-Za-z0-9]{8,64}$'),
  auth_method text NOT NULL CHECK (length(auth_method) BETWEEN 1 AND 64),
  ttl_seconds integer NOT NULL CHECK (ttl_seconds BETWEEN 60 AND 43200),
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  upstream_ref text CHECK (length(upstream_ref) <= 512),
  upstream_revocable boolean NOT NULL DEFAULT false,
  revoked_at timestamptz,
  revoke_reason text CHECK (revoke_reason IN ('agent', 'owner', 'admin', 'expired')),
  upstream_revoked_at timestamptz,
  CHECK (expires_at > issued_at),
  CHECK (decision <> 'policy' OR approval_id IS NULL),
  CHECK (decision <> 'owner_approval' OR approval_id IS NOT NULL),
  CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL))
);
CREATE INDEX credential_leases_agent ON credential_leases (workspace_id, agent_id, issued_at DESC);
-- The expiry sweep: leases whose upstream credential must be revoked by the broker.
CREATE INDEX credential_leases_upstream_pending ON credential_leases (expires_at)
  WHERE upstream_revocable AND upstream_revoked_at IS NULL;
