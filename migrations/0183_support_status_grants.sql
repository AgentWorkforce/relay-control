-- Support status grants (docs/support-status.md): an owner of the operator
-- organization mints an audited, time-boxed credential `sh_ss_` that reads one
-- customer workspace's machine status at GET /api/v1/support/workspace-status
-- and nothing else. A table of its own, not a column on staff_read_grants
-- (0061): a Control version that predates this one must not be able to take a
-- status grant for a session-reading grant.
--
-- Stored only as a sha256 hash, never refreshed. The staff rule is re-read on
-- every use, so it is not stored here.
CREATE TABLE support_status_grants (
  id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  organization_id uuid NOT NULL,
  staff_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  staff_organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  reason text NOT NULL CONSTRAINT support_status_grant_reason CHECK (length(btrim(reason)) > 0 AND length(reason) <= 500),
  token_hash text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoked_by uuid,
  last_used_at timestamptz,
  CONSTRAINT support_status_grant_workspace FOREIGN KEY (workspace_id, organization_id)
    REFERENCES workspaces(id, organization_id) ON DELETE CASCADE,
  -- 365 days in hours: '365 days' is calendar time and comes up an hour short across a clock change.
  CONSTRAINT support_status_grant_lifetime CHECK (expires_at > created_at AND expires_at <= created_at + interval '8760 hours')
);

CREATE INDEX support_status_grants_workspace_created
  ON support_status_grants (workspace_id, created_at);
