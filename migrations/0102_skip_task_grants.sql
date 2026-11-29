-- Staged Skip task-thread authority. No HTTP issuer or publication source is
-- enabled by this migration. A grant is bound to one Control identity; Cloud
-- must verify an issuer-to-issuer identity binding before consuming it.
CREATE TABLE skip_task_membership_generations (
  organization_id uuid NOT NULL,
  user_id uuid NOT NULL,
  generation uuid NOT NULL DEFAULT gen_random_uuid(),
  PRIMARY KEY (organization_id, user_id),
  FOREIGN KEY (organization_id, user_id)
    REFERENCES organization_memberships(organization_id, user_id) ON DELETE CASCADE
);

CREATE TABLE skip_task_grant_heads (
  organization_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_family_id uuid NOT NULL,
  membership_generation uuid,
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  tasks jsonb NOT NULL DEFAULT '[]'::jsonb,
  expires_at timestamptz,
  revoked_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, user_id, token_family_id),
  FOREIGN KEY (workspace_id, organization_id)
    REFERENCES workspaces(id, organization_id) ON DELETE CASCADE,
  CHECK (jsonb_typeof(tasks) = 'array'),
  CHECK (revision = 0 OR membership_generation IS NOT NULL),
  CHECK (revision = 0 OR expires_at IS NOT NULL OR revoked_at IS NOT NULL)
);

CREATE INDEX skip_task_grant_heads_expiry
  ON skip_task_grant_heads (expires_at)
  WHERE revoked_at IS NULL;
