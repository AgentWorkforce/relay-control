-- Team-scoped session access (docs/team-scoped-sessions.md). Expand only: new
-- tables, nothing existing is dropped, tightened or rewritten.

-- Extra team memberships, for session access only. The one current
-- assignment in organization_team_assignments stays the person's primary team,
-- which usage reporting reads. A person may also belong to more teams here.
-- Rows go with the membership (removal, or a demotion to guest, which
-- re-creates the membership row), the team or the organization.
CREATE TABLE IF NOT EXISTS organization_team_access_members (
  organization_id uuid NOT NULL,
  team_id uuid NOT NULL,
  user_id uuid NOT NULL,
  added_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (team_id, user_id),
  FOREIGN KEY (team_id, organization_id) REFERENCES organization_teams (id, organization_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, user_id) REFERENCES organization_memberships (organization_id, user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS organization_team_access_members_user
  ON organization_team_access_members (organization_id, user_id);

-- Per-workspace switch and default audience. A workspace without a row has
-- team sync off and keeps every existing behaviour.
CREATE TABLE IF NOT EXISTS workspace_session_audience (
  workspace_id uuid PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  team_sync boolean NOT NULL DEFAULT false,
  -- What a new session gets when its uploader picks nothing:
  --   single_team: the uploader's team when they are in exactly one, else private
  --   private:     private
  --   workspace:   every internal member of the workspace
  default_audience text NOT NULL DEFAULT 'single_team'
    CHECK (default_audience IN ('single_team', 'private', 'workspace')),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- One directory group per team per workspace, created once and never reused:
-- the mapping row stays after the team is archived and its group is retired.
CREATE TABLE IF NOT EXISTS workspace_team_directory_groups (
  workspace_id uuid NOT NULL,
  team_id uuid NOT NULL REFERENCES organization_teams(id) ON DELETE CASCADE,
  group_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, team_id),
  UNIQUE (workspace_id, group_id),
  FOREIGN KEY (workspace_id, group_id) REFERENCES workspace_directory_groups(workspace_id, group_id) ON DELETE CASCADE
);

-- The workspace's internal-members group: every non-guest member. The
-- Workspace audience is a read grant to this group, never a policy gid.
CREATE TABLE IF NOT EXISTS workspace_member_directory_groups (
  workspace_id uuid PRIMARY KEY,
  group_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, group_id),
  FOREIGN KEY (workspace_id, group_id) REFERENCES workspace_directory_groups(workspace_id, group_id) ON DELETE CASCADE
);
