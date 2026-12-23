-- Who may message a person's agents (docs/messaging-scope.md). Expand only:
-- three new tables, a bump function and AFTER triggers (as in 0145) that keep
-- the new tables in step with teams, memberships and the Relaycast binding. Nothing existing is
-- dropped, tightened or rewritten, and no existing row changes. Nothing
-- enforces these settings yet; a workspace that sets nothing behaves as before.

-- The workspace's rollout mode and default scope. A workspace without a row
-- is mode off, default everyone, generation 0. `generation` advances on every
-- change that can alter the effective policy: these settings (in the API's
-- transaction) and team, membership and role changes (the triggers below), so
-- the engine can tell a newer snapshot from an older one. It never goes down.
CREATE TABLE IF NOT EXISTS workspace_messaging_policy (
  workspace_id uuid PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  -- off: nothing is checked; audit: the engine records what it would refuse;
  -- enforce: the engine refuses. Only the installation operator changes it.
  mode text NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'audit', 'enforce')),
  -- Narrows every person's own setting; never widens it.
  default_scope text NOT NULL DEFAULT 'everyone' CHECK (default_scope IN ('everyone', 'teams')),
  generation bigint NOT NULL DEFAULT 0 CHECK (generation >= 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- A person's own "who can message my agents". No row means everyone.
-- allow_user_ids is used only with scope 'only'. Rows go with the membership
-- (removal, or a demotion to guest, which re-creates the membership row) and
-- with the workspace.
CREATE TABLE IF NOT EXISTS workspace_messaging_scopes (
  workspace_id uuid NOT NULL,
  organization_id uuid NOT NULL,
  user_id uuid NOT NULL,
  scope text NOT NULL CHECK (scope IN ('everyone', 'teams', 'only')),
  allow_user_ids uuid[] NOT NULL DEFAULT '{}'
    CHECK (cardinality(allow_user_ids) <= 50 AND (scope = 'only' OR cardinality(allow_user_ids) = 0)),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, user_id),
  FOREIGN KEY (workspace_id, organization_id) REFERENCES workspaces (id, organization_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, user_id) REFERENCES organization_memberships (organization_id, user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS workspace_messaging_scopes_member
  ON workspace_messaging_scopes (organization_id, user_id);

-- An owner or admin lets guest G message person P's agents. Revoking deletes
-- the row; both are audited in admin_audit_events. Rows go with either
-- membership and with the workspace.
CREATE TABLE IF NOT EXISTS workspace_messaging_guest_grants (
  workspace_id uuid NOT NULL,
  organization_id uuid NOT NULL,
  guest_user_id uuid NOT NULL,
  person_user_id uuid NOT NULL,
  granted_by_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, guest_user_id, person_user_id),
  CHECK (guest_user_id <> person_user_id),
  FOREIGN KEY (workspace_id, organization_id) REFERENCES workspaces (id, organization_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, guest_user_id) REFERENCES organization_memberships (organization_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, person_user_id) REFERENCES organization_memberships (organization_id, user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS workspace_messaging_guest_grants_guest
  ON workspace_messaging_guest_grants (organization_id, guest_user_id);
CREATE INDEX IF NOT EXISTS workspace_messaging_guest_grants_person
  ON workspace_messaging_guest_grants (organization_id, person_user_id);

-- Advance the generation of every workspace of an organization, in workspace
-- id order so concurrent bumps take row locks in one order. Returns how many
-- workspaces it bumped. bumpOrganizationMessagingGenerations calls it too.
CREATE FUNCTION bump_workspace_messaging_generations(org uuid) RETURNS integer LANGUAGE plpgsql AS $$
DECLARE
  bumped integer;
BEGIN
  INSERT INTO workspace_messaging_policy (workspace_id, generation)
    SELECT id, 1 FROM workspaces WHERE organization_id = org ORDER BY id
  ON CONFLICT (workspace_id) DO UPDATE
    SET generation = workspace_messaging_policy.generation + 1, updated_at = now();
  GET DIAGNOSTICS bumped = ROW_COUNT;
  RETURN bumped;
END
$$;

-- Team membership: a primary assignment opening, closing or moving.
CREATE FUNCTION messaging_scope_assignment_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.ends_at IS NOT DISTINCT FROM OLD.ends_at AND NEW.team_id = OLD.team_id
     AND NEW.user_id = OLD.user_id AND NEW.organization_id = OLD.organization_id THEN
    RETURN NULL;
  END IF;
  IF TG_OP IN ('UPDATE', 'DELETE') THEN PERFORM bump_workspace_messaging_generations(OLD.organization_id); END IF;
  IF TG_OP = 'INSERT' OR (TG_OP = 'UPDATE' AND NEW.organization_id <> OLD.organization_id) THEN
    PERFORM bump_workspace_messaging_generations(NEW.organization_id);
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER messaging_scope_assignment_changed AFTER INSERT OR UPDATE OR DELETE ON organization_team_assignments
  FOR EACH ROW EXECUTE FUNCTION messaging_scope_assignment_changed();

-- Extra team access.
CREATE FUNCTION messaging_scope_access_member_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    PERFORM bump_workspace_messaging_generations(OLD.organization_id);
  ELSE
    PERFORM bump_workspace_messaging_generations(NEW.organization_id);
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER messaging_scope_access_member_changed AFTER INSERT OR DELETE ON organization_team_access_members
  FOR EACH ROW EXECUTE FUNCTION messaging_scope_access_member_changed();

-- Membership: joining, leaving and role changes. A person who leaves, or
-- becomes a guest, is taken off every allow list in the organization, so a
-- person added back does not silently regain them. The membership foreign keys
-- already remove their own setting and grants on a delete; a role update to
-- guest removes them here.
CREATE FUNCTION messaging_scope_membership_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.role = OLD.role AND NEW.user_id = OLD.user_id AND NEW.organization_id = OLD.organization_id THEN
    RETURN NULL;
  END IF;
  -- Policy rows first, then scope and grant rows: the order every writer
  -- uses (membership, policy, scope/grant), so this cannot deadlock with a
  -- person saving their own setting.
  IF TG_OP IN ('UPDATE', 'DELETE') THEN PERFORM bump_workspace_messaging_generations(OLD.organization_id); END IF;
  IF TG_OP = 'INSERT' OR (TG_OP = 'UPDATE' AND NEW.organization_id <> OLD.organization_id) THEN
    PERFORM bump_workspace_messaging_generations(NEW.organization_id);
  END IF;
  IF TG_OP = 'DELETE' OR (TG_OP = 'UPDATE' AND (NEW.role = 'guest' OR NEW.user_id <> OLD.user_id
       OR NEW.organization_id <> OLD.organization_id) AND OLD.role <> 'guest') THEN
    UPDATE workspace_messaging_scopes
       SET allow_user_ids = array_remove(allow_user_ids, OLD.user_id), updated_at = now()
     WHERE organization_id = OLD.organization_id AND OLD.user_id = ANY (allow_user_ids);
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.role = 'guest' AND OLD.role <> 'guest' THEN
    DELETE FROM workspace_messaging_scopes WHERE organization_id = NEW.organization_id AND user_id = NEW.user_id;
    DELETE FROM workspace_messaging_guest_grants WHERE organization_id = NEW.organization_id AND person_user_id = NEW.user_id;
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER messaging_scope_membership_changed AFTER INSERT OR UPDATE OR DELETE ON organization_memberships
  FOR EACH ROW EXECUTE FUNCTION messaging_scope_membership_changed();

-- Archiving or restoring a team changes who shares a team.
CREATE FUNCTION messaging_scope_team_archived() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (OLD.archived_at IS NULL) <> (NEW.archived_at IS NULL) THEN
    PERFORM bump_workspace_messaging_generations(NEW.organization_id);
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER messaging_scope_team_archived AFTER UPDATE ON organization_teams
  FOR EACH ROW EXECUTE FUNCTION messaging_scope_team_archived();

-- The snapshot carries the workspace's Relaycast id, so binding it (null to an
-- id on first provisioning) or changing it is a new generation.
CREATE FUNCTION messaging_scope_relaycast_bound() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.relaycast_workspace_id IS DISTINCT FROM OLD.relaycast_workspace_id THEN
    INSERT INTO workspace_messaging_policy (workspace_id, generation) VALUES (NEW.id, 1)
    ON CONFLICT (workspace_id) DO UPDATE
      SET generation = workspace_messaging_policy.generation + 1, updated_at = now();
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER messaging_scope_relaycast_bound AFTER UPDATE OF relaycast_workspace_id ON workspaces
  FOR EACH ROW EXECUTE FUNCTION messaging_scope_relaycast_bound();
