-- Default audience at session creation (docs/proposals/session-created-v1-control.md).
-- Expand only: new tables and append-only history. Nothing is enabled here:
-- the intake and the fences stay off until SESSION_AUDIENCE_FENCES_ENABLED and
-- SESSION_CREATED_INTAKE_ENABLED are set.

-- Terminal intent, one row per creation key. A key is (org, workspace,
-- session): the relaygate session id is unique per gate, and a manual change
-- or an erase knows no harness. The harness of the event is kept as data.
CREATE TABLE session_audience_init (
  org_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  canonical_session_id text NOT NULL CHECK (char_length(canonical_session_id) BETWEEN 1 AND 256),
  harness text,
  event_id uuid UNIQUE,
  event_digest text,
  state text NOT NULL CHECK (state IN ('pending', 'applying', 'applied', 'private', 'manual', 'suppressed', 'unresolved')),
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  decision text CHECK (decision IN ('private', 'teams', 'workspace')),
  decision_inputs jsonb,
  target_policy jsonb,
  reason text,
  decided_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, workspace_id, canonical_session_id)
);

-- Remote work not yet proven done.
CREATE TABLE session_audience_obligations (
  id bigserial PRIMARY KEY,
  org_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  canonical_session_id text NOT NULL,
  kind text NOT NULL CHECK (kind IN ('default_write', 'fence', 'revoke')),
  revision bigint NOT NULL CHECK (revision >= 0),
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 200),
  -- The person who made a manual change: their fence row proves it too.
  actor_user_id uuid,
  target_policy jsonb,
  proof_policy jsonb,
  share_outcome text CHECK (share_outcome IN ('applied', 'failed')),
  last_seen_version bigint,
  attempts integer NOT NULL DEFAULT 0,
  -- Not retried: the session is outside the workspace (other_workspace, unscoped); an administrator decides.
  needs_admin text,
  last_error text,
  -- default_write: the one PATCH has been sent (it is never sent again).
  sent_at timestamptz,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now(),
  proven_at timestamptz,
  superseded_at timestamptz,
  FOREIGN KEY (org_id, workspace_id, canonical_session_id)
    REFERENCES session_audience_init (org_id, workspace_id, canonical_session_id) ON DELETE CASCADE,
  UNIQUE (org_id, workspace_id, canonical_session_id, kind, revision)
);
CREATE INDEX session_audience_obligations_open
  ON session_audience_obligations (next_attempt_at)
  WHERE proven_at IS NULL AND superseded_at IS NULL;

-- When the history below starts. A session accepted before it is private:
-- nothing is backfilled.
CREATE TABLE session_audience_history_epoch (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  started_at timestamptz NOT NULL
);

-- Append-only history of each workspace's default (team_sync, default_audience).
CREATE TABLE workspace_session_audience_history (
  id bigserial PRIMARY KEY,
  workspace_id uuid NOT NULL,
  team_sync boolean NOT NULL,
  default_audience text NOT NULL,
  effective_from timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX workspace_session_audience_history_at
  ON workspace_session_audience_history (workspace_id, effective_from);

-- Append-only history of team membership, primary and extra.
CREATE TABLE session_audience_team_history (
  id bigserial PRIMARY KEY,
  organization_id uuid NOT NULL,
  team_id uuid NOT NULL,
  user_id uuid NOT NULL,
  source text NOT NULL CHECK (source IN ('primary', 'extra')),
  -- The assignment row for a primary membership, so its end closes it.
  assignment_id uuid,
  joined_at timestamptz NOT NULL,
  left_at timestamptz
);
CREATE INDEX session_audience_team_history_user
  ON session_audience_team_history (organization_id, user_id, joined_at);

-- Append-only history of organization roles, so a guest is known as of an instant.
CREATE TABLE session_audience_role_history (
  id bigserial PRIMARY KEY,
  organization_id uuid NOT NULL,
  user_id uuid NOT NULL,
  role text NOT NULL,
  effective_from timestamptz NOT NULL,
  ended_at timestamptz
);
CREATE INDEX session_audience_role_history_user
  ON session_audience_role_history (organization_id, user_id, effective_from);

-- Append-only history of team archival.
CREATE TABLE session_audience_team_archive_history (
  id bigserial PRIMARY KEY,
  team_id uuid NOT NULL,
  archived boolean NOT NULL,
  effective_from timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX session_audience_team_archive_history_team
  ON session_audience_team_archive_history (team_id, effective_from);

CREATE FUNCTION session_audience_setting_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.team_sync = OLD.team_sync AND NEW.default_audience = OLD.default_audience THEN
    RETURN NULL;
  END IF;
  INSERT INTO workspace_session_audience_history (workspace_id, team_sync, default_audience)
    VALUES (NEW.workspace_id, NEW.team_sync, NEW.default_audience);
  RETURN NULL;
END
$$;
CREATE TRIGGER session_audience_setting_changed AFTER INSERT OR UPDATE ON workspace_session_audience
  FOR EACH ROW EXECUTE FUNCTION session_audience_setting_changed();

CREATE FUNCTION session_audience_assignment_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') AND OLD.ends_at IS NULL THEN
    UPDATE session_audience_team_history SET left_at = clock_timestamp()
      WHERE assignment_id = OLD.id AND left_at IS NULL;
  END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') AND NEW.ends_at IS NULL THEN
    INSERT INTO session_audience_team_history (organization_id, team_id, user_id, source, assignment_id, joined_at)
      VALUES (NEW.organization_id, NEW.team_id, NEW.user_id, 'primary', NEW.id, clock_timestamp());
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER session_audience_assignment_changed AFTER INSERT OR UPDATE OR DELETE ON organization_team_assignments
  FOR EACH ROW EXECUTE FUNCTION session_audience_assignment_changed();

CREATE FUNCTION session_audience_access_member_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    UPDATE session_audience_team_history SET left_at = clock_timestamp()
      WHERE source = 'extra' AND team_id = OLD.team_id AND user_id = OLD.user_id AND left_at IS NULL;
  ELSE
    INSERT INTO session_audience_team_history (organization_id, team_id, user_id, source, joined_at)
      VALUES (NEW.organization_id, NEW.team_id, NEW.user_id, 'extra', clock_timestamp());
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER session_audience_access_member_changed AFTER INSERT OR DELETE ON organization_team_access_members
  FOR EACH ROW EXECUTE FUNCTION session_audience_access_member_changed();

CREATE FUNCTION session_audience_role_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.role = OLD.role AND NEW.user_id = OLD.user_id AND NEW.organization_id = OLD.organization_id THEN
    RETURN NULL;
  END IF;
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    UPDATE session_audience_role_history SET ended_at = clock_timestamp()
      WHERE organization_id = OLD.organization_id AND user_id = OLD.user_id AND ended_at IS NULL;
  END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') THEN
    INSERT INTO session_audience_role_history (organization_id, user_id, role, effective_from)
      VALUES (NEW.organization_id, NEW.user_id, NEW.role, clock_timestamp());
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER session_audience_role_changed AFTER INSERT OR UPDATE OR DELETE ON organization_memberships
  FOR EACH ROW EXECUTE FUNCTION session_audience_role_changed();

CREATE FUNCTION session_audience_team_archived() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (OLD.archived_at IS NULL) <> (NEW.archived_at IS NULL) THEN
    INSERT INTO session_audience_team_archive_history (team_id, archived) VALUES (NEW.id, NEW.archived_at IS NOT NULL);
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER session_audience_team_archived AFTER UPDATE ON organization_teams
  FOR EACH ROW EXECUTE FUNCTION session_audience_team_archived();

-- One consistent snapshot at the epoch, taken in this migration's transaction
-- with the triggers above already in place, so no change is lost between them.
INSERT INTO session_audience_history_epoch (started_at) VALUES (clock_timestamp());
INSERT INTO workspace_session_audience_history (workspace_id, team_sync, default_audience, effective_from)
  SELECT workspace_id, team_sync, default_audience, (SELECT started_at FROM session_audience_history_epoch)
    FROM workspace_session_audience;
INSERT INTO session_audience_team_history (organization_id, team_id, user_id, source, assignment_id, joined_at)
  SELECT organization_id, team_id, user_id, 'primary', id, (SELECT started_at FROM session_audience_history_epoch)
    FROM organization_team_assignments WHERE ends_at IS NULL;
INSERT INTO session_audience_team_history (organization_id, team_id, user_id, source, joined_at)
  SELECT organization_id, team_id, user_id, 'extra', (SELECT started_at FROM session_audience_history_epoch)
    FROM organization_team_access_members;
INSERT INTO session_audience_role_history (organization_id, user_id, role, effective_from)
  SELECT organization_id, user_id, role, (SELECT started_at FROM session_audience_history_epoch)
    FROM organization_memberships;
INSERT INTO session_audience_team_archive_history (team_id, archived, effective_from)
  SELECT id, archived_at IS NOT NULL, (SELECT started_at FROM session_audience_history_epoch)
    FROM organization_teams;

-- New teams start unarchived; record that at creation.
CREATE FUNCTION session_audience_team_created() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO session_audience_team_archive_history (team_id, archived) VALUES (NEW.id, NEW.archived_at IS NOT NULL);
  RETURN NULL;
END
$$;
CREATE TRIGGER session_audience_team_created AFTER INSERT ON organization_teams
  FOR EACH ROW EXECUTE FUNCTION session_audience_team_created();

-- Events that were refused for a key (key_claimed), kept so a retry answers the same way.
CREATE TABLE session_audience_refusals (
  event_id uuid PRIMARY KEY,
  event_digest text NOT NULL,
  org_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  canonical_session_id text NOT NULL,
  reason text NOT NULL,
  refused_at timestamptz NOT NULL DEFAULT now()
);
