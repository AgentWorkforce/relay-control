-- Only explicitly enrolled workspaces publish a group directory.
CREATE TABLE workspace_directory_heads (
  workspace_id uuid PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  version bigint NOT NULL DEFAULT 0 CHECK (version BETWEEN 0 AND 9007199254740991),
  issued_at timestamptz
);

CREATE TABLE workspace_directory_groups (
  workspace_id uuid NOT NULL REFERENCES workspace_directory_heads(workspace_id) ON DELETE CASCADE,
  group_id uuid NOT NULL DEFAULT gen_random_uuid(),
  active boolean NOT NULL DEFAULT true,
  PRIMARY KEY (workspace_id, group_id),
  UNIQUE (workspace_id, group_id, active)
);

CREATE TABLE workspace_directory_members (
  workspace_id uuid NOT NULL REFERENCES workspace_directory_heads(workspace_id) ON DELETE CASCADE,
  organization_id uuid NOT NULL,
  user_id uuid NOT NULL,
  PRIMARY KEY (workspace_id, user_id),
  FOREIGN KEY (workspace_id, organization_id) REFERENCES workspaces(id, organization_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, user_id) REFERENCES organization_memberships(organization_id, user_id) ON DELETE CASCADE
);

CREATE TABLE workspace_directory_assignments (
  workspace_id uuid NOT NULL,
  user_id uuid NOT NULL,
  group_id uuid NOT NULL,
  group_active boolean NOT NULL DEFAULT true CHECK (group_active),
  PRIMARY KEY (workspace_id, user_id, group_id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES workspace_directory_members(workspace_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, group_id, group_active) REFERENCES workspace_directory_groups(workspace_id, group_id, active) ON DELETE CASCADE
);
CREATE INDEX workspace_directory_assignments_group ON workspace_directory_assignments(workspace_id, group_id);

-- All identities in these relations are immutable. A removal and later
-- enrollment must get a new version even between two consecutive reads.
CREATE FUNCTION advance_workspace_directory() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF TG_TABLE_NAME <> 'workspace_directory_groups' THEN
      RAISE EXCEPTION 'directory identities are immutable';
    END IF;
    IF NEW.workspace_id <> OLD.workspace_id OR NEW.group_id <> OLD.group_id OR NOT OLD.active OR NEW.active THEN
      RAISE EXCEPTION 'a group may only be retired';
    END IF;
  END IF;
  UPDATE workspace_directory_heads SET version = version + 1, issued_at = NULL
    WHERE workspace_id = CASE WHEN TG_OP = 'DELETE' THEN OLD.workspace_id ELSE NEW.workspace_id END;
  RETURN NULL;
END
$$;
CREATE TRIGGER directory_group_changed AFTER INSERT OR UPDATE OR DELETE ON workspace_directory_groups
  FOR EACH ROW EXECUTE FUNCTION advance_workspace_directory();
CREATE TRIGGER directory_member_changed AFTER INSERT OR UPDATE OR DELETE ON workspace_directory_members
  FOR EACH ROW EXECUTE FUNCTION advance_workspace_directory();
CREATE TRIGGER directory_assignment_changed AFTER INSERT OR UPDATE OR DELETE ON workspace_directory_assignments
  FOR EACH ROW EXECUTE FUNCTION advance_workspace_directory();
