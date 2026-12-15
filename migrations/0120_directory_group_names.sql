ALTER TABLE workspace_directory_groups
  ADD COLUMN display_name text,
  ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();

CREATE UNIQUE INDEX workspace_directory_groups_active_name
  ON workspace_directory_groups(workspace_id, lower(display_name))
  WHERE active AND display_name IS NOT NULL;

-- Names are Control metadata. A rename still advances the durable directory
-- revision so one revision cannot represent two different group records.
CREATE OR REPLACE FUNCTION advance_workspace_directory() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF TG_TABLE_NAME <> 'workspace_directory_groups' THEN
      RAISE EXCEPTION 'directory identities are immutable';
    END IF;
    IF NEW.workspace_id <> OLD.workspace_id OR NEW.group_id <> OLD.group_id OR NOT OLD.active OR
      NEW.created_at IS DISTINCT FROM OLD.created_at OR
      (NOT NEW.active AND NEW.display_name IS DISTINCT FROM OLD.display_name) THEN
      RAISE EXCEPTION 'a group may only be renamed or retired';
    END IF;
    -- Names are deliberately absent from the Gate snapshot. A rename must
    -- keep the same directory version and signed canonical bytes.
    IF NEW.active = OLD.active THEN RETURN NULL; END IF;
  END IF;
  UPDATE workspace_directory_heads SET version = version + 1, issued_at = NULL
    WHERE workspace_id = CASE WHEN TG_OP = 'DELETE' THEN OLD.workspace_id ELSE NEW.workspace_id END;
  RETURN NULL;
END
$$;
