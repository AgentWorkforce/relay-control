ALTER TABLE workspace_session_audience
  DROP CONSTRAINT workspace_session_audience_default_audience_check,
  ADD CONSTRAINT workspace_session_audience_default_audience_check
    CHECK (default_audience IN ('single_team', 'private', 'workspace', 'all_teams'));

-- Existing assignments prove membership only from this migration onward.
ALTER TABLE workspace_directory_assignments
  ADD COLUMN assigned_at timestamptz NOT NULL DEFAULT statement_timestamp();

CREATE FUNCTION stamp_directory_assignment() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.assigned_at := clock_timestamp();
  RETURN NEW;
END;
$$;
CREATE TRIGGER stamp_directory_assignment BEFORE INSERT OR UPDATE ON workspace_directory_assignments
  FOR EACH ROW EXECUTE FUNCTION stamp_directory_assignment();
