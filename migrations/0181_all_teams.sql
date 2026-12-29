ALTER TABLE workspace_session_audience
  DROP CONSTRAINT workspace_session_audience_default_audience_check,
  ADD CONSTRAINT workspace_session_audience_default_audience_check
    CHECK (default_audience IN ('single_team', 'private', 'workspace', 'all_teams'));
