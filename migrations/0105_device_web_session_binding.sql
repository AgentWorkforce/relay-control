-- approve_relay_device (port of AgentWorkforce/cloud#6898 and #6902): a
-- Claude Code on the web device sign-in names its claude.ai/code session, and
-- optionally the workspace it wants, at device start. A second concurrent
-- request for the same session marks them contested. The approval records how
-- it was made and which MCP OAuth grant made it, so that revoking the
-- connector revokes the device session.
-- Additive only: nullable columns with no default, no constraint and no index
-- build on this existing table.
ALTER TABLE device_authorizations
  ADD COLUMN IF NOT EXISTS web_session_id text,
  ADD COLUMN IF NOT EXISTS web_session_contested_at timestamptz,
  ADD COLUMN IF NOT EXISTS requested_workspace_id uuid,
  ADD COLUMN IF NOT EXISTS approved_via text,
  ADD COLUMN IF NOT EXISTS approved_by_oauth_grant_id uuid;
