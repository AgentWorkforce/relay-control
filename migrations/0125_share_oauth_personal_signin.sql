-- Existing OAuth sessions have no proof of the sign-in that approved them.
-- Share creation fails closed until the person consents again with their own sign-in.
ALTER TABLE mcp_oauth_authorization_codes
  ADD COLUMN personal_sign_in boolean NOT NULL DEFAULT false;
ALTER TABLE mcp_oauth_sessions
  ADD COLUMN personal_sign_in boolean NOT NULL DEFAULT false;

-- A defaulted mark keeps existing native sessions usable. New sessions derived
-- from non-personal credentials carry it across every mint path.
ALTER TABLE token_sessions
  ADD COLUMN non_personal_sign_in boolean NOT NULL DEFAULT false;

-- NULL covers approvals written before this migration and fails closed when
-- such a code is collected after Share is enabled.
ALTER TABLE device_authorizations
  ADD COLUMN approved_by_personal_sign_in boolean;
