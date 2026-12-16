-- Existing OAuth sessions have no proof of the sign-in that approved them.
-- Share creation fails closed until the person consents again with their own sign-in.
ALTER TABLE mcp_oauth_authorization_codes
  ADD COLUMN personal_sign_in boolean NOT NULL DEFAULT false;
ALTER TABLE mcp_oauth_sessions
  ADD COLUMN personal_sign_in boolean NOT NULL DEFAULT false;
