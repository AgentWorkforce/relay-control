ALTER TABLE device_authorizations
  ADD COLUMN client_kind text,
  ADD COLUMN ios_code_challenge text,
  ADD COLUMN ios_consented_at timestamptz,
  ADD COLUMN ios_verified_at timestamptz;

CREATE UNIQUE INDEX device_authorizations_ios_session_unique ON device_authorizations (api_token_session_id)
  WHERE client_kind = 'ios_native' AND api_token_session_id IS NOT NULL;
