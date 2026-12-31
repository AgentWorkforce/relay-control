-- A device can retry sign-out with a credential that survives token rotation.
-- Store its hash and bind it to exactly one native session for its lifetime.
CREATE TABLE ios_session_revocation_credentials (
  session_id uuid PRIMARY KEY REFERENCES token_sessions(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE
);
