-- A proof-bound grant cannot be completed by an older writer that ignores
-- the verifier or the browser's decision. Legacy rows remain ordinary.
ALTER TABLE device_authorizations
  ADD COLUMN desktop_proof_required boolean NOT NULL DEFAULT false,
  ADD COLUMN desktop_code_challenge text,
  ADD COLUMN desktop_consent_checked_at timestamptz,
  ADD COLUMN desktop_proof_verified_at timestamptz;

ALTER TABLE device_authorizations ADD CONSTRAINT device_authorizations_desktop_binding_check CHECK (
  (desktop_proof_required AND desktop_code_challenge IS NOT NULL
    AND desktop_code_challenge ~ '^[A-Za-z0-9_-]{43}$')
  OR (NOT desktop_proof_required AND desktop_code_challenge IS NULL
    AND desktop_consent_checked_at IS NULL AND desktop_proof_verified_at IS NULL)
);

ALTER TABLE device_authorizations ADD CONSTRAINT device_authorizations_desktop_exchange_check CHECK (
  NOT desktop_proof_required OR (
    (status NOT IN ('approved', 'consumed') OR desktop_consent_checked_at IS NOT NULL)
    -- api_token_session_id uses ON DELETE SET NULL: normal session retirement
    -- must remain possible after issuance. The proof timestamp fences old mint writers.
    AND (status <> 'consumed' OR desktop_proof_verified_at IS NOT NULL)
    AND (desktop_proof_verified_at IS NULL OR status = 'consumed')
  )
);
