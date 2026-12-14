-- Keep 0117 immutable: its persistent session requirement conflicts with
-- api_token_session_id's ON DELETE SET NULL retirement behavior. Retain the
-- consent/proof fence, and require linkage when consumption first commits.
ALTER TABLE device_authorizations DROP CONSTRAINT device_authorizations_ios_proof_check;
ALTER TABLE device_authorizations ADD CONSTRAINT device_authorizations_ios_proof_check CHECK (
  client_kind IS DISTINCT FROM 'ios_native' OR (
    ios_code_challenge IS NOT NULL
    AND (status NOT IN ('approved', 'consumed') OR ios_consented_at IS NOT NULL)
    AND (status <> 'consumed' OR ios_verified_at IS NOT NULL)
  )
);

CREATE FUNCTION require_ios_session_at_consumption() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.client_kind = 'ios_native' AND NEW.status = 'consumed' AND NEW.api_token_session_id IS NULL THEN
    IF TG_OP = 'INSERT' THEN
      RAISE EXCEPTION USING ERRCODE = '23514',
        CONSTRAINT = 'device_authorizations_ios_session_at_consumption',
        MESSAGE = 'A native grant must bind a session when consumed';
    ELSIF OLD.status IS DISTINCT FROM 'consumed' OR OLD.client_kind IS DISTINCT FROM 'ios_native' THEN
      RAISE EXCEPTION USING ERRCODE = '23514',
        CONSTRAINT = 'device_authorizations_ios_session_at_consumption',
        MESSAGE = 'A native grant must bind a session when consumed';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER device_authorizations_ios_session_at_consumption
  BEFORE INSERT OR UPDATE ON device_authorizations
  FOR EACH ROW EXECUTE FUNCTION require_ios_session_at_consumption();
