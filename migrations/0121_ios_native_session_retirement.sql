-- Keep 0117 immutable: its persistent session requirement conflicts with
-- api_token_session_id's ON DELETE SET NULL retirement behavior. Retain the
-- consent/proof fence, require matching linkage when consumption first commits,
-- and make a consumed native receipt terminal except for FK session retirement.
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
  IF TG_OP = 'UPDATE' THEN
    IF OLD.client_kind = 'ios_native' AND OLD.status = 'consumed' THEN
      IF NEW.client_kind IS DISTINCT FROM OLD.client_kind OR NEW.status IS DISTINCT FROM OLD.status THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
          CONSTRAINT = 'device_authorizations_ios_consumed_terminal',
          MESSAGE = 'A consumed native receipt cannot be reopened or reclassified';
      END IF;
      IF NEW.api_token_session_id IS DISTINCT FROM OLD.api_token_session_id THEN
        -- The existing immediate FK performs SET NULL only after its token row
        -- has been deleted. A manual detach while that row exists is refused.
        IF OLD.api_token_session_id IS NULL OR NEW.api_token_session_id IS NOT NULL
          OR EXISTS (SELECT 1 FROM token_sessions WHERE id = OLD.api_token_session_id) THEN
          RAISE EXCEPTION USING ERRCODE = '23514',
            CONSTRAINT = 'device_authorizations_ios_consumed_session',
            MESSAGE = 'A consumed native receipt can only retire its deleted session';
        END IF;
      END IF;
      RETURN NEW;
    END IF;
  END IF;

  IF NEW.client_kind = 'ios_native' AND NEW.status = 'consumed' THEN
    IF NEW.api_token_session_id IS NULL THEN
      RAISE EXCEPTION USING ERRCODE = '23514',
        CONSTRAINT = 'device_authorizations_ios_session_at_consumption',
        MESSAGE = 'A native grant must bind a session when consumed';
    END IF;
    -- Hold the session identity stable until consumption commits. The FK alone
    -- checks existence, not the approving account or workspace binding.
    PERFORM 1 FROM token_sessions
      WHERE id = NEW.api_token_session_id
        AND user_id = NEW.approved_by_user_id
        AND organization_id = NEW.organization_id
        AND workspace_id = NEW.workspace_id
      FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE = '23514',
        CONSTRAINT = 'device_authorizations_ios_session_binding',
        MESSAGE = 'A native grant must bind its approving account and workspace session';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER device_authorizations_ios_session_at_consumption
  BEFORE INSERT OR UPDATE ON device_authorizations
  FOR EACH ROW EXECUTE FUNCTION require_ios_session_at_consumption();
