-- Operator-written policy, read-only to the application. A fresh revision has
-- its own enrollment reference and grants. Never reuse a retired incarnation.
CREATE TABLE op_runtime_enrollments (
  enrollment_ref uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  revision uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  family_id uuid NOT NULL,
  owner_id uuid NOT NULL,
  org_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  relay_workspace_id text NOT NULL,
  agent_id text NOT NULL,
  claim_id text NOT NULL REFERENCES delegation_claims(id) ON DELETE CASCADE,
  logical_runtime_id text NOT NULL,
  runtime_key text NOT NULL,
  translator_id text,
  predecessor_epoch text,
  epoch text UNIQUE,
  epoch_bound_at timestamptz,
  valid_from timestamptz NOT NULL DEFAULT statement_timestamp(),
  valid_until timestamptz NOT NULL CHECK (valid_until > valid_from),
  revoked_at timestamptz,
  FOREIGN KEY (workspace_id,org_id) REFERENCES workspaces(id,organization_id) ON DELETE CASCADE,
  FOREIGN KEY (org_id,owner_id) REFERENCES organization_memberships(organization_id,user_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX op_current_actor ON op_runtime_enrollments(relay_workspace_id,agent_id) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX op_current_family ON op_runtime_enrollments(family_id) WHERE revoked_at IS NULL;
CREATE TABLE op_runtime_profile_grants (
  grant_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  enrollment_ref uuid NOT NULL REFERENCES op_runtime_enrollments(enrollment_ref) ON DELETE CASCADE,
  delegation_id text NOT NULL REFERENCES delegation_grants(id) ON DELETE CASCADE,
  profile text NOT NULL,
  environment text NOT NULL CHECK (environment IN ('development','test')),
  max_minutes integer NOT NULL CHECK (max_minutes BETWEEN 1 AND 60),
  valid_from timestamptz NOT NULL DEFAULT statement_timestamp(),
  valid_until timestamptz NOT NULL CHECK (valid_until > valid_from),
  revoked_at timestamptz
);
CREATE UNIQUE INDEX op_current_profile ON op_runtime_profile_grants(enrollment_ref,profile) WHERE revoked_at IS NULL;

-- Update only to bind the Engine-issued epoch once or to revoke immediately.
-- Changed identity, key, translator, validity or scope requires a new record.
CREATE FUNCTION op_authority_update_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'retired OP authority'; END IF;
  IF NEW.revoked_at IS NOT NULL AND to_jsonb(NEW)-'revoked_at' = to_jsonb(OLD)-'revoked_at' THEN
    NEW.revoked_at := statement_timestamp();
    RETURN NEW;
  END IF;
  IF TG_TABLE_NAME = 'op_runtime_enrollments' THEN
    IF OLD.epoch IS NULL AND NEW.epoch IS NOT NULL AND to_jsonb(NEW)-'epoch' = to_jsonb(OLD)-'epoch' THEN
      NEW.epoch_bound_at := statement_timestamp();
      RETURN NEW;
    END IF;
  END IF;
  RAISE EXCEPTION 'immutable OP authority';
END;
$$;
CREATE TRIGGER op_enrollment_update BEFORE UPDATE ON op_runtime_enrollments FOR EACH ROW EXECUTE FUNCTION op_authority_update_guard();
CREATE TRIGGER op_grant_update BEFORE UPDATE ON op_runtime_profile_grants FOR EACH ROW EXECUTE FUNCTION op_authority_update_guard();

-- Preserve one predecessor chain per approved runtime family. Replacing a
-- generation consumes its retired predecessor once and requires a fresh key.
CREATE UNIQUE INDEX op_family_key ON op_runtime_enrollments(family_id,runtime_key);
CREATE UNIQUE INDEX op_family_root ON op_runtime_enrollments(family_id) WHERE predecessor_epoch IS NULL;
CREATE UNIQUE INDEX op_consumed_predecessor ON op_runtime_enrollments(predecessor_epoch) WHERE predecessor_epoch IS NOT NULL;
CREATE FUNCTION op_enrollment_insert_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.epoch IS NOT NULL OR NEW.epoch_bound_at IS NOT NULL OR NEW.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'new OP enrollment must await Engine epoch';
  END IF;
  NEW.valid_from := greatest(NEW.valid_from,statement_timestamp());
  IF NEW.predecessor_epoch IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM op_runtime_enrollments prior
    WHERE prior.epoch=NEW.predecessor_epoch AND prior.revoked_at IS NOT NULL
      AND prior.family_id=NEW.family_id AND prior.workspace_id=NEW.workspace_id
      AND prior.relay_workspace_id=NEW.relay_workspace_id AND prior.owner_id=NEW.owner_id
      AND prior.agent_id=NEW.agent_id AND prior.logical_runtime_id=NEW.logical_runtime_id
      AND prior.runtime_key<>NEW.runtime_key
  ) THEN RAISE EXCEPTION 'invalid OP enrollment predecessor'; END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER op_enrollment_insert BEFORE INSERT ON op_runtime_enrollments FOR EACH ROW EXECUTE FUNCTION op_enrollment_insert_guard();
