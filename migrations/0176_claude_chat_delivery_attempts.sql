-- The migration runner shares a transaction with later migrations and grants.
-- Cap metadata lock waits for this migration only, respecting a tighter limit.
DO $migration$
DECLARE
  prior_lock_timeout text := current_setting('lock_timeout');
BEGIN
  IF prior_lock_timeout = '0' OR prior_lock_timeout::interval > interval '1 second' THEN
    SET LOCAL lock_timeout = '1s';
  END IF;

-- Delivery receipts only. These rows never confer a Relay sender or a native
-- Desktop identity. An attempt that might have reached Claude cannot be
-- reclaimed automatically, even after its dispatch deadline expires.
CREATE TABLE claude_chat_delivery_attempts (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id uuid REFERENCES mcp_oauth_grants(id) ON DELETE SET NULL,
  participant_id uuid REFERENCES hosted_relay_participants(id) ON DELETE SET NULL,
  relay_workspace_id text NOT NULL,
  relay_agent_id text NOT NULL,
  message_id text NOT NULL CHECK (message_id ~ '^[1-9][0-9]{0,29}$'),
  delivery_id text,
  acknowledged_at timestamptz,
  ack_unavailable_at timestamptz,
  ack_attempts integer NOT NULL DEFAULT 0,
  next_ack_at timestamptz NOT NULL DEFAULT now(),
  native_organization_id uuid NOT NULL,
  native_session_id text NOT NULL CHECK (native_session_id ~ '^cse_[A-Za-z0-9]{10,128}$'),
  association_id uuid NOT NULL,
  desktop_source_id text NOT NULL CHECK (length(desktop_source_id) BETWEEN 1 AND 200),
  attempt_id uuid NOT NULL,
  state text NOT NULL CHECK (state IN ('claimed', 'dispatching', 'delivered', 'uncertain', 'refused')),
  lease_expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (user_id, workspace_id, relay_workspace_id, relay_agent_id, message_id)
);
CREATE INDEX claude_chat_delivery_attempts_grant_idx ON claude_chat_delivery_attempts(grant_id);

-- Reprovisioning a participant must not scan unrelated delivery receipts.
CREATE INDEX claude_chat_delivery_attempts_participant_idx ON claude_chat_delivery_attempts(participant_id);
CREATE INDEX claude_chat_delivery_attempts_workspace_idx ON claude_chat_delivery_attempts(workspace_id);

CREATE INDEX claude_chat_delivery_attempts_ack_idx ON claude_chat_delivery_attempts
  (user_id,workspace_id,relay_workspace_id,relay_agent_id,next_ack_at,created_at,message_id)
  WHERE acknowledged_at IS NULL AND ack_unavailable_at IS NULL AND state IN ('delivered','refused');

-- A person explicitly selects this destination in Desktop. Neither provider
-- tool IDs nor partial history scans create a row. The generation is never
-- reused; receipt history is deliberately not a child of this table.
CREATE TABLE claude_chat_routes (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  identity_id uuid NOT NULL REFERENCES mcp_chat_identities(id) ON DELETE CASCADE,
  participant_id uuid NOT NULL UNIQUE REFERENCES hosted_relay_participants(id) ON DELETE CASCADE,
  relay_workspace_id text NOT NULL,
  relay_agent_id text NOT NULL,
  native_organization_id uuid NOT NULL,
  native_session_id text NOT NULL CHECK (native_session_id ~ '^cse_[A-Za-z0-9]{10,128}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id,workspace_id,native_organization_id,native_session_id)
);
CREATE INDEX claude_chat_routes_grant_idx ON claude_chat_routes(grant_id);
CREATE INDEX claude_chat_routes_identity_idx ON claude_chat_routes(identity_id);
CREATE INDEX claude_chat_routes_workspace_idx ON claude_chat_routes(workspace_id);

-- Persist invalidation even if a former value is later restored. Read-time
-- checks alone could resurrect a route after reset -> reuse of the same name.
-- Bind all data relations to the trigger table namespace; the pinned path
-- resolves builtins only and puts temporary relations last. No definer rights.
CREATE FUNCTION invalidate_claude_chat_route() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF TG_TABLE_NAME='mcp_chat_identities' THEN
    IF NEW.participant_id IS DISTINCT FROM OLD.participant_id THEN
      EXECUTE format('DELETE FROM %I.claude_chat_routes WHERE identity_id=$1',TG_TABLE_SCHEMA) USING OLD.id;
    END IF;
  ELSIF TG_TABLE_NAME='mcp_oauth_grants' THEN
    IF NEW.revoked_at IS DISTINCT FROM OLD.revoked_at OR NEW.scopes IS DISTINCT FROM OLD.scopes
      OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.user_id IS DISTINCT FROM OLD.user_id
      OR NEW.client_id IS DISTINCT FROM OLD.client_id THEN
      EXECUTE format('DELETE FROM %I.claude_chat_routes WHERE grant_id=$1',TG_TABLE_SCHEMA) USING OLD.id;
    END IF;
  ELSIF TG_TABLE_NAME='hosted_relay_participants' THEN
    IF NEW.chat_grant_id IS DISTINCT FROM OLD.chat_grant_id OR NEW.agent_remote_id IS DISTINCT FROM OLD.agent_remote_id
      OR NEW.relaycast_workspace_id IS DISTINCT FROM OLD.relaycast_workspace_id
      OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.user_id IS DISTINCT FROM OLD.user_id THEN
      EXECUTE format('DELETE FROM %I.claude_chat_routes WHERE participant_id=$1',TG_TABLE_SCHEMA) USING OLD.id;
    END IF;
  ELSIF TG_TABLE_NAME='workspaces' THEN
    IF NEW.relaycast_workspace_id IS DISTINCT FROM OLD.relaycast_workspace_id OR NEW.organization_id IS DISTINCT FROM OLD.organization_id THEN
      EXECUTE format('DELETE FROM %I.claude_chat_routes WHERE workspace_id=$1',TG_TABLE_SCHEMA) USING OLD.id;
    END IF;
  ELSIF TG_TABLE_NAME='organization_memberships' THEN
    IF TG_OP='DELETE' THEN
      EXECUTE format('DELETE FROM %1$I.claude_chat_routes r USING %1$I.workspaces w
        WHERE r.workspace_id=w.id AND w.organization_id=$1 AND r.user_id=$2',TG_TABLE_SCHEMA)
        USING OLD.organization_id,OLD.user_id;
    ELSIF NEW.role IS DISTINCT FROM OLD.role OR NEW.organization_id IS DISTINCT FROM OLD.organization_id OR NEW.user_id IS DISTINCT FROM OLD.user_id THEN
      EXECUTE format('DELETE FROM %1$I.claude_chat_routes r USING %1$I.workspaces w
        WHERE r.workspace_id=w.id AND w.organization_id=$1 AND r.user_id=$2',TG_TABLE_SCHEMA)
        USING OLD.organization_id,OLD.user_id;
    END IF;
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER claude_route_identity_change AFTER UPDATE OF participant_id ON mcp_chat_identities FOR EACH ROW EXECUTE FUNCTION invalidate_claude_chat_route();
CREATE TRIGGER claude_route_grant_change AFTER UPDATE OF revoked_at,scopes,workspace_id,user_id,client_id ON mcp_oauth_grants FOR EACH ROW EXECUTE FUNCTION invalidate_claude_chat_route();
CREATE TRIGGER claude_route_participant_change AFTER UPDATE OF chat_grant_id,agent_remote_id,relaycast_workspace_id,workspace_id,user_id ON hosted_relay_participants FOR EACH ROW EXECUTE FUNCTION invalidate_claude_chat_route();
CREATE TRIGGER claude_route_workspace_change AFTER UPDATE OF relaycast_workspace_id,organization_id ON workspaces FOR EACH ROW EXECUTE FUNCTION invalidate_claude_chat_route();
CREATE TRIGGER claude_route_membership_change AFTER UPDATE OF role,organization_id,user_id OR DELETE ON organization_memberships FOR EACH ROW EXECUTE FUNCTION invalidate_claude_chat_route();

-- Direct-node minting rotates its token. Cache it encrypted across streams and
-- server instances; no credential column is exposed by the route collection.
CREATE TABLE claude_chat_push_credentials (
  participant_id uuid PRIMARY KEY REFERENCES hosted_relay_participants(id) ON DELETE CASCADE,
  relay_workspace_id text NOT NULL,
  relay_agent_id text NOT NULL,
  agent_credential_hash text NOT NULL,
  node_id text NOT NULL,
  node_name text NOT NULL,
  credential_ciphertext text,
  updated_at timestamptz NOT NULL,
  stream_id uuid,
  stream_until timestamptz
);

-- Every explicit unlink and trigger-driven invalidation clears the kept
-- secret. The old stream still has to close/relinquish its opaque lease.
CREATE FUNCTION clear_claude_chat_push_secret() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  EXECUTE format('UPDATE %I.claude_chat_push_credentials SET credential_ciphertext=NULL,agent_credential_hash=$1,updated_at=now()
    WHERE participant_id=$2',TG_TABLE_SCHEMA) USING '',OLD.participant_id;
  RETURN NULL;
END;
$$;
CREATE TRIGGER claude_route_clear_push_secret AFTER DELETE ON claude_chat_routes
  FOR EACH ROW EXECUTE FUNCTION clear_claude_chat_push_secret();

  PERFORM set_config('lock_timeout', prior_lock_timeout, true);
END;
$migration$;
