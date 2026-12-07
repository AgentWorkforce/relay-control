-- Control-owned counterpart of Cloud 0490; nullable pin evidence, never dated from grant creation.
-- Existing pins lack historical binding-time evidence. Never backfill from grant creation.
ALTER TABLE "mcp_oauth_grants" ADD COLUMN IF NOT EXISTS "agent_remote_id_pinned_at" timestamp with time zone;
-- Retain only immutable sender bindings, never tokens or message content. These
-- rows may refuse an old message but can never authorize owner input. Keeping
-- them independent of a grant's lifetime prevents re-pin/delete downgrades.
-- User/workspace purges remove this evidence too: membership is already gone.
CREATE TABLE IF NOT EXISTS mcp_oauth_owner_input_senders (
  "workspace_id" uuid NOT NULL,
  "user_id" uuid NOT NULL,
  "agent_remote_id" text NOT NULL,
  CONSTRAINT "mcp_oauth_owner_input_senders_pk"
    PRIMARY KEY ("workspace_id", "user_id", "agent_remote_id"),
  CONSTRAINT "mcp_oauth_owner_input_senders_workspace_id_workspaces_id_fk"
    FOREIGN KEY ("workspace_id") REFERENCES "workspaces"("id") ON DELETE CASCADE,
  CONSTRAINT "mcp_oauth_owner_input_senders_user_id_users_id_fk"
    FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE
);
INSERT INTO "mcp_oauth_owner_input_senders" (workspace_id, user_id, agent_remote_id)
  SELECT g.workspace_id, g.user_id, g.agent_remote_id FROM "mcp_oauth_grants" g
  JOIN "users" u ON u.id = g.user_id JOIN "workspaces" w ON w.id = g.workspace_id
  WHERE g.agent_remote_id IS NOT NULL ON CONFLICT DO NOTHING;
-- The trigger also fences older Cloud writers during a rolling deploy: changing
-- an immutable id cannot retain the previous id's timestamp.
CREATE OR REPLACE FUNCTION mcp_oauth_grant_pin_time() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.agent_remote_id IS NULL THEN
      NEW.agent_remote_id_pinned_at := NULL;
    ELSE
      NEW.agent_remote_id_pinned_at := clock_timestamp();
    END IF;
  ELSIF NEW.agent_remote_id IS DISTINCT FROM OLD.agent_remote_id THEN
    NEW.agent_remote_id_pinned_at := CASE WHEN NEW.agent_remote_id IS NULL THEN NULL ELSE clock_timestamp() END;
  -- Repeating an unchanged legacy id is not proof of a new authenticated pin.
  -- Only the authenticated grant writer requests renewal explicitly.
  ELSIF OLD.agent_remote_id_pinned_at IS NULL AND NEW.agent_remote_id IS NOT NULL
    AND NEW.agent_remote_id_pinned_at IS NOT NULL THEN
    NEW.agent_remote_id_pinned_at := clock_timestamp();
  ELSE
    NEW.agent_remote_id_pinned_at := OLD.agent_remote_id_pinned_at;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE OR REPLACE TRIGGER mcp_oauth_grant_pin_time_trigger
  BEFORE INSERT OR UPDATE OF agent_remote_id, agent_remote_id_pinned_at
  ON mcp_oauth_grants FOR EACH ROW EXECUTE FUNCTION mcp_oauth_grant_pin_time();
CREATE OR REPLACE FUNCTION mcp_oauth_owner_input_sender_history() RETURNS trigger AS $$
BEGIN
  IF TG_OP <> 'INSERT' AND OLD.agent_remote_id IS NOT NULL THEN
    INSERT INTO mcp_oauth_owner_input_senders (workspace_id, user_id, agent_remote_id)
      SELECT OLD.workspace_id, OLD.user_id, OLD.agent_remote_id
      WHERE EXISTS (SELECT 1 FROM users WHERE id = OLD.user_id)
        AND EXISTS (SELECT 1 FROM workspaces WHERE id = OLD.workspace_id)
      ON CONFLICT DO NOTHING;
  END IF;
  IF TG_OP <> 'DELETE' AND NEW.agent_remote_id IS NOT NULL THEN
    INSERT INTO mcp_oauth_owner_input_senders (workspace_id, user_id, agent_remote_id)
      SELECT NEW.workspace_id, NEW.user_id, NEW.agent_remote_id
      WHERE EXISTS (SELECT 1 FROM users WHERE id = NEW.user_id)
        AND EXISTS (SELECT 1 FROM workspaces WHERE id = NEW.workspace_id)
      ON CONFLICT DO NOTHING;
  END IF;
  RETURN NULL;
END;
$$ LANGUAGE plpgsql;
CREATE OR REPLACE TRIGGER mcp_oauth_owner_input_sender_history_trigger
  AFTER INSERT OR DELETE OR UPDATE OF agent_remote_id, user_id, workspace_id
  ON mcp_oauth_grants FOR EACH ROW EXECUTE FUNCTION mcp_oauth_owner_input_sender_history();
