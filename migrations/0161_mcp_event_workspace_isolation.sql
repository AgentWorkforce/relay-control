-- Immutable routing snapshots. Unknown historical origins are not inferred from mutable participants.
ALTER TABLE mcp_chat_event_subscriptions ADD COLUMN relay_workspace_id text;
ALTER TABLE mcp_chat_events ADD COLUMN relay_workspace_id text;
-- Durable across subscription deletion; a successful delivery elsewhere still permits the provider fact to reopen.
ALTER TABLE mcp_chat_events ADD COLUMN withheld_after_move_at timestamptz;
ALTER TABLE grok_bot_routines ADD COLUMN relay_workspace_id text;
ALTER TABLE grok_bot_events ADD COLUMN relay_workspace_id text;
-- Only set on a refresh that changes an existing realm; older inbox history does not become a fresh wake.
ALTER TABLE mcp_chat_event_subscriptions ADD COLUMN relay_rebound_at timestamptz;
ALTER TABLE grok_bot_routines ADD COLUMN relay_rebound_at timestamptz;
ALTER TABLE grok_bot_events ADD COLUMN withheld_after_move_at timestamptz;
-- Successful provider delivery survives subscription cleanup; a failed or merely started attempt never sets it.
ALTER TABLE mcp_chat_events ADD COLUMN provider_delivered_at timestamptz;

-- Record an observed departure without erasing the setup realm. A return starts a fresh inbox wake window.
ALTER TABLE mcp_chat_event_subscriptions ADD COLUMN relay_left_at timestamptz;
ALTER TABLE grok_bot_routines ADD COLUMN relay_left_at timestamptz;

-- Seed standing instructions only, never immutable event/message origins. This
-- preserves ordinary upgrades under the existing participant/live-workspace
-- authorization. Unknown or disagreeing bindings remain unset and fail closed.
-- These UPDATEs are idempotent; rollback leaves only the new snapshot metadata.
-- BEGIN MATCHING INSTRUCTION SEED
UPDATE mcp_chat_event_subscriptions s SET relay_workspace_id=btrim(w.relaycast_workspace_id)
FROM mcp_oauth_grants g JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id,
  hosted_relay_participants p
WHERE s.grant_id=g.id AND g.revoked_at IS NULL AND s.relay_workspace_id IS NULL
  AND p.id=s.participant_id AND p.workspace_id=g.workspace_id AND p.user_id=g.user_id AND p.agent_name=s.agent_name
  AND (p.chat_grant_id=g.id OR (p.chat_grant_id IS NULL AND p.agent_remote_id=g.agent_remote_id))
  AND nullif(btrim(w.relaycast_workspace_id),'') IS NOT NULL
  AND btrim(p.relaycast_workspace_id)=btrim(w.relaycast_workspace_id);

UPDATE grok_bot_routines r SET relay_workspace_id=btrim(w.relaycast_workspace_id)
FROM mcp_oauth_grants g JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
JOIN hosted_relay_participants p ON p.workspace_id=g.workspace_id AND p.user_id=g.user_id
  AND p.chat_grant_id IS NULL AND p.agent_remote_id=g.agent_remote_id
WHERE r.grant_id=g.id AND g.revoked_at IS NULL AND r.relay_workspace_id IS NULL
  AND nullif(btrim(w.relaycast_workspace_id),'') IS NOT NULL
  AND btrim(p.relaycast_workspace_id)=btrim(w.relaycast_workspace_id);

-- END MATCHING INSTRUCTION SEED

-- A Relay connection outlives its subscriptions and routine rows. Record the
-- actual binding mutation, including a move out and back between worker polls.
ALTER TABLE workspaces ADD COLUMN mcp_relay_last_workspace_id text;
ALTER TABLE workspaces ADD COLUMN mcp_relay_wake_after timestamptz;
CREATE FUNCTION mcp_relay_workspace_wake_fence() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE next_relay text; prior_relay text;
BEGIN
  next_relay := nullif(btrim(NEW.relaycast_workspace_id), '');
  IF TG_OP = 'INSERT' THEN
    NEW.mcp_relay_last_workspace_id := next_relay;
    RETURN NEW;
  END IF;
  prior_relay := coalesce(nullif(btrim(OLD.mcp_relay_last_workspace_id), ''), nullif(btrim(OLD.relaycast_workspace_id), ''));
  IF next_relay IS NOT NULL AND prior_relay IS NOT NULL AND next_relay <> prior_relay THEN
    NEW.mcp_relay_wake_after := greatest(OLD.mcp_relay_wake_after, clock_timestamp());
  END IF;
  -- Unknown/empty bindings do not invent a move or erase the last known one.
  NEW.mcp_relay_last_workspace_id := coalesce(next_relay, prior_relay);
  RETURN NEW;
END $$;
CREATE TRIGGER mcp_relay_workspace_wake_fence BEFORE INSERT OR UPDATE OF relaycast_workspace_id ON workspaces
  FOR EACH ROW EXECUTE FUNCTION mcp_relay_workspace_wake_fence();
