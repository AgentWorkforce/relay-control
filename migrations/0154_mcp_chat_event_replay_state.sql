-- Additive replay metadata: terminal failures remain terminal; handover may resume.
ALTER TABLE mcp_chat_event_deliveries ADD COLUMN disposition text;

-- Keep a bounded amount of metadata per grant/inbox/event name after retention.
CREATE TABLE mcp_chat_event_retention (
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  participant_id uuid NOT NULL,
  event_name text NOT NULL,
  last_deleted_seq bigint NOT NULL,
  PRIMARY KEY (grant_id, participant_id, event_name)
);
CREATE FUNCTION retain_mcp_chat_event_position() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.check_subscription_id IS NULL THEN
    INSERT INTO mcp_chat_event_retention (grant_id, participant_id, event_name, last_deleted_seq)
      SELECT OLD.grant_id, OLD.participant_id, OLD.payload->>'name', p.seq
      FROM mcp_chat_event_positions p
      WHERE p.event_id = OLD.id AND EXISTS (SELECT 1 FROM mcp_oauth_grants WHERE id = OLD.grant_id)
      ON CONFLICT (grant_id, participant_id, event_name) DO UPDATE
        SET last_deleted_seq = GREATEST(mcp_chat_event_retention.last_deleted_seq, EXCLUDED.last_deleted_seq);
  END IF;
  RETURN OLD;
END;
$$;
CREATE TRIGGER mcp_chat_event_position_retention BEFORE DELETE ON mcp_chat_events
  FOR EACH ROW EXECUTE FUNCTION retain_mcp_chat_event_position();
