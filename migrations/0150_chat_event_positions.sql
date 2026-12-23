-- Add an ordered event log without rewriting retained event payloads or IDs.
-- The trigger journals new events atomically with their delivery rows; retained
-- events get deterministic created-at/id ordering in the same migration.
-- Install the trigger before backfill: its table lock fences concurrent writes.
CREATE TABLE mcp_chat_event_positions (
  seq bigserial PRIMARY KEY,
  event_id text NOT NULL UNIQUE REFERENCES mcp_chat_events(id) ON DELETE CASCADE
);
CREATE FUNCTION journal_mcp_chat_event_position() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO mcp_chat_event_positions (event_id) VALUES (NEW.id);
  RETURN NEW;
END;
$$;
CREATE TRIGGER mcp_chat_event_position_insert AFTER INSERT ON mcp_chat_events
  FOR EACH ROW EXECUTE FUNCTION journal_mcp_chat_event_position();
INSERT INTO mcp_chat_event_positions (event_id)
  SELECT id FROM mcp_chat_events ORDER BY created_at, id;
