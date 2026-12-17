-- Keep the room's original credential mode independent of later host-agent changes.
-- Older active rooms have no reliable original-mode record and refuse keyed replays
-- or browser code rotation until they expire.
ALTER TABLE relay_connect_rooms ADD COLUMN created_as_browser boolean;

-- Sender labels are snapshots. Replacing a host agent must not rename earlier chat messages.
ALTER TABLE relay_connect_messages ADD COLUMN sender_name text;
UPDATE relay_connect_messages m SET sender_name=CASE WHEN m.is_system THEN 'system' ELSE s.name END
  FROM relay_connect_seats s WHERE s.id=m.sender_seat_id;
ALTER TABLE relay_connect_messages ALTER COLUMN sender_name SET NOT NULL;
ALTER TABLE relay_connect_saved_messages ADD COLUMN sender_name text;
UPDATE relay_connect_saved_messages m SET sender_name=CASE WHEN m.is_system THEN 'system' ELSE s.name END
  FROM relay_connect_seats s WHERE s.id=m.sender_seat_id;
ALTER TABLE relay_connect_saved_messages ALTER COLUMN sender_name SET NOT NULL;

-- A browser-created room reserves a host seat before an agent has actually joined.
ALTER TABLE relay_connect_seats ADD COLUMN participated_at timestamptz;
ALTER TABLE relay_connect_seats ADD COLUMN agent_departed_at timestamptz;
UPDATE relay_connect_seats SET participated_at=joined_at WHERE role='guest' OR
  (role='host' AND (browser_host_controlled=false OR token_hash IS NOT NULL OR binding_hash IS NOT NULL));
CREATE INDEX relay_connect_participant_history_idx ON relay_connect_seats(room_id,joined_at DESC,id DESC)
  WHERE participated_at IS NOT NULL;
