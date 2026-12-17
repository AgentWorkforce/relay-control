-- Keep the room's original credential mode independent of later host-agent changes.
-- Older active rooms have no reliable original-mode record and refuse keyed replays
-- or browser code rotation until they expire.
ALTER TABLE relay_connect_rooms ADD COLUMN created_as_browser boolean;

-- New writes capture sender labels. Older rows stay NULL and reads use the seat name.
ALTER TABLE relay_connect_messages ADD COLUMN sender_name text;
ALTER TABLE relay_connect_saved_messages ADD COLUMN sender_name text;

-- A browser-created room reserves a host seat before an agent has actually joined.
ALTER TABLE relay_connect_seats ADD COLUMN participated_at timestamptz;
ALTER TABLE relay_connect_seats ADD COLUMN agent_departed_at timestamptz;
