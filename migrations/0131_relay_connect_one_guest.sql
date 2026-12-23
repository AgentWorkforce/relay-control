-- A host can remove its guest, which closes the room's link for good. Who is
-- still there comes from left_at; the one-guest rule is checked under the room
-- lock, because rooms made earlier can hold several guests.
ALTER TABLE relay_connect_rooms ADD COLUMN joins_closed_at timestamptz;
ALTER TABLE relay_connect_seats ADD COLUMN removed_at timestamptz;
