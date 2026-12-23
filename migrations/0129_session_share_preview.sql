-- Whether people without an account may read a short preview of a shared
-- session. Links made before this column, or by an older pod, stay without
-- one: their creators were never told about it. New links state their choice.
ALTER TABLE session_shares ADD COLUMN preview boolean NOT NULL DEFAULT false;
