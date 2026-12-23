-- Expand only: structured owner questions. Every column is nullable or defaulted,
-- and no constraint is added, so an older server keeps reading and writing these
-- tables during a rolling upgrade (it sees a structured question as free text).
ALTER TABLE human_inbox_questions ADD COLUMN IF NOT EXISTS choices jsonb;
ALTER TABLE human_inbox_questions ADD COLUMN IF NOT EXISTS multi_select boolean NOT NULL DEFAULT false;
ALTER TABLE human_inbox_questions ADD COLUMN IF NOT EXISTS allow_other boolean NOT NULL DEFAULT false;
ALTER TABLE human_inbox_questions ADD COLUMN IF NOT EXISTS source jsonb;
-- The settled selection: ordered choice IDs and any free text the owner typed.
ALTER TABLE human_inbox_questions ADD COLUMN IF NOT EXISTS choice_ids jsonb;
ALTER TABLE human_inbox_questions ADD COLUMN IF NOT EXISTS answer_other text;
-- A prepared confirmation binds the same selection until it is confirmed.
ALTER TABLE human_inbox_confirmations ADD COLUMN IF NOT EXISTS choice_ids jsonb;
ALTER TABLE human_inbox_confirmations ADD COLUMN IF NOT EXISTS answer_other text;
