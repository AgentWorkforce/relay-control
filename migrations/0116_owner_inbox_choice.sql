ALTER TABLE human_inbox_questions ADD COLUMN choices jsonb, ADD COLUMN choice_id text;
ALTER TABLE human_inbox_confirmations ADD COLUMN choice_id text;
