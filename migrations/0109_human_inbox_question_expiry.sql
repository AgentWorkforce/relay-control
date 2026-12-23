ALTER TABLE human_inbox_questions ADD COLUMN IF NOT EXISTS expires_at timestamptz;
