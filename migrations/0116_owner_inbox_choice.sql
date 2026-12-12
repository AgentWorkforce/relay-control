ALTER TABLE human_inbox_questions ADD COLUMN choices jsonb, ADD COLUMN choice_id text;
ALTER TABLE human_inbox_confirmations ADD COLUMN choice_id text;

ALTER TABLE human_inbox_questions ADD CONSTRAINT human_inbox_questions_choice_answer_check
  CHECK (CASE WHEN choices IS NULL THEN choice_id IS NULL ELSE (answer IS NULL) = (choice_id IS NULL) END);
