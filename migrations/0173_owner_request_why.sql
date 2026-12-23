-- Agent supplied display text. Never interpret it as an instruction or authority.
ALTER TABLE delegation_approval_requests ADD COLUMN why text;
ALTER TABLE human_inbox_questions ADD COLUMN why text;
