-- Optional attribution from verified native session / hosted run context only.
-- Existing records deliberately retain NULL; transport IDs and agent metadata are not proof.
ALTER TABLE delegation_approval_requests
  ADD COLUMN origin_session_id text,
  ADD COLUMN origin_session_kind text,
  ADD COLUMN origin_run_id text,
  ADD COLUMN origin_thread_id text;
ALTER TABLE human_inbox_questions
  ADD COLUMN origin_session_id text,
  ADD COLUMN origin_session_kind text,
  ADD COLUMN origin_run_id text,
  ADD COLUMN origin_thread_id text;
