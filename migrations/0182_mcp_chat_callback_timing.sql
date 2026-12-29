-- The existing send_started_at is first-dispatch evidence and can predate a retry.
-- Keep the times from the same callback attempt together, without backfilling estimates.
ALTER TABLE mcp_chat_event_deliveries
  ADD COLUMN callback_started_at timestamptz,
  ADD COLUMN callback_accepted_at timestamptz;
