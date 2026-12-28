-- The existing send_started_at is first-dispatch evidence and can predate a retry.
-- Keep the times from the same callback attempt together, without backfilling estimates.
ALTER TABLE mcp_chat_event_deliveries
  ADD COLUMN callback_started_at timestamptz,
  ADD COLUMN callback_accepted_at timestamptz;

ALTER TABLE mcp_chat_events ADD COLUMN first_fetched_at timestamptz;
ALTER TABLE grok_bot_events
  ADD COLUMN callback_started_at timestamptz,
  ADD COLUMN callback_accepted_at timestamptz,
  ADD COLUMN first_fetched_at timestamptz;
ALTER TABLE relay_connect_deliveries ADD COLUMN first_fetched_at timestamptz;
ALTER TABLE claude_chat_delivery_attempts
  ADD COLUMN dispatch_started_at timestamptz,
  ADD COLUMN dispatch_accepted_at timestamptz;
ALTER TABLE amp_deliveries
  ADD COLUMN dispatch_started_at timestamptz,
  ADD COLUMN dispatch_accepted_at timestamptz;
ALTER TABLE assistant_events
  ADD COLUMN callback_started_at timestamptz,
  ADD COLUMN callback_accepted_at timestamptz;

ALTER TABLE factory_deliveries
  ADD COLUMN dispatch_started_at timestamptz,
  ADD COLUMN dispatch_accepted_at timestamptz;
ALTER TABLE replica_deliveries
  ADD COLUMN dispatch_started_at timestamptz,
  ADD COLUMN dispatch_accepted_at timestamptz;
ALTER TABLE events_shim_events
  ADD COLUMN wake_claimed_at timestamptz,
  ADD COLUMN wake_accepted_at timestamptz,
  ADD COLUMN first_fetched_at timestamptz;
ALTER TABLE human_inbox_event_deliveries ADD COLUMN first_fetched_at timestamptz;

-- Legacy Grok routines notify one batch, with no per-message callback.
ALTER TABLE grok_bot_routines
  ADD COLUMN callback_started_at timestamptz,
  ADD COLUMN callback_accepted_at timestamptz;
