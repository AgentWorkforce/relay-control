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

-- Hosted polling and forwarded wakes otherwise have no local delivery row.
-- Keep no payload, callback URL, credential or message text here.
CREATE TABLE hosted_delivery_timing (
  participant_id uuid NOT NULL REFERENCES hosted_relay_participants(id) ON DELETE CASCADE,
  delivery_key text NOT NULL,
  first_fetched_at timestamptz,
  callback_started_at timestamptz,
  callback_accepted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (participant_id, delivery_key)
);
CREATE TABLE agent_wake_delivery_timing (
  webhook_id uuid NOT NULL REFERENCES agent_wake_webhooks(id) ON DELETE CASCADE,
  event_id text NOT NULL,
  callback_started_at timestamptz NOT NULL,
  callback_accepted_at timestamptz,
  PRIMARY KEY (webhook_id, event_id)
);
CREATE INDEX agent_wake_delivery_recent ON agent_wake_delivery_timing (webhook_id, callback_started_at DESC);
CREATE INDEX hosted_delivery_timing_expiry ON hosted_delivery_timing (created_at);
CREATE INDEX agent_wake_delivery_expiry ON agent_wake_delivery_timing (callback_started_at);
