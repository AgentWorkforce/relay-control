-- Additive evidence of this delivery row's own dispatch; never copied on handover.
-- Legacy rows remain unknown rather than inferring a send from inherited attempts.
ALTER TABLE mcp_chat_event_deliveries ADD COLUMN send_started_at timestamptz;
