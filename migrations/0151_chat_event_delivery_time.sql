-- Historical rows remain unknown; new successful sends record their actual time.
ALTER TABLE mcp_chat_event_deliveries ADD COLUMN delivered_at timestamptz;
