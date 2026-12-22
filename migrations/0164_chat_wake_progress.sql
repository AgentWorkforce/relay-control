-- Nullable event receipts survive callback/claim cleanup. None of these
-- observations grants permission to read or act on a message.
ALTER TABLE mcp_chat_events ADD COLUMN wake_started_at timestamptz;
ALTER TABLE mcp_chat_events ADD COLUMN wake_read_at timestamptz;
ALTER TABLE mcp_chat_events ADD COLUMN wake_reply_reserved_at timestamptz;
ALTER TABLE mcp_chat_events ADD COLUMN wake_reply_message_id text;
ALTER TABLE mcp_chat_events ADD COLUMN wake_stalled_at timestamptz;
-- One recovery attempt per proof, consumed before network I/O. A crash or
-- uncertain callback does not authorize another action or extend expiry.
ALTER TABLE shepherd_wake_claims ADD COLUMN recovery_attempted_at timestamptz;
-- Preserve the original dispatch checkpoint across normal and recovery retries.
-- Legacy claims stay NULL: no checkpoint is invented from a journal position.
ALTER TABLE shepherd_wake_claims ADD COLUMN dispatch_cursor bigint;
