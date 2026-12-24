-- Diagnostics only. No delivery, sender identity or permission is created here.
CREATE TABLE shepherd_reply_watch (
  event_id text PRIMARY KEY,
  subscription_id text NOT NULL,
  due_at timestamptz NOT NULL,
  warned_at timestamptz,
  FOREIGN KEY(event_id,subscription_id)
    REFERENCES mcp_chat_event_deliveries(event_id,subscription_id) ON DELETE CASCADE
);
CREATE INDEX shepherd_reply_due ON shepherd_reply_watch(due_at) WHERE warned_at IS NULL;
