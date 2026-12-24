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

-- A follower remains an ordinary pending delivery until an authenticated
-- read includes it. Its original queue deadline is the independent fallback.
CREATE TABLE shepherd_pr_followers (
  event_id text NOT NULL,
  subscription_id text NOT NULL,
  parent_id text NOT NULL CHECK (parent_id <> event_id),
  PRIMARY KEY(event_id,subscription_id),
  FOREIGN KEY(event_id,subscription_id)
    REFERENCES mcp_chat_event_deliveries(event_id,subscription_id) ON DELETE CASCADE,
  FOREIGN KEY(parent_id,subscription_id)
    REFERENCES mcp_chat_event_deliveries(event_id,subscription_id) ON DELETE CASCADE
);
CREATE INDEX shepherd_pr_parent ON shepherd_pr_followers(parent_id,subscription_id);
