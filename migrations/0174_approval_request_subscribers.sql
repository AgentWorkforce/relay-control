-- Subscribers and per-recipient decision notices for one-tap approval requests,
-- the self-hosted twin of Cloud's 0543_approval_request_subscribers (cloud#7111).
-- Additive: a previous build never reads the column or the new table.
ALTER TABLE delegation_approval_requests ADD COLUMN IF NOT EXISTS notify_agents jsonb NOT NULL DEFAULT '[]'::jsonb;

-- The decision notifier's two reads: pending requests due to expire, and recent decisions still owed a notice.
CREATE INDEX IF NOT EXISTS delegation_approval_requests_pending_expiry_idx
  ON delegation_approval_requests (expires_at) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS delegation_approval_requests_decided_idx
  ON delegation_approval_requests (decided_at) WHERE status IN ('approved', 'denied', 'expired');

-- One row per request, recipient and terminal status: claimed_at is the last
-- send attempt, sent_at the definite receipt (or a contract refusal).
CREATE TABLE IF NOT EXISTS delegation_approval_decision_notices (
  request_id text NOT NULL REFERENCES delegation_approval_requests(id) ON DELETE CASCADE,
  recipient_agent_id text NOT NULL,
  status text NOT NULL,
  claimed_at timestamptz NOT NULL DEFAULT now(),
  sent_at timestamptz,
  CONSTRAINT delegation_approval_decision_notices_pk PRIMARY KEY (request_id, recipient_agent_id, status),
  CONSTRAINT delegation_approval_decision_notices_status_check CHECK (status IN ('approved', 'denied', 'expired'))
);
