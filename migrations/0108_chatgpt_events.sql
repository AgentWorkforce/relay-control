-- ChatGPT event senders belong to the OAuth grant. Ordinary participant
-- selection must never adopt a chat agent as a connection's default identity.
ALTER TABLE hosted_relay_participants ADD COLUMN chat_grant_id uuid
  REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE;
ALTER TABLE hosted_relay_participants ADD COLUMN chat_ensured_at timestamptz;
ALTER TABLE hosted_relay_participants ADD COLUMN chat_event_cursor bigint;
ALTER TABLE mcp_oauth_grants ADD COLUMN chatgpt_events boolean NOT NULL DEFAULT false;

CREATE TABLE mcp_chat_identities (
  id uuid PRIMARY KEY,
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  session_hash text NOT NULL,
  participant_id uuid NOT NULL REFERENCES hosted_relay_participants(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL,
  UNIQUE (grant_id, session_hash)
);
CREATE INDEX mcp_chat_identity_participant ON mcp_chat_identities (participant_id);

CREATE TABLE mcp_chat_event_subscriptions (
  id text PRIMARY KEY,
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  chat_identity_id uuid,
  participant_id uuid NOT NULL,
  agent_name text NOT NULL,
  callback_hash text NOT NULL,
  destination_ciphertext text NOT NULL,
  sender_filter text,
  event_name text NOT NULL DEFAULT 'relay.message',
  arguments jsonb NOT NULL DEFAULT '{}',
  retired boolean NOT NULL DEFAULT false,
  status text NOT NULL CHECK (status IN ('active', 'superseded', 'cancelled')),
  created_at timestamptz NOT NULL,
  refresh_before timestamptz NOT NULL
);
CREATE INDEX mcp_chat_subscription_grant ON mcp_chat_event_subscriptions (grant_id, participant_id, created_at);
CREATE INDEX mcp_chat_subscription_binding ON mcp_chat_event_subscriptions (chat_identity_id);
CREATE INDEX mcp_chat_subscription_retention ON mcp_chat_event_subscriptions (refresh_before) WHERE NOT retired;

CREATE TABLE mcp_chat_events (
  id text PRIMARY KEY,
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  participant_id uuid NOT NULL,
  agent_name text NOT NULL,
  created_at timestamptz NOT NULL,
  payload jsonb NOT NULL,
  check_subscription_id text REFERENCES mcp_chat_event_subscriptions(id) ON DELETE CASCADE,
  check_identity_id uuid,
  check_trigger text CHECK (check_trigger IN ('subscribe', 'naming'))
);
CREATE INDEX mcp_chat_events_inbox ON mcp_chat_events (grant_id, participant_id, created_at DESC);
CREATE INDEX mcp_chat_events_checks ON mcp_chat_events (check_subscription_id, created_at DESC)
  WHERE check_subscription_id IS NOT NULL;
CREATE INDEX mcp_chat_events_retention ON mcp_chat_events (created_at);

CREATE TABLE mcp_chat_event_deliveries (
  event_id text NOT NULL REFERENCES mcp_chat_events(id) ON DELETE CASCADE,
  subscription_id text NOT NULL REFERENCES mcp_chat_event_subscriptions(id) ON DELETE CASCADE,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sending', 'delivered', 'failed')),
  attempts integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL,
  PRIMARY KEY (event_id, subscription_id)
);
CREATE INDEX mcp_chat_delivery_queue ON mcp_chat_event_deliveries (next_attempt_at)
  WHERE status IN ('pending', 'sending');
CREATE INDEX mcp_chat_delivery_subscription ON mcp_chat_event_deliveries (subscription_id);
