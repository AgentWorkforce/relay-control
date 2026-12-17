-- Each scope binds one partner application/environment, organization and user.
CREATE TABLE assistant_connections (
  scope text NOT NULL,
  id uuid NOT NULL,
  provider text NOT NULL CHECK (provider IN ('dot','grok-bot')),
  binding_id text NOT NULL,
  address text NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (scope, id)
);
CREATE TABLE assistant_requests (
  scope text NOT NULL,
  id uuid NOT NULL,
  connection_id uuid NOT NULL,
  thread_id uuid NOT NULL,
  request_key text NOT NULL,
  fingerprint text NOT NULL,
  expires_at timestamptz NOT NULL,
  sending_until timestamptz,
  conversation_id text,
  root_message_id text,
  sent_message_id text,
  peer text,
  sender text,
  answer text,
  approved_at timestamptz,
  cancelled_at timestamptz,
  question text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (scope, id),
  UNIQUE (scope, request_key),
  FOREIGN KEY (scope, connection_id) REFERENCES assistant_connections(scope, id),
  CHECK ((answer IS NULL) = (approved_at IS NULL))
);
CREATE INDEX assistant_requests_by_connection ON assistant_requests(scope, connection_id);
