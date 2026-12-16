-- Relay Connect live state is isolated from the host Relaycast workspace.
CREATE TABLE relay_connect_rooms (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL,
  workspace_id uuid,
  host_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  create_key_hash text,
  create_request_hash text,
  initial_minutes integer NOT NULL CHECK (initial_minutes BETWEEN 1 AND 10080),
  task text NOT NULL CHECK (length(task) <= 16000),
  state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'ended', 'expired')),
  save_enabled boolean NOT NULL DEFAULT true,
  next_message_seq bigint NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  ended_at timestamptz,
  cleaned_at timestamptz,
  FOREIGN KEY (workspace_id, organization_id) REFERENCES workspaces(id, organization_id) ON DELETE SET NULL (workspace_id)
);
CREATE INDEX relay_connect_rooms_expiry_idx ON relay_connect_rooms (expires_at) WHERE state = 'active';
CREATE INDEX relay_connect_rooms_host_idx ON relay_connect_rooms (workspace_id, host_user_id, created_at DESC);
CREATE UNIQUE INDEX relay_connect_rooms_create_key_idx ON relay_connect_rooms (host_user_id, create_key_hash)
  WHERE create_key_hash IS NOT NULL;

CREATE TABLE relay_connect_seats (
  id uuid PRIMARY KEY,
  room_id uuid NOT NULL REFERENCES relay_connect_rooms(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('host', 'guest')),
  name text NOT NULL,
  user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  guest_workspace_id uuid REFERENCES workspaces(id) ON DELETE SET NULL,
  binding_hash text,
  token_hash text,
  join_key_hash text,
  claim_hash text,
  claim_expires_at timestamptz,
  claim_consumed_at timestamptz,
  wake_address text,
  wake_pending boolean NOT NULL DEFAULT false,
  wake_generation bigint NOT NULL DEFAULT 0,
  wake_started_at timestamptz,
  wake_attempts integer NOT NULL DEFAULT 0,
  wake_retry_at timestamptz,
  wake_delivered_at timestamptz,
  inbox_wait_generation bigint NOT NULL DEFAULT 0,
  sent_count integer NOT NULL DEFAULT 0,
  saved_deleted_at timestamptz,
  joined_at timestamptz NOT NULL DEFAULT now(),
  left_at timestamptz,
  last_seen_at timestamptz
);
CREATE UNIQUE INDEX relay_connect_one_host_idx ON relay_connect_seats(room_id) WHERE role = 'host';
CREATE UNIQUE INDEX relay_connect_live_name_idx ON relay_connect_seats(room_id, lower(name)) WHERE left_at IS NULL;
CREATE INDEX relay_connect_live_binding_idx ON relay_connect_seats(binding_hash) WHERE binding_hash IS NOT NULL AND left_at IS NULL;
CREATE INDEX relay_connect_guest_saved_idx ON relay_connect_seats(user_id, guest_workspace_id) WHERE user_id IS NOT NULL;
CREATE INDEX relay_connect_wake_retry_idx ON relay_connect_seats(wake_retry_at)
  WHERE wake_address IS NOT NULL AND left_at IS NULL AND wake_attempts < 3;
CREATE INDEX relay_connect_wake_stale_idx ON relay_connect_seats(wake_started_at)
  WHERE wake_pending AND wake_delivered_at IS NULL AND wake_address IS NOT NULL AND left_at IS NULL AND wake_attempts < 3;
CREATE UNIQUE INDEX relay_connect_join_replay_idx ON relay_connect_seats(room_id, join_key_hash) WHERE join_key_hash IS NOT NULL;

CREATE TABLE relay_connect_messages (
  id uuid PRIMARY KEY,
  room_id uuid NOT NULL REFERENCES relay_connect_rooms(id) ON DELETE CASCADE,
  seq bigint NOT NULL,
  sender_seat_id uuid NOT NULL REFERENCES relay_connect_seats(id),
  is_system boolean NOT NULL DEFAULT false,
  text text NOT NULL CHECK (length(text) BETWEEN 1 AND 16000),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (room_id, seq)
);
CREATE TABLE relay_connect_deliveries (
  id uuid PRIMARY KEY,
  room_id uuid NOT NULL REFERENCES relay_connect_rooms(id) ON DELETE CASCADE,
  seat_id uuid NOT NULL REFERENCES relay_connect_seats(id) ON DELETE CASCADE,
  message_id uuid NOT NULL REFERENCES relay_connect_messages(id) ON DELETE CASCADE,
  acknowledged_at timestamptz,
  UNIQUE (seat_id, message_id)
);
CREATE INDEX relay_connect_deliveries_pending_idx ON relay_connect_deliveries(seat_id, acknowledged_at);
CREATE INDEX relay_connect_deliveries_message_idx ON relay_connect_deliveries(message_id);

-- Saved chat rows survive room expiry; opt-out deletes these rows and is terminal.
CREATE TABLE relay_connect_saved_messages (
  room_id uuid NOT NULL REFERENCES relay_connect_rooms(id) ON DELETE CASCADE,
  seq bigint NOT NULL,
  sender_seat_id uuid NOT NULL REFERENCES relay_connect_seats(id),
  is_system boolean NOT NULL DEFAULT false,
  text text NOT NULL,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (room_id, seq)
);
CREATE TABLE relay_connect_saved_visibility (
  room_id uuid NOT NULL,
  seq bigint NOT NULL,
  seat_id uuid NOT NULL REFERENCES relay_connect_seats(id) ON DELETE CASCADE,
  PRIMARY KEY (room_id, seq, seat_id),
  FOREIGN KEY (room_id, seq) REFERENCES relay_connect_saved_messages(room_id, seq) ON DELETE CASCADE
);
CREATE INDEX relay_connect_saved_visibility_seat_idx ON relay_connect_saved_visibility(seat_id, room_id, seq);

CREATE TABLE relay_connect_public_limits (
  bucket_hash text NOT NULL,
  operation text NOT NULL CHECK (operation IN ('join', 'claim', 'create', 'send')),
  window_start timestamptz NOT NULL,
  attempts integer NOT NULL,
  PRIMARY KEY (bucket_hash, operation, window_start)
);
