-- Additive Muse polling state. Kept with the OAuth grant across disconnects so
-- reconnecting never resets the public sequence, consent or event cursor.
CREATE TABLE muse_polling (
  grant_id uuid PRIMARY KEY REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  feed_id text NOT NULL UNIQUE CHECK (feed_id ~ '^sub_[a-f0-9]{32}$'),
  enabled boolean NOT NULL DEFAULT false,
  hint_enabled boolean NOT NULL DEFAULT false,
  sequence bigint NOT NULL DEFAULT 0 CHECK (sequence >= 0),
  interval_minutes integer NOT NULL DEFAULT 15 CHECK (interval_minutes BETWEEN 1 AND 1440),
  last_polled_at timestamptz,
  reply_mode text NOT NULL DEFAULT 'answer' CHECK (reply_mode IN ('answer','acknowledge','notes-only')),
  reply_consent text NOT NULL DEFAULT 'unasked' CHECK (reply_consent IN ('unasked','yes','no')),
  delivery_paused boolean NOT NULL DEFAULT false
);

-- Shared admission buckets, including unknown well-formed IDs. Admission must
-- run before looking up an enabled feed. The worker expires old buckets.
CREATE TABLE muse_hint_limits (
  feed_id text PRIMARY KEY,
  window_start timestamptz NOT NULL,
  requests integer NOT NULL
);
