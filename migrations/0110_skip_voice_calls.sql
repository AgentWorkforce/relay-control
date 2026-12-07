CREATE TABLE skip_voice_calls (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  provider_id text UNIQUE,
  started_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz,
  next_close_at timestamptz NOT NULL DEFAULT (now() + interval '30 minutes'),
  seconds integer NOT NULL DEFAULT 0 CHECK (seconds BETWEEN 0 AND 1800)
);
CREATE INDEX skip_voice_calls_user_started ON skip_voice_calls(user_id, started_at);
CREATE INDEX skip_voice_calls_close_due ON skip_voice_calls(next_close_at)
  WHERE ended_at IS NULL AND provider_id IS NOT NULL;
