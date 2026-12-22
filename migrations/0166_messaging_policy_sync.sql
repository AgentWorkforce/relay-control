-- Messaging policy sync (docs/messaging-scope.md, "Sync to the engine"). Expand
-- only: one new table. Nothing existing is dropped, tightened or rewritten, and
-- no existing row changes. Rows are written only while
-- SELFHOST_MESSAGING_POLICY_SYNC=true, and only for a workspace the sync worker
-- picks up (a policy mode other than off, or one it already pushed).
--
-- One row per workspace: what the Relaycast engine last acknowledged, and the
-- worker's own bookkeeping. It holds identifiers, timestamps and short error
-- codes, never a token or message content.
CREATE TABLE IF NOT EXISTS workspace_messaging_policy_sync (
  workspace_id uuid PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  -- The Relaycast workspace the acknowledged push went to. A different binding
  -- is a different engine workspace, which has received nothing yet.
  relaycast_workspace_id text,
  -- The generation the engine last answered 200 for (applied or replayed).
  acked_generation bigint CHECK (acked_generation IS NULL OR acked_generation > 0),
  acked_mode text CHECK (acked_mode IS NULL OR acked_mode IN ('off', 'audit', 'enforce')),
  -- sha256 of the attested agent-to-person mapping that push carried. A
  -- different mapping at the same generation makes the worker bump the
  -- generation and push again.
  acked_agents_digest text,
  acked_at timestamptz,
  last_attempt_at timestamptz,
  -- A short code (for example unavailable, engine_not_found, timeout); null after a successful push.
  last_error text CHECK (last_error IS NULL OR length(last_error) <= 200),
  -- Consecutive failed attempts, for the bounded backoff.
  failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
  -- No attempt before this time (backoff); null: due now.
  next_attempt_at timestamptz,
  -- One Control replica pushes a workspace at a time: it holds the row until
  -- this time or until it finishes.
  lease_until timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now()
);
