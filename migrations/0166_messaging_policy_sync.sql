-- Messaging policy sync (docs/messaging-scope.md, "Sync to the engine"). Expand
-- only: two new tables, and two trigger functions with their AFTER triggers.
-- No index is built on an existing table: the agent-owner query is served by
-- the sources' existing workspace-leading indexes (relay_spawns_workspace
-- included). Nothing existing is dropped, tightened or rewritten, and no
-- existing row changes. Rows are written only while
-- SELFHOST_MESSAGING_POLICY_SYNC=true (the triggers queue a retirement only for
-- a workspace the worker already pushed). They hold identifiers, timestamps,
-- counts and short error codes, never a token or message content.

-- One row per workspace the sync worker picked up: what the Relaycast engine
-- last acknowledged, the Relaycast workspace its stored key was verified for,
-- and the worker's bookkeeping.
CREATE TABLE IF NOT EXISTS workspace_messaging_policy_sync (
  workspace_id uuid PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  -- The Relaycast workspace the acknowledged push went to. A different binding
  -- is a different engine workspace, which has received nothing from here.
  relaycast_workspace_id text,
  -- The generation the engine last answered 200 for (applied or replayed).
  acked_generation bigint CHECK (acked_generation IS NULL OR acked_generation > 0),
  acked_mode text CHECK (acked_mode IS NULL OR acked_mode IN ('off', 'audit', 'enforce')),
  -- sha256 of the attested agent-to-person mapping that push carried.
  acked_agents_digest text,
  acked_at timestamptz,
  -- The generation of the last PUT sent, written under the lease before it is
  -- sent, and the Relaycast workspace it went to. An engine generation at or
  -- below max(acked, sent) is this Control's own; anything above is another
  -- writer's.
  sent_generation bigint CHECK (sent_generation IS NULL OR sent_generation > 0),
  sent_relaycast_workspace_id text,
  -- The Relaycast workspace the engine confirmed the workspace's own stored key
  -- belongs to (GET /v1/workspace with that key). Nothing is pushed to any
  -- other id.
  verified_relaycast_workspace_id text,
  verified_at timestamptz,
  -- The Relaycast workspace whose engine policy was checked once while this
  -- workspace's mode was off and nothing had been pushed.
  engine_checked_relaycast_workspace_id text,
  -- Set by the operator (POST .../messaging-policy/sync/adopt): the next push
  -- may move past a policy this Control did not write. Cleared by that push.
  adopt_engine_policy boolean NOT NULL DEFAULT false,
  -- The mapping the last push carried: agents with one attested owner, and agent
  -- ids that sources gave to different people (left unowned).
  owned_agents integer CHECK (owned_agents IS NULL OR owned_agents >= 0),
  ambiguous_agents integer CHECK (ambiguous_agents IS NULL OR ambiguous_agents >= 0),
  last_attempt_at timestamptz,
  -- A short code (for example unavailable, foreign_policy, over_limit:people); null after a successful push.
  last_error text CHECK (last_error IS NULL OR length(last_error) <= 200),
  -- Consecutive failed attempts, for the bounded backoff.
  failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
  -- No attempt before this time (backoff); null: due now.
  next_attempt_at timestamptz,
  -- One Control replica works on a workspace at a time: the holder's lease id
  -- guards every write it makes, until lease_until or until it finishes.
  lease_id uuid,
  lease_until timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- An engine workspace that must be told `off` because the Control workspace
-- that pushed it was rebound to another Relaycast workspace or deleted. The
-- worker pushes { mode: off, generation } there and deletes the row. No
-- foreign key: the Control workspace may be gone.
CREATE TABLE IF NOT EXISTS messaging_policy_retirements (
  relaycast_workspace_id text PRIMARY KEY,
  -- One above the generation last acknowledged there.
  generation bigint NOT NULL CHECK (generation > 0),
  workspace_id uuid NOT NULL,
  reason text NOT NULL CHECK (reason IN ('rebound', 'deleted')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  last_error text CHECK (last_error IS NULL OR length(last_error) <= 200),
  next_attempt_at timestamptz,
  lease_id uuid,
  lease_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- A workspace deleted (the sync row goes with it) after a push that was not
-- off: retire the engine workspace it pushed.
CREATE FUNCTION messaging_policy_sync_deleted() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.acked_generation IS NOT NULL AND OLD.relaycast_workspace_id IS NOT NULL AND OLD.acked_mode <> 'off' THEN
    INSERT INTO messaging_policy_retirements (relaycast_workspace_id, generation, workspace_id, reason)
    VALUES (OLD.relaycast_workspace_id, OLD.acked_generation + 1, OLD.workspace_id, 'deleted')
    ON CONFLICT (relaycast_workspace_id) DO UPDATE
      SET generation = GREATEST(messaging_policy_retirements.generation, EXCLUDED.generation),
          workspace_id = EXCLUDED.workspace_id, reason = EXCLUDED.reason, next_attempt_at = NULL;
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER messaging_policy_sync_deleted AFTER DELETE ON workspace_messaging_policy_sync
  FOR EACH ROW EXECUTE FUNCTION messaging_policy_sync_deleted();

-- A workspace rebound away from the Relaycast workspace it pushed: retire that one.
CREATE FUNCTION messaging_policy_sync_rebound() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.relaycast_workspace_id IS DISTINCT FROM OLD.relaycast_workspace_id AND OLD.relaycast_workspace_id IS NOT NULL THEN
    INSERT INTO messaging_policy_retirements (relaycast_workspace_id, generation, workspace_id, reason)
    SELECT s.relaycast_workspace_id, s.acked_generation + 1, s.workspace_id, 'rebound'
      FROM workspace_messaging_policy_sync s
     WHERE s.workspace_id = NEW.id AND s.relaycast_workspace_id = OLD.relaycast_workspace_id
       AND s.acked_generation IS NOT NULL AND s.acked_mode <> 'off'
    ON CONFLICT (relaycast_workspace_id) DO UPDATE
      SET generation = GREATEST(messaging_policy_retirements.generation, EXCLUDED.generation),
          workspace_id = EXCLUDED.workspace_id, reason = EXCLUDED.reason, next_attempt_at = NULL;
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER messaging_policy_sync_rebound AFTER UPDATE OF relaycast_workspace_id ON workspaces
  FOR EACH ROW EXECUTE FUNCTION messaging_policy_sync_rebound();
