-- Member own-session erase (docs/session-erasure.md, "Delete your own session").
-- Every erase, member or operator, claims the target's single ledger row and its
-- stable request id before calling the pipeline, so concurrent and retried
-- requests always share one id. A member's attribution is provisional until the
-- pipeline accepts that member's request: the pipeline may still refuse it as
-- not_session_owner, and a refused attempt must not be credited with a later
-- operator erase. An operator request takes over a provisional attribution;
-- an accepted member request confirms it.
ALTER TABLE session_erasures ADD COLUMN IF NOT EXISTS actor_pending boolean NOT NULL DEFAULT false;

-- Enforced in the database, not only in Control's SQL: a provisional
-- attribution can never be completed. An older Control replica (mixed rollout
-- or rollback) that does not know actor_pending fails its completion update on
-- this constraint instead of crediting a member the pipeline may have refused.
-- Existing rows all have actor_pending = false, so the constraint validates.
ALTER TABLE session_erasures
  ADD CONSTRAINT session_erasures_pending_not_completed
  CHECK (NOT (actor_pending AND completed_at IS NOT NULL));
