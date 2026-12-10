-- Member own-session erase (docs/session-erasure.md, "Delete your own session").
-- Every erase, member or operator, claims the target's single ledger row and its
-- stable request id before calling the pipeline, so concurrent and retried
-- requests always share one id. A member's attribution is provisional until the
-- pipeline accepts that member's request: the pipeline may still refuse it as
-- not_session_owner, and a refused attempt must not be credited with a later
-- operator erase. An operator request takes over a provisional attribution;
-- an accepted member request confirms it.
ALTER TABLE session_erasures ADD COLUMN IF NOT EXISTS actor_pending boolean NOT NULL DEFAULT false;
