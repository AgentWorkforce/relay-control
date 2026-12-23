-- Only a newly reserved spawn with one unambiguous enrollment can grant.
-- Older reservations stay unbound. Never infer a launch's identity later.
ALTER TABLE relay_spawns
  ADD COLUMN wag_enrollment_id uuid,
  ADD COLUMN wag_node_token_id uuid,
  ADD COLUMN wag_enrolled_at timestamptz;
