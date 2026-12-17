-- Slashy only: the agents the owner trusted at connect_slashy_inbox and when
-- that trust lapses (src/mcp/slashy-trust-store.ts). Kept on the grant so it
-- survives reminder rewrites and reconnects instead of living only in a token
-- copied into Slashy's reminder text. Null until trusted_agents is given.
-- Same column and shape as Cloud's mcp_oauth_grants.slashy_trust. Expand only.
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS slashy_trust jsonb;
