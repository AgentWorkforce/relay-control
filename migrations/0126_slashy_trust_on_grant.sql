-- Slashy only: the agents the owner trusted for this connection and when that
-- trust lapses (src/mcp/slashy-trust-store.ts). Kept on the grant so it
-- survives reminder rewrites and reconnects instead of living only in a token
-- copied into Slashy's reminder text. Null until the owner first decides.
-- Same column and shape as Cloud's mcp_oauth_grants.slashy_trust.
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS slashy_trust jsonb;
-- A trust request waiting for the owner's own answer to an Agent Relay owner
-- question; applied only once the owner answers APPROVE. Expand only.
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS slashy_trust_pending jsonb;
