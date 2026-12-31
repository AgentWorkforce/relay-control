-- cs#54: optional grant-level messaging default, validated against the live identity and key.
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS chat_identity_default jsonb;
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS chat_identity_tombstones jsonb;
