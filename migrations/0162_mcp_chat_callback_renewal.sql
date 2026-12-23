-- Separate subscription response fencing from ciphertext-bound wake proofs.
-- A NULL generation covers existing subscriptions and newly encrypted destinations.
ALTER TABLE mcp_chat_event_subscriptions ADD COLUMN renewal_id uuid;
