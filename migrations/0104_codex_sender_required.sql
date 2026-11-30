-- Sender-role adoption belongs to the exact canonical registration and native
-- thread. Source reconciliation preserves it until that binding changes.
ALTER TABLE desktop_relay_identities
  ADD COLUMN codex_sender_required boolean NOT NULL DEFAULT false;
