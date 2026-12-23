-- Task Ledger hook 1 follow-up (docs/owner-inbox-task-ledger-hooks.md): dedupe
-- replays. A submission answered by an open dedupe holder records its own
-- idempotency key against that holder, bound to the submission's terms, so a
-- retry with the same key returns the same request after the holder settles
-- instead of filing anew or reaching another holder (cloud#7142 review).
--
-- idempotency_ref is what the kind replays by: an approval's deterministic
-- request id, or a question's idempotency key. request_id carries no foreign
-- key because it names either request table.
--
-- Additive (expand): one new table. Nothing existing changes.
CREATE TABLE human_inbox_dedupe_replays (
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  requester_agent_id text NOT NULL,
  item_kind text NOT NULL CONSTRAINT human_inbox_dedupe_replays_kind_check CHECK (item_kind IN ('approval','question')),
  idempotency_ref text NOT NULL,
  request_id text NOT NULL CONSTRAINT human_inbox_dedupe_replays_request_check CHECK (request_id ~ '^(apq|huq)_[A-Za-z0-9]{8,64}$'),
  terms_fingerprint text NOT NULL CONSTRAINT human_inbox_dedupe_replays_fingerprint_check CHECK (terms_fingerprint ~ '^[a-f0-9]{64}$'),
  created_at timestamptz NOT NULL,
  CONSTRAINT human_inbox_dedupe_replays_pkey PRIMARY KEY (workspace_id, owner_user_id, requester_agent_id, item_kind, idempotency_ref)
);
