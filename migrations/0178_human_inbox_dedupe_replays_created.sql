-- Dedupe replay retention (pruneDedupeReplays, docs/owner-inbox-task-ledger-hooks.md)
-- selects the oldest replays across every owner under a 1s statement timeout.
-- Twin of Cloud's human_inbox_dedupe_replays_created index (cloud#7172).
--
-- Additive (expand): one index on the table 0172 created, which holds only
-- replays recorded since then. No table, column, constraint or row changes.
CREATE INDEX human_inbox_dedupe_replays_created ON human_inbox_dedupe_replays (created_at);
