-- Task Ledger hook 1 (docs/owner-inbox-task-ledger-hooks.md): task lineage and
-- open-item dedupe for Owner Inbox approvals (apq_) and questions (huq_).
--
-- A side table keyed by request id, so the request tables and every existing
-- row stay unchanged: an item without a link has no lineage. Every lineage
-- value is the creator's claim. orchestrator_id grants nothing by itself, and
-- (ledger_origin_source, ledger_origin_session_id) is a claimed work-groups
-- session {source, sessionId}, NOT the verified origin_session_id attestation;
-- the *_principal_id columns are the only verified identities here.
-- The ledger may live outside this database, so task ids carry no foreign key.
--
-- Additive (expand): one new table and its indexes. Nothing existing changes.
CREATE TABLE human_inbox_task_links (
  request_id text PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  item_kind text NOT NULL CONSTRAINT human_inbox_task_links_item_kind_check CHECK (item_kind IN ('approval','question')),
  task_id uuid NOT NULL,
  task_group_id uuid,
  work_group_id text,
  orchestrator_id text,
  ledger_origin_source text,
  ledger_origin_session_id text,
  origin_agent_id text,
  origin_registration_ref text,
  -- Role-specific principals (T2273): written only from a server-verified
  -- binding, never from a claimed id above. NULL means the role is unresolved.
  orchestrator_principal_id text,
  origin_principal_id text,
  filer_principal_id text,
  dedupe_key text,
  dedupe_released_at timestamptz,
  prs jsonb NOT NULL DEFAULT '[]'::jsonb,
  escalation_kind text CONSTRAINT human_inbox_task_links_escalation_kind_check CHECK (escalation_kind IN ('stalled_task','unconfirmed_delivery')),
  filed_by_agent_id text,
  filed_by_name text,
  created_by_agent_id text NOT NULL,
  created_at timestamptz NOT NULL,
  CONSTRAINT human_inbox_task_links_kind_prefix CHECK ((request_id LIKE 'apq\_%') = (item_kind = 'approval')),
  CONSTRAINT human_inbox_task_links_escalation_filer CHECK ((escalation_kind IS NULL) = (filed_by_agent_id IS NULL)),
  CONSTRAINT human_inbox_task_links_escalation_question CHECK (escalation_kind IS NULL OR item_kind = 'question'),
  CONSTRAINT human_inbox_task_links_dedupe_release CHECK (dedupe_key IS NOT NULL OR dedupe_released_at IS NULL),
  CONSTRAINT human_inbox_task_links_origin_session_pair CHECK ((ledger_origin_source IS NULL) = (ledger_origin_session_id IS NULL)),
  CONSTRAINT human_inbox_task_links_prs_array CHECK (jsonb_typeof(prs) = 'array')
);
-- One open item per owner and dedupe key, across both kinds.
CREATE UNIQUE INDEX human_inbox_task_links_open_dedupe ON human_inbox_task_links (workspace_id, owner_user_id, dedupe_key)
  WHERE dedupe_key IS NOT NULL AND dedupe_released_at IS NULL;
CREATE INDEX human_inbox_task_links_task ON human_inbox_task_links (workspace_id, task_id, created_at);
CREATE INDEX human_inbox_task_links_group ON human_inbox_task_links (workspace_id, task_group_id, created_at)
  WHERE task_group_id IS NOT NULL;
