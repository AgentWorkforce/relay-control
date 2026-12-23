-- Task Ledger hook 2 (docs/owner-inbox-task-ledger-hooks.md): the owner's
-- registry of task controllers, and the recorded auto-resolve/dismiss outcomes.
--
-- human_inbox_task_controllers: Relay agent identities an owner lets act as the
-- accountable orchestrator or the reconciler for their own inbox, optionally
-- for one task group. A lineage claim (orchestrator_id) grants nothing; only an
-- active row here does. Revocation is a timestamp, so the audit trail stays.
--
-- human_inbox_resolutions: at most one per request, written in the same
-- transaction that cancels a still-pending request. It is the compare-and-set
-- key that makes a replay return the recorded outcome and a different replay
-- conflict. It never records or implies an approval or an answer.
--
-- Additive (expand): two new tables and their indexes. Nothing existing changes.
CREATE TABLE human_inbox_task_controllers (
  id text PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  agent_id text NOT NULL,
  role text NOT NULL CONSTRAINT human_inbox_task_controllers_role_check CHECK (role IN ('orchestrator','reconciler')),
  task_group_id uuid,
  receive_events boolean NOT NULL DEFAULT true,
  granted_by_user_id uuid NOT NULL,
  created_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoked_by_user_id uuid,
  CONSTRAINT human_inbox_task_controllers_revoker CHECK ((revoked_at IS NULL) = (revoked_by_user_id IS NULL))
);
CREATE UNIQUE INDEX human_inbox_task_controllers_active ON human_inbox_task_controllers
  (workspace_id, owner_user_id, agent_id, role, COALESCE(task_group_id, '00000000-0000-0000-0000-000000000000'::uuid))
  WHERE revoked_at IS NULL;
CREATE INDEX human_inbox_task_controllers_agent ON human_inbox_task_controllers (workspace_id, agent_id) WHERE revoked_at IS NULL;

CREATE TABLE human_inbox_resolutions (
  request_id text PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  resolution text NOT NULL CONSTRAINT human_inbox_resolutions_resolution_check CHECK (resolution IN ('auto_resolved','dismissed')),
  reason text NOT NULL CONSTRAINT human_inbox_resolutions_reason_check CHECK (reason IN ('agent_recovered','pr_unblocked',
    'delivery_acked','task_completed','task_cancelled','superseded','duplicate','owner_dismissed','other')),
  reason_detail text,
  evidence_ref text,
  idempotency_key text NOT NULL,
  actor_kind text NOT NULL CONSTRAINT human_inbox_resolutions_actor_kind_check CHECK (actor_kind IN ('requester','orchestrator','reconciler','owner')),
  actor_agent_id text,
  actor_user_id uuid,
  auth_method text NOT NULL,
  before_status text NOT NULL CONSTRAINT human_inbox_resolutions_before_check CHECK (before_status = 'pending'),
  after_status text NOT NULL CONSTRAINT human_inbox_resolutions_after_check CHECK (after_status = 'cancelled'),
  created_at timestamptz NOT NULL,
  CONSTRAINT human_inbox_resolutions_actor CHECK ((actor_kind = 'owner') = (actor_user_id IS NOT NULL AND actor_agent_id IS NULL)),
  CONSTRAINT human_inbox_resolutions_evidence CHECK (actor_kind = 'owner' OR evidence_ref IS NOT NULL),
  CONSTRAINT human_inbox_resolutions_owner_reason CHECK ((reason = 'owner_dismissed') = (actor_kind = 'owner')),
  CONSTRAINT human_inbox_resolutions_owner_dismisses CHECK (actor_kind <> 'owner' OR resolution = 'dismissed')
);
CREATE INDEX human_inbox_resolutions_owner ON human_inbox_resolutions (workspace_id, owner_user_id, created_at);
