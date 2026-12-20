-- Task Ledger hook 3 (docs/owner-inbox-task-ledger-hooks.md): the outbound event
-- log and its per-subscriber delivery ledger, written by a transactional outbox.
--
-- AFTER UPDATE triggers on both request tables record a request's terminal
-- transition (decided, answered, expired, cancelled, auto-resolved, dismissed)
-- in the same transaction as the change, for every code path that makes it.
-- Only requests with Task Ledger lineage emit. The event id is a function of
-- (workspace, request, type), so a transition is recorded once. Payloads carry
-- lineage and the outcome, never the question, actions, answer or approval id.
-- Deliveries go to the owner's registered controllers that receive events;
-- subscriber_kind 'subscription' is reserved for PER-49 event subscriptions.
-- xact_id lets the read feed stay gap-free behind still-open writers.
--
-- Additive (expand): two new tables, their indexes, one trigger function and
-- two AFTER UPDATE triggers that only insert into the new tables (and release
-- a dedupe key in human_inbox_task_links). No existing row or column changes.
CREATE TABLE human_inbox_events (
  seq bigint GENERATED ALWAYS AS IDENTITY,
  id text PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  request_id text NOT NULL,
  task_id uuid,
  task_group_id uuid,
  type text NOT NULL CONSTRAINT human_inbox_events_type_check CHECK (type ~ '^[a-z_]+\.[a-z_]+$'),
  payload jsonb NOT NULL,
  occurred_at timestamptz NOT NULL,
  xact_id xid8 NOT NULL DEFAULT pg_current_xact_id(),
  CONSTRAINT human_inbox_events_seq_key UNIQUE (seq)
);
CREATE INDEX human_inbox_events_owner_seq ON human_inbox_events (workspace_id, owner_user_id, seq);
CREATE INDEX human_inbox_events_task ON human_inbox_events (workspace_id, task_id, seq) WHERE task_id IS NOT NULL;

CREATE TABLE human_inbox_event_deliveries (
  id text PRIMARY KEY,
  event_id text NOT NULL REFERENCES human_inbox_events(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  subscriber_kind text NOT NULL CONSTRAINT human_inbox_event_deliveries_kind_check CHECK (subscriber_kind IN ('controller','subscription')),
  subscriber_id text NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL,
  lease_id text,
  lease_expires_at timestamptz,
  delivered_at timestamptz,
  dead_lettered_at timestamptz,
  created_at timestamptz NOT NULL,
  CONSTRAINT human_inbox_event_deliveries_subscriber_key UNIQUE (event_id, subscriber_kind, subscriber_id),
  CONSTRAINT human_inbox_event_deliveries_lease CHECK ((lease_id IS NULL) = (lease_expires_at IS NULL)),
  CONSTRAINT human_inbox_event_deliveries_attempts CHECK (attempts >= 0)
);
CREATE INDEX human_inbox_event_deliveries_due ON human_inbox_event_deliveries
  (workspace_id, subscriber_kind, subscriber_id, next_attempt_at) WHERE delivered_at IS NULL AND dead_lettered_at IS NULL;
CREATE INDEX human_inbox_event_deliveries_event ON human_inbox_event_deliveries (event_id);

CREATE FUNCTION human_inbox_task_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  link human_inbox_task_links%ROWTYPE;
  resolved human_inbox_resolutions%ROWTYPE;
  item text;
  outcome text;
  final_status text;
  at timestamptz;
  event_type text;
  event_key text;
  stamp text := 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"';
BEGIN
  SELECT * INTO link FROM human_inbox_task_links
    WHERE request_id = NEW.id AND workspace_id = NEW.workspace_id AND owner_user_id = NEW.owner_user_id;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF TG_TABLE_NAME = 'delegation_approval_requests' THEN
    IF OLD.status = 'pending' AND NEW.status IN ('approved','denied') THEN
      outcome := 'decided'; final_status := NEW.status; at := NEW.decided_at;
    ELSIF (NEW.status = 'expired' AND OLD.status IS DISTINCT FROM 'expired')
       OR (NEW.inbox_expired_at IS NOT NULL AND OLD.inbox_expired_at IS NULL) THEN
      outcome := 'expired'; final_status := 'expired'; at := COALESCE(NEW.inbox_expired_at, NEW.decided_at);
    ELSIF NEW.cancelled_at IS NOT NULL AND OLD.cancelled_at IS NULL THEN
      outcome := 'cancelled'; final_status := 'cancelled'; at := NEW.cancelled_at;
    END IF;
  ELSE
    IF NEW.answer IS NOT NULL AND OLD.answer IS NULL THEN
      outcome := 'answered'; final_status := 'answered'; at := NEW.answered_at;
    ELSIF NEW.inbox_expired_at IS NOT NULL AND OLD.inbox_expired_at IS NULL THEN
      outcome := 'expired'; final_status := 'expired'; at := NEW.inbox_expired_at;
    ELSIF NEW.cancelled_at IS NOT NULL AND OLD.cancelled_at IS NULL THEN
      outcome := 'cancelled'; final_status := 'cancelled'; at := NEW.cancelled_at;
    END IF;
  END IF;
  IF outcome IS NULL THEN RETURN NULL; END IF;
  at := COALESCE(at, clock_timestamp());
  IF outcome = 'cancelled' THEN
    SELECT * INTO resolved FROM human_inbox_resolutions
      WHERE request_id = NEW.id AND workspace_id = NEW.workspace_id AND owner_user_id = NEW.owner_user_id;
    IF FOUND THEN outcome := CASE resolved.resolution WHEN 'auto_resolved' THEN 'resolved' ELSE 'dismissed' END; END IF;
  END IF;
  item := CASE WHEN link.escalation_kind IS NOT NULL THEN 'escalation' ELSE link.item_kind END;
  event_type := item || '.' || outcome;
  event_key := 'hie_' || substr(encode(sha256(convert_to(NEW.workspace_id::text || ':' || NEW.id || ':' || event_type, 'UTF8')), 'hex'), 1, 48);
  UPDATE human_inbox_task_links SET dedupe_released_at = at
    WHERE request_id = NEW.id AND dedupe_key IS NOT NULL AND dedupe_released_at IS NULL;
  INSERT INTO human_inbox_events (id, workspace_id, owner_user_id, request_id, task_id, task_group_id, type, payload, occurred_at)
  VALUES (event_key, NEW.workspace_id, NEW.owner_user_id, NEW.id, link.task_id, link.task_group_id, event_type,
    jsonb_build_object(
      'event_id', event_key, 'type', event_type, 'version', 1,
      'occurred_at', to_char(at AT TIME ZONE 'UTC', stamp),
      'workspace_id', NEW.workspace_id, 'owner_user_id', NEW.owner_user_id, 'request_id', NEW.id, 'item_kind', item,
      'task', jsonb_build_object('task_id', link.task_id, 'task_group_id', link.task_group_id, 'work_group_id', link.work_group_id,
        'orchestrator_id', link.orchestrator_id, 'ledger_origin_source', link.ledger_origin_source, 'ledger_origin_session_id', link.ledger_origin_session_id,
        'origin_agent_id', link.origin_agent_id, 'origin_registration_ref', link.origin_registration_ref,
        'dedupe_key', link.dedupe_key, 'escalation_kind', link.escalation_kind,
        'orchestrator_principal_id', link.orchestrator_principal_id, 'origin_principal_id', link.origin_principal_id,
        'filer_principal_id', link.filer_principal_id),
      'outcome', jsonb_build_object('status', final_status, 'resolution', CASE WHEN resolved.request_id IS NULL THEN NULL ELSE
        jsonb_build_object('resolution', resolved.resolution, 'reason', resolved.reason, 'evidence_ref', resolved.evidence_ref,
          'actor_kind', resolved.actor_kind) END),
      'decision', jsonb_build_object('id', NEW.id, 'owner', NEW.owner_user_id, 'action', item, 'status', 'resolved',
        'resolution', COALESCE(resolved.resolution, final_status),
        'evidence', jsonb_build_array(jsonb_build_object('kind', 'owner_inbox_request', 'request_id', NEW.id)))),
    at)
  ON CONFLICT (id) DO NOTHING;
  IF NOT FOUND THEN RETURN NULL; END IF;
  INSERT INTO human_inbox_event_deliveries (id, event_id, workspace_id, owner_user_id, subscriber_kind, subscriber_id,
      next_attempt_at, created_at)
  SELECT DISTINCT ON (c.agent_id)
    'hid_' || substr(encode(sha256(convert_to(event_key || ':controller:' || c.agent_id, 'UTF8')), 'hex'), 1, 48),
    event_key, NEW.workspace_id, NEW.owner_user_id, 'controller', c.agent_id, at, at
  FROM human_inbox_task_controllers c
  WHERE c.workspace_id = NEW.workspace_id AND c.owner_user_id = NEW.owner_user_id AND c.revoked_at IS NULL
    AND c.receive_events AND (c.task_group_id IS NULL OR c.task_group_id = link.task_group_id)
  ORDER BY c.agent_id
  ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;

CREATE TRIGGER human_inbox_task_event AFTER UPDATE ON delegation_approval_requests FOR EACH ROW
  WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.cancelled_at IS DISTINCT FROM NEW.cancelled_at
    OR OLD.inbox_expired_at IS DISTINCT FROM NEW.inbox_expired_at)
  EXECUTE FUNCTION human_inbox_task_event();
CREATE TRIGGER human_inbox_task_event AFTER UPDATE ON human_inbox_questions FOR EACH ROW
  WHEN (OLD.answer IS DISTINCT FROM NEW.answer OR OLD.cancelled_at IS DISTINCT FROM NEW.cancelled_at
    OR OLD.inbox_expired_at IS DISTINCT FROM NEW.inbox_expired_at)
  EXECUTE FUNCTION human_inbox_task_event();
