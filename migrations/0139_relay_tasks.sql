CREATE TABLE "relay_tasks" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  "workspace_id" uuid NOT NULL REFERENCES "workspaces"("id") ON DELETE CASCADE,
  "created_by_user_id" uuid NOT NULL REFERENCES "users"("id"),
  "created_by_actor" text,
  "title" text NOT NULL,
  "notes" text NOT NULL DEFAULT '',
  "due_at" timestamptz,
  "due_date_only" boolean NOT NULL DEFAULT false,
  "status" text NOT NULL DEFAULT 'todo',
  "completed_at" timestamptz,
  "owner_kind" text,
  "owner_agent_id" text,
  "owner_agent_name" text,
  "owner_user_id" uuid REFERENCES "users"("id"),
  "spawn_id" uuid REFERENCES "relay_spawns"("id"),
  "owner_spawn_id" uuid REFERENCES "relay_spawns"("id"),
  "session_id" text,
  "result_summary" text,
  "result_url" text,
  "label" text,
  "revision" integer NOT NULL DEFAULT 0,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  -- work-groups/2 M3-M5: tree edges, agent references, PR/CI and reconcile state.
  "parent_task_id" uuid REFERENCES "relay_tasks"("id") ON DELETE SET NULL,
  "task_group_id" text,
  "session_source" text,
  "owner_registration_ref" text,
  "owner_relay_address" text,
  "owner_principal_id" text,
  "orchestrator_agent_id" text,
  "orchestrator_agent_name" text,
  "orchestrator_session_id" text,
  "orchestrator_session_source" text,
  "orchestrator_registration_ref" text,
  "orchestrator_relay_address" text,
  "orchestrator_principal_id" text,
  "pr_url" text,
  "pr_state" text,
  "ci_state" text,
  "reconcile_state" text,
  "next_step" text,
  "expected_state" text,
  "last_update_at" timestamptz,
  "archived_at" timestamptz,
  CONSTRAINT "relay_tasks_not_own_parent" CHECK ("parent_task_id" IS DISTINCT FROM "id"),
  CONSTRAINT "relay_tasks_pr_state" CHECK ("pr_state" IS NULL OR "pr_state" IN ('open','draft','merged','closed')),
  CONSTRAINT "relay_tasks_ci_state" CHECK ("ci_state" IS NULL OR "ci_state" IN ('pending','passing','failing','unknown')),
  CONSTRAINT "relay_tasks_reconcile_state" CHECK ("reconcile_state" IS NULL OR "reconcile_state" IN
    ('on_track','due_soon','overdue','stalled','dropped','blocked_on_decision','completed','unknown')),
  CONSTRAINT "relay_tasks_owner_kind" CHECK ("owner_kind" IS NULL OR "owner_kind" IN ('agent','person')),
  CONSTRAINT "relay_tasks_status" CHECK ("status" IN ('todo','in_progress','done')),
  CONSTRAINT "relay_tasks_owner" CHECK (
    ("owner_kind" IS NULL AND "owner_agent_id" IS NULL AND "owner_agent_name" IS NULL AND "owner_user_id" IS NULL)
    OR ("owner_kind" = 'agent' AND "owner_agent_name" IS NOT NULL AND "owner_user_id" IS NULL)
    OR ("owner_kind" = 'person' AND "owner_user_id" IS NOT NULL AND "owner_agent_id" IS NULL AND "owner_agent_name" IS NULL)
  )
);
CREATE INDEX "relay_tasks_workspace_status_due" ON "relay_tasks" ("workspace_id","status","due_at");
CREATE INDEX "relay_tasks_parent" ON "relay_tasks" ("parent_task_id") WHERE "parent_task_id" IS NOT NULL;
CREATE INDEX "relay_tasks_workspace_group" ON "relay_tasks" ("workspace_id","task_group_id") WHERE "task_group_id" IS NOT NULL;
-- relay#2499: a spawn answer carries output.owner (the orchestrating agent, verified or claimed)
-- and output.task_id. Both are provenance only and never grant authority.
ALTER TABLE "relay_spawns" ADD COLUMN "orchestrator" jsonb, ADD COLUMN "task_id" text;
CREATE TABLE "relay_task_policies" (
  "workspace_id" uuid PRIMARY KEY REFERENCES "workspaces"("id") ON DELETE CASCADE,
  "denied_node_patterns" jsonb NOT NULL DEFAULT '["ip-10-*"]'::jsonb
);

-- Journal updates can arrive through any of the existing status/release paths.
CREATE FUNCTION relay_task_sync_spawn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.state IN ('accepted','ready') THEN
    UPDATE relay_tasks SET owner_kind='agent', owner_agent_name=NEW.agent_name,
      owner_agent_id=NEW.worker_id, status=CASE WHEN status='done' THEN status ELSE 'in_progress' END,
      owner_registration_ref=COALESCE(NEW.worker_id, owner_registration_ref),
      owner_relay_address=COALESCE(NEW.worker_address, owner_relay_address),
      orchestrator_agent_id=COALESCE(NEW.orchestrator->>'agent_id', orchestrator_agent_id),
      orchestrator_agent_name=COALESCE(NEW.orchestrator->>'name', orchestrator_agent_name),
      orchestrator_session_id=COALESCE(NEW.orchestrator#>>'{agent_ref,session,sessionId}', orchestrator_session_id),
      orchestrator_session_source=COALESCE(NEW.orchestrator#>>'{agent_ref,session,source}', orchestrator_session_source),
      orchestrator_registration_ref=COALESCE(NEW.orchestrator#>>'{agent_ref,registrationRef}', orchestrator_registration_ref),
      orchestrator_relay_address=COALESCE(NEW.orchestrator#>>'{agent_ref,relayAddress}', orchestrator_relay_address),
      last_update_at=now(), revision=revision+1, updated_at=now()
    WHERE workspace_id=NEW.workspace_id AND owner_spawn_id=NEW.id AND spawn_id=NEW.id;
  ELSIF NEW.state IN ('failed','released') THEN
    UPDATE relay_tasks SET owner_kind=NULL, owner_agent_name=NULL, owner_agent_id=NULL, owner_spawn_id=NULL,
      owner_registration_ref=NULL, owner_relay_address=NULL, owner_principal_id=NULL,
      status=CASE WHEN status='done' OR owner_kind IS NULL THEN status ELSE 'todo' END,
      last_update_at=now(), revision=revision+1, updated_at=now()
    WHERE workspace_id=NEW.workspace_id AND owner_spawn_id=NEW.id AND spawn_id=NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER relay_task_spawn_change AFTER UPDATE OF state ON relay_spawns
FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state) EXECUTE FUNCTION relay_task_sync_spawn();
CREATE UNIQUE INDEX relay_tasks_spawn ON relay_tasks(spawn_id) WHERE spawn_id IS NOT NULL;
