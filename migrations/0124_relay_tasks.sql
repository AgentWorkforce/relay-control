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
  CONSTRAINT "relay_tasks_owner_kind" CHECK ("owner_kind" IS NULL OR "owner_kind" IN ('agent','person')),
  CONSTRAINT "relay_tasks_status" CHECK ("status" IN ('todo','in_progress','done')),
  CONSTRAINT "relay_tasks_owner" CHECK (
    ("owner_kind" IS NULL AND "owner_agent_id" IS NULL AND "owner_agent_name" IS NULL AND "owner_user_id" IS NULL)
    OR ("owner_kind" = 'agent' AND "owner_agent_name" IS NOT NULL AND "owner_user_id" IS NULL)
    OR ("owner_kind" = 'person' AND "owner_user_id" IS NOT NULL AND "owner_agent_id" IS NULL AND "owner_agent_name" IS NULL)
  )
);
CREATE INDEX "relay_tasks_workspace_status_due" ON "relay_tasks" ("workspace_id","status","due_at");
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
      revision=revision+1, updated_at=now()
    WHERE workspace_id=NEW.workspace_id AND owner_spawn_id=NEW.id AND spawn_id=NEW.id;
  ELSIF NEW.state IN ('failed','released') THEN
    UPDATE relay_tasks SET owner_kind=NULL, owner_agent_name=NULL, owner_agent_id=NULL, owner_spawn_id=NULL,
      status=CASE WHEN status='done' OR owner_kind IS NULL THEN status ELSE 'todo' END,
      revision=revision+1, updated_at=now()
    WHERE workspace_id=NEW.workspace_id AND owner_spawn_id=NEW.id AND spawn_id=NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER relay_task_spawn_change AFTER UPDATE OF state ON relay_spawns
FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state) EXECUTE FUNCTION relay_task_sync_spawn();
CREATE UNIQUE INDEX relay_tasks_spawn ON relay_tasks(spawn_id) WHERE spawn_id IS NOT NULL;
