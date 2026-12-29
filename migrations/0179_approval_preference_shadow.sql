-- Approval preference learning, Phase 1 (shadow only). Additive: three new
-- derived tables that a previous build never reads. Every row is rebuilt from
-- delegation_approval_requests; nothing here grants, decides or mints.
CREATE TABLE IF NOT EXISTS "approval_preference_observations" (
  "request_id" text NOT NULL,
  "action_index" integer NOT NULL,
  "model_version" integer NOT NULL,
  "workspace_id" uuid NOT NULL,
  "owner_user_id" uuid NOT NULL,
  "action_class" text NOT NULL,
  "key_l0" text NOT NULL,
  "key_l1" text NOT NULL,
  "key_l2" text NOT NULL,
  "floor_reason" text,
  "features" jsonb NOT NULL,
  "outcome" text NOT NULL,
  "latency_ms" integer,
  "decided_auth_method" text,
  "request_created_at" timestamp with time zone NOT NULL,
  "decided_at" timestamp with time zone NOT NULL,
  "ingested_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "approval_preference_observations_pk" PRIMARY KEY ("request_id", "action_index", "model_version"),
  CONSTRAINT "approval_preference_observations_request_id_delegation_approval_requests_id_fk" FOREIGN KEY ("request_id") REFERENCES "delegation_approval_requests"("id") ON DELETE cascade,
  CONSTRAINT "approval_preference_observations_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "workspaces"("id") ON DELETE cascade,
  CONSTRAINT "approval_preference_observations_owner_user_id_users_id_fk" FOREIGN KEY ("owner_user_id") REFERENCES "users"("id") ON DELETE cascade,
  CONSTRAINT "approval_preference_observations_outcome_check" CHECK ("outcome" IN ('approved', 'denied', 'ignored'))
);
CREATE INDEX IF NOT EXISTS "approval_preference_observations_owner_idx" ON "approval_preference_observations" ("workspace_id", "owner_user_id", "model_version", "decided_at");
CREATE INDEX IF NOT EXISTS "approval_preference_observations_l2_idx" ON "approval_preference_observations" ("workspace_id", "owner_user_id", "model_version", "key_l2", "decided_at");
CREATE TABLE IF NOT EXISTS "approval_preference_shadow" (
  "request_id" text NOT NULL,
  "model_version" integer NOT NULL,
  "config_hash" text NOT NULL,
  "workspace_id" uuid NOT NULL,
  "owner_user_id" uuid NOT NULL,
  "predicted" text NOT NULL,
  "actual" text NOT NULL,
  "confidence_lb" double precision,
  "action_classes" text[] NOT NULL,
  "pattern_keys" text[] NOT NULL,
  "explanation" jsonb NOT NULL,
  "request_created_at" timestamp with time zone NOT NULL,
  "decided_at" timestamp with time zone NOT NULL,
  "evaluated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "approval_preference_shadow_pk" PRIMARY KEY ("request_id", "model_version", "config_hash"),
  CONSTRAINT "approval_preference_shadow_request_id_delegation_approval_requests_id_fk" FOREIGN KEY ("request_id") REFERENCES "delegation_approval_requests"("id") ON DELETE cascade,
  CONSTRAINT "approval_preference_shadow_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "workspaces"("id") ON DELETE cascade,
  CONSTRAINT "approval_preference_shadow_owner_user_id_users_id_fk" FOREIGN KEY ("owner_user_id") REFERENCES "users"("id") ON DELETE cascade,
  CONSTRAINT "approval_preference_shadow_predicted_check" CHECK ("predicted" IN ('approve', 'abstain')),
  CONSTRAINT "approval_preference_shadow_actual_check" CHECK ("actual" IN ('approved', 'denied', 'ignored'))
);
CREATE INDEX IF NOT EXISTS "approval_preference_shadow_owner_idx" ON "approval_preference_shadow" ("workspace_id", "owner_user_id", "model_version", "config_hash", "request_created_at");
CREATE TABLE IF NOT EXISTS "approval_preference_cursors" (
  "name" text PRIMARY KEY NOT NULL,
  "workspace_id" uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  "decided_at" timestamp with time zone NOT NULL,
  "request_id" text NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
