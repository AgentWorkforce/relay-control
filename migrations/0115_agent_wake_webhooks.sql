-- Agent wake webhooks (docs/agent-wake-webhooks.md): an owner or admin points one Relay agent's
-- DMs, @mentions, replies to its channel posts and chosen channel posts at an https callback on an
-- operator-allowed origin. Control holds the Relaycast subscriptions (relaycast_subscription_ids,
-- created with the workspace key, which never leaves Control) that deliver to its own receiver, and
-- forwards each matching message to the callback as an MCP Events-shaped Standard Webhooks POST.
-- agent_remote_id pins the Relay agent the webhook was made for: a later agent that reuses the
-- name is never woken. status: creating while subscriptions are being made (each id is recorded
-- as soon as Relaycast returns it), active once all exist, cleanup when a rollback could not
-- delete them all (the ids left are kept so a delete can retry). Only active rows deliver.
-- hook_secret_ciphertext: the whsec_ secret Relaycast signs deliveries to Control with.
-- callback_ciphertext: JSON {url, secret}, the subscriber's callback and its whsec_ secret.
-- Both are encrypted with the keyring.
CREATE TABLE agent_wake_webhooks (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  relaycast_workspace_id text NOT NULL,
  created_by uuid NOT NULL,
  agent_name text NOT NULL,
  agent_remote_id text NOT NULL,
  channels text[] NOT NULL DEFAULT '{}',
  callback_origin text NOT NULL,
  callback_ciphertext text NOT NULL,
  hook_secret_ciphertext text NOT NULL,
  relaycast_subscription_ids text[] NOT NULL DEFAULT '{}',
  status text NOT NULL DEFAULT 'creating' CHECK (status IN ('creating', 'active', 'cleanup')),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (workspace_id, organization_id) REFERENCES workspaces(id, organization_id) ON DELETE CASCADE
);

CREATE INDEX agent_wake_webhooks_workspace ON agent_wake_webhooks (workspace_id, created_at);
