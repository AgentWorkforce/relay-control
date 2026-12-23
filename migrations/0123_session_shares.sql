-- One share binds one owner, organization, workspace, source and session.
-- Control stores only the digest of the bearer link token. Session content
-- stays in the Pipeline Reader and is rechecked there on every open.
CREATE TABLE session_shares (
  id uuid PRIMARY KEY,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  owner_organization_id uuid NOT NULL,
  owner_workspace_id uuid NOT NULL,
  session_id text NOT NULL CHECK (length(session_id) BETWEEN 1 AND 512),
  source text NOT NULL CHECK (length(source) BETWEEN 1 AND 512),
  title text,
  token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CONSTRAINT session_shares_lifetime CHECK (
    expires_at > created_at AND expires_at <= created_at + interval '30 days'
  ),
  CONSTRAINT session_shares_owner_workspace FOREIGN KEY (owner_workspace_id, owner_organization_id)
    REFERENCES workspaces(id, organization_id) ON DELETE CASCADE
);

CREATE INDEX session_shares_creator_created
  ON session_shares(owner_user_id, owner_workspace_id, created_at DESC);

-- A recipient saves the link into their current workspace. These rows grant
-- no membership in the owner's workspace. First-open time counts one real
-- signed-in reader at most once; previews and refreshes cannot increase it.
CREATE TABLE session_share_receipts (
  share_id uuid NOT NULL REFERENCES session_shares(id) ON DELETE CASCADE,
  recipient_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_organization_id uuid NOT NULL,
  recipient_workspace_id uuid NOT NULL,
  saved_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (share_id, recipient_user_id, recipient_workspace_id),
  CONSTRAINT session_share_receipts_workspace FOREIGN KEY (recipient_workspace_id, recipient_organization_id)
    REFERENCES workspaces(id, organization_id) ON DELETE CASCADE
);

CREATE INDEX session_share_receipts_recipient_saved
  ON session_share_receipts(recipient_user_id, recipient_workspace_id, saved_at DESC);

-- A first successful signed-in open is retained when its recipient removes the
-- share from their own list. User erasure still removes the recipient id.
CREATE TABLE session_share_opens (
  share_id uuid NOT NULL REFERENCES session_shares(id) ON DELETE CASCADE,
  recipient_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  first_opened_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (share_id, recipient_user_id)
);
