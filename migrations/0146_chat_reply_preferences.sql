-- A grant may have multiple named inboxes. A default participant can also
-- be shared by several grants, which must never share consent.
CREATE TABLE mcp_chat_reply_preferences (
  grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
  participant_id uuid NOT NULL REFERENCES hosted_relay_participants(id) ON DELETE CASCADE,
  reply boolean NOT NULL,
  workspace_senders boolean NOT NULL DEFAULT false,
  PRIMARY KEY (grant_id, participant_id)
);
