-- Self-minted relay-node tokens end with their creator's membership
-- (docs/relay-node-credential.md, "Member self-mint"). The mint's audit row is
-- what tells one from an admin's token, so its lookup gets an index.
CREATE INDEX IF NOT EXISTS admin_audit_events_relay_node_self_minted
  ON admin_audit_events (workspace_id) WHERE action = 'relay_node.token.self_minted';

-- Once: revoke those whose creator had already left, or become a guest, so
-- they free their node name and do not work again if the person rejoins.
WITH ended AS (
  UPDATE workspace_api_tokens t SET revoked_at = now()
    FROM workspaces w
   WHERE w.id = t.workspace_id AND t.purpose = 'relay-node' AND t.revoked_at IS NULL
     AND EXISTS (SELECT 1 FROM admin_audit_events a
                  WHERE a.workspace_id = t.workspace_id AND a.action = 'relay_node.token.self_minted'
                    AND a.target LIKE t.id::text || ' %')
     AND NOT EXISTS (SELECT 1 FROM organization_memberships m
                      WHERE m.organization_id = w.organization_id AND m.user_id = t.created_by_user_id AND m.role <> 'guest')
  RETURNING t.id, t.workspace_id, w.organization_id, t.agent_name
)
INSERT INTO admin_audit_events (id, organization_id, workspace_id, actor_kind, actor_id, action, target)
SELECT gen_random_uuid(), organization_id, workspace_id, 'bootstrap', NULL, 'api_token.revoke',
       id::text || ' (' || agent_name || ') reason=member_removed'
  FROM ended;
