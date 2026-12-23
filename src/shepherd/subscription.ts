import type { SqlExecutor } from "../database.js";
import { hasOtherSenderFilter } from "../mcp/chatgpt-events/protocol.js";
import type { ShepherdBinding } from "./bindings.js";

export async function pinnedSubscription(tx: SqlExecutor, b: ShepherdBinding, now: Date) {
  // Serialize with subscription handover and grant revocation before taking
  // the ledger's workspace lock. Never fall back to the default participant.
  const grant = await tx.query(`SELECT id FROM mcp_oauth_grants WHERE id=$1 AND workspace_id=$2 AND user_id=$3
    AND revoked_at IS NULL AND chatgpt_events AND scopes @> ARRAY['relay:events','relay:mcp']::text[] FOR UPDATE`,
  [b.grantId, b.workspaceId, b.userId]);
  if (!grant.rows.length) return;
  const subscriptions = await tx.query<{id: string; sender_filter: string | null}>(`
    SELECT s.id,s.sender_filter FROM mcp_chat_event_subscriptions s
    JOIN mcp_oauth_grants g ON g.id=s.grant_id
    JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
    JOIN organization_memberships m ON m.organization_id=g.organization_id AND m.user_id=g.user_id AND m.role <> 'guest'
    JOIN hosted_relay_participants p ON p.id=s.participant_id AND p.workspace_id=w.id AND p.user_id=g.user_id
      AND p.relaycast_workspace_id=w.relaycast_workspace_id AND p.agent_name=s.agent_name AND p.chat_grant_id=g.id
    JOIN mcp_chat_identities i ON i.id=s.chat_identity_id AND i.grant_id=g.id AND i.participant_id=p.id
    WHERE g.id=$1 AND p.id=$2 AND i.id=$3 AND p.agent_name=$4 AND p.agent_remote_id=$5
      AND nullif(btrim(s.relay_workspace_id),'')=nullif(btrim(w.relaycast_workspace_id),'')
      AND s.event_name='relay.message' AND s.status='active' AND NOT s.retired AND s.refresh_before>$6
    FOR SHARE OF s,p,i,m,w`, [b.grantId, b.participantId, b.identityId, b.agentName, b.agentId, now]);
  const sub = subscriptions.rows[0];
  if (!sub || subscriptions.rows.length !== 1 || hasOtherSenderFilter(sub.sender_filter, b.agentName)) return;

  // A replacement callback needs explicit enrollment before advancing
  // checkpoints or recording that a missed delivery has been reported.
  if (b.wakeSubscriptionIds && !b.wakeSubscriptionIds.includes(sub.id)) return;
  return sub.id;
}
