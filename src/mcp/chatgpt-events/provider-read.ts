import { READABLE_EVENT_WORKSPACE } from "./workspace.js";
import type { SqlExecutor } from "../../database.js";

/**
 * Only a provider fact originally addressed to this connection's approved
 * default agent can open to its named chat. Moving a subscription cannot change
 * an old fact's addressee, and inherited attempt counts are not a send receipt.
 * Ended subscriptions retain their own attempted facts only while that row
 * has not been handed over; Relay messages never use this fallback.
 */
export async function providerEventDeliveredToGrant(tx: SqlExecutor, eventId: string,
  scope: { grantId: string; userId: string; workspaceId: string; relayWorkspaceId: string }): Promise<boolean> {
  const rows = await tx.query(`SELECT 1 FROM mcp_chat_event_deliveries d
    JOIN mcp_chat_events e ON e.id = d.event_id
    JOIN mcp_chat_event_subscriptions s ON s.id = d.subscription_id
    JOIN mcp_oauth_grants g ON g.id = s.grant_id AND g.id = e.grant_id
    JOIN hosted_relay_participants p ON p.id = e.participant_id
    WHERE e.id = $1 AND g.id = $2 AND g.user_id = $3 AND g.workspace_id = $4
      AND p.user_id = g.user_id AND p.workspace_id = g.workspace_id AND p.relaycast_workspace_id = $5
      AND e.provider_relay_workspace_id = p.relaycast_workspace_id
      AND p.chat_grant_id IS NULL AND g.agent_remote_id IS NOT NULL AND p.agent_remote_id = g.agent_remote_id
      AND s.participant_id = e.participant_id AND s.event_name = e.payload->>'name'
      AND d.attempts > 0 AND (d.send_started_at IS NOT NULL OR d.status = 'delivered')
      AND d.disposition IS DISTINCT FROM 'handed_over'
      AND g.revoked_at IS NULL AND g.chatgpt_events
      AND ${READABLE_EVENT_WORKSPACE}
      AND e.payload->>'name' NOT IN ('relay.message', 'relay.channel_message') LIMIT 1`,
  [eventId, scope.grantId, scope.userId, scope.workspaceId, scope.relayWorkspaceId]);
  const selected = rows.rows.length > 0;
  if (selected) console.info("[chatgpt-events] provider read", { via: "grant_delivery", eventId, grantId: scope.grantId });
  return selected;
}
