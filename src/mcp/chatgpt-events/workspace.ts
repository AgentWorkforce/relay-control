import type { SqlExecutor } from "../../database.js";

export const WORKSPACE_MOVED = "the connection moved to another relay workspace";
export const WORKSPACE_RECHECK_MS = 60_000;

/** New events have a general origin; #596's provider origin remains authoritative for earlier provider facts. */
export const EVENT_WORKSPACE = "coalesce(nullif(btrim(e.relay_workspace_id), ''), nullif(btrim(e.provider_relay_workspace_id), ''))";
export const PROVIDER_WITHHELD = `(e.withheld_after_move_at IS NOT NULL AND e.provider_delivered_at IS NULL AND NOT EXISTS (
  SELECT 1 FROM mcp_chat_event_deliveries delivered WHERE delivered.event_id = e.id AND delivered.status = 'delivered'))`;

/** Shared by own-agent, named fallback, recent and replay reads. Unknown origins and unbound connections open nothing. */
export const READABLE_EVENT_WORKSPACE = `EXISTS (SELECT 1 FROM mcp_oauth_grants scope
  JOIN workspaces live_workspace ON live_workspace.id = scope.workspace_id AND live_workspace.organization_id = scope.organization_id
  WHERE scope.id = e.grant_id AND nullif(btrim(live_workspace.relaycast_workspace_id), '') = ${EVENT_WORKSPACE})
  AND NOT ${PROVIDER_WITHHELD}`;

export type WorkspaceState = "current" | "moved" | "unknown" | "origin_unknown";
export async function deliveryWorkspace(tx: SqlExecutor, event: string, subscription: string): Promise<WorkspaceState> {
  const row = (await tx.query<{ bound: string | null; origin: string | null; subscribed: string | null; withheld: boolean }>(`
    SELECT nullif(btrim(w.relaycast_workspace_id), '') AS bound, ${EVENT_WORKSPACE} AS origin,
      nullif(btrim(s.relay_workspace_id), '') AS subscribed, ${PROVIDER_WITHHELD} AS withheld
    FROM mcp_chat_events e JOIN mcp_chat_event_subscriptions s ON s.id = $2 AND s.grant_id = e.grant_id
    JOIN mcp_oauth_grants g ON g.id = e.grant_id
    JOIN workspaces w ON w.id = g.workspace_id AND w.organization_id = g.organization_id WHERE e.id = $1`, [event, subscription])).rows[0];
  if (!row?.bound) return "unknown";
  if ((row.origin && row.bound !== row.origin) || (row.subscribed && row.bound !== row.subscribed) || row.withheld) return "moved";
  if (!row.subscribed) return "unknown";
  return row.origin ? "current" : "origin_unknown";
}

/** Withhold this delivery. Only a live connection move can close the shared provider fact. */
export async function withholdDelivery(tx: SqlExecutor, event: string, subscription: string, now: Date, attempt?: number) {
  const updated = await tx.query(`UPDATE mcp_chat_event_deliveries SET status = 'failed', disposition = 'relay_workspace_moved'
    WHERE event_id = $1 AND subscription_id = $2 AND status IN ('pending', 'sending')
      AND ($3::int IS NULL OR attempts=$3) RETURNING event_id`, [event, subscription, attempt ?? null]);
  if (updated.rows.length) await tx.query(`UPDATE mcp_chat_events e SET withheld_after_move_at = coalesce(withheld_after_move_at, $2)
    WHERE e.id = $1 AND e.payload->>'name' NOT IN ('relay.message', 'relay.channel_message')
      AND EXISTS (SELECT 1 FROM mcp_oauth_grants g JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
        WHERE g.id=e.grant_id AND nullif(btrim(w.relaycast_workspace_id),'') IS NOT NULL
          AND ${EVENT_WORKSPACE} IS NOT NULL AND ${EVENT_WORKSPACE}<>btrim(w.relaycast_workspace_id))`, [event, now]);
}
