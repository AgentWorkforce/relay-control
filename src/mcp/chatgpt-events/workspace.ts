import type { SqlExecutor } from "../../database.js";

export const WORKSPACE_MOVED = "the connection moved to another relay workspace";
export const WORKSPACE_RECHECK_MS = 60_000;

/** New events have a general origin; #596's provider origin remains authoritative for earlier provider facts. */
export const EVENT_WORKSPACE = "coalesce(nullif(btrim(e.relay_workspace_id), ''), nullif(btrim(e.provider_relay_workspace_id), ''))";
export const PROVIDER_WITHHELD = `(e.payload->>'name' NOT IN ('relay.message', 'relay.channel_message') AND e.withheld_after_move_at IS NOT NULL AND e.provider_delivered_at IS NULL AND NOT EXISTS (
  SELECT 1 FROM mcp_chat_event_deliveries delivered WHERE delivered.event_id = e.id AND delivered.status = 'delivered'))`;

/** Shared by own-agent, named fallback, recent and replay reads. Unknown origins and unbound connections open nothing. */
export const READABLE_EVENT_WORKSPACE = `EXISTS (SELECT 1 FROM mcp_oauth_grants scope
  JOIN workspaces live_workspace ON live_workspace.id = scope.workspace_id AND live_workspace.organization_id = scope.organization_id
  WHERE scope.id = e.grant_id AND nullif(btrim(live_workspace.relaycast_workspace_id), '') = ${EVENT_WORKSPACE})
  AND NOT ${PROVIDER_WITHHELD}`;

/** A readable historical message is not necessarily eligible for another wake. */
export const RELAY_WAKE_ALLOWED = `(e.payload->>'name' NOT IN ('relay.message','relay.channel_message') OR
  (e.withheld_after_move_at IS NULL AND EXISTS (SELECT 1 FROM mcp_oauth_grants wake_grant
    JOIN workspaces wake_workspace ON wake_workspace.id=wake_grant.workspace_id AND wake_workspace.organization_id=wake_grant.organization_id
    WHERE wake_grant.id=e.grant_id AND (wake_workspace.mcp_relay_wake_after IS NULL OR
      (e.payload->>'timestamp')::timestamptz >= wake_workspace.mcp_relay_wake_after))))`;

export type WorkspaceState = "current" | "moved" | "unknown" | "origin_unknown";
/** Decide, settle and mark from ONE statement snapshot. A return during the
 * statement cannot erase the observed move; a stale instruction alone never
 * closes the shared provider fact. The attempt fence preserves newer claims. */
export async function deliveryWorkspace(tx: SqlExecutor, event: string, subscription: string, now: Date, attempt?: number): Promise<WorkspaceState> {
  const row = (await tx.query<{ kind: WorkspaceState }>(`WITH scope AS (
    SELECT nullif(btrim(w.relaycast_workspace_id),'') AS bound, ${EVENT_WORKSPACE} AS origin,
      nullif(btrim(s.relay_workspace_id),'') AS subscribed, ${PROVIDER_WITHHELD} AS withheld,
      e.payload->>'name' IN ('relay.message','relay.channel_message') AS is_message,
      NOT ${RELAY_WAKE_ALLOWED} AS wake_ended
    FROM mcp_chat_events e JOIN mcp_chat_event_subscriptions s ON s.id=$2 AND s.grant_id=e.grant_id
    JOIN mcp_oauth_grants g ON g.id=e.grant_id
    JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id WHERE e.id=$1
  ), decision AS (SELECT *, bound IS NOT NULL AND origin IS NOT NULL AND bound<>origin AS connection_moved,
    CASE WHEN bound IS NULL THEN 'unknown'
      WHEN (origin IS NOT NULL AND bound<>origin) OR (subscribed IS NOT NULL AND bound<>subscribed) OR withheld THEN 'moved'
      WHEN subscribed IS NULL THEN 'unknown' WHEN origin IS NULL THEN 'origin_unknown'
      WHEN wake_ended THEN 'moved' ELSE 'current' END AS kind
    FROM scope
  ), settled AS (UPDATE mcp_chat_event_deliveries SET status='failed',disposition='relay_workspace_moved'
    WHERE event_id=$1 AND subscription_id=$2 AND status IN ('pending','sending') AND ($4::int IS NULL OR attempts=$4)
      AND EXISTS (SELECT 1 FROM decision WHERE kind='moved') RETURNING event_id
  ), marked AS (UPDATE mcp_chat_events SET withheld_after_move_at=coalesce(withheld_after_move_at,$3)
    WHERE id=$1 AND EXISTS (SELECT 1 FROM settled) AND EXISTS (SELECT 1 FROM decision
      WHERE connection_moved OR (is_message AND wake_ended)) RETURNING id)
  SELECT kind FROM decision`,[event,subscription,now,attempt??null])).rows[0];
  return row?.kind ?? "unknown";
}
