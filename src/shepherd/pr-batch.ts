import type { SqlExecutor } from "../database.js";
import type { ShepherdBinding } from "./bindings.js";
import type { StoredRelayEvent } from "../mcp/chatgpt-events/service.js";
import { READABLE_EVENT_WORKSPACE } from "../mcp/chatgpt-events/workspace.js";

// One PR per wake keeps the original triage subject and permissions. Leave
// reviews, pushes, requests, closure and all unrecognized kinds independent.
function eligible(data: Record<string, unknown>) {
  return Number.isSafeInteger(data.pullNumber) && Number(data.pullNumber) > 0 &&
    ((data.event === "pull_request" && data.action === "edited") ||
      (data.event === "issue_comment" && (data.action === "created" || data.action === "edited")));
}

const maxPeers = 12;
const maxBytes = 48 * 1024;

// Ingestion and authenticated reads both hold the grant lock. The first
// notification leaves immediately. Subsequent activity may join it for 15s,
// never extending its window. A missed read must not swallow later changes.
export async function prParent(tx: SqlExecutor, b: ShepherdBinding, subscription: string,
  id: string, data: Record<string, unknown>, realm: string, now: Date) {
  if (!eligible(data)) return;
  const [last] = (await tx.query<{ id:string; data:Record<string,unknown>; parent:string|null }>(`
    SELECT e.id,e.payload->'data' AS data,f.parent_id AS parent
    FROM mcp_chat_events e JOIN mcp_chat_event_deliveries d ON d.event_id=e.id
    LEFT JOIN shepherd_pr_followers f USING(event_id,subscription_id)
    JOIN mcp_chat_event_positions pos ON pos.event_id=e.id
    JOIN mcp_chat_event_subscriptions s ON s.id=d.subscription_id AND s.grant_id=e.grant_id
    WHERE e.grant_id=$1 AND e.participant_id=$2 AND d.subscription_id=$3 AND e.id<>$4
      AND e.created_at BETWEEN $5 AND $6 AND e.created_at>=s.created_at
      AND e.agent_name=$7 AND e.provider_relay_workspace_id=$8 AND e.relay_workspace_id=$8
      AND e.payload->>'name'='github.pull_request' AND e.payload#>>'{data,pullNumber}'=$9
      AND NOT e.history_only AND e.withheld_after_move_at IS NULL
      AND d.disposition IS DISTINCT FROM 'coalesced_pr_edit'
    ORDER BY pos.seq DESC LIMIT 1`,
    [b.grantId,b.participantId,subscription,id,new Date(+now-15_000),now,b.agentName,realm,String(data.pullNumber)])).rows;
  if (!last || !eligible(last.data)) return;
  const parent = last.parent ?? last.id;
  const ready = await tx.query(`SELECT 1 FROM mcp_chat_events e
    JOIN mcp_chat_event_deliveries d ON d.event_id=e.id
    WHERE e.id=$1 AND d.subscription_id=$2 AND NOT EXISTS (SELECT 1 FROM shepherd_pr_followers f
        WHERE f.subscription_id=$2 AND f.event_id=e.id)
      AND NOT EXISTS (SELECT 1 FROM shepherd_wake_claims c WHERE c.event_id=e.id
        AND c.subscription_id=d.subscription_id AND c.session_hash IS NOT NULL)
      AND e.created_at BETWEEN $3 AND $4
      AND e.grant_id=$5 AND e.participant_id=$6 AND e.provider_relay_workspace_id=$7
      AND e.withheld_after_move_at IS NULL AND d.status IN ('pending','sending','delivered')
      AND d.disposition IS NULL AND (SELECT count(*) FROM shepherd_pr_followers f
        WHERE f.subscription_id=$2 AND f.parent_id=e.id)<$8`,
    [parent,subscription,new Date(+now-15_000),now,b.grantId,b.participantId,realm,maxPeers]);
  if (ready.rows.length) return parent;
}

// Never pass sibling proof IDs, delivery credentials or cursors to a callback.
// Keep a replay on the same proof stable. Followers that don't fit, have been
// claimed by the fallback sender, or no longer match remain independent.
export async function readPrBatch(tx: SqlExecutor, b: ShepherdBinding, subscription: string,
  parent: StoredRelayEvent, realm: string, first: boolean, now: Date) {
  if (!eligible(parent.data)) return [];
  const { rows } = await tx.query<{ id:string; payload:StoredRelayEvent }>(`
    SELECT e.id,e.payload FROM mcp_chat_events e
    JOIN mcp_chat_event_deliveries d ON d.event_id=e.id
    JOIN mcp_chat_event_positions pos ON pos.event_id=e.id
    JOIN mcp_chat_event_subscriptions s ON s.id=d.subscription_id AND s.grant_id=e.grant_id
    JOIN shepherd_pr_followers f ON f.event_id=d.event_id AND f.subscription_id=d.subscription_id
    WHERE f.parent_id=$1 AND d.subscription_id=$2 AND e.grant_id=$3 AND e.participant_id=$4
      AND s.chat_identity_id=$5 AND s.event_name='github.pull_request'
      AND s.arguments - 'repo' = '{}'::jsonb AND e.created_at>=s.created_at
      AND e.agent_name=$6 AND e.provider_relay_workspace_id=$7 AND e.relay_workspace_id=$7
      AND e.withheld_after_move_at IS NULL AND NOT e.history_only AND e.check_subscription_id IS NULL
      AND ${READABLE_EVENT_WORKSPACE}
      AND e.payload->>'name'='github.pull_request' AND e.payload#>>'{data,pullNumber}'=$8
      AND d.attempts=0 AND d.send_started_at IS NULL
      AND ${first ? "d.status='pending' AND d.disposition IS NULL" : "d.status='delivered' AND d.disposition='pr_batch_read'"}
    ORDER BY pos.seq LIMIT $9 ${first ? "FOR UPDATE OF d SKIP LOCKED" : ""}`,
    [parent.eventId,subscription,b.grantId,b.participantId,b.identityId,b.agentName,realm,String(parent.data.pullNumber),maxPeers]);
  const items = [];
  const ids = [];
  let bytes = 0;
  for (const {id,payload} of rows) {
    if (!eligible(payload.data) || payload.data.repo !== parent.data.repo ||
        payload.providerConnectionId !== parent.providerConnectionId || payload.data.agent !== b.agentName) continue;
    // Retain the source truncation flag. Grouping conveys the actual
    // journal facts, never a claim that two partial payloads are equal.
    const item = {timestamp:payload.timestamp,data:payload.data,detail:payload.detail,recordRef:payload.recordRef};
    bytes += Buffer.byteLength(JSON.stringify(item));
    if (bytes>maxBytes) break;
    items.push(item);
    ids.push(id);
  }
  if (first && ids.length) {
    await tx.query(`UPDATE mcp_chat_event_deliveries SET status='delivered', disposition='pr_batch_read'
      WHERE event_id=ANY($1::text[]) AND subscription_id=$2`,[ids,subscription]);
    await tx.query(`UPDATE mcp_chat_events SET provider_delivered_at=coalesce(provider_delivered_at,$2)
      WHERE id=ANY($1::text[])`,[ids,now]);
  }
  return items;
}
