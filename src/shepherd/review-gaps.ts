import type { SqlExecutor } from "../database.js";
import { READABLE_EVENT_WORKSPACE } from "../mcp/chatgpt-events/workspace.js";
import type { ShepherdBinding } from "./bindings.js";
import { wakeSources } from "./wake-health.js";

type Gap = { pull:string; kind:string; objectId:string; receivedAt:Date; receipt:string; round:number };

// A PR snapshot can miss discussion posted after closure. Report only numeric
// object coordinates from expired, delivered, unread claims. Never copy the
// original payload, event ID, text, sender or callback into a second wake.
export async function unreadReviews(tx:SqlExecutor,b:ShepherdBinding,now:Date,pins:readonly string[]) {
  const {sources}=await wakeSources(tx,b,now,pins);
  const routes=sources.filter(s=>s.event==="github.pull_request");
  const notifications=sources.filter(s=>s.event==="relay.message");
  if (!routes.length || !notifications.length) return [];
  // One receipt per event even when two eligible routes overlap. Read the
  // retained alert journal under the grant lock, including prior replicas.
  const {rows}=await tx.query<Gap>(`
    WITH told AS (
      SELECT a.created_at,entry->>'receipt' AS receipt,
        a.wake_read_at IS NULL AND a.wake_stalled_at IS NOT NULL
          AND a.created_at <= $6::timestamptz - interval '30 minutes'
          AND EXISTS (
            SELECT 1 FROM jsonb_to_recordset($8::jsonb) route(id text,audiences text[])
            JOIN mcp_chat_event_deliveries delivery ON delivery.subscription_id=route.id
            JOIN shepherd_wake_claims claim USING(event_id,subscription_id)
            WHERE delivery.event_id=a.id AND delivery.status='delivered' AND delivery.disposition IS NULL
              AND claim.attempt=delivery.attempts AND claim.audience_hash=ANY(route.audiences)
              AND claim.expires_at<=$6 AND claim.session_hash IS NULL
          ) AS expired_unread
      FROM mcp_chat_events a
      CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(a.payload#>'{detail,unreadReviews}')='array'
        THEN a.payload#>'{detail,unreadReviews}' ELSE '[]'::jsonb END) entry
      WHERE a.grant_id=$2 AND a.participant_id=$3 AND a.agent_name=$4
        AND a.payload->>'name'='relay.message' AND a.payload#>'{data,shepherdWake}'='true'::jsonb
        AND a.payload#>>'{detail,repoId}'=$5
    ), prior AS (
      SELECT receipt,count(*) AS sends,bool_and(expired_unread) AS retryable FROM told GROUP BY receipt
    ), gaps AS (
      SELECT DISTINCT e.payload#>>'{data,pullNumber}' AS pull,e.payload#>>'{data,event}' AS kind,
        CASE WHEN e.payload#>>'{data,event}'='pull_request_review' THEN e.payload#>>'{detail,review,id}'
          ELSE e.payload#>>'{detail,comment,id}' END AS "objectId",e.created_at AS "receivedAt",pos.seq,
        c.expires_at<=$6 AND c.session_hash IS NULL AND e.wake_stalled_at IS NOT NULL AND e.wake_read_at IS NULL AS missed,
        encode(sha256(convert_to(e.id,'UTF8')),'hex') AS receipt
      FROM jsonb_to_recordset($1::jsonb) pin(id text,realm text,audiences text[])
      JOIN mcp_chat_event_deliveries d ON d.subscription_id=pin.id
      JOIN shepherd_wake_claims c ON c.subscription_id=d.subscription_id AND c.event_id=d.event_id
        AND c.attempt=d.attempts AND c.audience_hash=ANY(pin.audiences)
      JOIN mcp_chat_events e ON e.id=d.event_id AND e.grant_id=$2 AND e.participant_id=$3 AND e.agent_name=$4
      JOIN mcp_chat_event_positions pos ON pos.event_id=e.id
      WHERE d.status='delivered' AND d.disposition IS NULL AND NOT e.history_only
        AND e.check_subscription_id IS NULL AND e.provider_relay_workspace_id=pin.realm
        AND e.payload->>'eventId'=e.id AND e.payload#>>'{data,agent}'=$4
        AND e.payload->>'name'='github.pull_request' AND lower(e.payload#>>'{data,repo}')=lower($7)
        AND e.payload#>>'{data,event}' IN ('pull_request_review','pull_request_review_comment','issue_comment')
        AND ${READABLE_EVENT_WORKSPACE}
    )
    -- Collapse a succession of edits to the latest object before checking
    -- read state or receipts. A later read supersedes an earlier miss. Filtering first would resurrect earlier edits on restart.
    , latest AS (
      SELECT DISTINCT ON (pull,kind,"objectId") * FROM gaps
      ORDER BY pull,kind,"objectId",seq DESC,missed ASC
    )
    SELECT pull,kind,"objectId","receivedAt",receipt,CASE WHEN sends IS NULL THEN 1 ELSE 2 END AS round
    FROM latest LEFT JOIN prior USING(receipt) WHERE missed AND pull ~ '^[1-9][0-9]{0,8}$' AND "objectId" ~ '^[1-9][0-9]{0,19}$'
      AND (sends IS NULL OR (sends=1 AND retryable))
      AND NOT EXISTS (SELECT 1 FROM told WHERE created_at > $6::timestamptz - interval '10 minutes')
    ORDER BY round,"receivedAt",receipt LIMIT 40`,[JSON.stringify(routes),b.grantId,b.participantId,b.agentName,b.repoId,now,b.repo,JSON.stringify(notifications)]);
  return rows;
}
