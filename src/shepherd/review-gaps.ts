import { RelayTaskError } from "../mcp/relay-task-input.js";
import type { SqlExecutor } from "../database.js";
import { READABLE_EVENT_WORKSPACE } from "../mcp/chatgpt-events/workspace.js";
import type { ShepherdBinding } from "./bindings.js";
import { wakeSources } from "./wake-health.js";

type Gap = { pull:string; kind:string; objectId:string; receivedAt:Date; receipt:string; round:number };

// Both the alert and the private reader must agree on superseded edits.
const latestReviews = `gaps AS (
      SELECT DISTINCT e.payload#>>'{data,pullNumber}' AS pull,e.payload#>>'{data,event}' AS kind,
        CASE WHEN e.payload#>>'{data,event}'='pull_request_review' THEN e.payload#>>'{detail,review,id}'
          ELSE e.payload#>>'{detail,comment,id}' END AS "objectId",e.created_at AS "receivedAt",pos.seq,d.send_started_at,
        c.expires_at<=$6 AND c.session_hash IS NULL AND e.wake_read_at IS NULL AS missed,
        e.wake_stalled_at IS NOT NULL AS stalled,
        -- relayEvent serializes provider time (or arrival) as UTC ISO milliseconds.
        -- Use journal sequence only to break ties between versions.
        coalesce(e.payload->>'timestamp',to_char(e.created_at AT TIME ZONE 'UTC',
          'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) COLLATE "C" AS occurred,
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
      ORDER BY pull,kind,"objectId",occurred DESC,seq DESC,missed ASC,send_started_at DESC NULLS LAST
    )`;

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
    ), ${latestReviews}
    SELECT pull,kind,"objectId","receivedAt",receipt,CASE WHEN sends IS NULL THEN 1 ELSE 2 END AS round
    FROM latest LEFT JOIN prior USING(receipt) WHERE missed AND stalled AND pull ~ '^[1-9][0-9]{0,8}$' AND "objectId" ~ '^[1-9][0-9]{0,19}$'
      AND (sends IS NULL OR (sends=1 AND retryable))
      AND NOT EXISTS (SELECT 1 FROM told WHERE created_at > $6::timestamptz - interval '10 minutes')
    ORDER BY round,"receivedAt",receipt LIMIT 40`,[JSON.stringify(routes),b.grantId,b.participantId,b.agentName,b.repoId,now,b.repo,JSON.stringify(notifications)]);
  return rows;
}

// A private page is an inspection of retained delivery facts. It deliberately
// ignores summary receipts and never consumes a claim or advances the alert clock.
type ReviewCursor = {offset:number; generation:string};
type ReviewItem = Pick<Gap,"pull"|"kind"|"objectId"> & {receivedAt:string};
export async function reviewGapPage(tx:SqlExecutor,b:ShepherdBinding,now:Date,page?:ReviewCursor) {
  const {sources}=await wakeSources(tx,b,now,b.wakeSubscriptionIds ?? []);
  const pins=sources.filter(s=>s.event==="github.pull_request" || s.event==="relay.message")
    .sort((a,b)=>a.id.localeCompare(b.id));
  const routes=pins.filter(s=>s.event==="github.pull_request");
  if (b.workflow!=="pulls" || !routes.length || !sources.some(s=>s.event==="relay.message"))
    throw new RelayTaskError(409,page ? "review_gaps_changed" : "review_gaps_unavailable");
  const offset=page?.offset ?? 0;
  const since=new Date(+now-4*86400000);
  const scope=JSON.stringify([b.repoId,b.workspaceId,b.userId,b.agentId,b.identityId,b.grantId,b.participantId,b.repo,b.agentName,pins]);
  const {rows}=await tx.query<{generation:string;items:ReviewItem[]|null}>(`
    WITH ${latestReviews}, ordered AS (
      SELECT row_number() OVER (ORDER BY "receivedAt",receipt) AS n,receipt,
        jsonb_build_object('pull',pull,'kind',kind,'objectId',"objectId",'receivedAt',"receivedAt") AS item
      FROM latest WHERE missed AND send_started_at BETWEEN $8 AND $6
        AND pull ~ '^[1-9][0-9]{0,8}$' AND "objectId" ~ '^[1-9][0-9]{0,19}$'
    )
    SELECT encode(sha256(convert_to($5::text || string_agg(receipt || item::text,',' ORDER BY n),'UTF8')),'hex') AS generation,
      jsonb_agg(item ORDER BY n) FILTER (WHERE n>$9 AND n<=$9::bigint+41) AS items
    FROM ordered`,[JSON.stringify(routes),b.grantId,b.participantId,b.agentName,scope,now,b.repo,since,offset]);
  const generation=rows[0]?.generation;
  const items=rows[0]?.items ?? [];
  if (page && (page.generation!==generation || !items.length)) throw new RelayTaskError(409,"review_gaps_changed");
  if (items.length<=40) return {items,nextPage:null};
  if (!generation) throw new RelayTaskError(409,"review_gaps_changed");
  return {items:items.slice(0,40),nextPage:{offset:offset+40,generation}};
}
