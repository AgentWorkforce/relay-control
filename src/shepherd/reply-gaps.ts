import type { SqlExecutor } from "../database.js";
import { REMINDER_SENDER_ALLOWED } from "../mcp/chatgpt-events/replies.js";
import { READABLE_EVENT_WORKSPACE, RELAY_WAKE_ALLOWED } from "../mcp/chatgpt-events/workspace.js";
import type { ShepherdBinding } from "./bindings.js";
import { triageEnabled } from "./event-triage.js";
import { wakeSources } from "./wake-health.js";

// Called under the pinned subscription grant lock. A missed or suppressed
// reminder must not suppress this diagnostic. Only the original read creates
// a watch. Never renew its claim, expose its text or reserve a reply here.
export async function expiredReplyWatches(tx:SqlExecutor,b:ShepherdBinding,now:Date,subscriptionId:string) {
  if (!b.stagingReplyReminder || !triageEnabled(b) || !b.wakeSubscriptionIds?.includes(subscriptionId)) return [];
  const {sources}=await wakeSources(tx,b,now,[subscriptionId]);
  const pin=sources.find(s=>s.id===subscriptionId && s.event==="relay.message");
  if (!pin) return [];
  const {rows}=await tx.query<{receipt:string; dueAt:Date}>(`
    WITH prior AS (
      SELECT a.created_at,entry->>'receipt' AS receipt
      FROM mcp_chat_events a
      CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(a.payload#>'{detail,missingReplies}')='array'
        THEN a.payload#>'{detail,missingReplies}' ELSE '[]'::jsonb END) entry
      WHERE a.grant_id=$1 AND a.participant_id=$2 AND a.agent_name=$3
        AND a.payload->>'name'='relay.message' AND a.payload#>'{data,shepherdWake}'='true'::jsonb
        AND a.payload#>>'{detail,repoId}'=$4
    )
    SELECT encode(sha256(convert_to(e.id,'UTF8')),'hex') AS receipt,r.due_at AS "dueAt"
    FROM shepherd_reply_watch r
    JOIN mcp_chat_event_deliveries d USING(event_id,subscription_id)
    JOIN shepherd_wake_claims c USING(event_id,subscription_id)
    JOIN mcp_chat_events e ON e.id=r.event_id
    JOIN mcp_oauth_grants g ON g.id=e.grant_id
    JOIN hosted_relay_participants p ON p.id=e.participant_id AND p.chat_grant_id=g.id
    WHERE e.grant_id=$1 AND e.participant_id=$2 AND e.agent_name=$3 AND r.subscription_id=$5
      AND r.due_at<=$6 AND e.wake_read_at<=$6 AND c.expires_at<=$6
      AND e.wake_reply_reserved_at IS NULL AND e.wake_reply_message_id IS NULL
      AND d.status='delivered' AND d.disposition IS NULL AND d.attempts=c.attempt
      AND c.audience_hash=$7 AND c.session_hash IS NOT NULL AND c.session_hash NOT LIKE 'done:%'
      AND NOT EXISTS (SELECT 1 FROM shepherd_wake_claims other WHERE other.event_id=e.id
        AND (other.replied_at IS NOT NULL OR other.expires_at>$6))
      AND NOT e.history_only AND e.check_subscription_id IS NULL
      AND e.payload->>'eventId'=e.id AND e.payload#>>'{data,agent}'=$3
      AND e.payload->>'name'='relay.message' AND e.payload#>>'{data,threadId}' IS NULL
      AND e.payload#>>'{data,shepherdWake}' IS DISTINCT FROM 'true'
      AND e.payload#>>'{data,identityCheck}' IS DISTINCT FROM 'true'
      AND ${READABLE_EVENT_WORKSPACE} AND ${RELAY_WAKE_ALLOWED} AND ${REMINDER_SENDER_ALLOWED}
      AND NOT EXISTS (SELECT 1 FROM prior WHERE receipt=encode(sha256(convert_to(e.id,'UTF8')),'hex'))
      AND NOT EXISTS (SELECT 1 FROM prior WHERE created_at > $6::timestamptz - interval '10 minutes')
    ORDER BY r.due_at,e.id LIMIT 40`,[b.grantId,b.participantId,b.agentName,b.repoId,subscriptionId,now,pin.audiences[0]]);
  return rows;
}
