import type { SqlExecutor } from "../database.js";
import type { ShepherdBinding } from "./bindings.js";

// Only transport identity and GitHub update clocks can differ. Never compare
// summaries alone: a changed comment, head or review needs its own callback.
function content(alias: string) {
  return `(${alias}.payload - 'eventId' - 'cursor' - 'timestamp'
    #- '{detail,deliveryId}' #- '{detail,pullRequest,updatedAt}' #- '{detail,comment,updatedAt}')`;
}

// Called under the grant lock after the normalized fact is journaled. A
// duplicate must match the most recent delivery on this PR, including its
// immutable subject. A -> B -> A is a real change, not a duplicate of A.
export async function redundantPrEdit(tx: SqlExecutor, b: ShepherdBinding, subscription: string,
  id: string, data: Record<string, unknown>, now: Date) {
  const number = data.pullNumber;
  if (b.mode !== "observe" || b.workflow !== "pulls" || !Number.isSafeInteger(number) || Number(number) <= 0 ||
      data.truncated || typeof data.actor !== "string" || !data.actor || (data.event !== "issue_comment" && data.event !== "pull_request")) return false;
  const rows = await tx.query(`
    SELECT 1 FROM mcp_chat_events e
    JOIN mcp_chat_event_positions pos ON pos.event_id=e.id
    JOIN shepherd_watch w ON w.workspace_id=$1 AND w.user_id=$2 AND w.repo_id=$3 AND w.workflow='pulls'
    JOIN shepherd_observations o USING (workspace_id,user_id,repo_id,workflow)
    JOIN LATERAL (
      SELECT prev.payload,d.status FROM mcp_chat_events prev
      JOIN mcp_chat_event_positions p ON p.event_id=prev.id
      JOIN mcp_chat_event_deliveries d ON d.event_id=prev.id AND d.subscription_id=$4
      JOIN mcp_chat_event_subscriptions s ON s.id=d.subscription_id
      WHERE prev.grant_id=e.grant_id AND prev.participant_id=e.participant_id AND p.seq<pos.seq
        AND d.disposition IS DISTINCT FROM 'coalesced_pr_edit'
        AND prev.provider_relay_workspace_id=e.provider_relay_workspace_id AND prev.withheld_after_move_at IS NULL
        AND prev.created_at>=s.created_at AND prev.created_at BETWEEN $6::timestamptz - interval '2 minutes' AND $6
        AND prev.payload->>'name'='github.pull_request'
        AND prev.payload->'data'->'pullNumber'=e.payload->'data'->'pullNumber'
      ORDER BY p.seq DESC LIMIT 1
    ) last_edit ON true
    WHERE e.id=$5 AND e.grant_id=$7 AND e.participant_id=$8
      AND w.fault IS NULL AND w.checked_at=w.completed_at
      AND w.completed_at BETWEEN $6::timestamptz - interval '12 minutes' AND $6
      AND o.verified_at=w.completed_at AND o.ref_key=$9 AND NOT (o.evidence ? 'terminal')
      AND o.evidence->'errors'='[]'::jsonb AND o.evidence->'number'=e.payload->'data'->'pullNumber'
      AND last_edit.status IN ('pending','sending','delivered')
      AND ${content("last_edit")}=${content("e")}
      AND jsonb_typeof(e.payload->'detail'->'text')='string'
      AND length(e.payload->'detail'->>'text') BETWEEN 1 AND 15999
      AND e.payload->'detail'->>'text' NOT LIKE '%…'
      AND NOT (e.payload->'detail' ? 'truncated')
      AND CASE WHEN e.payload->'data'->>'event'='issue_comment' THEN
        e.payload#>>'{detail,comment,id}' ~ '^[1-9][0-9]*$'
        AND e.payload#>'{detail,comment,body}'=e.payload#>'{detail,text}'
      ELSE e.payload#>>'{detail,pullRequest,headSha}'=o.evidence->>'head'
        AND e.payload#>'{detail,pullRequest,body}'=e.payload#>'{detail,text}' END`,
  [b.workspaceId,b.userId,b.repoId,subscription,id,now,b.grantId,b.participantId,"pull:"+number]);
  return rows.rows.length > 0;
}
