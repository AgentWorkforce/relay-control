import type { SqlExecutor } from "../database.js";
import type { ShepherdBinding } from "./bindings.js";
import { checkpoint } from "./watch-state.js";

// Only transport identity and GitHub update clocks can differ. Never compare
// summaries alone: a changed comment, head or review needs its own callback.
function content(alias: string) {
  // V2 embeds its source ID in the fallback reference. Keep work refs,
  // paths and URLs significant. Null cannot be an ingested record ID.
  const payload = alias + ".payload";
  return `((CASE WHEN ${payload}#>>'{recordRef,path}'='/github/record'
      AND jsonb_typeof(${payload}#>'{detail,deliveryId}')='string'
      AND ${payload}#>>'{detail,deliveryId}'<>''
      AND ${payload}#>>'{recordRef,id}'=('github:' || (${payload}#>>'{detail,deliveryId}'))
    THEN jsonb_set(${payload},'{recordRef,id}','null'::jsonb) ELSE ${payload} END)
    - 'eventId' - 'cursor' - 'timestamp'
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
  // Use the same complete rotation boundary as shepherd_status. Early
  // pages keep their own verification time even when the final page is fresh.
  const state = await checkpoint(tx, b);
  const first = state?.firstVerifiedAt;
  const complete = state?.completed_at;
  if (!complete || !state.checked_at || +state.checked_at !== +complete || +complete > +now ||
      state.fault || state.cursor.after || state.cursor.partial || state.closures?.pending || state.closures?.lagging ||
      typeof first !== "number" || !Number.isSafeInteger(first) || first < 0 || first > +complete) return false;
  const rows = await tx.query(`
    SELECT 1 FROM mcp_chat_events e
    JOIN mcp_chat_event_positions pos ON pos.event_id=e.id
    JOIN shepherd_observations o ON o.workspace_id=$1 AND o.user_id=$2 AND o.repo_id=$3 AND o.workflow='pulls'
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
      AND o.verified_at BETWEEN $10 AND $11
      AND o.verified_at >= $6::timestamptz - interval '12 minutes'
      AND o.ref_key=$9 AND NOT (o.evidence ? 'terminal')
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
  [b.workspaceId,b.userId,b.repoId,subscription,id,now,b.grantId,b.participantId,"pull:"+number,new Date(first),complete]);
  return rows.rows.length > 0;
}
