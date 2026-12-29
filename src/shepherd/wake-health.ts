import { triageEnabled } from "./event-triage.js";
import { REMINDER_SENDER_ALLOWED } from "../mcp/chatgpt-events/replies.js";
import { RelayTaskError } from "../mcp/relay-task-input.js";
import type { SqlExecutor } from "../database.js";
import { catalogEvent } from "../mcp/chatgpt-events/event-catalog.js";
import { providerAllowed } from "../mcp/chatgpt-events/service.js";
import { wakeAudiences } from "../mcp/chatgpt-events/shepherd-wake.js";
import { READABLE_EVENT_WORKSPACE, RELAY_WAKE_ALLOWED } from "../mcp/chatgpt-events/workspace.js";
import type { ShepherdBinding } from "./bindings.js";

type Subscription = {
  id: string; event_name: string; arguments: Record<string, unknown>;
  active: boolean; realm: string; destination_ciphertext: string;
};
// Fixed SQL column names only. Keep sample counts beside discrete percentiles
// so a single measured wake cannot look like a representative distribution.
function timing(column: "journal_ms" | "read_ms" | "reserve_ms") {
  return `jsonb_build_object('samples',count(${column}),
    'p50',percentile_disc(0.5) WITHIN GROUP (ORDER BY ${column}),
    'p95',percentile_disc(0.95) WITHIN GROUP (ORDER BY ${column}))`;
}

type Distribution = { samples: number; p50: number | null; p95: number | null };
type Counts = {
  timingMs: { journalToSend: Distribution; sendToRead: Distribution; readToReservation: Distribution };
  readWithoutReply?: number; accepted: number; firstReads: number; stalledUnread: number; sharedReadTimes: number;
  lastStartedAt: Date | null; lastReadAt: Date | null;
};
const none = { samples: 0, p50: null, p95: null };
const empty: Counts = {
  timingMs: { journalToSend: none, sendToRead: none, readToReservation: none },
  accepted: 0, firstReads: 0, stalledUnread: 0, sharedReadTimes: 0, lastStartedAt: null, lastReadAt: null,
};

// Only the explicit gap report inspects the command. An acknowledgment is
// independent of the private triage receipt. Keep message and event IDs local.
const missingHandoff = `CASE WHEN pin.event='relay.message' AND e.payload->>'name'='relay.message'
          AND c.session_hash LIKE 'triage:%' AND c.expires_at<=$7 AND e.wake_read_at<=$7
          AND e.payload#>>'{data,threadId}' IS NULL AND e.payload#>>'{data,text}'='shepherd handoff'
          AND d.disposition IS NULL AND c.audience_hash=pin.audiences[1]
        THEN EXISTS (
          SELECT 1 FROM mcp_oauth_grants g JOIN hosted_relay_participants p ON p.chat_grant_id=g.id
          WHERE g.id=e.grant_id AND p.id=e.participant_id AND ${REMINDER_SENDER_ALLOWED}
        ) AND NOT EXISTS (
          SELECT 1 FROM shepherd_history h JOIN shepherd_tasks s ON s.task_id=h.task_id
          JOIN relay_tasks t ON t.id=s.task_id
          WHERE h.receipt_id='wake:'||encode(sha256(convert_to(e.id,'UTF8')),'hex')
            AND h.action='wake_triage' AND h.actor_id=$10 AND s.repo_id=$5
            AND t.workspace_id=$11 AND t.created_by_user_id=$12 AND t.orchestrator_agent_id=$10
        ) ELSE false END`;

// Both windows must enforce the same recipient, audience and workspace checks.
const acceptedCallbacks = (handoffs = false) => `    WITH accepted AS (
      SELECT pin.id,pin.event,
        ${handoffs ? missingHandoff : "false"} AS missing_handoff,
        CASE WHEN pin.event='github.pull_request' AND e.payload#>>'{data,pullNumber}' ~ '^[1-9][0-9]{0,8}$'
          THEN e.payload#>>'{data,pullNumber}' END AS pull,
        e.wake_reply_reserved_at IS NOT NULL AND e.wake_reply_message_id IS NULL
          AND c.replied_at IS NOT NULL AND c.replied_at <= $7::timestamptz - interval '90 seconds' AS uncertain,
        d.send_started_at,c.expires_at,e.created_at,c.replied_at,
        -- A reminder after the first read cannot affect that read's latency.
        d.attempts=1 AND (c.recovery_attempted_at IS NULL OR e.wake_read_at < c.recovery_attempted_at) AS initial,
        c.recovery_attempted_at IS NULL AS no_recovery,
        CASE WHEN e.payload->>'name'='relay.channel_message' THEN 'channel'
             WHEN pin.event='relay.message' AND e.payload#>'{data,shepherdWake}'='true'::jsonb THEN 'reconciliation'
             ELSE 'primary' END AS kind,
        c.session_hash IS NOT NULL AND e.wake_read_at <= $7 AS claimed,
        e.wake_read_at,
        e.wake_reply_reserved_at IS NULL AND e.wake_reply_message_id IS NULL AND EXISTS (
          SELECT 1 FROM shepherd_reply_watch r WHERE r.event_id=e.id AND r.subscription_id=pin.id AND r.due_at<=$7
        ) AS overdue,
        EXISTS (SELECT 1 FROM shepherd_wake_claims other WHERE other.event_id=e.id
          AND other.subscription_id<>pin.id AND other.session_hash IS NOT NULL) AS shared
      FROM jsonb_to_recordset($1::jsonb) pin(id text,event text,realm text,channel text,audiences text[])
      JOIN mcp_chat_event_deliveries d ON d.subscription_id=pin.id
      JOIN shepherd_wake_claims c ON c.subscription_id=d.subscription_id AND c.event_id=d.event_id
        AND c.attempt=d.attempts AND c.audience_hash=ANY(pin.audiences)
      JOIN mcp_chat_events e ON e.id=d.event_id AND e.grant_id=$2 AND e.participant_id=$3 AND e.agent_name=$4
      WHERE d.status='delivered' AND d.disposition IS DISTINCT FROM 'handed_over'
        AND d.send_started_at>$6 AND d.send_started_at<=$7
        AND NOT e.history_only AND e.check_subscription_id IS NULL
        AND e.payload->>'eventId'=e.id AND e.payload#>>'{data,agent}'=$4
        AND ${READABLE_EVENT_WORKSPACE} AND ${RELAY_WAKE_ALLOWED}
        AND CASE WHEN pin.event='relay.message' THEN
          e.payload->>'name' IN ('relay.message','relay.channel_message')
          AND (e.payload#>'{data,shepherdWake}' IS DISTINCT FROM 'true'::jsonb OR e.payload#>>'{detail,repoId}'=$5)
        ELSE e.payload->>'name'=pin.event AND e.provider_relay_workspace_id=pin.realm AND
          CASE WHEN pin.event LIKE 'github.%' THEN lower(e.payload#>>'{data,repo}')=lower($8)
               WHEN pin.event LIKE 'slack.%' THEN upper(e.payload#>>'{data,channel}')=upper(pin.channel)
               ELSE false END
        END
    )`;

// Called under the grant lock. An absent, moved or foreign subscription must
// not reveal whether its ID exists elsewhere. Only display a 1-based pin index.
export async function wakeHealth(tx: SqlExecutor, b: ShepherdBinding, now: Date, includeWakeGaps = false,
    page?: {offset:number; generation:string}) {
  if (page && !includeWakeGaps) throw new RelayTaskError(400,"invalid_input");
  const pins = b.wakeSubscriptionIds;
  if (page && !pins?.length) throw new RelayTaskError(409,"wake_gaps_changed");
  if (!pins?.length) return null;
  const from = new Date(+now - 3_600_000);
  const {scoped,sources} = await wakeSources(tx,b,now,pins);

  // A delivery's first send time survives retries. A shared inbox event may
  // have multiple callbacks, each with its own claim but just one journal read
  // timestamp. Never attribute a sibling's read or timestamp to this pin.
  const counts = sources.length ? (await tx.query<Counts & { id:string; kind:string }>(`
    ${acceptedCallbacks()}, measured AS (
      SELECT *,
        CASE WHEN initial AND created_at<=send_started_at
          THEN round(extract(epoch FROM (send_started_at-created_at))*1000) END AS journal_ms,
        CASE WHEN initial AND claimed AND NOT shared AND wake_read_at>=send_started_at
          THEN round(extract(epoch FROM (wake_read_at-send_started_at))*1000) END AS read_ms,
        CASE WHEN initial AND no_recovery AND claimed AND NOT shared AND wake_read_at>=send_started_at
          AND replied_at BETWEEN wake_read_at AND $7
          THEN round(extract(epoch FROM (replied_at-wake_read_at))*1000) END AS reserve_ms
      FROM accepted
    )
    SELECT id,kind,count(*)::int AS accepted,count(*) FILTER (WHERE claimed)::int AS "firstReads",
      count(*) FILTER (WHERE overdue)::int AS "readWithoutReply",
      count(*) FILTER (WHERE NOT claimed AND expires_at<=$7)::int AS "stalledUnread",
      count(*) FILTER (WHERE claimed AND shared)::int AS "sharedReadTimes",
      max(send_started_at) AS "lastStartedAt",
      max(wake_read_at) FILTER (WHERE claimed AND NOT shared AND wake_read_at>=send_started_at) AS "lastReadAt",
      jsonb_build_object('journalToSend',${timing("journal_ms")},
          'sendToRead',${timing("read_ms")},'readToReservation',${timing("reserve_ms")}) AS "timingMs"
    FROM measured GROUP BY id,kind`,
    [JSON.stringify(sources),b.grantId,b.participantId,b.agentName,b.repoId,from,now,b.repo])).rows : [];
  const subscriptions = pins.map((id,index) => {
    const pin = index+1;
    const sub = scoped.find(s => s.id===id);
    if (!sub) return {pin,state:"missing"};
    const event = sub.event_name;
    if (!sub.active) return {pin,event,state:"inactive"};
    const totals: Record<string,Counts> = {};
    for (const {id:source,kind,...values} of counts) if (source===id) {
      if (!values.readWithoutReply) delete values.readWithoutReply;
      totals[kind]=values;
    }
    return {pin,event,state:"active",...(totals.primary ?? empty),
      ...(totals.channel && {channel:totals.channel}),
      ...(totals.reconciliation && {reconciliation:totals.reconciliation})};
  });
  const health = {from,through:now,subscriptions};
  if (page && !sources.length) throw new RelayTaskError(409,"wake_gaps_changed");
  if (!includeWakeGaps || !sources.length) return health;

  // The journal survives a worker restart. Never renew a claim or publish a
  // new wake here. Counts refer to callbacks, not distinct messages or tasks.
  const since = new Date(+now - 4 * 86_400_000);
  // Fingerprint only the ordered public projection. Recompute under the current
  // grant on every page so a late receipt cannot silently shift the offset.
  const handoffs = triageEnabled(b);
  const offset = page?.offset ?? 0;
  const {rows} = await tx.query<{generation:string; groups:unknown[]}>(`
    ${acceptedCallbacks(handoffs)}, gaps AS (
      SELECT event,kind,pull,send_started_at,
        CASE WHEN uncertain THEN 'uncertain'
             WHEN NOT claimed AND expires_at <= $7 THEN 'expired_unread'
             WHEN claimed AND overdue THEN 'read_without_receipt' END AS reason
      FROM accepted
      UNION ALL
      SELECT event,kind,pull,send_started_at,'handoff_without_triage'
      FROM accepted WHERE missing_handoff
    ), grouped AS (
      SELECT event,kind,pull,reason,count(*)::int AS callbacks,min(send_started_at) AS oldest
      FROM gaps WHERE reason IS NOT NULL GROUP BY event,kind,pull,reason
    ), ordered AS (
      SELECT row_number() OVER (ORDER BY (reason='uncertain') DESC,(event='relay.message') DESC,
        oldest,event,kind,pull,reason) AS n, to_jsonb(g) AS item FROM grouped g
    )
    SELECT encode(sha256(convert_to(string_agg(item::text,',' ORDER BY n),'UTF8')),'hex') AS generation,
      jsonb_agg(item ORDER BY n) FILTER (WHERE n>$9 AND n<=$9+51) AS groups
    FROM ordered`,[JSON.stringify(sources),b.grantId,b.participantId,b.agentName,b.repoId,since,now,b.repo,offset,
      ...(handoffs ? [b.agentId,b.workspaceId,b.userId] : [])]);
  const generation = rows[0]?.generation;
  const groups = rows[0]?.groups ?? [];
  if (page && (page.generation !== generation || !groups.length)) throw new RelayTaskError(409,"wake_gaps_changed");
  return {...health,gaps:{since,groups:groups.slice(0,50),truncated:groups.length>50,
    nextPage:groups.length>50 ? {offset:offset+50,generation} : null,
    guidance:"Retained callbacks only. Reasons can overlap. Check current evidence and manual replies. Review missing handoff triage privately. Never resend or infer ownership."}};
}

// Reuse precisely the status reader's identity, routing and permission checks.
export async function wakeSources(tx: SqlExecutor, b: ShepherdBinding, now: Date, pins: readonly string[]) {
  const { rows } = await tx.query<Subscription>(`
    SELECT s.id,s.event_name,s.arguments,s.destination_ciphertext,p.relaycast_workspace_id AS realm,
      (s.status='active' AND NOT s.retired AND s.refresh_before>$9 AND s.relay_left_at IS NULL) AS active
    FROM mcp_chat_event_subscriptions s
    JOIN mcp_oauth_grants g ON g.id=s.grant_id AND g.revoked_at IS NULL AND g.chatgpt_events
      AND g.scopes @> ARRAY['relay:events','relay:mcp']::text[]
    JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
    JOIN organization_memberships m ON m.organization_id=g.organization_id AND m.user_id=g.user_id AND m.role<>'guest'
    JOIN hosted_relay_participants p ON p.id=s.participant_id AND p.chat_grant_id=g.id
      AND p.user_id=g.user_id AND p.workspace_id=w.id AND p.agent_name=s.agent_name
      AND p.relaycast_workspace_id=w.relaycast_workspace_id
    JOIN mcp_chat_identities i ON i.id=s.chat_identity_id AND i.grant_id=g.id AND i.participant_id=p.id
    WHERE g.id=$1 AND g.user_id=$2 AND g.workspace_id=$3 AND p.id=$4 AND i.id=$5
      AND p.agent_name=$6 AND p.agent_remote_id=$7 AND s.id=ANY($8::text[])
      AND nullif(btrim(s.relay_workspace_id),'')=nullif(btrim(w.relaycast_workspace_id),'')`,
    [b.grantId,b.userId,b.workspaceId,b.participantId,b.identityId,b.agentName,b.agentId,pins,now]);
  const scoped = rows.filter(s => (s.event_name === "relay.message" || catalogEvent(s.event_name)) &&
    providerAllowed(b,s.event_name,s.arguments));
  // Sender filters restrict which DMs the worker queues. Only general
  // reconciliation requires an unfiltered pin (see pinnedSubscription).
  const active = scoped.filter(s => s.active);
  const sources = active.map(s => ({
    id:s.id, event:s.event_name, realm:s.realm, channel:s.arguments.channel,
    audiences:wakeAudiences(b,s.realm,s.destination_ciphertext),
  }));

  return {scoped,sources};
}
