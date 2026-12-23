import { hasOtherSenderFilter } from "../mcp/chatgpt-events/protocol.js";
import { hashSecret } from "../crypto.js";
import type { SqlExecutor } from "../database.js";
import { RelayTaskError } from "../mcp/relay-task-input.js";
import type { ShepherdBinding } from "./bindings.js";
import type { LedgerScope } from "./ledger.js";

export type PilotScope = Partial<Pick<ShepherdBinding, "workerPilot" | "mode" | "identityId" | "wakeSubscriptionIds">>;
export const reserved = (key:string) => key.startsWith("shepherd-test:");

export function pilotOpen(s:PilotScope, now:Date) {
  const p = s.workerPilot;
  return s.mode==="observe" && !!p && +now >= Date.parse(p.startsAt) && +now < Date.parse(p.expiresAt);
}

export function pilotKeys(s:LedgerScope) {
  if (!s.workerPilot) return [];
  const prefix = "shepherd-test:"+s.repoId+":"+Date.parse(s.workerPilot.startsAt)/1000+":";
  return [prefix+"a",prefix+"b"];
}

// Never adopt pre-existing records, even with a matching work key. Rotating
// a worker, identity, subscription or time window also invalidates old tasks.
export function pilotStamp(s:LedgerScope) {
  return hashSecret(JSON.stringify([s.workspaceId,s.userId,s.repoId,s.agentId,s.grantId,s.participantId,
    s.identityId,s.wakeSubscriptionIds,s.workerPilot]));
}

export function pilotText(task:string, generation:number, dispatch:string) {
  return "Synthetic dispatch only. Task "+task+", generation "+generation+", receipt "+dispatch+
    ". No repository work or external actions. Send only synthetic status reports in this thread.";
}

export function pilotDenied():never {
  throw new RelayTaskError(403,"worker_pilot_refused");
}

// Scope the recipient to a live named hosted chat, never a person, a
// display-name match, a native spawn or an agent on another Relay workspace.
export async function requirePilotWorker(tx:SqlExecutor, s:LedgerScope, now:Date, id?:string|null, name?:string|null) {
  const p=s.workerPilot;
  if (!p || !pilotOpen(s,now) || !p.workers.some(w=>w.id===id && w.name===name)) pilotDenied();
  const result=await tx.query<{sender_filter:string|null}>(`SELECT sub.sender_filter FROM workspaces w
    JOIN organization_memberships m ON m.organization_id=w.organization_id AND m.user_id=$2 AND m.role<>'guest'
    JOIN hosted_relay_participants h ON h.workspace_id=w.id AND h.user_id=m.user_id
      AND h.relaycast_workspace_id=w.relaycast_workspace_id AND h.agent_remote_id=$3 AND h.agent_name=$4
    JOIN mcp_oauth_grants g ON g.id=h.chat_grant_id AND g.workspace_id=w.id AND g.user_id=m.user_id
      AND g.organization_id=w.organization_id AND g.revoked_at IS NULL AND g.chatgpt_events AND g.scopes @> ARRAY['relay:events','relay:mcp']::text[]
    JOIN hosted_relay_participants a ON a.id=$5 AND a.workspace_id=w.id AND a.user_id=m.user_id
      AND a.relaycast_workspace_id=w.relaycast_workspace_id AND a.agent_remote_id=$6 AND a.agent_name=$7
    JOIN mcp_oauth_grants own ON own.id=$8 AND own.id=a.chat_grant_id AND own.workspace_id=w.id
      AND own.organization_id=w.organization_id AND own.user_id=m.user_id AND own.chatgpt_events
      AND own.revoked_at IS NULL AND own.scopes @> ARRAY['relay:events','relay:mcp']::text[]
    JOIN mcp_chat_identities i ON i.id=$9 AND i.grant_id=own.id AND i.participant_id=a.id
    JOIN mcp_chat_event_subscriptions sub ON sub.grant_id=own.id AND sub.participant_id=a.id
      AND sub.chat_identity_id=i.id AND sub.agent_name=a.agent_name AND sub.event_name='relay.message'
      AND sub.status='active' AND NOT sub.retired AND sub.id=ANY($10::text[]) AND sub.refresh_before>$11
      AND sub.relay_workspace_id=w.relaycast_workspace_id AND sub.relay_left_at IS NULL AND sub.last_error IS NULL
    WHERE w.id=$1 AND nullif(btrim(w.relaycast_workspace_id),'') IS NOT NULL
      AND EXISTS(SELECT FROM mcp_chat_identities c WHERE c.grant_id=g.id AND c.participant_id=h.id)
      AND NOT EXISTS(SELECT FROM person_identities r WHERE r.workspace_id=w.id
        AND r.relaycast_workspace_id=w.relaycast_workspace_id AND r.agent_remote_id=h.agent_remote_id)
      AND clock_timestamp()>=$12 AND clock_timestamp()<$13 AND sub.refresh_before>clock_timestamp()`,
  [s.workspaceId,s.userId,id,name,s.participantId,s.agentId,s.agentName,s.grantId,s.identityId,s.wakeSubscriptionIds,
    now,p.startsAt,p.expiresAt]);
  if (result.rows.length!==1 || hasOtherSenderFilter(result.rows[0]!.sender_filter,s.agentName)) pilotDenied();
}
