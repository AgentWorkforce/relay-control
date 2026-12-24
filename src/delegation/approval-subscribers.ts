import type { SqlExecutor } from "../database.js";
import type { ApprovalSubscriber } from "./approval-requests.js";

/**
 * `notify` on request_owner_approval, the self-hosted twin of Cloud's
 * lib/delegation/approval-subscribers.ts (cloud#7111). The requester is
 * always told of the decision; notify adds up to 10 of the owner's own
 * current participants in this workspace.
 */
const APPROVAL_NOTIFY_MAX = 10;

/** `notify` named nobody current, too many people, or more than one agent. Nothing was stored. */
export class ApprovalNotifyRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ApprovalNotifyRefused";
  }
}

function dedupe(matches: readonly ApprovalSubscriber[]): ApprovalSubscriber[] {
  const byId = new Map<string, ApprovalSubscriber>();
  for (const match of matches) if (match.agentId && match.name && !byId.has(match.agentId)) byId.set(match.agentId, match);
  return [...byId.values()];
}

/**
 * Participants this owner holds in the workspace's Relay workspace: hosted
 * relay participants and desktop registrations. Another member's agent is not
 * included. Matching is exact on the agent name or the immutable agent id.
 */
export async function findStoredApprovalParticipants(executor: SqlExecutor, input: { workspaceId: string; ownerUserId: string;
  ref: string }): Promise<ApprovalSubscriber[]> {
  const rows = (await executor.query<{ agent_id: string; name: string }>(
    `SELECT agent_remote_id AS agent_id, agent_name AS name FROM hosted_relay_participants
       WHERE workspace_id = $1 AND user_id = $2 AND (agent_name = $3 OR agent_remote_id = $3)
     UNION
     SELECT agent_remote_id AS agent_id, agent_name AS name FROM desktop_relay_identities
       WHERE workspace_id = $1 AND user_id = $2 AND (agent_name = $3 OR agent_remote_id = $3)`,
    [input.workspaceId, input.ownerUserId, input.ref],
  )).rows;
  return dedupe(rows.map(row => ({ agentId: row.agent_id, name: row.name })));
}

/**
 * Resolves `notify` to distinct participants other than the requester. `find`
 * returns every current participant a ref names: none is unknown, more than
 * one agent id is ambiguous. The requester is dropped, not stored.
 */
export async function resolveApprovalSubscribers(refs: readonly string[], find: (ref: string) => Promise<readonly ApprovalSubscriber[]>,
  requesterAgentId: string): Promise<ApprovalSubscriber[]> {
  const trimmed = refs.map(ref => ref.trim()).filter(Boolean);
  if (trimmed.length > APPROVAL_NOTIFY_MAX) throw new ApprovalNotifyRefused(`notify: at most ${APPROVAL_NOTIFY_MAX} participants`);
  const subscribers: ApprovalSubscriber[] = [];
  const seen = new Set<string>();
  for (const ref of [...new Set(trimmed)]) {
    const matches = dedupe(await find(ref));
    if (matches.length === 0) throw new ApprovalNotifyRefused(`notify: ${ref} is not a current participant in this workspace`);
    if (matches.length > 1) throw new ApprovalNotifyRefused(`notify: ${ref} matches more than one participant`);
    const [match] = matches;
    if (!match || match.agentId === requesterAgentId || seen.has(match.agentId)) continue;
    seen.add(match.agentId);
    subscribers.push(match);
  }
  return subscribers.sort((left, right) => left.agentId < right.agentId ? -1 : left.agentId > right.agentId ? 1 : 0);
}
