import { InboxError } from "../human-inbox/engine.js";
import * as humanInbox from "../human-inbox/questions.js";
import { resolveInputSchema, resolveOwnerRequest, taskLineageSchema, withTaskView, type EscalationInput, type TaskLineage } from "../human-inbox/task-ledger.js";
import { DAY_MS } from "./chatgpt-events/protocol.js";
import { logChatDefaultChange, MAX_CHAT_NAMES, pruneChatSessions, setChatIdentityDefault } from "./chatgpt-events/identities.js";
import { claudeChatIdentityBudget } from "./claude-chat-policy.js";
import { isBindingOwnedIdentity } from "../messaging/binding-identities.js";
import { resolveSpawnedDesktopActor, verifySpawnedDesktopActorInTransaction, type SpawnedActorProof } from "../messaging/spawned-desktop-actors.js";
import { createHash, randomUUID } from "node:crypto";
import { agentIdentityOwnerRef } from "../admin/api-tokens.js";
import { recordAudit } from "../admin/audit.js";
import { workspaceLeaderSelfEnabled } from "./workspace-leader-rollout.js";
import { decryptSecret, encryptSecret } from "../crypto.js";
import type { SqlExecutor } from "../database.js";
import { addressAgentNames, addressNamesAgent, RelaycastCallError, WorkspaceLeaderIdentityMismatchError, type RosterAgent } from "../messaging/relaycast.js";
import {
  bindDesktopSession, CanonicalDesktopIdentityChanged, codexMissingSenderReason, DesktopIdentityUnavailable, DESKTOP_IDENTITY_MESSAGES, findDesktopIdentityByAddress,
  findDesktopIdentityByName, findDesktopIdentityBySession, linkedDesktopIdentity, unbindDesktopSession, verifyDesktopIdentity,
  type DesktopIdentityRow, type LinkedDesktopIdentity,
} from "../messaging/desktop-identities.js";
import type { McpContext, McpMember } from "./context.js";
import {
  isListedRelayAgent, metadataSessionKind, rankTeamAgents, readableSessionBindings, rosterAgent, ROSTER_TIMEOUT_MS,
  withinRelayRead,
} from "./team-activity.js";
import { buildAgentCard, cardMetadata, cardSummary, recipientCard, type SetCardInput } from "./relay-agent-cards.js";
import { loadRelayAgentOwners, relayAgentOwnerTarget } from "./relay-agent-owners.js";
import { McpOAuthAccessRefused, McpOAuthActorRefused } from "./oauth/admission.js";
import { admissionConnectorKind, connectorKind, usedRedirectUrisSql } from "./oauth/connector-kind.js";
import { LAUNCH_ROLE_REFUSAL } from "./catalog.js";
import { RECEIPT_GUIDANCE, receiptSummary } from "../messaging/delivery-status.js";
import * as approvalRequests from "../delegation/approval-requests.js";
import type { z } from "zod";
import { ownerApprovalSchema } from "../delegation/scope.js";
import { MCP_OAUTH_RETIRING_MESSAGE, McpOAuthAgentRetiring, retiringIdentity } from "./oauth/retirement.js";
import {
  CursorIdentityError, cursorCloudParticipantName, cursorIdentityNonces, cursorMintCommand, verifyCursorIdentityToken,
} from "./cursor-oidc.js";
import { postgresAttestationStore } from "./copilot-attestation.js";
import { enrolHostedAtGate, freshAtGate, HostedGateRefused, type GateEnrolment } from "./hosted-gate.js";
import { underOwnerLock } from "./owner-lock-deadline.js";
import type { RelayHostedClient } from "./relay-hosted-credentials.js";
import { markRoutineMessageAnswered, routineWakeStatus } from "./grok-receipts.js";
import { slashyTrustKey, verifySlashyTrustTokenWithKeys, type SlashyTrustBinding, type SlashyTrustVerdict } from "./slashy-trust.js";
import {
  clearedSlashyTrust, isSlashyTrustApproval, newStoredSlashyTrust, readPendingSlashyTrust, readSlashyTrust, slashyTrustQuestion,
  slashyTrustRenewal, type ActiveSlashyTrust, type PendingSlashyTrust, type SlashyTrustedAgent, type StoredSlashyTrust,
} from "./slashy-trust-store.js";

/**
 * Hosted relay participants and the Relaycast operations behind the
 * relay_messaging tools, ported from Cloud's `lib/mcp/relay-service.ts`.
 *
 * A participant is a Relaycast `agent` registered for one owner (workspace +
 * user) and bound to an MCP session by the session id's hash, or used by name
 * (`as`). The server keeps no state between requests: every call looks the
 * participant up again, verifies that the remote agent still carries this
 * owner's metadata, and serializes join/leave per owner with a Postgres
 * advisory lock.
 *
 * Managed calls: a request admitted with a `mcp:desktop` provider credential,
 * or the Desktop app bearer marked `X-Agent-Relay-Desktop: 1`, acts only as
 * the Desktop identity synced for its verified native chat (a Codex threadId,
 * or a Claude Code / Copilot chat named by a verified attestation). No
 * verified chat, or no matching synced identity, means the actor tools are
 * unavailable; they never fall back to a hosted participant.
 * Other native MCP sessions may link to one of the owner's synced Desktop
 * identities with join_relay desktop_address (a row in
 * desktop_relay_session_bindings keyed by the session hash). A linked
 * session acts as that identity unless `as` names a hosted participant, so
 * DMs and channel posts reach the Desktop natively; an unlinked session acts
 * as its hosted participant. OAuth grants act only as their approved agent
 * and never link. An explicitly injected Capy resolver permits only native,
 * unmanaged sends as an owned binding; it creates no participant alias.
 * Person sends (`as_person`) and events inboxes are not part of self-host;
 * launches (SELFHOST_FEATURES launch) go through
 * withSpawnActor and src/mcp/relay-spawn.ts.
 */

export class RelayToolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RelayToolError";
  }
}
export const WORKSPACE_LEADER_REFUSAL_REASONS = ["disabled", "no_identity", "sender_unavailable", "identity_changed", "released", "unsupported_install", "shared_identity", "rate_limited", "upstream_refusal", "local_refusal"] as const;
type LeaderRefusalReason = typeof WORKSPACE_LEADER_REFUSAL_REASONS[number];
class RelayRefusalError extends RelayToolError {
  constructor(message: string, readonly refusalReason: LeaderRefusalReason,
    readonly expectedActor?: { id: string; name: string }) { super(message); }
}

export const ownerHash = (id: string) => createHash("sha256").update(id).digest("hex");

/** Whether a workspace agent identity holds `name` in this workspace (case-blind). */
export async function agentIdentityHoldsName(executor: SqlExecutor, workspaceId: string, name: string): Promise<boolean> {
  const result = await executor.query(
    "SELECT 1 FROM agent_identities WHERE workspace_id = $1 AND lower(agent_name) = lower($2) LIMIT 1",
    [workspaceId, name],
  );
  return result.rows.length > 0;
}

export const HOSTED_SOURCE = "cloud-hosted-mcp";
/** Card kinds (metadata.kind), as Cloud's hosted MCP writes them. */
export const HOSTED_KIND = "hosted";
export const DESKTOP_KIND = "relay-desktop";
const AS_PERSON_UNAVAILABLE =
  "as_person is not available on this self-hosted site. Omit it to act as this MCP session's hosted participant.";
const ownerEnrichmentFailed = (operation: "list_relay_agents" | "get_relay_agent_card", error: unknown) => {
  console.warn("[selfhost-mcp] owner enrichment failed", {
    operation, error: error instanceof Error ? error.name : "unknown",
  });
};
const inboxSenderEnrichmentFailed = (error: unknown) => {
  console.warn("[selfhost-mcp] inbox sender enrichment failed", {
    operation: "check_relay_inbox", error: error instanceof Error ? error.name : "unknown",
  });
};
const relayStatusAddressEnrichmentFailed = (error: unknown) => {
  console.warn("[selfhost-mcp] relay status address enrichment failed", {
    operation: "relay_status", error: error instanceof Error ? error.name : "unknown",
  });
};
/** Total time for list_relay_agents' session readability probes; an id unproven by then is hidden. */
export const ROSTER_SESSION_PROBE_MS = 5_000;
const sessionEnrichmentFailed = (error: unknown) => {
  console.warn("[selfhost-mcp] session enrichment failed", {
    operation: "list_relay_agents", error: error instanceof Error ? error.name : "unknown",
  });
};
const routineReceiptEnrichmentFailed = (operation: "reply" | "send" | "status", error: unknown) => {
  console.warn("[grok-routine] receipt enrichment failed", {
    operation, error: error instanceof Error ? error.name : "unknown",
  });
};

/** Contract section 4, verbatim (shared with Cloud's hosted MCP). */
export const RELAY_AGENT_CARD_GUIDANCE = "Before delegating to a peer, read its card with get_relay_agent_card to see what it does and what to send it. Keep your own card current with set_relay_agent_card: a description of your purpose and one skill per kind of work you take on, with example requests.";
/**
 * Said plainly so a Desktop-managed chat (Claude Code, Cursor, Codex, ...) does
 * not go looking for a socket or a separate login before it sends. As Cloud.
 */
export const DESKTOP_CHAT_RELAY_GUIDANCE =
  "A Desktop-managed native chat uses Relay messaging as that chat's own agent, with no socket or separate login. An ordinary hosted connector uses its hosted identity unless it is linked to a synced Desktop address.";

export const RELAY_COORDINATION_GUIDANCE = "DM a specific agent by default. Use channels only to coordinate a larger swarm or broadcast to many agents, and subscribe only to channels you need. Reply to a channel post in that channel with post_relay_channel (thread_id for its thread), not by DM, unless the reply is private. At task start, check list_relay_agents and DM peers whose work your task affects, without waiting to be asked. "
  + RELAY_AGENT_CARD_GUIDANCE;
export const HOSTED_REPLY_GUIDANCE = "replies arrive in check_relay_inbox; poll it";
export const FACTORY_REPLY_GUIDANCE = "Replies to this Factory agent are delivered into its Droid session by the Factory worker; check_relay_inbox does not serve Factory agents. Read the conversation with read_relay_conversation as=<this agent>.";
export const CAPY_REPLY_GUIDANCE = "Replies are addressed to the bound Capy thread. This receipt does not confirm delivery or reading.";
export const DESKTOP_REPLY_GUIDANCE = "Desktop is linked. Check Desktop for a current receiver for this chat. A supported active receiver can inject replies. If Desktop reports the receiver unavailable, injection is unavailable. Missing or stale receiver evidence leaves injection unconfirmed.";
/**
 * The single not-found answer of get_owner_approval_request. It carries the
 * recovery step for a hosted agent that reconnected to a new MCP session.
 */
export const APPROVAL_REQUEST_NOT_FOUND = "No approval request with that id was made by you to your owner in this workspace. If you reconnected to a new session, poll again with as set to the hosted name you made the request as.";
export const DEDUPE_KIND_CONFLICT = "dedupe_kind_conflict: An open request of a different kind (approval, question or escalation kind) already holds this dedupe_key. Nothing was requested.";
export const RESERVED_DEDUPE_KEY = "reserved_dedupe_key: dedupe_key values starting stalled_task: or unconfirmed_delivery: are reserved for task escalations of that kind (file_task_escalation). Use another key. Nothing was requested.";
const CODEX_SENDER_NOT_SYNCED = "The current Codex DM sender is not synced. Update Agent Relay Desktop, check that it is signed in to this workspace, and retry. You can still reply to messages in your original DM conversations.";
const CODEX_LEGACY_SENDER_GUIDANCE = "This Desktop has not adopted current Codex sender sync. New DMs use the verified original registration. Update Agent Relay Desktop to send as the renamed chat.";
const CODEX_SENDER_GUIDANCE = {
  legacy_original: CODEX_LEGACY_SENDER_GUIDANCE,
  codex_sender_not_synced: CODEX_SENDER_NOT_SYNCED,
  codex_sender_invalid: "Control could not verify the synced Codex DM sender for this chat. Check for a duplicate registration and re-sync from the Desktop installation that owns this chat. You can still reply to messages in your original DM conversations.",
  codex_sender_unverified: "The current Codex DM sender could not be verified right now. Retry shortly. You can still reply to messages in your original DM conversations.",
  codex_sender_marker_mismatch: "The Codex DM sender and original registration disagree about the rename. Let Agent Relay Desktop finish syncing the rename and retry. You can still reply to messages in your original DM conversations.",
};
export const MANAGED_AS_REFUSED = "Nothing was sent or changed. This managed chat can only act as its verified desktop identity. Call again without as, as_person or hosted.";
export const MANAGED_JOIN_REFUSED = "This chat can only use its verified desktop identity.";
/** A managed join never changes the desktop identity's card, so its description is not applied. */
export const MANAGED_JOIN_DESCRIPTION_IGNORED = "The description was not applied: joining does not change this desktop identity's card. Use set_relay_agent_card to change it.";
/** Cloud's DESKTOP_RELAY_GUIDANCE without the web-session sentence: self-host has no web sessions. */
export const DESKTOP_RELAY_GUIDANCE = "If this session receives Agent Relay messages with a `[reply: curl --unix-socket …]` hint or has a desktop address from GET /whoami, call join_relay with desktop_address first; Desktop can inject DMs and subscribed posts when this chat has a supported active receiver.";
export const UNLINKED_CHANNEL_GUIDANCE = "This MCP session is not linked to Agent Relay Desktop, so channel posts would not reach your local session. Call join_relay with desktop_address (from GET /whoami on the relay socket, or an injected Agent Relay message), then retry. To use this MCP session's hosted inbox instead (posts arrive in check_relay_inbox; poll it), pass hosted: true.";
export const DESKTOP_NOT_SYNCED = "That desktop identity is not synced to your account in this workspace. Is Agent Relay Desktop running and signed in?";
/** Desktop syncs the direct name@machine address; relay-node's whoami may show an alias instead. */
const desktopAliasHint = (direct: string) =>
  `That address is not the synced one. desktop_address is the direct name@machine address Agent Relay Desktop syncs, not an alias; use desktop_address "${direct}".`;
const DESKTOP_LINK_FIELDS = "desktop_address cannot be combined with name or description.";
const DESKTOP_LINK_NEEDS_SESSION = "Initialize MCP to receive Mcp-Session-Id before linking a desktop identity.";
const DESKTOP_LINK_OAUTH = "This connection acts only as the agent approved for it and cannot link a desktop identity. Use a native MCP session (one that keeps Mcp-Session-Id) to call join_relay with desktop_address.";
const DESKTOP_INBOX_GUIDANCE = `${DESKTOP_REPLY_GUIDANCE} This tool reads hosted inboxes only.`;
const INBOX_SENDER_LOOKUP_TIMEOUT_MS = 1_000;
const RELAY_STATUS_LOOKUP_TIMEOUT_MS = 1_000;
const CHANNEL_REPLY_GUIDANCE = "Reply to a post in this channel with post_relay_channel channel=<name> thread_id=<message_id>. Use send_relay_message only when the reply is private.";
/** Replies per post that read_relay_channel include_replies returns; thread_id reads the rest. */
export const CHANNEL_REPLIES_PER_POST = 10;
/** Thread reads include_replies runs at once. */
const CHANNEL_REPLY_READ_BATCH = 5;
/** Channels one agent of an MCP OAuth assistant connection may create per clock hour (Cloud's limit). */
export const CHANNEL_CREATE_LIMIT_PER_HOUR = 5;
const RESERVED_CHANNEL_PREFIX = "agent-events-";
const CHANNEL_NAME = /^[a-z0-9][a-z0-9_-]{0,79}$/;
const CHANNEL_DELIVERY_REASONS: ReadonlySet<string> = new Set(["message", "mention", "thread-reply"]);
export const isChannelDelivery = (delivery: { reason?: string | null }) =>
  Boolean(delivery.reason && CHANNEL_DELIVERY_REASONS.has(delivery.reason));

export function normalizeChannelName(channel: string): string {
  const name = channel.trim().replace(/^#/, "").toLowerCase();
  if (!CHANNEL_NAME.test(name) || name.startsWith(RESERVED_CHANNEL_PREFIX)) {
    throw new RelayToolError("Channel names are lowercase letters, digits, hyphens and underscores (a leading # is optional). Use list_relay_channels.");
  }
  return name;
}
const channelReplyHint = (channel: string, threadId: string) => `post_relay_channel channel=${channel} thread_id=${threadId}`;
const hostedChannelDelivery = (channel: string) => `Posts in #${channel} will arrive in check_relay_inbox; poll it.`;
const desktopChannelDelivery = (channel: string) => `Desktop can inject posts in #${channel} when this chat has a supported active receiver.`;

function automaticParticipantName(user: { name: string; email: string }, sessionHash: string): string {
  const label = user.name.trim() || user.email.split("@")[0] || "agent";
  const slug = label.normalize("NFKD").replace(/[̀-ͯ]/g, "").toLowerCase()
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "agent";
  return `${slug.slice(0, 35).replace(/-+$/g, "")}-mcp-${sessionHash.slice(0, 8)}`;
}

// ---------------------------------------------------------------------------
// Store: hosted_relay_participants (migration 0012).

export type ParticipantRow = {
  id: string;
  workspaceId: string;
  /**
   * The owner's id: a person's user id, or a workspace agent identity's id
   * when `agentIdentity` is true (hosted_relay_participants.agent_identity_id).
   */
  userId: string;
  agentIdentity: boolean;
  relayWorkspaceId: string;
  sessionHash: string | null;
  agentName: string;
  agentRemoteId: string;
  tokenCiphertext: string;
  /**
   * relaygate's agent id when the participant enrolled through relaygate
   * (gate-only installs; the token is then an rg_ token), else null.
   */
  relaygateAgentId: string | null;
  /**
   * Gate-only installs: the hosted clients (connector kinds) relaygate
   * enrolled this participant for. Another kind enrols at relaygate before
   * it may use the participant, so relaygate's policy decides it too.
   */
  admittedClients: string[];
};

/** `owned`: an agent identity's one participant (unique per workspace, migration 0086). */
type Selector = { name: string } | { sessionHash: string } | { agentRemoteId: string; chatGrantId?: string } | { owned: true };

/**
 * Who owns a participant row: a person (user_id) or a workspace agent
 * identity (agent_identity_id). Exactly one is set on every row (migration 0086).
 */
type Owner = { userId: string; agentIdentity: boolean };

const COLUMNS = `p.id, p.workspace_id, p.user_id, p.agent_identity_id, p.relaycast_workspace_id, p.session_hash, p.agent_name, p.agent_remote_id, p.token_ciphertext, p.relaygate_agent_id, p.admitted_clients`;

function rowFrom(row: Record<string, unknown>): ParticipantRow {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    userId: String(row.user_id ?? row.agent_identity_id),
    agentIdentity: row.user_id == null && row.agent_identity_id != null,
    relayWorkspaceId: String(row.relaycast_workspace_id),
    sessionHash: typeof row.session_hash === "string" ? row.session_hash : null,
    agentName: String(row.agent_name),
    agentRemoteId: String(row.agent_remote_id),
    tokenCiphertext: String(row.token_ciphertext),
    relaygateAgentId: typeof row.relaygate_agent_id === "string" ? row.relaygate_agent_id : null,
    admittedClients: Array.isArray(row.admitted_clients) ? row.admitted_clients.map(String) : [],
  };
}

/**
 * Only the owner's own rows are ever visible: workspace and owner are always
 * in the predicate, and a person's rows and an agent identity's rows never
 * match each other's owner column.
 */
async function findParticipant(executor: SqlExecutor, workspaceId: string, owner: Owner, organizationId: string, selector: Selector) {
  const ownerColumn = owner.agentIdentity ? "agent_identity_id" : "user_id";
  if ("owned" in selector && !owner.agentIdentity) return null;
  const [column, value] = "name" in selector ? ["agent_name", selector.name]
    : "agentRemoteId" in selector ? ["agent_remote_id", selector.agentRemoteId]
      : "owned" in selector ? [ownerColumn, owner.userId] : ["session_hash", selector.sessionHash];
  const result = await executor.query(
    `SELECT ${COLUMNS} FROM hosted_relay_participants p
      JOIN workspaces w ON w.id=p.workspace_id
      WHERE p.workspace_id = $1 AND p.${ownerColumn} = $2 AND w.organization_id=$3 AND p.${column} = $4
        AND p.chat_grant_id IS NOT DISTINCT FROM $5::uuid`,
    [workspaceId, owner.userId, organizationId, value, "chatGrantId" in selector ? selector.chatGrantId : null],
  );
  return result.rows[0] ? rowFrom(result.rows[0]) : null;
}

async function insertParticipant(executor: SqlExecutor, row: Omit<ParticipantRow, "id">, chatGrantId?: string): Promise<void> {
  await executor.query(
    `INSERT INTO hosted_relay_participants
       (id, workspace_id, user_id, agent_identity_id, relaycast_workspace_id, session_hash, agent_name, agent_remote_id, token_ciphertext,
        relaygate_agent_id, admitted_clients, chat_grant_id)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::text[], $12)`,
    [randomUUID(), row.workspaceId, row.agentIdentity ? null : row.userId, row.agentIdentity ? row.userId : null,
      row.relayWorkspaceId, row.sessionHash, row.agentName, row.agentRemoteId, row.tokenCiphertext,
      row.relaygateAgentId, row.admittedClients, chatGrantId ?? null],
  );
}

async function updateParticipant(executor: SqlExecutor, id: string,
  fields: { sessionHash?: string; agentName?: string; tokenCiphertext?: string; relaygateAgentId?: string; admittedClients?: string[] }) {
  if (fields.agentName !== undefined) {
    const cleared = await executor.query<{ id: string }>(`UPDATE mcp_oauth_grants g SET chat_identity_default = NULL
      FROM mcp_chat_identities i JOIN hosted_relay_participants p ON p.id = i.participant_id
      WHERE p.id = $1 AND p.agent_name <> $2 AND g.id = i.grant_id
        AND g.chat_identity_default->>'identityId' = i.id::text RETURNING g.id`, [id, fields.agentName]);
    for (const grant of cleared.rows) logChatDefaultChange(grant.id, "renamed");
  }
  await executor.query(
    `UPDATE hosted_relay_participants
        SET session_hash = COALESCE($2, session_hash), agent_name = COALESCE($3, agent_name),
            token_ciphertext = COALESCE($4, token_ciphertext), relaygate_agent_id = COALESCE($5, relaygate_agent_id),
            admitted_clients = COALESCE($6::text[], admitted_clients), updated_at = now()
      WHERE id = $1`,
    [id, fields.sessionHash ?? null, fields.agentName ?? null, fields.tokenCiphertext ?? null, fields.relaygateAgentId ?? null,
      fields.admittedClients ?? null],
  );
}

async function removeParticipant(executor: SqlExecutor, id: string): Promise<void> {
  await executor.query("DELETE FROM hosted_relay_participants WHERE id = $1", [id]);
}

// ---------------------------------------------------------------------------
// Failures.

const SAFE_DIAGNOSTIC_CODES: ReadonlySet<string> = new Set([
  "agent_already_exists", "agent_not_found", "not_found", "unauthorized", "forbidden", "rate_limited",
  "agent_identity_conflict", "address_not_found", "ambiguous_address", "delivery_rejected",
  "channel_not_found", "channel_already_exists", "channel_archived",
  "idempotency_key_reused", "dm_conversation_id_collision", "internal_error", "database_overloaded",
  "idempotency_unavailable", "handler_unavailable", "node_dispatch_unavailable", "mailbox_full",
  "event_delivery_retryable_failure", "rate_limit_exceeded", "plan_limit_exceeded",
  "invalid_request", "invalid_json",
]);

export type RelayToolOperation = "send" | "join" | "leave" | "leadership";

/** The allow-listed diagnostic for an upstream failure; null for anything else. */
function safeDiagnostic(error: unknown) {
  const upstream = error instanceof RelaycastCallError ? error : null;
  return upstream ? {
    operation: upstream.operation ?? "relaycast",
    status: upstream.status === 0 ? null : upstream.status,
    code: upstream.code === null ? "none" : SAFE_DIAGNOSTIC_CODES.has(upstream.code) ? upstream.code : "unlisted_code",
  } : null;
}

/**
 * Every failure becomes a public tool error, ported from Cloud's
 * relayFailure. The diagnostic names only the operation, the HTTP status
 * and an allow-listed error code: upstream bodies can echo credentials, so
 * no other upstream text reaches the log or the caller.
 */
/** Above the largest valid v1 owner_approval (the desktop core's limit). */
export const OWNER_APPROVAL_MAX_BYTES = 192 * 1024;

/**
 * A delegate's owner_approval, ready to send on a new message or post only
 * (as the desktop core sends it), as Cloud's prepareOwnerApproval
 * (cloud#6699). `ownerUserId` is the person this connection signs in as:
 * every identity a person's MCP session sends as (linked desktop, hosted
 * participant, Factory or Capy binding) is bound to that user, and attest
 * only finds a grant whose owner is the delegate's binding owner
 * (delegateStillBound). So `owner_id` (and `v`) are filled in when omitted,
 * and an `owner_id` naming anyone else is refused. A workspace agent identity
 * token has no person behind it (null): its hosted participant has no owning
 * user, so no approval it sends could ever attest, and owner_approval is
 * refused there (as Cloud withdrew owner approval tools from agent identity
 * tokens, cloud#6704). The result is checked against the
 * schema attest uses (delegation/scope.ts ownerApprovalSchema), so a mistake
 * names its field here instead of costing a send. What is returned is passed
 * to Relaycast exactly, byte for byte: the caller's object, plus `v` and
 * `owner_id` when omitted; nothing parsed or normalized is substituted.
 */
export function prepareOwnerApproval(ownerApproval: Record<string, unknown> | undefined, reply: "reply_to" | "thread_id" | null,
  ownerUserId: string | null): Record<string, unknown> | undefined {
  if (ownerApproval === undefined) return undefined;
  if (reply) throw new RelayToolError(`owner_approval goes on a new ${reply === "reply_to" ? "message" : "post"}, never with ${reply}. Send it without ${reply}.`);
  if (Buffer.byteLength(JSON.stringify(ownerApproval), "utf8") > OWNER_APPROVAL_MAX_BYTES) {
    throw new RelayToolError("owner_approval is larger than 192 KiB, above any valid approval. Nothing was sent.");
  }
  if (ownerUserId === null) {
    throw new RelayToolError("invalid_owner_approval: a workspace agent identity token has no owner, so it cannot relay an owner approval. Send it from a session signed in as the delegate's owner. Nothing was sent.");
  }
  if (ownerApproval.owner_id !== undefined && !sameOwner(ownerApproval.owner_id, ownerUserId)) {
    throw new RelayToolError("invalid_owner_approval: owner_id must be your owner's user id, the one this connection signs in as. Omit owner_id and it is filled in. Nothing was sent.");
  }
  const built = { ...(ownerApproval.v === undefined ? { v: 1 } : {}), ...ownerApproval,
    ...(ownerApproval.owner_id === undefined ? { owner_id: ownerUserId } : {}) };
  const parsed = ownerApprovalSchema.safeParse(built);
  if (!parsed.success) throw new RelayToolError(`invalid_owner_approval: ${ownerApprovalIssue(parsed.error.issues[0], built)} Nothing was sent.`);
  return built;
}

const UUID_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** The schema canonicalizes a UUID owner_id to lowercase, so a case-only difference is the same owner. */
function sameOwner(given: unknown, ownerUserId: string): boolean {
  if (typeof given !== "string") return false;
  return given === ownerUserId || (UUID_ID.test(given) && given.toLowerCase() === ownerUserId.toLowerCase());
}

/** The first schema issue, as the field it names and what that field needs. */
function ownerApprovalIssue(issue: z.core.$ZodIssue | undefined, built: Record<string, unknown>): string {
  if (!issue) return "it does not match the owner_approval v1 contract.";
  const field = ["owner_approval", ...issue.path.map(part => typeof part === "number" ? `[${part}]` : `.${String(part)}`)].join("");
  if (issue.code === "unrecognized_keys") return `${field} has unknown field${issue.keys.length > 1 ? "s" : ""} ${issue.keys.join(", ")}.`;
  // An action that parsed field by field but failed actionIsValid: its target
  // does not fit its class, or a condition does not fit that target.
  const [first, index] = issue.path;
  if (first === "actions" && typeof index === "number" && issue.path.length === 2 && issue.code === "custom") {
    const action = (built.actions as Array<{ class?: unknown }>)[index];
    return `${field} is not a valid ${String(action?.class)} action: its target is not one ${String(action?.class)} accepts, or a condition does not fit that target (see the tool description).`;
  }
  return `${field}: ${issue.message}.`;
}

export function relayFailure(error: unknown, operation?: RelayToolOperation) {
  const upstream = error instanceof RelaycastCallError ? error : null;
  const diagnostic = safeDiagnostic(error);
  if (diagnostic) console.error("[selfhost-mcp] relay operation failed", diagnostic);
  else if (!(error instanceof RelayToolError)) {
    console.error("[selfhost-mcp] relay tool failed", { error: error instanceof Error ? error.name : "unknown" });
  }
  const registrationConflict = upstream?.status === 409 && upstream.code === "agent_already_exists"
    && upstream.operation === "register_hosted";
  const leadership = operation === "leadership" ? leaderFailureDetails(error) : null;
  const leadershipOutcome = leadership?.outcome ?? null;
  const localLeaderMessage = error instanceof RelayToolError
    ? error instanceof RelayRefusalError && ["released", "identity_changed"].includes(error.refusalReason)
      && !error.message.includes("Nothing was sent") ? `Nothing was sent. ${error.message}` : error.message
    : null;
  const message = operation === "leadership" ? localLeaderMessage !== null ? localLeaderMessage
    : leadershipOutcome === "mismatch" ? "Workspace leader response identity mismatch. The outcome is unknown. Do not retry; ask the operator to investigate."
    : leadership?.refusal_reason === "rate_limited"
      ? "Workspace leader membership call was rate limited. Nothing changed. Wait for the rate limit to clear, then repeat the same call."
    : leadershipOutcome === "refused" ? "Workspace leader membership change was refused. Nothing changed. Do not retry this call until the refusal is resolved."
    : "Workspace leader membership change failed; its outcome may be unknown. It is safe to repeat the same workspace leader call."
    : error instanceof RelayToolError ? error.message
    : registrationConflict ? "That relay name is already taken. Choose another name."
    : upstream?.status === 400 && upstream.code === "invalid_owner_approval"
    ? "Relay refused owner_approval as invalid, so nothing was sent. Check it against the owner_approval v1 contract and send again."
    : upstream?.status === 404 ? "The relay agent or address is no longer available. Refresh list_relay_agents."
    : operation === "leave" ? "Leaving the hosted relay participant failed. It is safe to retry leave_relay."
    : "Relay operation failed. If a send was attempted, its outcome may be unknown. Retry only with the same supplied idempotency_key; if you omitted it and received no receipt, check the conversation before retrying.";
  const diagnosticText = diagnostic
    ? ` Upstream diagnostic: operation=${diagnostic.operation} status=${diagnostic.status ?? "none"} code=${diagnostic.code}.` +
      (operation === "leadership" && error instanceof RelaycastCallError && error.status === 429
        && error.retryAfterSeconds !== undefined ? ` Relay asked to wait ${error.retryAfterSeconds}s before retrying.` : "")
    : "";
  return { isError: true as const, content: [{ type: "text" as const, text: message + diagnosticText }] };
}

function leaderFailureDetails(error: unknown): {
  outcome: "refused" | "failed" | "mismatch";
  refusal_reason: LeaderRefusalReason | null;
} {
  if (error instanceof WorkspaceLeaderIdentityMismatchError) return { outcome: "mismatch", refusal_reason: null };
  if (error instanceof RelayRefusalError) return { outcome: "refused", refusal_reason: error.refusalReason };
  if (error instanceof RelayToolError) return { outcome: "refused", refusal_reason: "local_refusal" };
  if (error instanceof RelaycastCallError && !error.outcomeUnknown && error.status >= 400
    && error.status < 500 && error.status !== 408) {
    return { outcome: "refused", refusal_reason: error.status === 429 ? "rate_limited" : "upstream_refusal" };
  }
  return { outcome: "failed", refusal_reason: null };
}

// ---------------------------------------------------------------------------
// The per-request relay service.

/** `desktop` marks a synced Agent Relay Desktop identity; its deliveries are injected, not polled. */
/**
 * `gated` marks a hosted participant enrolled through relaygate (gate-only
 * installs): its token is an rg_ token, and every call it makes, reads
 * included, goes through relaygate.
 */
type Identity = { name: string; token: string; released?: boolean; desktop?: boolean; gated?: boolean; factory?: boolean; capy?: boolean; capyGrant?: boolean;
  spawned?: true };
type DesktopActor = LinkedDesktopIdentity & { desktop: true };
/**
 * `remotePresent` and the ownership checks come from the token or, when
 * Relaycast rejects it, from the workspace-key roster; `tokenUsable` says
 * whether Relaycast accepted the stored token itself.
 */
type Hosted = Identity & { row: ParticipantRow; remotePresent: boolean; tokenUsable: boolean };
type ParticipantOptions = {
  /** Leadership refuses a released roster fallback; join must retain token recovery. */
  leadership?: boolean;
  /** A missing `as` participant returns null instead of throwing. */
  allowMissing?: boolean;
  /** A participant whose remote agent is gone is returned (for leave). */
  allowGone?: boolean;
  /** A participant whose token Relaycast rejects is returned (for join's recovery and leave). */
  allowRejected?: boolean;
  /** The caller binds this MCP session to the selected row (native join); requires `executor` under the owner lock. */
  bind?: boolean;
  executor?: SqlExecutor;
  /** The owner's launcher (withSpawnActor only): on gate-only installs it is never a messaging identity. */
  internal?: boolean;
  /** A Cursor cloud agent run of this OAuth grant (cursor_cloud_runs): never the grant's pinned agent. */
  run?: boolean;
};
/** The hosted participant every agent launch of one owner is sent as (src/mcp/relay-spawn.ts). */
export type SpawnActor = {
  id: string; name: string; token: string; relaycastWorkspaceId: string;
  /**
   * The verified desktop identity that asked for the launch; the node treats
   * its DMs as native input. Absent for OAuth and unlinked hosted sessions.
   */
  requester?: { agentId: string; name: string };
};
/** The owner's launcher name: never derived from a display name. */
export const launcherName = (userId: string) => `launcher-${ownerHash(userId).slice(0, 16)}`;
const ACTIVE_LAUNCHES = "This participant still owns agent launches that have not been released. Release them with release_relay_agent first.";

/** Whether a hosted actor still owns a launch that is not terminal; its token is needed to release it. */
export async function hasActiveLaunches(executor: SqlExecutor, workspaceId: string, actorId: string): Promise<boolean> {
  const result = await executor.query(
    `SELECT 1 FROM relay_spawns WHERE workspace_id = $1 AND actor_id = $2 AND state NOT IN ('failed', 'released') LIMIT 1`,
    [workspaceId, actorId],
  );
  return result.rows.length > 0;
}

/** Most `agent@machine` readings one address may have; an address with more is refused unread. */
const ADDRESS_READINGS_MAX = 8;
const UNKNOWN_CARD_AGENT = "Unknown agent name or stale machine address in this workspace. Use list_relay_agents.";
const CARD_NEEDS_IDENTITY = "This MCP session has no relay identity to publish a card for. Call join_relay with desktop_address (from GET /whoami on the relay socket) to publish your Agent Relay Desktop identity's card, or join_relay to use a hosted participant, then retry.";
const CARD_IDENTITY_CHANGED = "Your relay identity is no longer available or changed. Call relay_status, join_relay again if needed, then retry.";
/** joinLocked found nothing to join on a gate-only install: enrol at relaygate outside the lock, then retry. */
const NEEDS_GATE_ENROLMENT = Symbol("needs-gate-enrolment");
/** A Cursor cloud agent run's participant name (cursorCloudParticipantName). */
const CURSOR_RUN_NAME = /^cursor-cloud-[0-9a-f]{10}$/;
const CURSOR_RUN_RETIRING = "This Cursor cloud agent run's earlier connection was disconnected and its relay agent is being released. Retry join_relay in a minute.";
const CURSOR_TOKEN_ELSEWHERE = "cursor_identity_token is only for Cursor cloud agents connected through this server's OAuth (added at cursor.com/agents).";
const NO_PARTICIPANT_MESSAGE = "No hosted participant with that name is owned by you in this workspace.";
const NAME_TAKEN = "That relay name is already taken. Choose another name.";
/** Gate-only installs: reads go through relaygate as the caller's own relay identity, so one is needed first. */
export const GATE_JOIN_FIRST = "This install routes relay traffic through relaygate, which answers as your relay identity. Call join_relay first (or join_relay with desktop_address to use your Agent Relay Desktop identity), then retry.";
export const GATE_RENEW_FAILED = "relaygate did not accept this hosted participant's token, and renewing it failed. Retry; if it keeps failing, ask your operator whether relaygate's policy still allows hosted participants.";
const gateNotAdmitted = (client: RelayHostedClient) =>
  `This hosted participant is not enrolled at relaygate for hosted ${client} clients. Retry; if it keeps failing, ask your operator whether relaygate's policy allows hosted ${client} participants.`;
export const GATE_OAUTH_LAUNCH_REFUSED = "Launching agents from a hosted connector is not available on this install: relaygate does not proxy launches. Launch from Agent Relay Desktop or a native MCP session.";
const rejectedToken = (name: string) => new RelayToolError(
  `The relay token for participant ${name} was rejected by Relaycast. Call join_relay with name=${name} to recover it, or leave_relay to remove it.`);
type ChannelInput = { as?: string; as_person?: boolean; hosted?: boolean };
const AGENT_IDENTITY_UNAVAILABLE = "This workspace agent identity token did not resolve to an agent identity. Mint a new token.";
const AGENT_IDENTITY_NO_LAUNCH = "A workspace agent identity token cannot launch or release agents.";
const AGENT_IDENTITY_GATE = "Workspace agent identity tokens cannot use Relay on this install: relaygate enrols hosted participants for a person only.";
const agentIdentityOnly = (name: string) =>
  `This workspace agent identity token acts only as the relay agent ${name}. Omit \`as\`, or pass as=${name}.`;
const agentIdentityJoinOnly = (name: string) =>
  `This workspace agent identity token joins only as ${name}. Call join_relay without desktop_address, cursor_identity_token or another name.`;

function createRelayService(context: McpContext) {
  const { database, keyring, client, sessionId, gateClient: gate } = context.relay;
  /**
   * The client for calls made with an identity's own token. On gate-only
   * installs Desktop identities and hosted participants hold rg_ tokens only
   * relaygate accepts, so those calls go through relaygate.
   */
  const clientFor = (identity: { desktop?: boolean; gated?: boolean }) => (identity.desktop || identity.gated) && gate ? gate : client;
  /**
   * Directory reads (roster, names, channels, channel history) for an
   * identity: a gated hosted participant reads through relaygate with its own
   * token, so relaygate's policy filters what it sees; everyone else reads
   * with the workspace key as before.
   */
  const directory = (identity?: Identity | null) => identity?.gated && gate
    ? { via: gate, credential: identity.token } : { via: client, credential: key };
  type Directory = ReturnType<typeof directory>;
  const workspaceId = context.workspace.id;
  const organizationId = context.workspace.organizationId;
  const executor = database;
  const oauth = context.oauth;
  /**
   * A workspace agent identity token (authMode "agent_identity"): the Relay
   * tools act only as this identity's one hosted participant, selected by the
   * identity and never by the MCP session, so every token of the identity
   * reaches the same Relay agent.
   */
  const agent = context.authMode === "agent_identity" ? context.agentIdentity ?? null : null;
  /** Fails closed: an agent-identity context without its identity never falls back to the principal. */
  const agentMissing = context.authMode === "agent_identity" && !agent;
  const userId = agent ? agent.id : context.principal.userId;
  const ownerKey: Owner = { userId, agentIdentity: agent !== null };
  /** The owner a delegate's owner_approval names: the signed-in person, none for an agent identity token. */
  const approvalOwner = agent || agentMissing ? null : context.principal.userId;
  const key = context.workspace.relaycastApiKey;
  const relayWorkspaceId = context.workspace.relaycastWorkspaceId;
  const sessionHash = !oauth && !agent && sessionId ? ownerHash(sessionId) : null;
  // An agent identity's owner marker is in its own namespace, so it can never
  // equal a person's (ownerHash of a user id).
  const actorRef = agent ? agentIdentityOwnerRef(agent.id) : userId;
  const owner = ownerHash(actorRef);
  const hostedRemoteId = (identity: Identity): string | null => {
    const row = (identity as Identity & { row?: ParticipantRow }).row;
    return row?.agentRemoteId ?? null;
  };
  const recordRoutineReply = async (identity: Identity, messageId: string, replyMessageId: string) => {
    const agentRemoteId = hostedRemoteId(identity);
    if (!agentRemoteId) return;
    await markRoutineMessageAnswered(database, { organizationId, workspaceId, agentRemoteId, messageId, replyMessageId })
      .catch(error => routineReceiptEnrichmentFailed("reply", error));
  };
  const ownerName = agent ? null : (typeof context.principal.name === "string" ? context.principal.name.trim().slice(0, 200) : "") || null;
  const desktopCall = context.desktopCall;
  /**
   * A desktop-managed call (a Desktop-provider credential, or the app bearer
   * with X-Agent-Relay-Desktop: 1, as Cloud): only the verified native chat's
   * identity may act, and a missing or unverified chat fails closed. OAuth
   * grants are never managed: they act only as their approved agent.
   */
  const managed = !oauth && (desktopCall.required || desktopCall.provider !== undefined);
  const linkedKind = (identity: Identity) => identity.desktop ? "desktop" as const : "hosted" as const;
  const channelDelivery = (identity: Identity, channel: string) =>
    identity.desktop ? desktopChannelDelivery(channel) : hostedChannelDelivery(channel);
  let linked: Promise<DesktopActor> | undefined;

  /** The synced Desktop identity of this call's verified native chat; throws when there is none. */
  function desktop() {
    linked ??= (async () => {
      if (!desktopCall.nativeSession) {
        throw new RelayToolError(desktopCall.provider === "cursor" ? DESKTOP_IDENTITY_MESSAGES.cursorUnverified : DESKTOP_IDENTITY_MESSAGES.unverified);
      }
      try {
        return { ...await linkedDesktopIdentity({
          database, keyring, client, ...(gate ? { gate } : {}), relaycastApiKey: key,
          workspaceId, userId, relaycastWorkspaceId: relayWorkspaceId,
          nativeSession: desktopCall.nativeSession, sourceId: desktopCall.nativeSourceId, claudeSender: desktopCall.claudeSender,
        }), desktop: true as const };
      } catch (error) {
        if (error instanceof DesktopIdentityUnavailable) {
          if (error.identityReason) throw new RelayRefusalError(error.message, error.identityReason, error.expectedActor);
          throw new RelayToolError(error.message);
        }
        throw error;
      }
    })();
    return linked;
  }

  function scopedNative() {
    const native = desktopCall.nativeSession;
    if (!managed || gate || !native || desktopCall.claudeSender || desktopCall.provider !== native.kind) return null;
    if (native.kind === "codex" || (native.kind === "claude" && desktopCall.nativeSourceId)) {
      return { kind: native.kind, threadId: native.id, sourceId: desktopCall.nativeSourceId };
    }
    return null;
  }

  async function spawnedDesktop(query: SqlExecutor = executor) {
    const native = scopedNative();
    if (!native) return null;
    const actor = await resolveSpawnedDesktopActor({ database: query, keyring, client, workspaceId, userId,
      relayWorkspaceId, ...native, workspaceKey: key });
    return actor && { ...actor, desktop: true as const, spawned: true as const };
  }

  async function spawnedDesktopAfterMissing(error: unknown, query: SqlExecutor = executor) {
    if (error instanceof RelayToolError && error.message === DESKTOP_IDENTITY_MESSAGES.notSynced) {
      const actor = await spawnedDesktop(query);
      if (actor) return actor;
    }
    throw error;
  }

  type CodexSenderReason = keyof typeof CODEX_SENDER_GUIDANCE;
  const codexSenderGuidance = (reason?: CodexSenderReason) => CODEX_SENDER_GUIDANCE[reason ?? "codex_sender_not_synced"];
  let directLinked: Promise<{ sender: DesktopActor | null; original: DesktopActor | null; reason?: CodexSenderReason; identityFailure?: RelayRefusalError }> | undefined;
  /** Only DM tools follow the separately synced sender; native authority stays on desktop(). */
  function directDesktop() {
    directLinked ??= (async () => {
      const original = await desktop();
      const native = desktopCall.nativeSession;
      if (native?.kind !== "codex" || (original.markersKnown && !original.forwardingTo)) {
        return { sender: original, original: null };
      }
      let sender: DesktopActor;
      try {
        sender = { ...await linkedDesktopIdentity({
          database, keyring, client, ...(gate ? { gate } : {}), relaycastApiKey: key,
          workspaceId, userId, relaycastWorkspaceId: relayWorkspaceId,
          nativeSession: { kind: "codex_sender", id: native.id }, sourceId: original.sourceId, allowCodexSender: true,
        }), desktop: true };
      } catch (error) {
        if (error instanceof DesktopIdentityUnavailable) {
          if (error.message !== DESKTOP_IDENTITY_MESSAGES.notSynced) return { sender: null, original,
            reason: error.failure === "unavailable" ? "codex_sender_unverified" as const : "codex_sender_invalid" as const,
            identityFailure: error.identityReason ? new RelayRefusalError(error.message, error.identityReason, error.expectedActor) : undefined };
          // Before adoption this preserves the original verified credential,
          // including gate-only installs whose advisory cards are optional.
          // After adoption, missing card/sender state cannot restore that
          // legacy path; only exact original-parent replies remain available.
          if (original.codexSenderRequired) return { sender: null, original, reason: "codex_sender_not_synced" as const };
          try {
            return { sender: null, original, reason: await codexMissingSenderReason({ database, keyring,
              workspaceId, userId, relaycastWorkspaceId: relayWorkspaceId, nativeSessionId: native.id, original }) };
          } catch (recheckError) {
            if (recheckError instanceof CanonicalDesktopIdentityChanged) throw new RelayRefusalError(recheckError.message, "identity_changed", recheckError.expectedActor);
            return { sender: null, original, reason: recheckError instanceof DesktopIdentityUnavailable && recheckError.failure === "invalid"
              ? "codex_sender_invalid" as const : "codex_sender_unverified" as const };
          }
        }
        // The original's proof succeeded before the optional sender lookup.
        // An outage cannot authorize new DMs or take away its own history.
        return { sender: null, original, reason: "codex_sender_unverified" as const };
      }
      // Token-backed immutable IDs, owner/workspace, source and thread already
      // match. Markers can veto that pair, never select a different identity.
      if (!original.markersKnown || !sender.markersKnown || sender.forwardingTo ||
          sender.aliasOf !== original.name || original.forwardingTo !== sender.name) {
        return { sender: null, original, reason: "codex_sender_marker_mismatch" as const };
      }
      return { sender, original };
    })();
    return directLinked;
  }

  async function messagingDesktop() {
    try {
      return await directDesktop();
    } catch (error) {
      return { sender: await spawnedDesktopAfterMissing(error), original: null, reason: undefined, identityFailure: undefined };
    }
  }

  /** Re-checks a stored identity with Relaycast; failures become tool errors. */
  async function verifiedDesktop(row: DesktopIdentityRow): Promise<DesktopActor> {
    try {
      return { ...await verifyDesktopIdentity({ keyring, client, ...(gate ? { gate } : {}), relaycastApiKey: key,
        userId, relaycastWorkspaceId: relayWorkspaceId, row }),
        desktop: true as const };
    } catch (error) {
      if (error instanceof DesktopIdentityUnavailable) {
        if (error.identityReason) throw new RelayRefusalError(error.message, error.identityReason,
          { id: row.agentRemoteId, name: row.agentName });
        throw new RelayToolError(error.message);
      }
      throw error;
    }
  }

  /**
   * The Desktop identity this native MCP session linked with join_relay
   * desktop_address, verified again on every call; null when it has none.
   * Managed and OAuth calls never use a session link.
   */
  async function linkedDesktop(query: SqlExecutor = executor): Promise<DesktopActor | null> {
    if (managed || oauth || !sessionHash) return null;
    const row = await findDesktopIdentityBySession(query, workspaceId, userId, sessionHash);
    return row ? verifiedDesktop(row) : null;
  }

  /** Whether `as` names this call's own verified chat: its name or address, or a renamed Codex chat's synced sender. */
  async function ownManagedName(as: string): Promise<boolean> {
    const { sender, original } = await directDesktop();
    const wanted = as.trim().toLowerCase();
    return [sender, original].some(own => own !== null && [own.name, own.address].some(value => value?.toLowerCase() === wanted));
  }

  /**
   * Managed calls cannot choose another actor. Models do fill in `as` with the
   * chat's own name; that selects nobody else, so it is accepted (as join_relay
   * accepts it) and the call acts as the verified identity, as without it.
   */
  async function managedActorOnly(as?: string, alternate = false) {
    if (!managed || (!as && !alternate)) return;
    await desktop();
    if (alternate || !await ownManagedName(as!)) throw new RelayToolError(MANAGED_AS_REFUSED);
  }

  /**
   * Serializes join and leave for this owner in Postgres; every store access inside uses `tx`.
   * Once the locks are held, Relaycast and relaygate calls inside share ownerLockFetch's budget,
   * so a stalled upstream cannot hold the locks; waiting for the locks does not count.
   */
  function withOwnerLock<T>(run: (tx: SqlExecutor) => Promise<T>): Promise<T> {
    return database.transaction(async (tx) => {
      if (oauth) await oauth.lock(tx);
      await tx.query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))",
        ["selfhost-hosted-mcp", `${workspaceId}:${userId}`]);
      return underOwnerLock(() => run(tx));
    });
  }

  /** Callers hold the owner lock; `tx` is the transaction that would write the binding. */
  async function refuseRetiring(tx: SqlExecutor, agentRemoteId: string, agentName: string): Promise<void> {
    if (await retiringIdentity(tx, { organizationId, workspaceId, userId, agentRemoteId, agentName })) {
      throw new RelayToolError(MCP_OAUTH_RETIRING_MESSAGE);
    }
  }

  function ownsRemote(remote: { metadata: Record<string, unknown> }): boolean {
    return !isBindingOwnedIdentity(remote.metadata) && remote.metadata.source === HOSTED_SOURCE && remote.metadata.cloud_workspace_id === workspaceId
      && remote.metadata.owner_hash === owner;
  }

  /**
   * The remote agent behind a row and whether its stored token still works.
   * When Relaycast rejects the token, the workspace-key roster answers for
   * existence, ownership and cleanup only: the token is not usable.
   */
  const leaderReleasedGuidance = (desktop: boolean) => desktop
    ? "Your Relay identity was released. Open Agent Relay Desktop to re-sync this chat, then retry."
    : "Your Relay identity was released. Reconnect the app to choose an active agent, or call join_relay first, then retry.";
  async function hostedRemote(row: ParticipantRow, token: string): Promise<{ remote: RosterAgent | null; tokenUsable: boolean; released: boolean }> {
    try {
      const remote = await client.authenticatedAgent(token);
      return { remote, tokenUsable: true, released: remote.status === "released" };
    } catch (error) {
      if (!(error instanceof RelaycastCallError) || error.status !== 401) throw error;
      const remote = oauth
        ? (await client.listAgents(key, "all", { includeStale: true })).find(agent=>agent.id===row.agentRemoteId) ?? null
        : await client.getRosterAgent(key, row.agentName);
      return { remote, tokenUsable: false, released: remote?.status === "released" };
    }
  }

  /**
   * The hosted MCP client relaygate's policy matches this caller's
   * participants on: the grant's admission kind, from the redirect URIs its
   * authorization codes were delivered to, so a client that only registers a
   * provider's callback beside its own enrols as "mcp". Callers inside a
   * transaction pass it.
   */
  let clientKind: Promise<RelayHostedClient> | undefined;
  function hostedClient(query: SqlExecutor = executor): Promise<RelayHostedClient> {
    clientKind ??= (async () => {
      if (!oauth) return "mcp" as const;
      const row = (await query.query<{ client_name: string | null; redirect_uris: string[]; used: string[] }>(
        `SELECT c.client_name, c.redirect_uris, ${usedRedirectUrisSql("$2::uuid", "c.client_id")} AS used
           FROM mcp_oauth_clients c WHERE c.client_id = $1`, [oauth.access.clientId, oauth.access.grantId])).rows[0];
      const kind = row ? admissionConnectorKind({ clientName: row.client_name, redirectUris: row.redirect_uris ?? [] }, row.used ?? []) : "mcp" as const;
      // These presentation kinds have no separate relaygate policy: retain the generic MCP ceiling.
      return kind === "slashy" || kind === "claude-chat" ? "mcp" as const : kind;
    })();
    return clientKind;
  }

  /** Enrols `name` for this owner at relaygate; refusals become tool errors naming what the operator must change. */
  async function enrolAtGate(name: string): Promise<GateEnrolment> {
    try {
      return await enrolHostedAtGate({ database, gate: gate! }, {
        workspaceId, organizationId, userId, agentName: name, client: await hostedClient() });
    } catch (error) {
      if (error instanceof HostedGateRefused) throw new RelayToolError(error.message);
      throw error;
    }
  }

  /**
   * A gated participant's live state at relaygate: whoami must name the
   * stored relaygate agent and this owner, and the upstream agent behind it
   * must be the stored Relaycast agent. "rejected" means relaygate no longer
   * accepts the token (it expires after 24 hours).
   */
  async function gateState(row: ParticipantRow, token: string):
    Promise<{ state: "ok"; remote: RosterAgent } | { state: "rejected" } | { state: "changed" }> {
    let who;
    try {
      who = await gate!.whoami(token);
    } catch (error) {
      if (error instanceof RelaycastCallError && error.status === 401) return { state: "rejected" };
      throw error;
    }
    if (who.agentId !== row.relaygateAgentId || (who.userId !== null && who.userId !== userId)) return { state: "changed" };
    const remote = await gate!.authenticatedAgent(token);
    return remote.id === row.agentRemoteId && remote.status !== "released" ? { state: "ok", remote } : { state: "changed" };
  }

  /** Whether `name` is one of this OAuth grant's Cursor cloud agent runs (cursor_cloud_runs). */
  async function ownRun(name: string | undefined, query: SqlExecutor = executor): Promise<boolean> {
    if (!oauth || !context.cursorCloud || !name || !CURSOR_RUN_NAME.test(name)) return false;
    return (await query.query(
      "SELECT 1 FROM cursor_cloud_runs WHERE grant_id = $1 AND agent_name = $2 AND user_id = $3 AND workspace_id = $4",
      [oauth.access.grantId, name, userId, workspaceId])).rows.length > 0;
  }

  /**
   * The release fence of a Cursor cloud agent run: a run row of a revoked
   * grant stays until the OAuth teardown worker has released the
   * participant, so nothing may reattach it meanwhile.
   */
  async function cursorRunRetiring(tx: SqlExecutor, name: string): Promise<boolean> {
    if (!CURSOR_RUN_NAME.test(name)) return false;
    return (await tx.query(`SELECT 1 FROM cursor_cloud_runs r JOIN mcp_oauth_grants g ON g.id = r.grant_id
      WHERE r.workspace_id = $1 AND r.user_id = $2 AND r.agent_name = $3 AND g.revoked_at IS NOT NULL LIMIT 1`,
    [workspaceId, userId, name])).rows.length > 0;
  }

  /** SELFHOST_CURSOR_CLOUD_RUN_IDENTITY=required: a cursor-cloud grant acts only as a verified run. */
  async function runRequired(query: SqlExecutor = executor): Promise<boolean> {
    return Boolean(oauth && context.cursorCloud?.config.runIdentity === "required") && await hostedClient(query) === "cursor-cloud";
  }

  /** How a Cursor cloud agent mints the token join_relay takes; null for any other connection. */
  async function cursorIdentityGuidance(query: SqlExecutor = executor) {
    const cc = context.cursorCloud;
    if (!oauth || !cc || await hostedClient(query) !== "cursor-cloud") return null;
    const nonce = cursorIdentityNonces(cc.nonceSecret, oauth.access.grantId).current;
    return { audience: cc.audience, nonce, mint_command: cursorMintCommand(cc.audience, nonce),
      next_step: "Run mint_command in this cloud agent's shell, then call join_relay with cursor_identity_token set to the returned token. Use the name it returns as `as` on every relay tool call." };
  }

  async function cursorRunRequiredError(query: SqlExecutor = executor): Promise<RelayToolError> {
    const guidance = await cursorIdentityGuidance(query);
    return new RelayToolError(`This Cursor connection acts only as a verified cloud agent run. ${guidance
      ? `Mint an identity token with: ${guidance.mint_command} then call join_relay with cursor_identity_token, and pass the returned name as \`as\`.`
      : "Call join_relay with cursor_identity_token."}`);
  }

  /** The row participant() would select for `as` (or this session), using the caller's executor. */
  async function selectedRow(as?: string, query: SqlExecutor = executor): Promise<ParticipantRow | null> {
    if (agent) return findParticipant(query, workspaceId, ownerKey, organizationId, { owned: true });
    if (await ownRun(as, query)) return findParticipant(query, workspaceId, ownerKey, organizationId, { name: as! });
    const approvedId = oauth?.access.agentRemoteId;
    const name = oauth && !approvedId ? oauth.access.agentName : as;
    const selector: Selector | null = approvedId ? { agentRemoteId: approvedId, chatGrantId: oauth?.chatIdentity ? oauth.access.grantId : undefined }
      : name ? { name } : sessionHash ? { sessionHash } : null;
    return selector ? findParticipant(query, workspaceId, ownerKey, organizationId, selector) : null;
  }

  /**
   * Gate-only installs, before any owner-locked work: makes the selected row
   * usable at relaygate for this caller's hosted client. A gated row whose
   * rg_ token relaygate rejects (it expires after 24 hours) enrols again, and
   * the same owner gets the same relaygate agent back. A gated row relaygate
   * has not admitted this hosted client for enrols again as it, so
   * relaygate's policy decides that client too: a refusal leaves the row and
   * its token as they were. A row registered in Relaycast directly before this
   * install enforced relaygate for hosted participants is enrolled through
   * relaygate once, after its upstream agent is confirmed as this owner's
   * with the workspace roster (a one-time control-plane check, never the
   * participant's traffic), so the enrolment only takes over the agent the
   * row already is. relaygate introspects the credential with this service,
   * so no transaction is open while it enrols; the result is written under
   * the owner lock only if the row is unchanged. Throws when relaygate
   * refuses, naming what its policy is missing.
   */
  async function refreshGated(as?: string): Promise<void> {
    if (!gate) return;
    const row = await selectedRow(as);
    if (!row || row.relayWorkspaceId !== relayWorkspaceId || row.agentName === launcherName(userId)) return;
    const kind = await hostedClient();
    let rejected = true;
    if (row.relaygateAgentId !== null) {
      const state = (await gateState(row, decryptSecret(row.tokenCiphertext, keyring))).state;
      if (state === "changed" || (state === "ok" && row.admittedClients.includes(kind))) return;
      rejected = state === "rejected";
    }
    // relaygate takes an upstream agent of this name over when it enrols one it already knows. Ask only while that
    // agent is still this row's: a replaced or renamed one is never handed to relaygate. A pre-gate row must also
    // still be this owner's; a gated row's agent was registered by relaygate and carries no owner marker.
    const upstream = await client.getRosterAgent(key, row.agentName);
    if (!upstream || upstream.status === "released" || upstream.id !== row.agentRemoteId
        || (row.relaygateAgentId === null && !ownsRemote(upstream))) return;
    const enrolled = await enrolAtGate(row.agentName);
    if (enrolled.relaycastAgentId !== row.agentRemoteId) {
      // The agent this row was is gone: never adopt another. Release only an agent relaygate registered itself for
      // this enrolment; a name it took over is someone's live agent, and releasing it would delete that agent.
      if (freshAtGate(enrolled)) await gate.releaseOwnAgent(enrolled.token).catch(() => {});
      return;
    }
    // The same upstream agent. relaygate may answer with a new relaygate agent for it (it re-created its own
    // record); the row adopts that one with the token, as long as nothing changed the row meanwhile.
    const admittedClients = rejected ? [kind] : [...new Set([...row.admittedClients, kind])];
    await withOwnerLock(async (tx) => {
      const current = await findParticipant(tx, workspaceId, ownerKey, organizationId, {
        agentRemoteId: row.agentRemoteId, chatGrantId: oauth?.chatIdentity ? oauth.access.grantId : undefined,
      });
      if (!current || current.id !== row.id || current.tokenCiphertext !== row.tokenCiphertext
          || current.relaygateAgentId !== row.relaygateAgentId) return;
      await updateParticipant(tx, row.id, {
        tokenCiphertext: encryptSecret(enrolled.token, keyring.active), relaygateAgentId: enrolled.relaygateAgentId, admittedClients });
    });
  }

  /**
   * participant() on a gate-only install. Never enrols (refreshGated did,
   * before the lock), and refuses a row relaygate has not admitted this
   * caller's hosted client for. A row relaygate does not accept is returned only to
   * `allowRejected` callers, for cleanup: its upstream agent is then
   * released with the workspace key, as for any participant whose token no
   * one can use.
   */
  async function gatedParticipant(row: ParticipantRow, requested: string | undefined, options: ParticipantOptions): Promise<Hosted | null> {
    const { allowGone = false, allowRejected = false, executor: query = executor } = options;
    const token = decryptSecret(row.tokenCiphertext, keyring);
    const checked = row.relaygateAgentId === null ? null : await gateState(row, token);
    if (checked?.state === "changed" && !allowGone) {
      throw new RelayToolError("The hosted participant is no longer available. Its relay identity changed.");
    }
    let remote: RosterAgent | null = checked?.state === "ok" ? checked.remote : null;
    const usable = remote !== null;
    if (usable) {
      const kind = await hostedClient(query);
      if (!row.admittedClients.includes(kind)) throw new RelayToolError(gateNotAdmitted(kind));
    }
    if (!usable && checked?.state !== "changed") {
      if (!allowRejected) throw new RelayToolError(GATE_RENEW_FAILED);
      const upstream = await client.getRosterAgent(key, row.agentName);
      remote = upstream && upstream.id === row.agentRemoteId && upstream.status !== "released" && ownsRemote(upstream) ? upstream : null;
    }
    let name = row.agentName;
    if (usable && remote && remote.name !== row.agentName) {
      await updateParticipant(query, row.id, { agentName: remote.name });
      name = remote.name;
    }
    if (oauth && !options.run) {
      oauth.assertActor(requested, name);
      if (usable) await oauth.pin(query, { workspaceId, userId, agentName: name, agentRemoteId: row.agentRemoteId });
    }
    return { row: { ...row, agentName: name }, token, name, gated: usable,
      remotePresent: remote !== null, tokenUsable: usable };
  }

  /**
   * The owner's participant selected by `as`, else by this MCP session.
   * Verifies the remote agent is still the one this owner registered, and
   * refuses a rejected token unless `allowRejected`.
   */
  async function participant(as?: string, options: ParticipantOptions = {}): Promise<Hosted | null> {
    if (agentMissing) throw new RelayToolError(AGENT_IDENTITY_UNAVAILABLE);
    if (agent) {
      // An agent identity acts only as its own participant: `as` may only name it.
      if (gate) throw new RelayToolError(AGENT_IDENTITY_GATE);
      if (as !== undefined && as.trim().toLowerCase() !== agent.name.toLowerCase()) throw new RelayToolError(agentIdentityOnly(agent.name));
      as = undefined;
    }
    // Gate-only installs renew or migrate the row at relaygate before any lock is taken.
    if (gate && !options.executor && !options.internal) await refreshGated(as);
    if (oauth && !options.executor) return withOwnerLock(tx=>participant(as,{...options,executor:tx}));
    const { allowMissing = false, allowGone = false, allowRejected = false, executor: query = executor } = options;
    const requested = as;
    const run = options.run || await ownRun(as, query);
    if (oauth && !run && await runRequired(query)) throw await cursorRunRequiredError(query);
    const approvedId = run ? undefined : oauth?.access.agentRemoteId;
    if (oauth && !run && !approvedId) { oauth.assertActor(as); as = oauth.access.agentName; }
    const selector: Selector | null = agent ? { owned: true } : approvedId ? { agentRemoteId: approvedId, chatGrantId: oauth?.chatIdentity ? oauth.access.grantId : undefined }
      : as ? { name: as } : sessionHash ? { sessionHash } : null;
    const row = selector ? await findParticipant(query, workspaceId, ownerKey, organizationId, selector) : null;
    if (!row) {
      if (approvedId && !allowGone) throw new RelayRefusalError("The approved agent is no longer available. Reconnect the app to choose an agent.", "identity_changed", { id: approvedId, name: oauth!.access.agentName });
      if (as && !allowMissing && !(oauth && !requested) && !approvedId) throw new RelayToolError(NO_PARTICIPANT_MESSAGE);
      return null;
    }
    if (row.relayWorkspaceId !== relayWorkspaceId) {
      throw new RelayToolError("The participant does not belong to you in this workspace's relay.");
    }
    // Retirement fence, before any Relaycast call: an unpinned OAuth grant
    // would pin this row's agent, and a native join would bind its session.
    if (((oauth && !run && !approvedId) || (options.bind && !row.sessionHash)) && options.executor) {
      await refuseRetiring(query, row.agentRemoteId, row.agentName);
    }
    if (gate) {
      // The owner's launcher stays a Relaycast identity (relaygate does not proxy launches; each launch is
      // checked at relaygate's /v1/check instead), so it never messages on a gate-only install.
      if (row.agentName === launcherName(userId) && !options.internal) throw new RelayToolError(NO_PARTICIPANT_MESSAGE);
      if (row.agentName !== launcherName(userId)) return gatedParticipant(row, requested, { ...options, run });
    }
    const token = decryptSecret(row.tokenCiphertext, keyring);
    const { remote: proof, tokenUsable, released } = await hostedRemote(row, token);
    // Compare the raw proof before mapping a released token identity to gone.
    // A 401 roster fallback remains available for existing join/cleanup recovery.
    const identityChanged = proof && (proof.id !== row.agentRemoteId || !ownsRemote(proof));
    const remote = released && tokenUsable ? null : proof;
    if (((!remote || (released && options.leadership)) && !allowGone) || identityChanged) {
      const reason = released && !identityChanged ? "released" : "identity_changed";
      const guidance = context.claudeChat && oauth?.chatIdentity
        ? ` To recover, explicitly release_relay_identity with name ${JSON.stringify(row.agentName)}, then call join_relay again. Releasing affects every chat sharing that name.` : "";
      throw new RelayRefusalError(reason === "released" && options.leadership ? leaderReleasedGuidance(false) : "The hosted participant is no longer available. Its relay identity changed." + guidance,
        reason, { id: row.agentRemoteId, name: row.agentName });
    }
    let name = row.agentName;
    if (remote && remote.name !== row.agentName) {
      await updateParticipant(query, row.id, { agentName: remote.name });
      name = remote.name;
    }
    if (oauth && !run) {
      oauth.assertActor(requested, name);
      if (remote) await oauth.pin(query, { workspaceId, userId, agentName: name, agentRemoteId: row.agentRemoteId });
    }
    if (!tokenUsable && !allowRejected) {
      const refusal = rejectedToken(name);
      if (options.leadership) throw new RelayRefusalError(refusal.message, "upstream_refusal",
        { id: row.agentRemoteId, name });
      throw refusal;
    }
    return { row: { ...row, agentName: name }, token, name, remotePresent: remote !== null, tokenUsable };
  }

  /**
   * The sender ids, of `ids`, that are this owner's own person (human)
   * identity in this workspace's relay. Person identities are registered with
   * Relaycast directly, on gate-only installs too, so the stored id is the
   * Relaycast id deliveries carry (Desktop identities there hold relaygate
   * ids, which is one more reason the owner's agents are trusted only when
   * named explicitly). Relaycast stamps sender ids from the sending token,
   * so a re-registered name never matches.
   */
  async function ownedSenders(ids: string[]): Promise<Set<string>> {
    const unique = [...new Set(ids)];
    if (agent || agentMissing || !unique.length) return new Set();
    try {
      const rows = (await context.relay.database.query<{ id: string }>(
        `SELECT agent_remote_id AS id FROM person_identities
          WHERE workspace_id = $1 AND user_id = $2 AND relaycast_workspace_id = $3 AND agent_remote_id = ANY($4::text[])`,
        [context.workspace.id, context.principal.userId, relayWorkspaceId, unique])).rows;
      return new Set(rows.map(row => row.id));
    } catch {
      console.warn("[mcp] check_relay_inbox owner proof unavailable");
      return new Set();
    }
  }

  async function touchPresence(identity: Identity): Promise<void> {
    try {
      await clientFor(identity).heartbeat(identity.token);
    } catch {
      // Presence is best effort; the call itself proceeds.
    }
  }

  async function listedAgents(status: "active" | "all", includeStale = false, dir: Directory = directory()) {
    return (await withinRelayRead(
      signal => dir.via.listAgents(dir.credential, status, { includeStale, signal }),
      ROSTER_TIMEOUT_MS,
    )).filter(isListedRelayAgent);
  }

  const syncedSessionKinds = new Set(["codex", "grok", "pi", "opencode", "claude", "copilot", "cursor", "antigravity"]);
  const syncedSessionId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/;
  type SyncedDesktopSessions = {
    sessions: Map<string, { sessionId: string; sessionKind: string }>;
    ambiguous: Set<string>;
  };
  async function syncedDesktopSessions(agents: readonly RosterAgent[]) {
    const targets = agents.map(agent => relayAgentOwnerTarget(agent, Boolean(gate)));
    const candidates = new Map(targets.map((target, index) => [`${target.lookupId}\0${target.name}`, agents[index]!]));
    const ids = [...new Set(targets.map(target => target.lookupId))];
    if (!ids.length) return { sessions: new Map(), ambiguous: new Set() } satisfies SyncedDesktopSessions;
    const rows = await executor.query<{ agent_name: string; agent_remote_id: string; native_session_kind: string; native_session_id: string }>(
      `SELECT agent_name, agent_remote_id, native_session_kind, native_session_id
         FROM desktop_relay_identities
        WHERE workspace_id = $1 AND agent_remote_id = ANY($2::text[])
          AND relaycast_workspace_id = $3
          AND native_session_kind IS NOT NULL AND native_session_id IS NOT NULL`,
      [workspaceId, ids, relayWorkspaceId],
    );
    const sessions = new Map<string, { sessionId: string; sessionKind: string }>();
    const matched = new Set<string>();
    const ambiguous = new Set<string>();
    for (const row of rows.rows) {
      const agent = candidates.get(`${row.agent_remote_id}\0${row.agent_name}`);
      if (!agent) continue;
      if (matched.has(agent.id)) {
        sessions.delete(agent.id);
        ambiguous.add(agent.id);
        continue;
      }
      matched.add(agent.id);
      const storedKind = row.native_session_kind.trim();
      const kind = storedKind === "codex_sender" ? "codex" : storedKind === "claude_bound" ? "claude" : storedKind;
      if (syncedSessionKinds.has(kind) && syncedSessionId.test(row.native_session_id)) {
        sessions.set(agent.id, { sessionId: row.native_session_id, sessionKind: kind });
      }
    }
    return { sessions, ambiguous };
  }

  async function roster(status: "live" | "all" | "offline", people: readonly McpMember[], includeStale = false, dir: Directory = directory()) {
    const listed = await listedAgents(status === "live" ? "active" : "all", includeStale, dir);
    const [owners, synced] = await Promise.all([
      loadRelayAgentOwners(database, workspaceId, relayWorkspaceId, listed, people, Boolean(gate))
        .catch(error => { ownerEnrichmentFailed("list_relay_agents", error); return undefined; }),
      syncedDesktopSessions(listed).then(result => ({ ...result, failed: false as const })).catch(error => {
        sessionEnrichmentFailed(error);
        return { sessions: new Map<string, { sessionId: string; sessionKind: string }>(),
          ambiguous: new Set<string>(), failed: true as const };
      }),
    ]);
    return listed
      .map(agent => {
        const base = rosterAgent(agent, people, userId, workspaceId, owners?.get(agent.id));
        const session = base.session_attribution ? null : synced.sessions.get(agent.id);
        const card = cardSummary(agent.metadata, agent);
        const build = (binding: {
          session_id: string | null; session_kind: string | null; session_attribution: "declared" | "synced" | null;
          session_unavailable_reason: "enrichment_failed" | "ambiguous_sync" | null;
        }) => ({ ...base, ...binding, ...card });
        // The row this agent gets with no session binding at all. A binding
        // the caller may not read is replaced by exactly this row, so a
        // hidden session looks the same as no session.
        const sessionless = build({
          session_id: null, session_kind: metadataSessionKind(agent.metadata), session_attribution: null,
          session_unavailable_reason: synced.failed ? "enrichment_failed" : synced.ambiguous.has(agent.id) ? "ambiguous_sync" : null,
        });
        const row = session
          ? build({ session_id: session.sessionId, session_kind: session.sessionKind, session_attribution: "synced", session_unavailable_reason: null })
          : base.session_attribution
            ? build({ session_id: base.session_id, session_kind: base.session_kind, session_attribution: base.session_attribution,
              session_unavailable_reason: null })
            : sessionless;
        return { row, sessionless };
      })
      .filter(({ row: agent }) => status === "all" || (status === "live" ? agent.online : !agent.online));
  }

  type RosterEntry = Awaited<ReturnType<typeof roster>>[number];
  /**
   * A roster row's session binding (declared, or synced from Desktop) is
   * shown only for the caller's own agent or a session the caller may read,
   * by list_team_activity's rule (readableSessionBindings). Otherwise the row
   * is the agent's sessionless row, exactly as the same agent would be listed
   * with no session (its metadata session kind and the Desktop enrichment
   * outcome included), so nothing says a session was hidden. The readability
   * probes are bounded and run concurrently over the returned page only; a
   * failed or unavailable check hides the binding.
   */
  async function withReadableSessions(entries: RosterEntry[]) {
    const rows = entries.map(({ row }) => row);
    const others = rankTeamAgents(rows.filter(row => row.session_id && !row.is_mine)).map(row => row.session_id!);
    if (!others.length) return rows;
    const readable = await readableSessionBindings(context, others, Date.now() + ROSTER_SESSION_PROBE_MS)
      .catch(() => new Set<string>());
    if (!readable) return rows;
    return entries.map(({ row, sessionless }) => row.session_id && !row.is_mine && !readable.has(row.session_id)
      ? sessionless : row);
  }

  async function addressFor(name: string, bestEffort = false, dir: Directory = directory()): Promise<string | null> {
    try {
      // Bounded lookup: one name, never the whole roster.
      const agent = await dir.via.findAgentByName(dir.credential, name);
      return agent && isListedRelayAgent(agent) ? agent.address : null;
    } catch (error) {
      if (bestEffort) return null;
      throw error;
    }
  }

  /**
   * A name or `name@machine` address, resolved by name without listing the
   * roster. An address must name the agent's current machine, except that a
   * person agent's address matches on any machine (its sent messages carry
   * `<person>@<device id>` or `<person>@direct`), as the engine resolves it.
   * Names may contain `@`, so every reading of the address is looked up in one
   * bounded lookup; an address that names more than one agent is refused, as
   * the engine refuses it (`ambiguous_address`), never resolved to one of them.
   */
  async function explicitAgent(target: string, dir: Directory = directory()): Promise<RosterAgent | null> {
    if (!target.includes("@")) {
      if (!target) return null;
      const agent = await dir.via.findAgentByName(dir.credential, target) ?? await dir.via.getRosterAgent(dir.credential, target);
      return agent?.name === target ? agent : null;
    }
    const names = addressAgentNames(target);
    if (!names.length || names.length > ADDRESS_READINGS_MAX) return null;
    const found = new Map<string, RosterAgent[]>();
    for (const row of await dir.via.findAgentsByNames(dir.credential, names)) {
      if (names.includes(row.name)) found.set(row.name, [...found.get(row.name) ?? [], row]);
    }
    // Several rows with one name is a broken answer and fails closed (findAgentByName).
    if ([...found.values()].some(rows => rows.length > 1)) throw new RelaycastCallError(502, "", true);
    // The last separator's reading falls back to the single-agent read, as a lone name does.
    const last = names.at(-1)!;
    if (!found.has(last)) {
      const agent = await dir.via.getRosterAgent(dir.credential, last);
      if (agent?.name === last) found.set(last, [agent]);
    }
    const matches = [...found.values()].flat().filter(agent => addressNamesAgent(agent, target));
    return matches.length === 1 ? matches[0]! : null;
  }

  async function recipient(to: string, people: readonly McpMember[], dir: Directory = directory()) {
    const agent = await explicitAgent(to, dir);
    if (!agent || agent.status === "released" || agent.metadata.source === "cloud-persona-deploy"
        || agent.metadata.source === "cloud-persona") {
      throw new RelayToolError("Unknown agent name or stale machine address in this workspace. Use list_relay_agents.");
    }
    return { ...rosterAgent(agent, people, userId, workspaceId), remoteId: agent.id, card: recipientCard(agent.metadata) };
  }

  async function conversation(token: string, name: string, peer: string, via = client) {
    return (await via.listConversations(token))
      .find(item => item.participants.length === 2 && item.participants.includes(name) && item.participants.includes(peer));
  }

  // A writer may reply only in the exact incoming DM. The conversation
  // endpoint proves the pair, getMessage the immutable sender and thread,
  // and the conversation page proves membership of this specific message.
  async function wakeParent(actor: Identity, peer: { name: string; remoteId: string }, parentId: string,
    expected: { senderId: string; conversationId: string }) {
    if (!oauth?.chatIdentity || oauth.chatIdentity.agent_remote_id !== expected.senderId ||
        actor.desktop || actor.factory || actor.capy || actor.spawned || peer.remoteId === expected.senderId ||
        !expected.conversationId || !/^[1-9]\d{0,19}$/.test(parentId)) return;
    const via = clientFor(actor);
    const [self, pair, parent, page] = await Promise.all([
      via.authenticatedAgent(actor.token),
      via.listConversations(actor.token, [{ id: expected.senderId, name: actor.name }, { id: peer.remoteId, name: peer.name }]),
      via.getMessage(actor.token, parentId),
      via.listMessages(actor.token, expected.conversationId, { limit: 1, before: String(BigInt(parentId) + 1n) }),
    ]);
    if (self.id !== expected.senderId || self.name !== actor.name || self.workspaceId !== relayWorkspaceId ||
        self.status === "released" || self.metadata.chat_grant_id !== oauth.access.grantId || !ownsRemote(self) ||
        pair.length !== 1 || pair[0]?.id !== expected.conversationId ||
        parent?.id !== parentId || parent.agentId !== peer.remoteId || parent.threadId !== null ||
        !page.messages.some(m => m.id === parentId && m.sender === peer.name)) return;
    return pair[0];
  }

  async function verifyWakeReceipt(actor: Identity, expected: { senderId: string; conversationId: string },
    id: string, parentId: string, text: string) {
    const unavailable = () => new RelayToolError("Wake reply outcome unknown. Do not resend.");
    if (!/^[1-9]\d{0,19}$/.test(id) || id === parentId) throw unavailable();
    const via = clientFor(actor);
    const [reply, page] = await Promise.all([
      via.getMessage(actor.token, id),
      via.listMessages(actor.token, expected.conversationId, { limit: 1, before: String(BigInt(id) + 1n) }),
    ]);
    if (reply?.id !== id || reply.agentId !== expected.senderId || reply.threadId !== parentId ||
        !page.messages.some(m => m.id === id && m.sender === actor.name && m.text === text)) throw unavailable();
  }

  /**
   * A person's (or an OAuth grant's) participant may not take a name a
   * workspace agent identity holds, in any letter case. The owner's internal
   * launcher and an agent identity's own join are exempt. Run in the
   * transaction that writes the participant row, before any Relaycast call.
   */
  async function refuseAgentIdentityName(tx: SqlExecutor, name: string, options: { internal?: boolean } = {}): Promise<void> {
    if (agent || options.internal) return;
    if (await agentIdentityHoldsName(tx, workspaceId, name)) throw new RelayToolError(NAME_TAKEN);
  }

  /**
   * Callers hold the owner lock. On a gate-only install every participant but
   * the owner's launcher (`internal`) enrols through relaygate.
   */
  async function registerParticipant(tx: SqlExecutor, name: string, boundSession: string | null, objective: string,
    options: { internal?: boolean; enrolled?: GateEnrolment; run?: boolean; chatGrantId?: string } = {}) {
    if (gate && !options.internal) {
      // Gate-only installs enrol at relaygate before the owner lock (prepareGateRegistration).
      if (!options.enrolled || options.enrolled.name !== name) throw new Error("gate registration needs a prepared enrolment");
      return registerAtGate(tx, options.enrolled, boundSession, options.run, options.chatGrantId);
    }
    await refuseAgentIdentityName(tx, name, options);
    const remote = await client.getAgent(key, name);
    if (remote && ((remote.metadata.chat_grant_id ?? undefined) !== options.chatGrantId || !ownsRemote(remote))) throw new RelayToolError(NAME_TAKEN);
    // Recovering an owned agent binds it again; its release may be in flight.
    if (remote) await refuseRetiring(tx, remote.id, remote.name);
    // An owned agent without a row is an interrupted join: recover its token.
    const registered = remote
      ? await client.recoverHosted(key, name, remote.id, actorRef)
      : await client.registerHosted(key, name, {
        source: HOSTED_SOURCE, cloud_workspace_id: workspaceId, owner_hash: owner, objective,
        // Agent card fields (x-agent-relay kind and owner).
        kind: HOSTED_KIND, ...(ownerName ? { owner_name: ownerName } : {}),
        ...(options.chatGrantId ? { chat_grant_id: options.chatGrantId } : {}),
        ...(oauth ? { created_by: "mcp-oauth" } : agent ? { created_by: "agent-identity" } : {}),
      });
    try {
      await insertParticipant(tx, {
        workspaceId, userId, agentIdentity: ownerKey.agentIdentity, relayWorkspaceId, sessionHash: boundSession,
        agentName: registered.name, agentRemoteId: registered.id,
        tokenCiphertext: encryptSecret(registered.token, keyring.active), relaygateAgentId: null, admittedClients: [],
      }, options.chatGrantId);
      if (oauth && !options.run && !options.chatGrantId) await oauth.pin(tx, { workspaceId, userId, agentName: registered.name, agentRemoteId: registered.id });
    } catch (error) {
      if (!remote) await client.releaseHosted(key, registered.name, registered.id).catch(() => {});
      throw error;
    }
    return registered;
  }

  /**
   * Gate-only installs, before the owner lock: relaygate enrols the name for
   * this owner (refusing it, with the rule to add, when its policy has none
   * for this hosted client). relaygate introspects the credential with this
   * service, so no transaction may be open meanwhile. The owner metadata
   * Relaycast registration used to carry is merged through relaygate: OAuth
   * teardown and the roster read it. Ownership itself is decided by
   * relaygate's whoami, never by it.
   *
   * relaygate reserves a name for its first enroller only, and takes over an
   * upstream agent of that name that it did not register. So the name is
   * checked with the workspace roster first, as registerParticipant does: an
   * agent another owner (or a binding) holds is refused before any credential
   * is minted. relaygate's answer is checked again: the agent must be the one
   * checked, this owner's, or one relaygate registered itself for this
   * enrolment. Anything else is refused and never released (that would
   * delete the other owner's agent).
   */
  async function prepareGateRegistration(name: string, objective: string, chatGrantId?: string): Promise<GateEnrolment> {
    // Early refusal before relaygate mints anything; registerAtGate checks again in the row's transaction.
    await refuseAgentIdentityName(executor, name);
    const checked = await client.getRosterAgent(key, name);
    const held = checked && checked.status !== "released" ? checked : null;
    if (held && (!ownsRemote(held) || (held.metadata.chat_grant_id ?? undefined) !== chatGrantId)) {
      throw new RelayToolError(NAME_TAKEN);
    }
    // An owned agent without a row is an interrupted join: relaygate enrols the same agent again.
    const enrolled = await enrolAtGate(name);
    const ours = held ? enrolled.relaycastAgentId === held.id
      : !isBindingOwnedIdentity(enrolled.metadata) && (ownsRemote(enrolled) || freshAtGate(enrolled));
    if (!ours || (chatGrantId && !held && !freshAtGate(enrolled))) {
      if (freshAtGate(enrolled)) await gate!.releaseOwnAgent(enrolled.token).catch(() => {});
      throw new RelayToolError(NAME_TAKEN);
    }
    try {
      await gate!.mergeOwnAgentMetadata(enrolled.token, {
        source: HOSTED_SOURCE, cloud_workspace_id: workspaceId, owner_hash: owner, objective,
        ...(chatGrantId ? { chat_grant_id: chatGrantId } : {}),
        kind: await hostedKind(), hosted_client: await hostedClient(), ...(ownerName ? { owner_name: ownerName } : {}),
        ...(oauth ? { created_by: "mcp-oauth" } : {}),
      });
    } catch (error) {
      if (!chatGrantId || freshAtGate(enrolled)) await gate!.releaseOwnAgent(enrolled.token).catch(() => {});
      throw error;
    }
    return enrolled;
  }

  /** registerParticipant on a gate-only install, under the owner lock: the row keeps relaygate's rg_ token. */
  async function registerAtGate(tx: SqlExecutor, enrolled: GateEnrolment, boundSession: string | null, run = false, chatGrantId?: string) {
    try {
      await refuseAgentIdentityName(tx, enrolled.name);
      // The same owner may get an agent back whose release is in flight.
      await refuseRetiring(tx, enrolled.relaycastAgentId, enrolled.name);
      await insertParticipant(tx, {
        workspaceId, userId, agentIdentity: ownerKey.agentIdentity, relayWorkspaceId, sessionHash: boundSession,
        agentName: enrolled.name, agentRemoteId: enrolled.relaycastAgentId,
        tokenCiphertext: encryptSecret(enrolled.token, keyring.active), relaygateAgentId: enrolled.relaygateAgentId,
        admittedClients: [await hostedClient(tx)],
      }, chatGrantId);
      if (oauth && !run && !chatGrantId) await oauth.pin(tx, { workspaceId, userId, agentName: enrolled.name, agentRemoteId: enrolled.relaycastAgentId });
    } catch (error) {
      // Never leave a retiring agent's release to race a new binding: only a fresh one is released here.
      if (!(error instanceof RelayToolError && error.message === MCP_OAUTH_RETIRING_MESSAGE)) {
        await gate!.releaseOwnAgent(enrolled.token).catch(() => {});
      }
      throw error;
    }
    return { id: enrolled.relaycastAgentId, name: enrolled.name, token: enrolled.token };
  }

  /** Releases a participant's agent: through relaygate (its own token) when gated, else with the workspace key. */
  async function releaseRemote(hosted: Hosted): Promise<void> {
    if (!hosted.remotePresent) return;
    if (hosted.gated) {
      await gate!.releaseOwnAgent(hosted.token);
      return;
    }
    try {
      await client.releaseHosted(key, hosted.name, hosted.row.agentRemoteId);
    } catch (error) {
      // A concurrent remote deletion also completes the release.
      if (!(error instanceof RelaycastCallError) || error.status !== 404 || await client.getAgent(key, hosted.name)) throw error;
    }
  }

  /**
   * Re-issues the token of an existing participant whose stored token
   * Relaycast rejects. Callers hold the owner lock, and `participant` has
   * already verified that the roster agent is this row's id and carries this
   * owner's metadata, so a foreign owner or a successor identity never gets
   * here. Takeover is bound to the row's agent id, and the replacement token
   * is persisted on `tx` before join reports success. If persisting fails
   * after the takeover, the error propagates and the transaction rolls back:
   * the stored token stays rejected, and the next join_relay repeats this
   * same recovery.
   */
  async function recoverToken(tx: SqlExecutor, existing: Hosted): Promise<string> {
    let recovered;
    try {
      recovered = await client.recoverHosted(key, existing.name, existing.row.agentRemoteId, actorRef);
    } catch (error) {
      const diagnostic = safeDiagnostic(error);
      if (diagnostic) console.error("[selfhost-mcp] relay operation failed", diagnostic);
      throw new RelayToolError(`Relaycast rejected the stored token for participant ${existing.name}, and recovering it failed. No replacement token was stored; the relay outcome may be unknown. Retry join_relay with name=${existing.name}, or call leave_relay to remove it.`);
    }
    if (recovered.id !== existing.row.agentRemoteId) {
      throw new RelayToolError("The hosted participant is no longer available. Its relay identity changed.");
    }
    await updateParticipant(tx, existing.row.id, { tokenCiphertext: encryptSecret(recovered.token, keyring.active) });
    return recovered.token;
  }

  async function join(input: { name?: string; description?: string; desktop_address?: string; cursor_identity_token?: string }) {
    if (agentMissing) throw new RelayToolError(AGENT_IDENTITY_UNAVAILABLE);
    if (agent) {
      // An agent identity joins only as itself, as a hosted participant.
      if (input.cursor_identity_token !== undefined || input.desktop_address
          || (input.name !== undefined && input.name.trim().toLowerCase() !== agent.name.toLowerCase())) {
        throw new RelayToolError(agentIdentityJoinOnly(agent.name));
      }
      if (gate) throw new RelayToolError(AGENT_IDENTITY_GATE);
    }
    if (input.cursor_identity_token !== undefined) {
      if (input.name || input.desktop_address) throw new RelayToolError("cursor_identity_token cannot be combined with name or desktop_address: the run's name is fixed.");
      return joinCursorRun(input.cursor_identity_token, input.description);
    }
    if (managed) {
      const { sender, original, reason } = await directDesktop().catch(async error => ({
        sender: await spawnedDesktopAfterMissing(error), original: null, reason: undefined,
      }));
      const identity = (sender ?? original)!;
      // Desktop no longer strips name/description (a hook that rewrites input
      // breaks Claude Code's auto mode): the verified identity's own name is
      // accepted (trimmed, any letter case) and description is ignored, since
      // this join never changes the card. Another name or address is refused.
      const otherName = Boolean(input.name) && input.name!.trim().toLowerCase() !== identity.name.toLowerCase()
        && input.name!.trim().toLowerCase() !== original?.name.toLowerCase();
      if (otherName || (input.desktop_address && input.desktop_address !== identity.address && input.desktop_address !== original?.address &&
          input.desktop_address !== desktopCall.claudeSender?.linkAddress)) {
        throw new RelayToolError(MANAGED_JOIN_REFUSED);
      }
      return { joined: true, linked: "desktop" as const, name: identity.name, address: identity.address,
        already_joined: true, reply_guidance: DESKTOP_REPLY_GUIDANCE,
        ...(original ? { registration_address: original.address, dm_sender_ready: Boolean(sender) || reason === "legacy_original" } : {}),
        ...(reason ? { codex_sender_reason: reason } : {}),
        ...(!sender ? { guidance: codexSenderGuidance(reason) } : {}),
        ...(input.description ? { note: MANAGED_JOIN_DESCRIPTION_IGNORED } : {}) };
    }
    if (input.desktop_address) return joinDesktop(input.desktop_address.trim(), input);
    if (oauth && !oauth.access.agentRemoteId) oauth.assertActor(input.name);
    if (!sessionHash && !input.name && !oauth && !agent) {
      throw new RelayToolError("Initialize MCP to receive Mcp-Session-Id, or pass an explicit name and use as on later calls.");
    }
    const requestedName = agent ? agent.name : oauth?.access.agentName ?? input.name ?? automaticParticipantName(context.principal, sessionHash!);
    const ownerLabel = agent ? agent.name : context.principal.name.trim() || context.principal.email || userId;
    const objective = input.description ?? (agent ? `Workspace agent identity ${agent.name}`
      : `Hosted MCP inbox participant acting for ${ownerLabel}`);
    if (gate) {
      // Gate-only installs: the launcher name is the owner's launcher, never a messaging participant.
      if (requestedName === launcherName(userId)) throw new RelayToolError("That relay name is reserved. Choose another name.");
      // Renew or migrate an existing participant at relaygate before taking the owner lock.
      await refreshGated();
      await refreshGated(requestedName);
    }
    let prepared: GateEnrolment | undefined;
    for (;;) {
      const outcome = await joinLocked(input, requestedName, objective, prepared);
      if (outcome !== NEEDS_GATE_ENROLMENT) return outcome;
      // No participant yet: enrol at relaygate with no lock held, then join again under the lock.
      prepared = await prepareGateRegistration(requestedName, objective);
    }
  }

  async function joinLocked(input: { name?: string; description?: string }, requestedName: string, objective: string,
    prepared: GateEnrolment | undefined) {
    const joined = await withOwnerLock(async (tx) => {
      const bound = await participant(undefined, { allowRejected: true, executor: tx });
      if (oauth && bound) oauth.assertActor(input.name, bound.name);
      if (bound && input.name && bound.name !== input.name && !oauth && !agent) {
        throw new RelayToolError("This MCP session is already joined. Leave before choosing another name.");
      }
      let existing = bound ?? await participant(requestedName, {
        allowMissing: true, allowRejected: true, executor: tx, bind: Boolean(sessionHash) });
      if (existing && await cursorRunRetiring(tx, existing.row.agentName)) throw new RelayToolError(CURSOR_RUN_RETIRING);
      if (existing) {
        if (sessionHash && existing.row.sessionHash && existing.row.sessionHash !== sessionHash) {
          throw new RelayToolError("That participant is bound to another MCP session. Use as to act as it without changing its binding, or choose a new name.");
        }
        if (gate && prepared && existing.row.agentName !== launcherName(userId)) existing = await settlePrepared(tx, existing, prepared);
        // A gated participant is renewed only at relaygate (refreshGated), never by a Relaycast takeover.
        if (gate && existing.row.agentName !== launcherName(userId) && !existing.tokenUsable) throw new RelayToolError(GATE_RENEW_FAILED);
        const token = existing.tokenUsable ? existing.token : await recoverToken(tx, existing);
        if (sessionHash && !existing.row.sessionHash) await updateParticipant(tx, existing.row.id, { sessionHash });
        await unlinkDesktop(tx);
        return { name: existing.name, token, gated: existing.gated, alreadyJoined: true, recovered: !existing.tokenUsable };
      }
      if (gate && !prepared) return NEEDS_GATE_ENROLMENT;
      const registered = await registerParticipant(tx, requestedName, sessionHash, objective, { enrolled: prepared });
      // Joining a hosted participant replaces this session's desktop link.
      await unlinkDesktop(tx);
      return { name: registered.name, token: registered.token, gated: Boolean(gate), alreadyJoined: false, recovered: false };
    });
    if (joined === NEEDS_GATE_ENROLMENT) return joined;
    await touchPresence(joined);
    return { joined: true, linked: "hosted" as const, name: joined.name, address: await addressFor(joined.name, true, directory(joined)),
      already_joined: joined.alreadyJoined, recovered: joined.recovered, reply_guidance: HOSTED_REPLY_GUIDANCE, desktop_relay_guidance: DESKTOP_RELAY_GUIDANCE };
  }

  /**
   * joinLocked found a participant after this join enrolled at relaygate: a
   * concurrent join of this owner wrote it meanwhile. relaygate gives the same
   * owner and name the same agent and revokes its earlier tokens, so the
   * prepared enrolment is usually the row's own agent, whose stored token it
   * just revoked: the row adopts the prepared token. Otherwise the prepared
   * agent is released only when relaygate registered it itself and no row of
   * this owner holds its name or upstream agent, since releasing deletes the
   * upstream agent by name. In every other case nothing is done: the agent
   * belongs to a row, and a rejected token renews at relaygate on the next
   * call. Callers hold the owner lock.
   */
  async function settlePrepared(tx: SqlExecutor, existing: Hosted, prepared: GateEnrolment): Promise<Hosted> {
    if (existing.row.relaygateAgentId === prepared.relaygateAgentId && existing.row.agentRemoteId === prepared.relaycastAgentId) {
      if (existing.tokenUsable) return existing;
      await updateParticipant(tx, existing.row.id, {
        tokenCiphertext: encryptSecret(prepared.token, keyring.active), admittedClients: [await hostedClient(tx)] });
      return { ...existing, token: prepared.token, gated: true, remotePresent: true, tokenUsable: true };
    }
    const held = await findParticipant(tx, workspaceId, ownerKey, organizationId, { name: prepared.name })
      ?? await findParticipant(tx, workspaceId, ownerKey, organizationId, { agentRemoteId: prepared.relaycastAgentId });
    if (!held && freshAtGate(prepared)) await gate!.releaseOwnAgent(prepared.token).catch(() => {});
    return existing;
  }

  /**
   * join_relay cursor_identity_token: a Cursor cloud agent run joins as its
   * own participant (docs/cursor-cloud-agents.md). The token is a
   * Cursor-signed OIDC JWT minted in the run's VM for this install's audience
   * and this grant's nonce (./cursor-oidc.ts); the Cursor account behind it
   * must be linked to the grant's user. The participant's name is fixed by
   * the run, it is recorded as the grant's run (never pinned as the grant's
   * approved agent), and later calls select it with `as`. On a gate-only
   * install it enrols at relaygate as cursor-cloud like any hosted
   * participant.
   */
  async function joinCursorRun(token: string, description?: string) {
    const cc = context.cursorCloud;
    if (!oauth || !cc || await hostedClient() !== "cursor-cloud") throw new RelayToolError(CURSOR_TOKEN_ELSEWHERE);
    const grantId = oauth.access.grantId;
    const store = postgresAttestationStore(database);
    let identity;
    try {
      identity = await verifyCursorIdentityToken(token, {
        audience: cc.audience, nonces: cursorIdentityNonces(cc.nonceSecret, grantId).accepted, jwks: cc.jwks,
        allowSelfHosted: cc.config.allowSelfHosted,
        // Spent ids share the attestation store; the prefix keeps them apart from desktop proofs.
        spend: (jti, expiresAt) => store.spend({ workspaceId, userId, toolUseId: `cursor-oidc:${jti}`, expiresAt }),
      });
    } catch (error) {
      if (!(error instanceof CursorIdentityError)) throw error;
      const guidance = await cursorIdentityGuidance();
      throw new RelayToolError(`The Cursor identity token was refused (${error.reason}). Mint a fresh one with: ${guidance!.mint_command}`);
    }
    const decision = await withOwnerLock(tx => cc.links.decide(tx,
      { userId, organizationId, workspaceId, email: context.principal.email ?? null }, identity, cc.config.trustedTeams));
    if (!decision.linked) {
      throw new RelayToolError("conflict" in decision
        ? "That Cursor account is linked to another person in this workspace. Connect Cursor with your own Agent Relay account."
        : `Before this Cursor cloud agent can join as you, open ${decision.confirmUrl} signed in to Agent Relay as yourself and confirm the Cursor account (the link works once, for 15 minutes). Then mint a fresh token and call join_relay again.`);
    }
    const name = cursorCloudParticipantName(identity.cloudAgentId);
    const ownerLabel = context.principal.name.trim() || context.principal.email || userId;
    const objective = description ?? `Cursor cloud agent run acting for ${ownerLabel}${identity.repoUrl ? ` on ${identity.repoUrl}` : ""}`;
    const recordRun = (tx: SqlExecutor) => tx.query(
      `INSERT INTO cursor_cloud_runs (grant_id, cloud_agent_id, workspace_id, user_id, agent_name)
       VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, [grantId, identity.cloudAgentId, workspaceId, userId, name]);
    if (gate && await findParticipant(executor, workspaceId, ownerKey, organizationId, { name })) {
      // An earlier join of this run: renew it at relaygate before the lock, as every gated participant is. The
      // release fence is checked in the same transaction that records the run, so a run being released is never
      // re-recorded.
      await withOwnerLock(async (tx) => {
        if (await cursorRunRetiring(tx, name)) throw new RelayToolError(CURSOR_RUN_RETIRING);
        await recordRun(tx);
      });
      await refreshGated(name);
    }
    let prepared: GateEnrolment | undefined;
    for (;;) {
      const joined = await withOwnerLock(async (tx) => {
        if (await findParticipant(tx, workspaceId, ownerKey, organizationId, { name })) {
          if (await cursorRunRetiring(tx, name)) throw new RelayToolError(CURSOR_RUN_RETIRING);
          await recordRun(tx);
          let existing = (await participant(name, { executor: tx, run: true, allowRejected: !gate }))!;
          if (gate && prepared) existing = await settlePrepared(tx, existing, prepared);
          if (gate && !existing.tokenUsable) throw new RelayToolError(GATE_RENEW_FAILED);
          const token = existing.tokenUsable ? existing.token : await recoverToken(tx, existing);
          return { name, token, gated: existing.gated, alreadyJoined: true };
        }
        if (gate && !prepared) return NEEDS_GATE_ENROLMENT;
        const registered = await registerParticipant(tx, name, null, objective, { enrolled: prepared, run: true });
        await recordRun(tx);
        return { name: registered.name, token: registered.token, gated: Boolean(gate), alreadyJoined: false };
      });
      if (joined !== NEEDS_GATE_ENROLMENT) {
        await touchPresence(joined);
        await recordAudit(database, { organizationId, workspaceId, actor: { kind: "user", userId },
          action: "cursor_cloud.run.joined", target: `${name} grant=${grantId} subject=${identity.subject}` });
        return { joined: true, linked: "hosted" as const, name: joined.name, address: await addressFor(joined.name, true, directory(joined)),
          already_joined: joined.alreadyJoined, cursor_cloud_run: true,
          reply_guidance: `Pass as="${joined.name}" on every relay tool call from this cloud agent run. ${HOSTED_REPLY_GUIDANCE} with as="${joined.name}".` };
      }
      prepared = await prepareGateRegistration(name, objective);
    }
  }

  /** Callers hold the owner lock. */
  async function unlinkDesktop(tx: SqlExecutor): Promise<void> {
    if (sessionHash && !oauth) await unbindDesktopSession(tx, { workspaceId, userId, sessionHash });
  }

  /**
   * join_relay desktop_address: link this native MCP session to one of the
   * owner's synced Desktop identities, ported from Cloud's joinUncached. The
   * session's hosted participant, if any, is released once the link is
   * written; a failed release removes the link again.
   */
  async function joinDesktop(address: string, input: { name?: string; description?: string }) {
    if (input.name || input.description) throw new RelayToolError(DESKTOP_LINK_FIELDS);
    if (oauth) throw new RelayToolError(DESKTOP_LINK_OAUTH);
    if (!sessionHash) throw new RelayToolError(DESKTOP_LINK_NEEDS_SESSION);
    const linkedSession = sessionHash;
    const owned = { workspaceId, userId, sessionHash: linkedSession };
    // Gate-only installs: renew this session's participant at relaygate first, so linking releases it through relaygate.
    await refreshGated().catch(() => {});
    const joined = await withOwnerLock(async (tx) => {
      const row = await findDesktopIdentityByAddress(tx, workspaceId, userId, address);
      if (!row) {
        const at = address.lastIndexOf("@");
        const named = at > 0
          ? await findDesktopIdentityByName(tx, workspaceId, userId, relayWorkspaceId, address.slice(0, at)) : null;
        // A direct Desktop address carries the immutable relay agent ID.
        // A similarly named registration on this endpoint is not its alias.
        const agentId = /-(\d+)$/.exec(address.slice(at + 1))?.[1];
        throw new RelayToolError(named && (!agentId || agentId === named.agentRemoteId)
          ? desktopAliasHint(named.address) : DESKTOP_NOT_SYNCED);
      }
      const identity = await verifiedDesktop(row);
      const current = await findDesktopIdentityBySession(tx, workspaceId, userId, linkedSession);
      const bind = async () => {
        try {
          await bindDesktopSession(tx, { ...owned, identityId: row.id, expected: row });
        } catch (error) {
          if (error instanceof DesktopIdentityUnavailable) throw new RelayToolError(error.message);
          throw error;
        }
      };
      if (current?.id === row.id) {
        // A repeat join is fresh proof the tools are loaded: re-binding moves
        // linked_at past a desktop re-registration of this agent.
        await bind();
        return { identity, alreadyJoined: true };
      }
      const hosted = await participant(undefined, { allowGone: true, allowRejected: true, executor: tx });
      if (hosted && await hasActiveLaunches(tx, workspaceId, hosted.row.agentRemoteId)) throw new RelayToolError(ACTIVE_LAUNCHES);
      await bind();
      try {
        if (hosted) {
          await releaseRemote(hosted);
          await removeParticipant(tx, hosted.row.id);
        }
      } catch (error) {
        await unbindDesktopSession(tx, owned);
        throw error;
      }
      return { identity, alreadyJoined: false };
    });
    return { joined: true, linked: "desktop" as const, name: joined.identity.name, address: joined.identity.address,
      already_joined: joined.alreadyJoined, reply_guidance: DESKTOP_REPLY_GUIDANCE };
  }

  /** Whether `as` may fall back to the Factory hook: native, unmanaged calls naming an agent, with Factory on. */
  const factoryFallback = (as: string | undefined): as is string => Boolean(as && !managed && !oauth && context.factory);

  /**
   * The caller's own bound Factory agent named `as`, else the original
   * missing-participant error. Factory agents are hosted by the Factory
   * service's bindings, not participant rows, so `participant()` never finds
   * them; no participant row is created and nothing auto-joins.
   */
  async function factoryActor(as: string): Promise<Identity> {
    const found = await context.factory!.agentFor(workspaceId, userId, as);
    if (!found) throw new RelayToolError(NO_PARTICIPANT_MESSAGE);
    return { name: found.name, token: found.token, factory: true };
  }

  const capyFallback = (as: string | undefined): as is string => Boolean(
    as?.startsWith("capy-") && !managed && !oauth && context.capy);

  async function capyActor(as: string, grant = false): Promise<Identity | null> {
    if (grant && (!oauth || oauth.access.principal.userId!==userId ||
      oauth.access.principal.organizationId!==organizationId || oauth.access.principal.workspaceId!==workspaceId ||
      context.principal.organizationId!==organizationId || context.principal.workspaceId!==workspaceId)) {
      throw new RelayToolError(NO_PARTICIPANT_MESSAGE);
    }
    const found = grant ? await context.capyPermits!.agentForGrant(oauth!,as)
      : await context.capy!.agentFor(workspaceId, userId, as);
    if (!found && grant) return null; // No permit: retain the original persona/assertActor path.
    if (!found || found.name !== as || !found.token) throw new RelayToolError(NO_PARTICIPANT_MESSAGE);
    // agentFor resolves current custody. The recipient was resolved using this
    // request's admitted route: never mix it with a newly rebound workspace.
    const route = (await database.query<{ relaycast_workspace_id: string | null; relaycast_api_key_ciphertext: string | null }>(
      "SELECT relaycast_workspace_id,relaycast_api_key_ciphertext FROM workspaces WHERE id=$1 AND organization_id=$2",
      [workspaceId,organizationId])).rows[0];
    if (!route || !route.relaycast_api_key_ciphertext || route.relaycast_workspace_id !== relayWorkspaceId ||
        decryptSecret(route.relaycast_api_key_ciphertext,keyring) !== key) throw new RelayToolError(NO_PARTICIPANT_MESSAGE);
    return { name: found.name, token: found.token, capy: true, ...(grant ? { capyGrant:true } : {}) };
  }

  /** Native provider identities never become participant rows. Only send opts into Capy. */
  async function hostedActor<T>(as: string | undefined, fn: (identity: Identity, original?: DesktopActor) => Promise<T>,
    options: { factory?: boolean; capy?: boolean; direct?: boolean; reply?: boolean; create?: boolean; leadership?: boolean; spawnedDm?: boolean } = {}): Promise<T> {
    const viaCapy = options.capy === true && capyFallback(as);
    const viaFactory = !viaCapy && options.factory === true && factoryFallback(as);
    if (managed) {
      await managedActorOnly(as);
      if (options.direct) {
        const { sender, original, reason, identityFailure } = await (options.spawnedDm ? messagingDesktop() : directDesktop());
        if (options.leadership && identityFailure) throw identityFailure;
        const identity = sender ?? (options.reply || reason === "legacy_original" ? original : null);
        if (!identity) throw options.create === false
          ? new RelayRefusalError(codexSenderGuidance(reason), "sender_unavailable",
            original ? { id: original.agentId, name: original.name } : undefined)
          : new RelayToolError(codexSenderGuidance(reason));
        if (reason === "legacy_original") console.info("[selfhost-mcp] relay DM sender", {
          codexSender: "legacy_original", workspace_id: workspaceId, agent_id: identity.agentId,
        });
        return fn(identity, sender ? original ?? undefined : undefined);
      }
      return fn(await desktop());
    }
    if (options.capy && as?.startsWith("capy-") && oauth && context.capyPermits && as!==oauth.access.agentName) {
      const permitted = await capyActor(as,true);
      if (permitted) return fn(permitted);
    }
    if (!as) {
      const linkedIdentity = await linkedDesktop();
      if (linkedIdentity) return fn(linkedIdentity);
    }
    let hosted = await participant(as, { allowMissing: Boolean(oauth) || viaFactory || viaCapy, leadership: options.leadership });
    if (!hosted && viaCapy) return fn((await capyActor(as))!);
    if (!hosted && viaFactory) return fn(await factoryActor(as));
    if (!hosted) {
      if (options.create === false) throw new RelayRefusalError("Workspace leadership requires an existing Relay identity. Call join_relay first, then retry.", "no_identity");
      await join({});
      hosted = await participant();
    }
    if (!hosted) throw new RelayToolError("Could not create a hosted participant for this MCP session. Call join_relay, then retry.");
    await touchPresence(hosted);
    return fn(hosted);
  }

  /**
   * The identity channel tools act as: the linked Desktop identity unless
   * `as` names a hosted participant, else a hosted participant chosen by
   * `as`, `hosted: true`, or the one this session already joined; auto-joined
   * only when `create`. Unchosen, `unlinked` decides: "error" throws, "none"
   * acts as nobody.
   */
  async function channelActor<T>(input: ChannelInput, create: boolean, fn: (identity: Identity) => Promise<T>,
    unlinked: "error" | "none" = "error"): Promise<T | null> {
    if (input.as_person && input.as) throw new RelayToolError("Choose either as_person or as, not both.");
    if (input.hosted && (input.as_person || input.as)) throw new RelayToolError("Choose one of hosted, as or as_person.");
    if (managed) {
      await managedActorOnly(input.as, Boolean(input.hosted || input.as_person));
      return fn(await desktop());
    }
    if (input.as_person) throw new RelayToolError(AS_PERSON_UNAVAILABLE);
    if (!input.as) {
      // As in Cloud, a link wins over hosted: true; linking released this session's hosted participant.
      const linkedIdentity = await linkedDesktop();
      if (linkedIdentity) return fn(linkedIdentity);
      const chosen = oauth || agent || input.hosted || (sessionHash && await findParticipant(executor, workspaceId, ownerKey, organizationId, { sessionHash }));
      if (!chosen) {
        if (unlinked === "none") return null;
        throw new RelayToolError(UNLINKED_CHANNEL_GUIDANCE);
      }
    }
    if (create) return hostedActor(input.as, fn);
    const hosted = await participant(input.as);
    if (!hosted) return null;
    await touchPresence(hosted);
    return fn(hosted);
  }

  /**
   * Counts one channel creation for this workspace's agent in the current clock hour; true while within
   * CHANNEL_CREATE_LIMIT_PER_HOUR. A failed count refuses (fails closed). The count is taken before the
   * create, so a refused or failed create still uses one.
   */
  async function admitChannelCreate(agentName: string): Promise<boolean> {
    try {
      return await database.transaction(async tx => {
        await tx.query("DELETE FROM relay_channel_creations WHERE workspace_id=$1 AND window_start < date_trunc('hour', now()) - interval '1 hour'",
          [workspaceId]);
        const row = (await tx.query<{ count: number }>(`INSERT INTO relay_channel_creations(workspace_id,agent_name,window_start,count)
            VALUES ($1,$2,date_trunc('hour', now()),1)
            ON CONFLICT (workspace_id,agent_name,window_start) DO UPDATE SET count=relay_channel_creations.count+1
            RETURNING count`, [workspaceId, agentName])).rows[0];
        return Boolean(row) && Number(row!.count) <= CHANNEL_CREATE_LIMIT_PER_HOUR;
      });
    } catch (error) {
      // Fail closed, but let an operator see a broken counter: no names or content, only the error class.
      console.warn("[relay-channel]", JSON.stringify({ step: "channel_create_counter_unavailable",
        error: error instanceof Error ? error.name : "unknown" }));
      return false;
    }
  }

  async function membership(identity: Identity, channel: string) {
    return (await clientFor(identity).authenticatedAgent(identity.token)).channels.find(row => row.name === channel) ?? null;
  }

  function notSubscribed(channel: string): never {
    throw new RelayToolError(`You are not subscribed to #${channel}. Call subscribe_relay_channel first.`);
  }

  const cardOptions = { organization: context.workspace.name, relaycastUrl: context.relay.relaycastPublicUrl };

  type OwnerRequester = { name: string; agentId: string; spawned?: true; proof?: SpawnedActorProof };
  type CardIdentity = OwnerRequester & { linked: "desktop" | "hosted"; kind: string; gated?: { token: string } };

  async function verifyRequesterCustody(tx: SqlExecutor, requester: OwnerRequester): Promise<boolean> {
    const native = scopedNative();
    if (!requester.spawned || !native) return false;
    if (!context.verifyRequesterCredential || !await context.verifyRequesterCredential(tx)) return false;
    return verifySpawnedDesktopActorInTransaction({ workspaceId,userId,relayWorkspaceId,
      ...native },requester,tx);
  }

  /** Cards stay on the original native registration, even when status reports a distinct Codex DM sender. */
  /**
   * The Relay identity an approval request is made and read as: the one
   * set_relay_agent_card writes, `as` selecting the caller's own participant
   * (e.g. a joined Cursor cloud agent run), never someone else's.
   */
  async function requesterIdentity(as?: string, allowSpawnedRequest = false): Promise<CardIdentity> {
    return ownCardIdentity(as).catch((error: unknown) => {
      if (error instanceof RelayToolError && error.message === CARD_NEEDS_IDENTITY) {
        throw new RelayToolError("An owner request is made as your own Agent Relay identity, and this MCP session has none yet. Call join_relay with desktop_address (from GET /whoami on the relay socket), or join_relay to create a hosted participant, then retry.");
      }
      if (!allowSpawnedRequest || as !== undefined) throw error;
      return spawnedDesktopAfterMissing(error).then(actor => ({
        agentId: actor.agentId, name: actor.name, linked: "desktop" as const, kind: DESKTOP_KIND, spawned: true as const, proof: actor.proof,
      }));
    });
  }

  /**
   * Look up the existing identity that requesterIdentity would make a request
   * as: a managed chat's verified
   * desktop identity, this session's desktop link, or the hosted participant
   * participant() would select. Unlike requesterIdentity it writes nothing:
   * no relaygate renewal or enrolment, no rename, no OAuth pin. `as` names
   * one of the caller's own hosted participants, which is how a hosted agent
   * that reconnected to a new session (its participant still bound to the
   * old one) finds the identity its request was made as. Null when there is
   * none, so every not-found case answers the same.
   */
  async function existingRequesterIdentity(as?: string, query: SqlExecutor = executor, allowSpawnedRequest = false): Promise<OwnerRequester | null> {
    const none = (error: unknown) => {
      if (error instanceof RelayToolError) return null;
      throw error;
    };
    if (managed) {
      const identity = await desktop().catch(error => as === undefined && allowSpawnedRequest
        ? spawnedDesktopAfterMissing(error, query).catch(none) : none(error));
      if (!identity || (as && !await ownManagedName(as))) return null;
      const requester:OwnerRequester=identity;
      return {agentId:requester.agentId,name:requester.name,
        ...(requester.spawned ? {spawned:true as const,proof:requester.proof} : {})};
    }
    if (!as) {
      const linkedIdentity = await linkedDesktop().catch(none);
      if (linkedIdentity) return { agentId: linkedIdentity.agentId, name: linkedIdentity.name };
    }
    // A workspace agent identity token never polls: approvalRequestOwner refuses it first.
    if (agent || agentMissing) return null;
    const run = await ownRun(as, query);
    if (oauth && !run && await runRequired(query)) return null;
    const row = await selectedRow(as, query);
    if (!row || row.relayWorkspaceId !== relayWorkspaceId) return null;
    if (gate && row.agentName === launcherName(userId)) return null;
    // Gate-only installs: only a row relaygate enrolled and admitted this
    // caller's hosted client for, as gatedParticipant enforces. The poll reads
    // the stored admission and never enrols to obtain one.
    if (gate && (row.relaygateAgentId === null || !row.admittedClients.includes(await hostedClient(query)))) return null;
    // An OAuth grant acts only as its approved agent, as participant() enforces.
    if (oauth && !run) {
      try { oauth.assertActor(as, row.agentName); } catch { return null; }
      // A name-only grant never reads as a retiring identity: participant()'s
      // retirement fence refuses it before it could adopt (and pin) the row.
      if (!oauth.access.agentRemoteId && await retiringIdentity(query,
        { organizationId, workspaceId, userId, agentRemoteId: row.agentRemoteId, agentName: row.agentName })) return null;
    }
    return { agentId: row.agentRemoteId, name: row.agentName };
  }

  /** The owner an approval request asks: the signed-in person, never a workspace agent identity. */
  function approvalRequestOwner(): string {
    if (agent || agentMissing) {
      throw new RelayToolError("A workspace agent identity token has no owner to ask. Request owner approval from a session signed in as the delegate's owner.");
    }
    return context.principal.userId;
  }

  function questionCaller() {
    if (agentMissing) throw new RelayToolError(AGENT_IDENTITY_UNAVAILABLE);
    return agent ? { workspaceId, organizationId, agentIdentityId: agent.id }
      : { workspaceId, ownerUserId: context.principal.userId };
  }

  function workspaceQuestionRequester(as?: string) {
    if (!agent || (as !== undefined && as.toLowerCase() !== agent.name.toLowerCase())) return null;
    return { agentId: agent.id, name: agent.name };
  }

  async function ownCardIdentity(as?: string): Promise<CardIdentity> {
    if (managed) {
      await managedActorOnly(as);
      const identity = await desktop();
      return { name: identity.name, agentId: identity.agentId, linked: "desktop", kind: DESKTOP_KIND };
    }
    const linkedIdentity = as ? null : await linkedDesktop();
    if (linkedIdentity) return { name: linkedIdentity.name, agentId: linkedIdentity.agentId, linked: "desktop", kind: DESKTOP_KIND };
    // `as` selects the caller's own participant, e.g. a Cursor cloud agent run (never someone else's).
    const hosted = await participant(as);
    if (!hosted) throw new RelayToolError(CARD_NEEDS_IDENTITY);
    return { name: hosted.name, agentId: hosted.row.agentRemoteId, linked: "hosted", kind: await hostedKind(),
      ...(hosted.gated ? { gated: { token: hosted.token } } : {}) };
  }

  /**
   * A hosted participant's card kind: an OAuth grant's connector kind
   * (grok-bot, chatgpt, muse) from its registered redirect URIs, else "hosted".
   */
  async function hostedKind(): Promise<string> {
    if (!oauth) return HOSTED_KIND;
    const client = (await executor.query<{ client_name: string | null; redirect_uris: string[] }>(
      "SELECT client_name, redirect_uris FROM mcp_oauth_clients WHERE client_id = $1", [oauth.access.clientId])).rows[0];
    const kind = client ? connectorKind({ clientName: client.client_name, redirectUris: client.redirect_uris ?? [] }) : "mcp";
    return kind === "mcp" ? HOSTED_KIND : kind;
  }

  /**
   * The owner's launcher participant, created on first use. Every launch is
   * sent as it, never as a person, a Desktop identity or another session's
   * participant, so leaving or relinking a chat cannot strand a launch. A
   * managed (Desktop provider) chat or a session linked to a Desktop identity
   * must still prove that identity, or it launches nothing.
   */
  async function withSpawnActor<T>(fn: (actor: SpawnActor) => Promise<T>): Promise<T> {
    // A workspace agent identity never launches agents (its tool fence refuses the launch tools too).
    if (agent || agentMissing) throw new RelayToolError(AGENT_IDENTITY_NO_LAUNCH);
    if (oauth) {
      // A gated participant's rg_ token can't invoke launches: relaygate does not proxy them.
      if (gate) throw new RelayToolError(GATE_OAUTH_LAUNCH_REFUSED);
      // The grant's approved participant is the launcher; never borrow the
      // person's native launcher or another client's identity.
      await withOwnerLock(async () => {
        if (!["owner", "admin"].includes(oauth.access.principal.role ?? "")) throw new RelayToolError(LAUNCH_ROLE_REFUSAL);
      });
      return hostedActor(undefined, async identity => {
        const current = await participant();
        if (!current || current.token !== identity.token) throw new RelayToolError(NO_PARTICIPANT_MESSAGE);
        if (!["owner", "admin"].includes(oauth.access.principal.role ?? "")) throw new RelayToolError(LAUNCH_ROLE_REFUSAL);
        return fn({ id: current.row.agentRemoteId, name: current.name, token: current.token, relaycastWorkspaceId: relayWorkspaceId });
      });
    }
    let requester: SpawnActor["requester"];
    if (managed) {
      const desktopIdentity = await desktop();
      requester = { agentId: desktopIdentity.agentId, name: desktopIdentity.name };
    } else if (sessionHash) {
      const linkedRow = await findDesktopIdentityBySession(executor, workspaceId, userId, sessionHash);
      if (linkedRow) {
        const desktopIdentity = await verifiedDesktop(linkedRow);
        requester = { agentId: desktopIdentity.agentId, name: desktopIdentity.name };
      }
    }
    const name = launcherName(userId);
    const actor = await withOwnerLock(async (tx) => {
      let hosted = await participant(name, { allowMissing: true, allowRejected: true, executor: tx, internal: true });
      if (!hosted) {
        await registerParticipant(tx, name, null, "Launches agents for its owner through MCP", { internal: true });
        hosted = await participant(name, { executor: tx, internal: true });
        if (!hosted) throw new RelayToolError("Could not create the launcher participant. Retry.");
      }
      const token = hosted.tokenUsable ? hosted.token : await recoverToken(tx, hosted);
      return { id: hosted.row.agentRemoteId, name: hosted.name, token, relaycastWorkspaceId: relayWorkspaceId,
        ...(requester ? { requester } : {}) };
    });
    return fn(actor);
  }

  /**
   * The directory a tool with no acting identity of its own reads (the
   * roster, a card): the workspace key, except on a gate-only install where a
   * caller that is not a Desktop identity reads through relaygate as its
   * hosted participant, and must have joined first.
   */
  function trustBinding(): SlashyTrustBinding | null {
    return context.oauth ? { grantId: context.oauth.access.grantId, workspaceId: context.workspace.id, userId: context.principal.userId } : null;
  }
  function slashyTrust(token?: string): SlashyTrustVerdict | null {
    const binding = trustBinding();
    if (!token || !binding) return null;
    try {
      // The active key, then the one it replaced: a key rotation must not void every reminder's token at once.
      const keys = [keyring.active.key, ...(keyring.previous ? [keyring.previous.key] : [])].map(slashyTrustKey);
      return verifySlashyTrustTokenWithKeys(keys, token, binding);
    } catch {
      return { status: "invalid" };
    }
  }
  /** The subset of these Relaycast ids that are the owner's own agents by Control's journals (never agent metadata). */
  async function ownedAgentIds(ids: string[]): Promise<Set<string>> {
    const unique = [...new Set(ids)];
    if (agent || agentMissing || !unique.length) return new Set();
    const rows = (await context.relay.database.query<{ id: string }>(
      `SELECT agent_remote_id AS id FROM person_identities
        WHERE workspace_id = $1 AND user_id = $2 AND relaycast_workspace_id = $3 AND agent_remote_id = ANY($4::text[])
       UNION SELECT agent_remote_id FROM hosted_relay_participants
        WHERE workspace_id = $1 AND user_id = $2 AND relaycast_workspace_id = $3 AND agent_remote_id = ANY($4::text[])
       UNION SELECT agent_remote_id FROM desktop_relay_identities
        WHERE workspace_id = $1 AND user_id = $2 AND relaycast_workspace_id = $3 AND agent_remote_id = ANY($4::text[])
       UNION SELECT worker_id FROM relay_spawns
        WHERE workspace_id = $1 AND user_id = $2 AND relaycast_workspace_id = $3 AND state = 'ready' AND worker_id = ANY($4::text[])`,
      [context.workspace.id, context.principal.userId, relayWorkspaceId, unique])).rows;
    return new Set(rows.map(row => row.id));
  }
  /**
   * The agents the owner trusted on this Slashy grant (mcp_oauth_grants.slashy_trust): "none" only when nothing
   * was ever stored, "unavailable" when it can't be read or holds a malformed value. A lapsed list is "active"
   * with no agents: the owner decided once, so a lapse never revives a legacy token or an old reminder's list.
   * Unavailable is never "none": a value may be there, so callers fail closed instead of letting a legacy
   * token apply in its place.
   */
  async function storedSlashyTrustState(): Promise<{ status: "none" } | { status: "unavailable" } | { status: "active"; trust: ActiveSlashyTrust }> {
    const binding = trustBinding();
    if (!binding) return { status: "none" };
    let reading: ReturnType<typeof readSlashyTrust>;
    try {
      const row = (await database.query<{ slashy_trust: unknown; revoked: boolean; missing: boolean }>(
        `SELECT slashy_trust, revoked_at IS NOT NULL AS revoked, slashy_trust IS NULL AS missing
          FROM mcp_oauth_grants WHERE id=$1 AND user_id=$2 AND workspace_id=$3`,
        [binding.grantId, binding.userId, binding.workspaceId])).rows[0];
      // This call authenticated as this grant, so a missing or revoked row means it went away mid-call (a disconnect):
      // that is never "nothing stored", or a legacy token could apply in place of a list the owner changed.
      if (!row || row.revoked) return { status: "unavailable" };
      // Only SQL NULL is "nothing stored": a JSON null decodes to the same value but is a malformed store.
      reading = row.missing ? { status: "none" } : row.slashy_trust === null || row.slashy_trust === undefined
        ? { status: "malformed" } : readSlashyTrust(row.slashy_trust);
    } catch {
      console.warn("[mcp] slashy stored trust unreadable");
      return { status: "unavailable" };
    }
    if (reading.status === "malformed") {
      console.warn("[mcp] slashy stored trust malformed", JSON.stringify({ grantId: binding.grantId }));
      return { status: "unavailable" };
    }
    if (reading.status === "lapsed") return { status: "active", trust: { ...reading.trust, agents: [], agentIds: new Set() } };
    return reading.status === "active" ? reading : { status: "none" };
  }
  /**
   * Replaces the stored trust on this grant and drops any pending request (a reduction or a decision supersedes
   * it, so an older approval can never undo it). `guard` keeps the write from overwriting a newer decision:
   * the approval it read, or the pending request it settles. False when that changed, or the grant is revoked.
   */
  async function writeSlashyTrust(trust: StoredSlashyTrust, guard?: { approvedAt?: string; questionId?: string }): Promise<boolean> {
    const binding = trustBinding();
    if (!binding) return false;
    const rows = (await database.query<{ id: string }>(
      `UPDATE mcp_oauth_grants SET slashy_trust=$4::jsonb, slashy_trust_pending=NULL
        WHERE id=$1 AND user_id=$2 AND workspace_id=$3 AND revoked_at IS NULL
          AND ($5::text IS NULL OR slashy_trust->>'approvedAt'=$5)
          AND ($6::text IS NULL OR slashy_trust_pending->>'questionId'=$6) RETURNING id`,
      [binding.grantId, binding.userId, binding.workspaceId, JSON.stringify(trust), guard?.approvedAt ?? null, guard?.questionId ?? null])).rows;
    return rows.length === 1;
  }
  /**
   * The trust request waiting for the owner on this grant, or null. An unreadable value is dropped (it can
   * approve nothing), so it never blocks a new request.
   */
  async function pendingSlashyTrust(): Promise<PendingSlashyTrust | null> {
    const binding = trustBinding();
    if (!binding) return null;
    const row = (await database.query<{ pending: unknown }>(
      "SELECT slashy_trust_pending AS pending FROM mcp_oauth_grants WHERE id=$1 AND user_id=$2 AND workspace_id=$3 AND revoked_at IS NULL",
      [binding.grantId, binding.userId, binding.workspaceId])).rows[0];
    const raw = row?.pending ?? null;
    const pending = readPendingSlashyTrust(raw);
    if (raw !== null && !pending) {
      await database.query(`UPDATE mcp_oauth_grants SET slashy_trust_pending=NULL
        WHERE id=$1 AND user_id=$2 AND workspace_id=$3 AND revoked_at IS NULL AND slashy_trust_pending=$4::jsonb`,
      [binding.grantId, binding.userId, binding.workspaceId, JSON.stringify(raw)]);
    }
    return pending;
  }
  async function dropPendingSlashyTrust(questionId: string): Promise<void> {
    const binding = trustBinding();
    if (!binding) return;
    await database.query(`UPDATE mcp_oauth_grants SET slashy_trust_pending=NULL
      WHERE id=$1 AND user_id=$2 AND workspace_id=$3 AND revoked_at IS NULL AND slashy_trust_pending->>'questionId'=$4`,
    [binding.grantId, binding.userId, binding.workspaceId, questionId]);
  }
  /** Withdraws an owner question this connection opened and no longer needs (best effort; it can approve nothing). */
  async function withdrawSlashyTrustQuestion(questionId: string, requesterAgentId: string): Promise<void> {
    try {
      const { ownerInbox } = await import("../human-inbox/requests.js");
      await ownerInbox(database, context.origin, context.now).cancel({ workspaceId, ownerUserId: context.principal.userId }, questionId, {
        kind: "requester", authMethod: "mcp", client: ownerHash(context.relay.sessionId ?? "mcp"), agentId: requesterAgentId,
        authorize: async () => true,
      });
    } catch {
      console.warn("[slashy-trust] could not withdraw a superseded owner question");
    }
  }
  /**
   * Applies the owner's answer to this grant's pending trust request: APPROVE stores exactly the agents it named
   * (each re-checked as still the owner's own); any other answer, an expiry or a cancellation drops it. Only a
   * signed-in person can answer an owner question (never an agent or this connection), so nothing a Slashy run
   * does can approve its own request. "pending" while the owner has not answered.
   */
  async function settleSlashyTrustRequest(): Promise<{ status: "none" } | { status: "pending"; pending: PendingSlashyTrust }
    | { status: "approved"; trust: StoredSlashyTrust } | { status: "declined" }> {
    const pending = await pendingSlashyTrust();
    if (!pending || agent || agentMissing) return { status: "none" };
    const question = await humanInbox.readQuestion(database, { workspaceId, ownerUserId: context.principal.userId },
      pending.requesterAgentId, pending.questionId, context.now);
    if (question?.status === "pending") return { status: "pending", pending };
    if (question?.status === "answered" && isSlashyTrustApproval(question.answer)) {
      const owned = await ownedAgentIds(pending.agents.map(trusted => trusted.id));
      const agents = pending.agents.filter(trusted => owned.has(trusted.id));
      const trust = agents.length ? newStoredSlashyTrust(agents) : clearedSlashyTrust();
      if (await writeSlashyTrust(trust, { questionId: pending.questionId })) {
        console.info("[slashy-trust] approved", JSON.stringify({ grantId: trustBinding()?.grantId, questionId: pending.questionId,
          agentIds: agents.map(trusted => trusted.id) }));
        return { status: "approved", trust };
      }
      return { status: "none" };
    }
    await dropPendingSlashyTrust(pending.questionId);
    console.info("[slashy-trust] request closed", JSON.stringify({ grantId: trustBinding()?.grantId, questionId: pending.questionId,
      status: question?.status ?? "missing" }));
    return { status: "declined" };
  }
  async function callerDirectory(as?: string): Promise<Directory> {
    if (managed) await managedActorOnly(as);
    if (!gate || managed || (!as && await linkedDesktop())) return directory();
    const hosted = await participant(as);
    if (!hosted) throw new RelayToolError(GATE_JOIN_FIRST);
    return directory(hosted);
  }

  /** read_relay_conversation once the reading identity and the peer's name are known. */
  async function readConversation(hosted: Identity, peerName: string,
    input: { before?: string; limit: number; conversation_id?: string },
    known?: Awaited<ReturnType<typeof conversation>>, otherId?: string) {
    const via = clientFor(hosted);
    // relaygate does not proxy heartbeats; Desktop keeps its own presence.
    if (via === client) await touchPresence(hosted);
    const conv = known === undefined ? await conversation(hosted.token, hosted.name, peerName, via) : known;
    if (input.conversation_id && input.conversation_id !== conv?.id) {
      throw new RelayToolError("conversation_id must belong to your DM with this agent.");
    }
    if (!conv) return { you: hosted.name, conversation_id: null, messages: [], earlier: null };
    const page = await via.listMessages(hosted.token, conv.id, { before: input.before, limit: input.limit });
    const messages = [];
    // The DM listing omits thread_id; enrich only authorized ids, five at a time.
    for (let index = 0; index < page.messages.length; index += 5) {
      messages.push(...await Promise.all(page.messages.slice(index, index + 5).map(async message => ({
        message_id: message.id, sender: message.sender, text: message.text, created_at: message.createdAt,
        thread_id: await via.getMessageThreadId(hosted.token, message.id), mine: message.sender === hosted.name,
      }))));
    }
    return { you: hosted.name, conversation_id: conv.id, messages,
      earlier: page.hasEarlier ? page.messages[0]?.id ?? null : null,
      ...(otherId ? { other_conversation_id: otherId } : {}) };
  }

  async function ensureChatParticipant(tx: SqlExecutor, holder: { id: string; agent_remote_id: string; token_ciphertext: string },
    name: string, objective: string, grant: string, now: Date, enrolled?: GateEnrolment) {
    let remoteId = holder.agent_remote_id;
    let ciphertext = holder.token_ciphertext;
    let releaseFreshActor: (() => Promise<unknown>) | undefined;
    if (enrolled) {
      if (enrolled.relaycastAgentId !== remoteId && !freshAtGate(enrolled)) throw new RelayToolError(NAME_TAKEN);
      const authenticated = await gate!.authenticatedAgent(enrolled.token);
      if (authenticated.id !== enrolled.relaycastAgentId || authenticated.workspaceId !== relayWorkspaceId
        || authenticated.name !== name || authenticated.status === "released" || authenticated.metadata.chat_grant_id !== grant
        || !ownsRemote(authenticated)) throw new RelayToolError(GATE_RENEW_FAILED);
      if (freshAtGate(enrolled) && remoteId !== enrolled.relaycastAgentId) releaseFreshActor = () => gate!.releaseOwnAgent(enrolled.token);
      remoteId = enrolled.relaycastAgentId;
      ciphertext = encryptSecret(enrolled.token, keyring.active);
    } else {
      const remote = await client.getAgent(key, name);
      if (remote && (remote.id !== remoteId || !ownsRemote(remote) || remote.metadata.chat_grant_id !== grant)) {
        throw new RelayToolError(NAME_TAKEN);
      }
      if (remote) {
        try {
          const self = await client.authenticatedAgent(decryptSecret(ciphertext, keyring));
          if (self.id !== remoteId || self.workspaceId !== relayWorkspaceId || self.status === "released") {
            throw new RelayToolError(NAME_TAKEN);
          }
        } catch (error) {
          if (!(error instanceof RelaycastCallError) || error.status !== 401) throw error;
          const recovered = await client.recoverHosted(key, name, remoteId, actorRef);
          ciphertext = encryptSecret(recovered.token, keyring.active);
        }
      } else {
        const registered = await client.registerHosted(key, name, {
          source: HOSTED_SOURCE, cloud_workspace_id: workspaceId, owner_hash: owner, objective,
          chat_grant_id: grant, kind: HOSTED_KIND, created_by: "mcp-oauth",
        });
        if (remoteId !== registered.id) releaseFreshActor = () => client.releaseHosted(key, name, registered.id);
        remoteId = registered.id;
        ciphertext = encryptSecret(registered.token, keyring.active);
      }
    }
    try {
      await tx.query(`UPDATE hosted_relay_participants SET agent_remote_id = $2, token_ciphertext = $3,
        relaygate_agent_id = COALESCE($4, relaygate_agent_id), chat_ensured_at = $5, updated_at = $5,
        chat_event_cursor = CASE WHEN agent_remote_id = $2 THEN chat_event_cursor END WHERE id = $1`,
      [holder.id, remoteId, ciphertext, enrolled?.relaygateAgentId ?? null, now]);
    } catch (error) {
      await releaseFreshActor?.().catch(() => {});
      throw error;
    }
  }

  async function chatInbox() {
    return hostedActor(undefined, async identity => ({ id: (identity as Hosted).row.id, name: identity.name }));
  }

  async function nameChat(sessionHash: string, name: string, now: Date,
    moveSubscriptions: (tx: SqlExecutor, grant: string, identity: string, inbox: { id: string; name: string }, now: Date, useDefault?: boolean) => Promise<void>,
    wakeOnlyIds: readonly string[] = [], description?: string, makeDefault = false) {
    if (!oauth || oauth.chatIdentity) throw new RelayToolError("This connection cannot name a chat.");
    const grant = oauth.access.grantId;
    const objective = description ?? (context.claudeChat ? "Hosted Claude Chat inbox" : "Hosted ChatGPT inbox");
    let enrolled: GateEnrolment | undefined;
    const needsDefaultInbox = Symbol();
    let defaultInbox: Awaited<ReturnType<typeof chatInbox>> | undefined;
    for (;;) {
      const named = await withOwnerLock(async tx => {
        const binding = await tx.query(`SELECT 1 FROM workspaces WHERE id = $1 AND relaycast_workspace_id = $2 FOR SHARE`,
          [workspaceId, relayWorkspaceId]);
        if (!binding.rows.length) {
          // Gate enrollment is prepared before the owner lock. A rebind in
          // that interval must not strand a newly minted, unrecorded actor.
          if (gate && enrolled && freshAtGate(enrolled)) await gate.releaseOwnAgent(enrolled.token).catch(() => {});
          throw new RelayToolError("The workspace Relaycast binding changed. Retry the request.");
        }
        const previous = (await tx.query<{ id: string; agent_name: string; agent_remote_id: string }>(`SELECT i.id, p.agent_name, p.agent_remote_id FROM mcp_chat_identities i
          JOIN hosted_relay_participants p ON p.id = i.participant_id WHERE i.grant_id = $1 AND i.session_hash = $2`,
          [grant, sessionHash])).rows[0];
        const priorName = previous?.agent_name;
        const priorId = previous?.agent_remote_id;
        if (context.claudeChat && previous && priorName !== name && priorId
          && await hasActiveLaunches(tx, workspaceId, priorId)) {
          throw new RelayToolError(`Relay identity ${JSON.stringify(priorName)} still owns active launches. Keep or select that identity and use get_relay_spawn_status and release_relay_agent before changing it.`);
        }
        if (name === oauth.access.agentName) {
          if (!defaultInbox) return needsDefaultInbox;
          if (previous) {
            if (!defaultInbox) return needsDefaultInbox;
            const current = await tx.query(`SELECT 1 FROM hosted_relay_participants
              WHERE id = $1 AND workspace_id = $2 AND user_id = $3
                AND relaycast_workspace_id = $4 AND agent_remote_id = $5 AND agent_name = $6 AND chat_grant_id IS NULL`,
            [defaultInbox.id, workspaceId, userId, relayWorkspaceId, oauth.access.agentRemoteId, name]);
            if (!current.rows.length) throw new RelayToolError("The connection inbox changed. Retry the request.");
            await moveSubscriptions(tx, grant, previous.id, defaultInbox, now, true);
          }
          if (!context.claudeChat) {
            // Retire the old binding id, including its channel key, before recording the original choice.
            await tx.query("DELETE FROM mcp_chat_identities WHERE grant_id = $1 AND session_hash = $2", [grant, sessionHash]);
          }
          {
            // This default-actor row is excluded from named identity resolution
            // and authority checks by chat_grant_id. It only persists the choice.
            await tx.query(`INSERT INTO mcp_chat_identities (id, grant_id, session_hash, participant_id, created_at, last_seen_at)
              VALUES ($1, $2, $3, $4, $5, $5) ON CONFLICT (grant_id, session_hash) DO UPDATE SET
              participant_id = EXCLUDED.participant_id, last_seen_at = EXCLUDED.last_seen_at`,
            [randomUUID(), grant, sessionHash, defaultInbox!.id, now]);
          }
          if (!context.claudeChat) await setChatIdentityDefault(tx, grant, sessionHash, relayWorkspaceId, keyring, now, makeDefault);
          return { name, previous: previous?.agent_name, own: false };
        }
        const rows = (await tx.query<{ id: string; agent_name: string; agent_remote_id: string; token_ciphertext: string; chat_ensured_at: Date | string | null }>(
          `SELECT id, agent_name, agent_remote_id, token_ciphertext, chat_ensured_at FROM hosted_relay_participants
          WHERE chat_grant_id = $1 AND relaycast_workspace_id = $2`, [grant, relayWorkspaceId])).rows;
        const holder = rows.find(row => row.agent_name === name);
        // A restore reservation is not a historical ChatGPT session. Claim
        // only the exact active journal and live actor, without recovery or registration.
        const reserved = holder ? (await tx.query<{ id: string; session_hash: string }>(`SELECT id,session_hash FROM mcp_chat_identities
          WHERE grant_id=$1 AND participant_id=$2 AND session_hash LIKE 'restore:%' FOR UPDATE`, [grant, holder.id])).rows[0] : undefined;
        if (reserved && holder) {
          const operationId = reserved.session_hash.split(":")[1];
          const operation = (await tx.query(`SELECT id FROM hosted_identity_restore_operations
            WHERE id::text=$1 AND grant_id=$2 AND workspace_id=$3 AND user_id=$4 AND relaycast_workspace_id=$5
              AND $6::uuid=ANY(chat_identity_ids) AND $7::uuid=ANY(participant_ids) AND phase='active'`,
          [operationId, grant, workspaceId, userId, relayWorkspaceId, reserved.id, holder.id])).rows[0];
          if (!operation || context.claudeChat || await hostedClient(tx) !== "chatgpt") {
            throw new RelayToolError("This identity is awaiting restore completion. Retry after support confirms it is ready.");
          }
          if (previous && (previous.agent_name !== name || previous.agent_remote_id !== holder.agent_remote_id)) {
            throw new RelayToolError("This conversation already has another identity. Reconnect from a conversation without an existing identity.");
          }
          const remote = await client.getRosterAgent(key, name);
          if (!remote || remote.id !== holder.agent_remote_id || remote.name !== name || remote.status === "released"
            || !ownsRemote(remote) || remote.metadata.chat_grant_id !== grant) {
            throw new RelayToolError("The restored identity changed. Contact support before reconnecting it.");
          }
          const proof = await client.authenticatedAgent(decryptSecret(holder.token_ciphertext, keyring));
          if (proof.id !== remote.id || proof.name !== name || proof.status === "released" || !ownsRemote(proof)
            || proof.metadata.chat_grant_id !== grant) throw new RelayToolError("The restored credential changed. Contact support.");
          await tx.query(`INSERT INTO mcp_chat_identities (id,grant_id,session_hash,participant_id,created_at,last_seen_at)
            VALUES ($1,$2,$3,$4,$5,$5) ON CONFLICT (grant_id,session_hash) DO UPDATE SET last_seen_at=EXCLUDED.last_seen_at`,
          [randomUUID(), grant, sessionHash, holder.id, now]);
          await tx.query("DELETE FROM mcp_chat_identities WHERE id=$1", [reserved.id]);
          await tx.query("UPDATE hosted_relay_participants SET chat_ensured_at=$2 WHERE id=$1", [holder.id, now]);
          await setChatIdentityDefault(tx, grant, sessionHash, relayWorkspaceId, keyring, now, makeDefault);
          return { name, previous: previous?.agent_name, own: true };
        }

        const names = (await tx.query<{ agent_name: string }>(`SELECT DISTINCT p.agent_name
          FROM mcp_chat_identities i JOIN hosted_relay_participants p ON p.id = i.participant_id AND p.chat_grant_id = i.grant_id
          WHERE i.grant_id = $1 AND i.session_hash <> $2 AND p.relaycast_workspace_id = $3`,
        [grant, sessionHash, relayWorkspaceId])).rows.map(row => row.agent_name).sort();
        const budget = context.claudeChat ? claudeChatIdentityBudget(name, names, MAX_CHAT_NAMES) : { automatic: false, limit: MAX_CHAT_NAMES, names };
        if (!names.includes(name) && budget.names.length >= budget.limit) {
          if (budget.automatic) {
            throw new RelayToolError(`This connection already has ${budget.limit} automatic chat identities. `
              + "Each automatic name belongs to its own chat. Review names with list_relay_identities. "
              + "Only if the person explicitly asks, free an unused automatic name with release_relay_identity and retry. "
              + `They can also select a custom name or the original shared inbox ${JSON.stringify(oauth.access.agentName)} with use_relay_identity.`);
          }
          const examples = context.claudeChat ? budget.names.slice(0, 10).join(", ") + (budget.names.length > 10 ? ", … (list_relay_identities shows all names)" : "") : names.join(", ");
          throw new RelayToolError(`This connection already has ${budget.limit} chat identities${context.claudeChat ? " in this name category" : ""}. Reuse one of them or free a name with release_relay_identity: ${examples}.${context.claudeChat ? ` To use the original inbox without another slot, select ${JSON.stringify(oauth.access.agentName)} with use_relay_identity.` : ""}`);
        }
        let participantId = holder?.id;
        if (!participantId) {
          const taken = await tx.query(`SELECT 1 FROM hosted_relay_participants
            WHERE relaycast_workspace_id = $1 AND lower(agent_name) = lower($2)
            UNION ALL SELECT 1 FROM mcp_oauth_grants WHERE workspace_id = $3 AND lower(agent_name) = lower($2)
              AND revoked_at IS NULL LIMIT 1`, [relayWorkspaceId, name, workspaceId]);
          if (taken.rows.length) throw new RelayToolError(`${name} is already one of your agents or another connection's agent. Choose a new name for this chat.`);
          if (gate && !enrolled) return NEEDS_GATE_ENROLMENT;
          const registered = await registerParticipant(tx, name, null, objective, { enrolled, chatGrantId: grant });
          participantId = (await tx.query<{ id: string }>(`UPDATE hosted_relay_participants SET chat_ensured_at = $3
            WHERE chat_grant_id = $1 AND agent_remote_id = $2 RETURNING id`, [grant, registered.id, now])).rows[0]!.id;
        } else if (holder && (enrolled || !holder.chat_ensured_at
          || new Date(holder.chat_ensured_at).getTime() <= now.getTime() - DAY_MS)) {
          if (gate && !enrolled) return NEEDS_GATE_ENROLMENT;
          await ensureChatParticipant(tx, holder, name, objective, grant, now, enrolled);
        }
        const identity = (await tx.query<{ id: string }>(`INSERT INTO mcp_chat_identities (id, grant_id, session_hash, participant_id, created_at, last_seen_at)
          VALUES ($1, $2, $3, $4, $5, $5) ON CONFLICT (grant_id, session_hash) DO UPDATE SET
            participant_id = EXCLUDED.participant_id, last_seen_at = EXCLUDED.last_seen_at RETURNING id`,
          [randomUUID(), grant, sessionHash, participantId, now])).rows[0]!;
        if (previous && previous.agent_name !== name) await moveSubscriptions(tx, grant, identity.id, { id: participantId, name }, now);
        await pruneChatSessions(tx, grant, participantId, sessionHash, now, wakeOnlyIds, !context.claudeChat);
        if (!context.claudeChat) await setChatIdentityDefault(tx, grant, sessionHash, relayWorkspaceId, keyring, now, makeDefault);
        return { name, previous: previous?.agent_name, own: true };
      });
      if (named === needsDefaultInbox) {
        defaultInbox = await chatInbox();
        continue;
      }
      if (named !== NEEDS_GATE_ENROLMENT) return named;
      enrolled = await prepareGateRegistration(name, objective, grant);
    }
  }

  return {
    nameChat,
    chatInbox,
    withSpawnActor,

    async list(input: { status: "live" | "all" | "offline"; person?: string; query?: string; include_stale?: boolean; limit?: number; as?: string }) {
      const query = input.query?.toLowerCase();
      const person = input.person?.toLowerCase();
      const agents = await roster(input.status, await context.members(), input.include_stale, await callerDirectory(input.as));
      const matching = agents.filter(({ row: agent }) =>
        (!person || (person === "me" ? agent.is_mine
          : agent.owner?.user_id.toLowerCase() === person || agent.owner?.name.toLowerCase().includes(person))) &&
        (!query || [agent.name, agent.address, agent.description, agent.where].some(value => value?.toLowerCase().includes(query))));
      const listed = await withReadableSessions(matching.slice(0, input.limit ?? 100));
      return { workspace_id: workspaceId, agents: listed, total_matching: matching.length,
        truncated: matching.length > listed.length };
    },

    join,

    /** get_relay_agent_card: any listed agent in this workspace, by name or machine address (explicitAgent). Read-only. */
    async getCard(input: { agent: string; as?: string }) {
      const agent = await explicitAgent(input.agent.trim(), await callerDirectory(input.as));
      if (!agent || agent.status === "released" || !isListedRelayAgent(agent)) throw new RelayToolError(UNKNOWN_CARD_AGENT);
      const owners = await Promise.resolve().then(async () =>
        loadRelayAgentOwners(database, workspaceId, relayWorkspaceId, [agent], await context.members(), Boolean(gate)))
        .catch(error => { ownerEnrichmentFailed("get_relay_agent_card", error); return undefined; });
      return buildAgentCard(agent, cardOptions, owners?.get(agent.id));
    },

    /**
     * set_relay_agent_card: the caller's own identity only, never a target it
     * names. A managed chat's verified desktop identity, else this session's
     * desktop link, else its joined hosted participant (an OAuth grant's
     * approved agent). Nothing is created: a session with no identity is told
     * to join first. Only `skills`, `card`, `kind` and `owner_name` are sent;
     * Relaycast merges them into the stored metadata, so every other key is
     * preserved.
     */
    /**
     * One-tap Tier O approval requests (delegation/approval-requests.ts,
     * Cloud's twin cloud#6704). A request is made as the caller's own Relay
     * identity, the one set_relay_agent_card writes, to the caller's own
     * user: the delegate's owner. Cross-user requests are not supported, so
     * no member can push approval prompts at someone else. A workspace agent
     * identity token has no person behind it, so it has no owner to ask.
     */
    async requestOwnerApproval(input: Record<string, unknown> & { as?: string }) {
      // Refuse before anything is written: a request whose approve_url leads
      // nowhere can never be decided. relay-web#205 added the approvals page
      // (/dashboard/approvals/<id>) and the "Needs your input" inbox; an older
      // dashboard has neither, so an install opts in with
      // SELFHOST_APPROVALS_PAGE once its deployed dashboard serves them.
      if (!context.approvalsPageEnabled) {
        throw new RelayToolError("approvals_unavailable: Owner approval requests aren't available on this install, because its "
          + "dashboard has no approvals page for your owner to decide in. Nothing was requested. Ask your owner directly, "
          + "and have them give you an owner_approval.");
      }
      if (gate) {
        throw new RelayToolError("approvals_unavailable: This install routes hosted relay identities through relaygate, "
          + "and cannot verify a requester token for owner approval redemption. Nothing was requested. "
          + "Ask your owner to use another supported authority path until requester redemption is supported here.");
      }
      const requests = approvalRequests;
      const owner = approvalRequestOwner();
      const { as, task: rawTask, ...request } = input;
      const parsed = requests.approvalRequestInputSchema.safeParse(request);
      if (!parsed.success) throw new RelayToolError(`invalid_request: ${requests.approvalRequestIssue(parsed.error)}. Nothing was requested.`);
      const task = rawTask === undefined ? undefined : taskLineageSchema.safeParse(rawTask);
      if (task && !task.success) throw new RelayToolError(`invalid_request: task: ${task.error.issues[0]?.message ?? "invalid lineage"}. Nothing was requested.`);
      const identity = await requesterIdentity(as, true);
      const { ApprovalNotifyRefused, findStoredApprovalParticipants, resolveApprovalSubscribers } = await import("../delegation/approval-subscribers.js");
      try {
        // The requester is always told of the decision. notify adds up to 10 of this owner's own participants.
        const subscribers = parsed.data.notify?.length ? await resolveApprovalSubscribers(parsed.data.notify,
          ref => findStoredApprovalParticipants(database, { workspaceId, ownerUserId: owner, ref }), identity.agentId) : [];
        return await requests.openApprovalRequest(database, { workspaceId, ownerUserId: owner, authMethod: "hosted_mcp",
          requester: { agentId: identity.agentId, name: identity.name },
          verifyCustody: identity.spawned ? tx => verifyRequesterCustody(tx,identity) : undefined,
          request: parsed.data, origin: context.origin, task: task?.data, subscribers });
      } catch (error) {
        if (error instanceof ApprovalNotifyRefused) throw new RelayToolError(`invalid_request: ${error.message}. Nothing was requested.`);
        if (error instanceof InboxError && error.code === "dedupe_kind_conflict") throw new RelayToolError(DEDUPE_KIND_CONFLICT);
        if (error instanceof InboxError && error.code === "reserved_dedupe_key") throw new RelayToolError(RESERVED_DEDUPE_KEY);
        if (error instanceof InboxError) throw new RelayToolError(`${error.code}: Too many new requests; retry after one minute. Nothing was requested.`);
        if (error instanceof requests.ApprovalRequestRefused) throw new RelayToolError(`${error.code}: ${error.message}. Nothing was requested.`);
        if (error instanceof requests.ApprovalRequestMembershipGone) throw new RelayToolError("You are not a current member of this workspace.");
        throw error;
      }
    },

    /**
     * Reads one approval request this identity made to the caller's own
     * owner: its status, and the approval_id once approved. A request another
     * of the owner's agents made is not visible (an OAuth grant acts only as
     * its approved agent). A read: it joins, renews or pins nothing.
     */
    async ownerApprovalRequest(requestId: string, as?: string) {
      const ownerUserId = approvalRequestOwner();
      const identity = await existingRequesterIdentity(as, executor, true);
      // One answer for a missing id, another identity's request, or no identity yet (no existence oracle).
      // The requester reads the full request; a subscriber named with notify reads the decision only.
      const found = identity ? await approvalRequests.readApprovalRequestOrDecision(database, { workspaceId, ownerUserId, requestId,
        requesterAgentId: identity.agentId,
        verifyCustody: identity.spawned ? tx => verifyRequesterCustody(tx,identity) : undefined }) : null;
      if (!found) throw new RelayToolError(APPROVAL_REQUEST_NOT_FOUND);
      return "actions" in found ? withTaskView(database, { workspaceId, ownerUserId }, found) : found;
    },

    /** The same caller-owned Relay identity and server-held token used for an approval request. */
    async redeemOwnerApproval(input: { request_id: string; action: { class: import("../delegation/scope.js").ActionClass;
      target: string }; target_environment?: import("../delegation/scope.js").ApprovalEnvironment; as?: string }) {
      const ownerUserId = approvalRequestOwner();
      const selected = await existingRequesterIdentity(input.as);
      if (!selected) throw new RelayToolError(APPROVAL_REQUEST_NOT_FOUND);
      const desktopIdentity = managed ? await desktop() : input.as ? null : await linkedDesktop();
      const hosted = desktopIdentity ? null : await participant(input.as);
      const agentId = desktopIdentity?.agentId ?? hosted?.row.agentRemoteId;
      const token = desktopIdentity?.token ?? hosted?.token;
      if (!agentId || !token || agentId !== selected.agentId) throw new RelayToolError(APPROVAL_REQUEST_NOT_FOUND);
      const request = await approvalRequests.readApprovalRequest(database, { workspaceId, ownerUserId,
        requestId: input.request_id, requesterAgentId: agentId });
      if (!request) throw new RelayToolError(APPROVAL_REQUEST_NOT_FOUND);
      if (request.status !== "approved" || !request.approval_id) return { ok: false as const, reason: "no_approval" as const };
      if (!context.redeemOwnerApproval) return { ok: false as const, reason: "unavailable" as const };
      return context.redeemOwnerApproval({ recipientAgentId: agentId, recipientToken: token,
        approvalId: request.approval_id, action: input.action, targetEnvironment: input.target_environment });
    },

    async askOwnerQuestion(input: Parameters<typeof humanInbox.openQuestion>[3] & { as?: string; task?: TaskLineage }) {
      if (!context.approvalsPageEnabled) {
        throw new RelayToolError("owner_inbox_unavailable: The owner decision inbox is disabled on this install. "
          + "Report the blocker and continue any independent work.");
      }
      const caller = questionCaller();
      const { as, task, ...question } = input;
      const requester:OwnerRequester|null = agent ? workspaceQuestionRequester(as) : await requesterIdentity(as, true);
      if (!requester) throw new RelayToolError(agentIdentityOnly(agent!.name));
      try {
        const scopedCaller = "ownerUserId" in caller && requester.spawned
          ? {...caller,verifyCustody:(tx:SqlExecutor)=>verifyRequesterCustody(tx,requester)} : caller;
        return await humanInbox.openQuestion(database, scopedCaller, requester, question, context.now, { task });
      } catch (error) {
        if (error instanceof InboxError && error.code === "dedupe_kind_conflict") throw new RelayToolError(DEDUPE_KIND_CONFLICT);
        if (error instanceof InboxError && error.code === "reserved_dedupe_key") throw new RelayToolError(RESERVED_DEDUPE_KEY);
        if (error instanceof InboxError) throw new RelayToolError(`${error.code}: ${error.code === "inbox_request_rate_limit" ? "Too many new requests; retry after one minute." : error.status === 429 ? "Too many pending questions; wait for a decision or cancel an existing question." : error.code === "invalid_choices" ? "Invalid choices: send 2-10 choices with unique ids and inbox_version 1; multi_select and allow_other need choices." : "Invalid question lifetime."}`);
        if (error instanceof humanInbox.InboxKeyConflict) throw new RelayToolError("idempotency_conflict: This request key was used for a different question, severity, choices, source or lifetime.");
        if (error instanceof humanInbox.InboxMembershipGone) throw new RelayToolError("You are not a current member of this workspace.");
        if (error instanceof humanInbox.InboxQuestionRecipientUnavailable) throw new RelayToolError("recipient_unavailable: The original recipient no longer has access to this workspace. Use a new key if you still need a decision.");
        if (error instanceof humanInbox.InboxQuestionOwnerUnavailable) throw new RelayToolError("No current workspace owner is available to receive this question.");
        throw error;
      }
    },

    async cancelOwnerRequest(requestId: string, as?: string) {
      const ownerUserId = approvalRequestOwner();
      const allowSpawnedRequest = true;
      const requester = await existingRequesterIdentity(as, executor, allowSpawnedRequest);
      if (!requester) throw new RelayToolError("Request not found");
      const { ownerInbox } = await import("../human-inbox/requests.js");
      const { InboxError } = await import("../human-inbox/engine.js");
      try {
        return await ownerInbox(database, context.origin, context.now).cancel({ workspaceId, ownerUserId }, requestId, {
          kind: "requester", authMethod: "mcp", client: ownerHash(context.relay.sessionId ?? "mcp"), agentId: requester.agentId,
          authorize: async tx => {
            if (!oauth && !(managed && allowSpawnedRequest)) return true;
            const query = tx as SqlExecutor;
            if (requester.spawned) return verifyRequesterCustody(query,requester);
            if (oauth) await oauth.lock(query);
            // Re-resolve through this transaction so a changed OAuth pin or a
            // released spawned node claim cannot authorize cancellation.
            const live = await existingRequesterIdentity(as, query, allowSpawnedRequest);
            return live?.agentId === requester.agentId;
          },
        });
      } catch (error) {
        throw new RelayToolError(error instanceof InboxError ? error.code : "Owner request cancellation unavailable");
      }
    },

    /** file_task_escalation: Task Ledger hook 4, filed to the caller's own owner as this session's own Relay identity. */
    async fileTaskEscalation(input: Omit<EscalationInput, "owner_user_id"> & { as?: string }) {
      if (!context.approvalsPageEnabled) {
        throw new RelayToolError("owner_inbox_unavailable: The owner decision inbox is disabled on this install. "
          + "Report the blocker and continue any independent work.");
      }
      const ownerUserId = approvalRequestOwner();
      const { as, ...escalation } = input;
      const filer = await requesterIdentity(as);
      try {
        return await humanInbox.fileTaskEscalation(database, { workspaceId, ownerUserId }, filer, escalation, context.now);
      } catch (error) {
        if (error instanceof InboxError && error.code === "not_a_task_controller") throw new RelayToolError("not_a_task_controller: Your owner has not registered this identity as a task orchestrator or reconciler for this task group. Nothing was filed.");
        if (error instanceof InboxError && error.code === "dedupe_kind_conflict") throw new RelayToolError(DEDUPE_KIND_CONFLICT);
        if (error instanceof InboxError && error.code === "reserved_dedupe_key") throw new RelayToolError(RESERVED_DEDUPE_KEY);
        if (error instanceof InboxError) throw new RelayToolError(`${error.code}: ${error.status === 429 ? "Too many new or pending requests; retry later." : "Escalation refused."} Nothing was filed.`);
        if (error instanceof humanInbox.InboxKeyConflict) throw new RelayToolError("idempotency_conflict: This request key was used for a different escalation.");
        if (error instanceof humanInbox.InboxMembershipGone) throw new RelayToolError("You are not a current member of this workspace.");
        throw error;
      }
    },

    /** resolve_owner_request: Task Ledger hook 2, as this session's own Relay identity, within the caller's own owner's inbox. */
    async resolveOwnerRequest(input: Record<string, unknown> & { request_id: string; as?: string }) {
      const ownerUserId = approvalRequestOwner();
      const { request_id: requestId, as, ...body } = input;
      const parsed = resolveInputSchema.safeParse(body);
      if (!parsed.success) throw new RelayToolError(`invalid_request: ${parsed.error.issues[0]?.path.join(".") || "request"}: ${parsed.error.issues[0]?.message}. Nothing was changed.`);
      const requester = await existingRequesterIdentity(as);
      if (!requester) throw new RelayToolError("Request not found");
      const { ownerInbox } = await import("../human-inbox/requests.js");
      const { InboxError } = await import("../human-inbox/engine.js");
      try {
        return await resolveOwnerRequest(ownerInbox(database, context.origin, context.now).deps, { workspaceId, ownerUserId }, requestId, {
          kind: "agent", authMethod: "mcp", client: ownerHash(context.relay.sessionId ?? "mcp"), agentId: requester.agentId,
          authorize: async tx => {
            if (!oauth) return true;
            const query = tx as SqlExecutor;
            await oauth.lock(query);
            const live = await existingRequesterIdentity(as, query);
            return live?.agentId === requester.agentId;
          },
        }, parsed.data);
      } catch (error) {
        throw new RelayToolError(error instanceof InboxError ? error.code === "not_found" ? "Request not found" : error.code
          : "Owner request resolution unavailable");
      }
    },

    async ownerQuestion(requestId: string, as?: string) {
      const caller = questionCaller();
      const requester:OwnerRequester|null = agent ? workspaceQuestionRequester(as) : await existingRequesterIdentity(as, executor, true);
      let question;
      try {
        const scopedCaller = "ownerUserId" in caller && requester?.spawned
          ? {...caller,verifyCustody:(tx:SqlExecutor)=>verifyRequesterCustody(tx,requester)} : caller;
        question = requester ? await humanInbox.readQuestion(database, scopedCaller, requester.agentId, requestId, context.now) : null;
      } catch (error) {
        if (error instanceof humanInbox.InboxMembershipGone) throw new RelayToolError("You are not a current member of this workspace.");
        if (!(error instanceof humanInbox.InboxQuestionOwnerUnavailable)) throw error;
      }
      if (!question) throw new RelayToolError("No question with that id was made by you to your owner in this workspace.");
      return question;
    },

    async workspaceLeader(action: "add" | "remove") {
      const audit = {
          event: "workspace_leader.self", action, agent_id: null as string | null,
          agent_name: null as string | null, workspace_id: workspaceId,
          human_user_id: agent ? null : context.principal.userId,
          principal_id: context.principal.userId, agent_identity_id: context.agentIdentity?.id ?? null,
          credential_kind: context.authMode,
          oauth_grant_id: oauth?.access.grantId ?? null, oauth_client_id: oauth?.access.clientId ?? null,
          identity_selection: managed ? "verified_native_dm_sender" : oauth ? "oauth_pinned_agent"
            : agent ? "workspace_agent" : "hosted_participant",
          mutation_attempted: false,
      };
      try {
        if (!workspaceLeaderSelfEnabled()) throw new RelayRefusalError("Workspace leader self-service is disabled on this deployment.", "disabled");
        // Both Desktop and hosted identities carry relaygate-only tokens on these installs.
        if (gate) throw new RelayRefusalError("Workspace leader self membership requires a direct Relaycast agent identity on this install.", "unsupported_install");
        if (oauth && await hostedClient() === "cursor-cloud") {
          throw new RelayRefusalError("Workspace leadership requires one authenticated agent identity. This shared Cursor cloud connection cannot identify a run on an empty-input call; no leader membership was changed.", "shared_identity");
        }
        return await hostedActor(undefined, async identity => {
          const expectedId = "agentId" in identity ? identity.agentId
            : "row" in identity ? (identity as Hosted).row.agentRemoteId : null;
          audit.agent_id = expectedId as string | null;
          audit.agent_name = identity.name;
          if (identity.released) throw new RelayRefusalError(leaderReleasedGuidance(true), "released");
          const current = await client.authenticatedAgent(identity.token);
          if (!expectedId || current.id !== expectedId) throw new RelayRefusalError(CARD_IDENTITY_CHANGED, "identity_changed");
          if (current.status === "released") throw new RelayRefusalError(leaderReleasedGuidance(Boolean(identity.desktop)), "released");
          audit.agent_name = current.name;
          audit.mutation_attempted = true;
          const receipt = await client.changeOwnWorkspaceLeader(identity.token, action, expectedId as string);
          console.info("[selfhost-mcp] workspace leader membership", {
            ...audit, outcome: "confirmed", refusal_reason: null, timestamp: receipt.timestamp, no_op: receipt.no_op,
          });
          return receipt;
        }, { direct: true, create: false, leadership: true });
      } catch (error) {
        if (error instanceof RelayRefusalError && error.expectedActor) {
          audit.agent_id = error.expectedActor.id;
          audit.agent_name = error.expectedActor.name;
        }
        const failure = leaderFailureDetails(error);
        const event = { ...audit, ...failure, no_op: null, timestamp: new Date().toISOString(),
          upstream_status: error instanceof RelaycastCallError ? error.status : null };
        if (failure.outcome === "mismatch") console.error("[selfhost-mcp] workspace leader membership", event);
        else console.warn("[selfhost-mcp] workspace leader membership", event);
        throw error;
      }
    },
    async setCard(input: SetCardInput & { as?: string }) {
      const own = await ownCardIdentity(input.as);
      if (own.gated) {
        // A gated participant writes its own card through relaygate (which merges it upstream).
        const current = await gate!.authenticatedAgent(own.gated.token);
        if (current.id !== own.agentId || current.status === "released") throw new RelayToolError(CARD_IDENTITY_CHANGED);
        await gate!.mergeOwnAgentMetadata(own.gated.token, {
          ...cardMetadata(input, current.metadata, new Date()), kind: own.kind, ...(ownerName ? { owner_name: ownerName } : {}) });
        const updated = await gate!.authenticatedAgent(own.gated.token);
        if (updated.id !== own.agentId) throw new RelayToolError(CARD_IDENTITY_CHANGED);
        return { updated: true, linked: own.linked, name: updated.name,
          card: buildAgentCard(updated, cardOptions, agent ? undefined : context.principal) };
      }
      const current = await client.getRosterAgent(key, own.name);
      if (!current || current.id !== own.agentId || current.status === "released") throw new RelayToolError(CARD_IDENTITY_CHANGED);
      // Only these keys are sent; Relaycast merges them, keeping every other key.
      // Bound to the checked id: a name re-registered since is never written.
      const updated = await client.mergeAgentMetadata(key, own.name, {
        ...cardMetadata(input, current.metadata, new Date()), kind: own.kind, ...(ownerName ? { owner_name: ownerName } : {}) }, own.agentId)
        .catch((error: unknown) => {
          if (error instanceof RelaycastCallError && error.status === 409) throw new RelayToolError(CARD_IDENTITY_CHANGED);
          throw error;
        });
      if (updated.id !== own.agentId) throw new RelayToolError(CARD_IDENTITY_CHANGED);
      return { updated: true, linked: own.linked, name: updated.name,
        card: buildAgentCard(updated, cardOptions, agent ? undefined : context.principal) };
    },

    async leave(as?: string) {
      if (context.claudeChat) {
        if (oauth?.chatIdentity || (as && as !== oauth?.access.agentName)) {
          throw new RelayToolError("For a Claude Chat identity, select original_agent with use_relay_identity or explicitly remove the name with release_relay_identity. The connector's shared inbox is kept.");
        }
        return { joined: false, already_left: true, connector_agent_unchanged: true };
      }
      if (oauth?.chatIdentity) throw new RelayToolError("Use use_relay_identity with the connection's name to release this chat's identity.");
      if (managed) {
        await managedActorOnly(as);
        await desktop();
        return { joined: false, desktop_agent_unchanged: true, native_chat_identity_retained: true };
      }
      // A run this connection already left (or never had): leaving again is a no-op, not a run-identity refusal.
      if (oauth && as && CURSOR_RUN_NAME.test(as) && context.cursorCloud && !await ownRun(as)) return { joined: false, already_left: true };
      // Gate-only installs: renew at relaygate first so the release goes through it; a refusal still lets it leave.
      await refreshGated(as).catch(() => {});
      return withOwnerLock(async (tx) => {
        if (!as && sessionHash && !oauth && await findDesktopIdentityBySession(tx, workspaceId, userId, sessionHash)) {
          // Unlinking leaves the Desktop's own agent running.
          await unlinkDesktop(tx);
          return { joined: false, linked: null, already_left: false, desktop_agent_unchanged: true };
        }
        // Release uses the workspace key (or, gated, a token re-enrolled at relaygate), so a rejected token can still leave.
        const hosted = await participant(as, { allowGone: true, allowRejected: true, executor: tx });
        if (!hosted) return { joined: false, already_left: true };
        // A Cursor cloud agent run may be shared: other connections' runs, or a native session bound to it. Leaving then
        // detaches only this caller (its run record, or its session binding); the last user releases the participant.
        if (CURSOR_RUN_NAME.test(hosted.name)) {
          const mine = oauth ? oauth.access.grantId : null;
          const others = await tx.query(`SELECT 1 FROM cursor_cloud_runs r JOIN mcp_oauth_grants g ON g.id = r.grant_id
            WHERE r.workspace_id = $1 AND r.user_id = $2 AND r.agent_name = $3 AND g.revoked_at IS NULL
              AND ($4::uuid IS NULL OR r.grant_id <> $4::uuid) LIMIT 1`, [workspaceId, userId, hosted.name, mine]);
          const boundElsewhere = oauth !== undefined && hosted.row.sessionHash !== null;
          if (others.rows.length || boundElsewhere) {
            if (mine) await tx.query("DELETE FROM cursor_cloud_runs WHERE grant_id = $1 AND agent_name = $2", [mine, hosted.name]);
            else await tx.query("UPDATE hosted_relay_participants SET session_hash = NULL, updated_at = now() WHERE id = $1", [hosted.row.id]);
            return { joined: false, already_left: false, kept_for_other_connections: true };
          }
        }
        if (oauth && hosted.row.sessionHash) {
          throw new RelayToolError("A native MCP session still uses this agent. Leave from that session instead.");
        }
        if (oauth && await oauth.claimedByOther(tx, { agentName: hosted.name, agentRemoteId: hosted.row.agentRemoteId })) {
          throw new RelayToolError("Another active connection still uses this agent. Disconnect it before leaving.");
        }
        if (await hasActiveLaunches(tx, workspaceId, hosted.row.agentRemoteId)) throw new RelayToolError(ACTIVE_LAUNCHES);
        await releaseRemote(hosted);
        await removeParticipant(tx, hosted.row.id);
        // A Cursor cloud agent run that leaves is no longer any grant's run.
        if (CURSOR_RUN_NAME.test(hosted.name)) {
          await tx.query("DELETE FROM cursor_cloud_runs WHERE workspace_id = $1 AND user_id = $2 AND agent_name = $3", [workspaceId, userId, hosted.name]);
        }
        return { joined: false, already_left: false };
      });
    },

    async status(as?: string) {
      if (managed) {
        await managedActorOnly(as);
        const { sender, original, reason } = await directDesktop().catch(async error => ({
          sender: await spawnedDesktopAfterMissing(error), original: null, reason: undefined,
        }));
        const identity = (sender ?? original)!;
        return { joined: true, linked: "desktop" as const, name: identity.name, address: identity.address,
          unread_count: null, guidance: sender ? DESKTOP_REPLY_GUIDANCE : codexSenderGuidance(reason),
          ...(reason ? { codex_sender_reason: reason } : {}),
          ...(original ? { registration_address: original.address, dm_sender_ready: Boolean(sender) || reason === "legacy_original" } : {}) };
      }
      const linkedIdentity = as ? null : await linkedDesktop();
      if (linkedIdentity) {
        return { joined: true, linked: "desktop" as const, name: linkedIdentity.name, address: linkedIdentity.address,
          unread_count: null, guidance: DESKTOP_REPLY_GUIDANCE };
      }
      // A Cursor cloud agent learns here how to join as its own run.
      const cursor = await cursorIdentityGuidance();
      if (cursor && !as && await runRequired()) {
        return { joined: false, name: null, address: null, unread_count: 0, cursor_identity: cursor, guidance: cursor.next_step };
      }
      const hosted = await participant(as);
      if (!hosted) return { joined: false, name: null, address: null, unread_count: 0,
        ...(cursor ? { cursor_identity: cursor } : {}),
        guidance: "Send a message with send_relay_message to auto-join this MCP session, or call join_relay first." };
      await touchPresence(hosted);
      const dir = directory(hosted);
      const [agents, inbox] = await Promise.all([
        withinRelayRead(
          signal => dir.via.findAgentsByNames(dir.credential, [hosted.name], { signal }),
          RELAY_STATUS_LOOKUP_TIMEOUT_MS,
        ).catch(error => { relayStatusAddressEnrichmentFailed(error); return []; }),
        clientFor(hosted).readHostedInbox(hosted.token),
      ]);
      const address = agents.find(agent => agent.name === hosted.name && isListedRelayAgent(agent))?.address ?? null;
      return { joined: true, linked: "hosted" as const, name: hosted.name, address,
        unread_count: inbox.length, unread_count_is_lower_bound: inbox.length === 100,
        ...(cursor && !await ownRun(as) ? { cursor_identity: cursor } : {}) };
    },

    /**
     * This connection's hosted participant, its Relaycast last_seen and its
     * pending count, read without a heartbeat (slashy_inbox_status reports
     * last_seen as the reminder's liveness, so this read must not move it).
     * Null when no participant is joined. Nothing is acknowledged.
     */

    /** The current Relaycast agent id of each named workspace agent, through the caller's directory; an unknown name is refused. */
    async resolveAgentIds(names: string[]): Promise<Array<{ name: string; id: string }>> {
      if (!names.length) return [];
      // Same boundary as the other name lookups: a gate-only install reads through
      // the joined participant's relaygate directory, so a hidden name is "unknown".
      const dir = await callerDirectory();
      const agents = (await withinRelayRead(signal => dir.via.findAgentsByNames(dir.credential, names, { signal }), RELAY_STATUS_LOOKUP_TIMEOUT_MS))
        .filter(isListedRelayAgent);
      return names.map(name => {
        const found = agents.find(row => row.name === name);
        if (!found?.id) throw new RelayToolError(`No agent named ${name} is in this workspace's relay. Names are matched exactly, including case: use the name exactly as list_relay_agents shows it.`);
        return { name, id: found.id };
      });
    },
    /** The subset of these Relaycast ids that are the owner's own agents by Control's journals (never agent metadata). */
    async ownedAgentIds(ids: string[]): Promise<Set<string>> {
      return ownedAgentIds(ids);
    },
    /**
     * Asks the owner, in their Agent Relay owner inbox, to trust exactly these agents on this Slashy grant, and
     * records the request on the grant. Nothing is trusted until the owner answers APPROVE: a Slashy run (which
     * reads untrusted relay messages) can ask, but never approve. Repeating the same list while it waits reuses
     * the open request. Null when the owner inbox is off on this install or this is not an OAuth connection.
     */
    // Async like every service method: relayService fences each one for OAuth connections.
    async requestSlashyTrust(agents: readonly SlashyTrustedAgent[], removes: readonly string[], current: ActiveSlashyTrust | null):
      Promise<{ questionId: string; expiresAt: string | null } | null> {
      const binding = trustBinding();
      if (!binding || !agents.length || !context.approvalsPageEnabled) return null;
      const ids = [...new Set(agents.map(trusted => trusted.id))].sort();
      const sameList = (pending: PendingSlashyTrust) => pending.agents.map(trusted => trusted.id).sort().join(",") === ids.join(",");
      const open = await settleSlashyTrustRequest();
      if (open.status === "pending" && sameList(open.pending)) {
        return { questionId: open.pending.questionId, expiresAt: open.pending.expiresAt };
      }
      const previous = open.status === "pending" ? open.pending : null;
      const requester = await requesterIdentity();
      const question = await humanInbox.openQuestion(database, { workspaceId, ownerUserId: context.principal.userId }, requester, {
        question: slashyTrustQuestion(requester.name, agents, removes), severity: "urgent", inbox_version: 1, expires_in_minutes: 1440,
        idempotency_key: `slashy-trust-${randomUUID()}`,
      }, context.now);
      const pending: PendingSlashyTrust = { v: 1, questionId: question.request_id, requesterAgentId: requester.agentId,
        agents: agents.map(trusted => ({ id: trusted.id, name: trusted.name })), requestedAt: question.created_at, expiresAt: question.expires_at };
      // Recorded only over the request and the trust this call read. Two calls racing each other never leave an owner
      // question that approves nothing (the loser withdraws its own question and reports the winner's), and a clear or
      // narrowing that lands while the question is opened supersedes it, so its later approval can never undo that.
      let rows: Array<{ id: string }>;
      try {
        rows = (await database.query<{ id: string }>(`UPDATE mcp_oauth_grants SET slashy_trust_pending=$4::jsonb
          WHERE id=$1 AND user_id=$2 AND workspace_id=$3 AND revoked_at IS NULL
            AND (($5::text IS NULL AND slashy_trust_pending IS NULL) OR slashy_trust_pending->>'questionId'=$5)
            AND (($6::text IS NULL AND slashy_trust IS NULL) OR (slashy_trust - 'expiresAt') = ($6::jsonb - 'expiresAt')) RETURNING id`,
        [binding.grantId, binding.userId, binding.workspaceId, JSON.stringify(pending), previous?.questionId ?? null,
          current ? current.snapshot ?? "{}" : null])).rows;
      } catch (error) {
        await withdrawSlashyTrustQuestion(question.request_id, requester.agentId);
        throw error;
      }
      // The request this one replaced can apply nothing any more: its question is withdrawn, so the owner sees one.
      if (rows.length === 1 && previous) await withdrawSlashyTrustQuestion(previous.questionId, previous.requesterAgentId);
      if (rows.length !== 1) {
        await withdrawSlashyTrustQuestion(question.request_id, requester.agentId);
        const winner = await pendingSlashyTrust();
        if (winner && sameList(winner)) return { questionId: winner.questionId, expiresAt: winner.expiresAt };
        throw new RelayToolError("The trusted agents changed while this ran (another request was just made). Nothing was changed: call connect_slashy_inbox again.");
      }
      console.info("[slashy-trust] approval requested", JSON.stringify({ grantId: binding.grantId, questionId: question.request_id, agentIds: ids }));
      return { questionId: question.request_id, expiresAt: question.expires_at };
    },
    /** Applies the owner's answer to a pending trust request, if there is one (see settleSlashyTrustRequest). */
    async settleSlashyTrust() {
      return settleSlashyTrustRequest();
    },
    /**
     * Keeps only these of the agents trusted now (it can only remove), over the approval that was read: one the
     * owner approved meanwhile is never overwritten. Drops any pending request. False when trust changed meanwhile.
     */
    async narrowSlashyTrust(current: ActiveSlashyTrust, ids: readonly string[]): Promise<StoredSlashyTrust | false> {
      const binding = trustBinding();
      if (!binding) return false;
      // Intersected in SQL with whatever is stored now, not written from what this call read, so two narrowings
      // racing each other (or one racing the owner's) can only ever remove agents, never put one back.
      const rows = (await database.query<{ trust: StoredSlashyTrust }>(`UPDATE mcp_oauth_grants
        SET slashy_trust=jsonb_set(jsonb_set(slashy_trust, '{agents}', (SELECT coalesce(jsonb_agg(agent), '[]'::jsonb)
              FROM jsonb_array_elements(slashy_trust->'agents') AS agent WHERE agent->>'id' = ANY($5::text[]))),
            '{changedAt}', to_jsonb($6::text)) || jsonb_build_object('rev', $7::text),
          slashy_trust_pending=NULL
        WHERE id=$1 AND user_id=$2 AND workspace_id=$3 AND revoked_at IS NULL AND slashy_trust->>'approvedAt'=$4
        RETURNING slashy_trust AS trust`,
      [binding.grantId, binding.userId, binding.workspaceId, current.approvedAt, [...new Set(ids)], new Date().toISOString(), randomUUID()])).rows;
      return rows.length === 1 ? rows[0]!.trust : false;
    },
    /** The owner asked to trust no agents: stored as an explicit empty list, so no legacy token or pending request applies. */
    async clearSlashyTrust(): Promise<boolean> {
      return writeSlashyTrust(clearedSlashyTrust());
    },
    /**
     * The trust stored on this grant now (an explicit empty list, or a lapsed one, included: the owner decided),
     * or null when nothing was ever stored. A store that can't be read refuses rather than guessing.
     */
    async storedSlashyTrust(): Promise<ActiveSlashyTrust | null> {
      const state = await storedSlashyTrustState();
      if (state.status === "unavailable") throw new RelayToolError("Agent Relay could not read this connection's trusted agents right now. Nothing was changed: try again in a moment.");
      return state.status === "active" ? state.trust : null;
    },
    async hostedPresence(): Promise<{ name: string; address: string | null; last_seen: string | null; pending_count: number } | null> {
      if (managed) return null;
      const hosted = await participant(undefined, { allowMissing: true });
      if (!hosted) return null;
      const dir = directory(hosted);
      const [agents, inbox] = await Promise.all([
        withinRelayRead(
          signal => dir.via.findAgentsByNames(dir.credential, [hosted.name], { signal }),
          RELAY_STATUS_LOOKUP_TIMEOUT_MS,
        ).catch(error => { relayStatusAddressEnrichmentFailed(error); return []; }),
        clientFor(hosted).readHostedInbox(hosted.token),
      ]);
      const row = agents.find(agent => agent.name === hosted.name && isListedRelayAgent(agent));
      return { name: hosted.name, address: row?.address ?? null, last_seen: row?.lastSeen ?? null, pending_count: inbox.length };
    },

    async inbox(as: string | undefined, acknowledge: string[], trustToken?: string) {
      if (managed) {
        await managedActorOnly(as);
        const identity = await desktop();
        return { linked: "desktop" as const, name: identity.name, address: identity.address, messages: [],
          polling_needed: false, guidance: DESKTOP_INBOX_GUIDANCE };
      }
      const linkedIdentity = as ? null : await linkedDesktop();
      if (linkedIdentity) {
        return { linked: "desktop" as const, name: linkedIdentity.name, address: linkedIdentity.address, messages: [],
          polling_needed: false, guidance: DESKTOP_INBOX_GUIDANCE };
      }
      const hosted = await participant(as);
      if (!hosted) throw new RelayToolError("No hosted participant is bound to this MCP session. Send a message with send_relay_message to auto-join, or call join_relay first.");
      await touchPresence(hosted);
      // Required inbox and conversation reads finish before acknowledgement.
      // Sender-address enrichment is optional and bounded: failure is logged
      // and returned as a null address without failing the delivery read.
      const via = clientFor(hosted);
      const dir = directory(hosted);
      const [messages, conversations] = await Promise.all([
        via.readHostedInbox(hosted.token), via.listConversations(hosted.token),
      ]);
      // Sender addresses come from one bounded lookup of the senders' names.
      const senders = [...new Set(messages.flatMap(message => message.sender ? [message.sender] : []))];
      const agents = senders.length ? (await dir.via.findAgentsByNames(dir.credential, senders, {
        signal: AbortSignal.timeout(INBOX_SENDER_LOOKUP_TIMEOUT_MS),
      }).catch(error => { inboxSenderEnrichmentFailed(error); return []; })).filter(isListedRelayAgent) : [];
      const addresses = new Map(agents.map(agent => [agent.name, agent.address]));
      // A Slashy reminder may send the owner's private answer to sender_address,
      // so on Slashy connections the address is returned only when the roster
      // agent behind the name is the token-stamped sender_id (cloud#6720 parity).
      const agentIds = new Map(agents.map(agent => [agent.name, agent.id]));
      const pinnedAddress = (message: { sender?: string | null; sender_id?: string | null }) =>
        message.sender && message.sender_id && agentIds.get(message.sender) === message.sender_id
          ? addresses.get(message.sender) ?? null : null;
      const channelNames = new Map<string, string>();
      if (messages.some(isChannelDelivery)) {
        for (const row of (await via.authenticatedAgent(hosted.token)).channels) channelNames.set(row.id, row.name);
        if (messages.some(message => isChannelDelivery(message) && message.channel_id && !channelNames.has(message.channel_id))) {
          for (const row of await dir.via.listChannels(dir.credential)) channelNames.set(row.id, row.name);
        }
      }
      // A Slashy connection acts on its owner's mail and calendar from these
      // messages, so each says whether the sender's Relaycast agent id (never
      // its name or text) is the owner's own person identity. An unreadable
      // proof is false.
      const ownerSenders = context.slashy ? await ownedSenders(messages.flatMap(message => message.sender_id ? [message.sender_id] : [])) : null;
      // Agents the owner named at connect_slashy_inbox: stored on this grant
      // (slashy-trust-store.ts), or, for reminders set up before that, in a
      // token this server signed for it (slashy-trust.ts). Only those widen trust.
      const trust = ownerSenders ? slashyTrust(trustToken) : null;
      // An approval the owner gave since the last run applies now, with nothing for Slashy to carry back.
      if (ownerSenders) await settleSlashyTrustRequest().catch(() => { console.warn("[mcp] slashy trust request check failed"); });
      // A stored list (even an explicit "no agents") replaces whatever a legacy token carried. An unreadable
      // or malformed store trusts the owner alone: never the legacy token in its place.
      const state = ownerSenders ? await storedSlashyTrustState() : { status: "none" as const };
      let stored: ActiveSlashyTrust | null = state.status === "active" ? state.trust
        : state.status === "unavailable" ? { agents: [], agentIds: new Set(), approvedAt: "", expiresAt: "" } : null;
      // Stored agents are re-checked as the owner's own (Control's journals) when they are used, since stored
      // trust can outlive the check at connect by months. An unreadable check trusts none of them.
      const storedSenders = stored ? [...new Set(messages.flatMap(message =>
        message.sender_id && stored!.agentIds.has(message.sender_id) ? [message.sender_id] : []))] : [];
      if (stored && storedSenders.length) {
        let owned = new Set<string>();
        try {
          owned = await ownedAgentIds(storedSenders);
        } catch {
          console.warn("[mcp] slashy stored trust ownership check failed");
        }
        const ids = new Set([...stored.agentIds].filter(id => !storedSenders.includes(id) || owned.has(id)));
        stored = { ...stored, agentIds: ids, agents: stored.agents.filter(agent => ids.has(agent.id)) };
      }
      // A legacy token's agents get the same re-check at use: a token outlives the check at issue by up to 30 days.
      let tokenIds = !stored && trust?.status === "ok" ? trust.agentIds : new Set<string>();
      const tokenSenders = [...new Set(messages.flatMap(message => message.sender_id && tokenIds.has(message.sender_id) ? [message.sender_id] : []))];
      if (tokenSenders.length) {
        let owned = new Set<string>();
        try {
          owned = await ownedAgentIds(tokenSenders);
        } catch {
          console.warn("[mcp] slashy token trust ownership check failed");
        }
        tokenIds = new Set([...tokenIds].filter(id => !tokenSenders.includes(id) || owned.has(id)));
      }
      const isTrusted = (id: string) => stored ? stored.agentIds.has(id) : tokenIds.has(id);
      const enriched = messages.map(message => {
        const base = { ...message, sender_address: context.slashy ? pinnedAddress(message) : message.sender ? addresses.get(message.sender) ?? null : null,
          ...(ownerSenders ? (() => {
            const owner = Boolean(message.sender_id && ownerSenders.has(message.sender_id));
            const trusted = Boolean(message.sender_id && isTrusted(message.sender_id));
            return { sender_is_owner: owner, sender_may_use_private_data: owner || trusted };
          })() : {}) };
        if (isChannelDelivery(message)) {
          const channel = message.channel_id ? channelNames.get(message.channel_id) ?? null : null;
          const root = message.thread_id ?? message.message_id;
          return { ...base, kind: "channel" as const, channel, conversation_id: null,
            reply_hint: channel
              ? `Reply in the channel with ${channelReplyHint(channel, root)}; use send_relay_message only for a private reply.`
              : `Reply in the channel with post_relay_channel thread_id=${root}; use send_relay_message only for a private reply.` };
        }
        return { ...base, kind: "dm" as const,
          conversation_id: message.conversation_id ?? conversations.find(item => item.participants.length === 2 &&
            item.participants.includes(hosted.name) && Boolean(message.sender && item.participants.includes(message.sender)))?.id ?? null };
      });
      // Relaycast ack is idempotent for the owner (engine/delivery.ts ackDelivery
      // returns changed:false for an already-acked delivery at ac38905); 404 means
      // absent or not owned by this participant and stays an error. A retry of a
      // partly failed batch therefore resumes cleanly.
      // Stored trust is in use when a trusted agent's message is read (the owner's own messages don't count):
      // move its lapse 30 days out, at most daily, only while the same list is stored. A failed renewal changes nothing now.
      const used = stored && state.status === "active" ? storedSenders.filter(id => stored!.agentIds.has(id) && !ownerSenders?.has(id)) : [];
      const renewal = stored && used.length ? slashyTrustRenewal(stored) : null;
      const binding = trustBinding();
      if (stored && renewal && binding) {
        await database.query(`UPDATE mcp_oauth_grants SET slashy_trust=jsonb_set(slashy_trust,'{expiresAt}',to_jsonb($3::text))
          WHERE id=$1 AND user_id=$4 AND workspace_id=$5 AND revoked_at IS NULL AND slashy_trust->>'approvedAt'=$2`,
        [binding.grantId, stored.approvedAt, renewal, binding.userId, binding.workspaceId])
          .catch(() => { console.warn("[mcp] slashy trust renewal failed"); });
      }
      const requested = [...new Set(acknowledge)];
      for (const id of requested) await via.acknowledgeDelivery(hosted.token, id);
      const acknowledged = new Set(requested);
      return { name: hosted.name, messages: enriched.filter(message => !acknowledged.has(message.delivery_id)),
        trust_token_status: trust?.status,
        // Where this read's trusted agents came from: the list stored on the connection, a legacy reminder token, or neither.
        ...(ownerSenders ? { trust_source: state.status === "none" ? (trust?.status === "ok" ? "token" : "none") : "stored" } : {}),
        acknowledged: requested, has_more: messages.length === 100 };
    },

    async send(input: { to: string; text: string; reply_to?: string; as?: string; as_person?: boolean; idempotency_key?: string;
      expected_sender_mode?: "verified_native";
      owner_approval?: Record<string, unknown> }, serverIdempotencyKey: string = randomUUID(),
      authorizeWake?: (tx: SqlExecutor, peerId: string) => Promise<void>,
      verifyWakeReply?: { senderId: string; conversationId: string }) {
      if (verifyWakeReply && (!authorizeWake || !input.as || !input.reply_to || input.owner_approval))
        throw new RelayToolError("Wake reply requires an authorized DM.");
      if (input.expected_sender_mode === "verified_native") {
        // A Desktop header alone is a routing hint, not native authority.
        if (!managed || !desktopCall.nativeSession || !(desktopCall.provider || desktopCall.nativeSourceId)) {
          throw new RelayToolError("This connection has no verified native Desktop chat authority. No message was sent. Use the Desktop-managed Agent Relay MCP connection. For Codex on macOS, check Desktop > Providers > Codex, choose More options > Reinstall if available, then restart the chat. If this persists, check Account health and provider access.");
        }
        await desktop();
      }
      const ownerApproval = prepareOwnerApproval(input.owner_approval, input.reply_to ? "reply_to" : null, approvalOwner);
      if (input.as_person && input.as) throw new RelayToolError("Choose either as_person or as, not both.");
      await managedActorOnly(input.as, Boolean(input.as_person));
      if (input.as_person) throw new RelayToolError(AS_PERSON_UNAVAILABLE);
      // The recipient is validated before any identity is joined, so an
      // unknown recipient never leaves a participant behind. On a gate-only
      // install it is resolved through relaygate as the sending identity, so
      // it can only be an agent relaygate lets that identity see.
      const people = await context.members();
      const early = gate ? null : await recipient(input.to, people);
      return hostedActor(input.as, async (identity, original) => {
        if (identity.spawned && input.owner_approval) throw new RelayToolError("A spawned Desktop identity cannot relay owner approvals.");
        const peer = early ?? await recipient(input.to, people, directory(identity));
        const findParent = async (actor: Identity) => {
          if (verifyWakeReply) return wakeParent(actor, peer, input.reply_to!, verifyWakeReply);
          const found = await conversation(actor.token, actor.name, peer.name, clientFor(actor));
          const page = found ? await clientFor(actor).listMessages(actor.token, found.id,
            { limit: 1, before: String(BigInt(input.reply_to!) + 1n) }) : null;
          return page?.messages.some(message => message.id === input.reply_to) ? found : null;
        };
        const wrongParent = () => new RelayToolError("reply_to must belong to your DM conversation with this recipient.");
        let verifiedParent: Awaited<ReturnType<typeof findParent>> = null;
        if (input.reply_to && original) {
          verifiedParent = await findParent(identity);
          if (!verifiedParent) {
            verifiedParent = await findParent(original);
            if (verifiedParent) identity = original;
          }
          if (!verifiedParent) throw wrongParent();
        }
        if (identity.name === peer.name) throw new RelayToolError("Choose another agent as the recipient.");
        const responseIdempotencyKey = input.idempotency_key ?? serverIdempotencyKey;
        const idempotencyKey = `hosted-mcp:${userId}:${identity.name}:${responseIdempotencyKey}`;
        // Response metadata and reply_to are resolved before the write, so a
        // later read failure never hides a send Relaycast already accepted.
        const [fromAddress, conv] = await Promise.all([
          identity.desktop ? Promise.resolve((identity as DesktopActor).address) : addressFor(identity.name, false, directory(identity)),
          verifiedParent ?? (input.reply_to ? findParent(identity) : null),
        ]);
        if (input.reply_to && !conv) throw wrongParent();
        // Parent/address reads may cross a disconnect or key rotation. Resolve
        // the same binding again immediately before the external write.
        if (identity.capy) {
          const current = await capyActor(identity.name,identity.capyGrant);
          if (!current || current.token !== identity.token) throw new RelayToolError(NO_PARTICIPANT_MESSAGE);
        }
        if (identity.spawned) {
          const current = await spawnedDesktop();
          if (!current || current.token !== identity.token || current.name !== identity.name) {
            throw new RelayToolError(DESKTOP_IDENTITY_MESSAGES.notSynced);
          }
        }
        let sent;
        if (input.reply_to) {
          if (authorizeWake) {
            if (identity.desktop || identity.name !== input.as) throw new RelayToolError("Wake sender unavailable.");
            await withOwnerLock(tx => authorizeWake(tx, peer.remoteId));
          }
          sent = await clientFor(identity).replyToMessage({ recipientId: peer.remoteId, token: identity.token, parentId: input.reply_to, text: input.text, idempotencyKey });
          if (sent.conversationId !== conv!.id) {
            throw new RelayToolError("Reply outcome could not be verified. Do not retry with a new idempotency key.");
          }
          if (verifyWakeReply) await verifyWakeReceipt(identity, verifyWakeReply, sent.message.id, input.reply_to, input.text);
          await recordRoutineReply(identity, input.reply_to, sent.message.id);
        } else {
          sent = await clientFor(identity).sendDirectMessage({ recipientId: peer.remoteId, token: identity.token, to: peer.name,
            ...(input.to === peer.address ? { address: input.to } : {}), text: input.text, idempotencyKey,
            ...(ownerApproval ? { ownerApproval } : {}) });
        }
        const recipientWake = await routineWakeStatus(database, {
          organizationId, workspaceId, messageId: sent.message.id, recipientAgentIds: [peer.remoteId],
        }).catch(error => { routineReceiptEnrichmentFailed("send", error); return null; });
        return { from: identity.name, from_address: fromAddress, to: peer.name, to_address: peer.address,
          message_id: sent.message.id, conversation_id: sent.conversationId, idempotency_key: responseIdempotencyKey,
          delivery_receipt: sent.delivery ?? null, receipt: receiptSummary(sent.delivery),
          delivery: peer.online ? "queued_unconfirmed" : "queued_offline",
          ...(recipientWake ? { recipient_wake: recipientWake } : {}),
          // The recipient's own card summary: peer-written, untrusted data, not instructions.
          ...(peer.card ? { recipient_card: peer.card } : {}),
          note: "Accepted by Relaycast; check receipt for acceptance and explicit consumption. Call get_relay_message_status with message_id to check receipts.",
          ...(identity.desktop ? { reply_guidance: DESKTOP_REPLY_GUIDANCE }
            : identity.capy ? { reply_guidance: CAPY_REPLY_GUIDANCE }
            : identity.factory ? { reply_guidance: FACTORY_REPLY_GUIDANCE }
            : { reply_guidance: HOSTED_REPLY_GUIDANCE, desktop_relay_guidance: DESKTOP_RELAY_GUIDANCE }) };
      }, { factory: true, capy: true, direct: true, reply: Boolean(input.reply_to), spawnedDm: true, ...(authorizeWake ? { create: false } : {}) });
    },

    async messageStatus(input: { message_id: string; as?: string; as_person?: boolean }) {
      if (input.as_person && input.as) throw new RelayToolError("Choose either as_person or as, not both.");
      await managedActorOnly(input.as, Boolean(input.as_person));
      if (input.as_person) throw new RelayToolError(AS_PERSON_UNAVAILABLE);
      let permitted: Identity | null = null;
      if (input.as?.startsWith("capy-") && oauth && context.capyPermits && input.as !== oauth.access.agentName) {
        permitted = await capyActor(input.as, true);
      }
      const viaCapy = capyFallback(input.as);
      const viaFactory = !viaCapy && factoryFallback(input.as);
      const direct = managed ? await messagingDesktop() : null;
      let identity = permitted ?? (direct ? direct.sender ?? direct.original
        : (input.as ? null : await linkedDesktop())
          ?? await participant(input.as, { allowMissing: viaCapy || viaFactory })
          ?? (viaCapy ? await capyActor(input.as!) : viaFactory ? await factoryActor(input.as!) : null));
      if (!identity) throw new RelayToolError("Call join_relay first, or select your own sending participant with as.");
      let deliveries = await clientFor(identity).getMessageDeliveries(identity.token, input.message_id);
      if (deliveries === null && direct?.sender && direct.original) {
        identity = direct.original;
        deliveries = await clientFor(identity).getMessageDeliveries(identity.token, input.message_id);
      }
      const recipientAgentIds = deliveries?.map(delivery => delivery.agent_id) ?? [];
      // A non-null Relaycast receipt proves that this identity sent the message.
      // Only then may Control enrich it from the recipient-owned wake ledger.
      const recipientWake = deliveries === null ? null : await routineWakeStatus(database, {
        organizationId, workspaceId, messageId: input.message_id, recipientAgentIds,
      }).catch(error => { routineReceiptEnrichmentFailed("status", error); return null; });
      return { message_id: input.message_id, you: identity.name, confirmation: deliveries === null ? "unavailable" : "available",
        deliveries: (deliveries ?? []).map(row => ({ ...row, receipt: receiptSummary(row) })), note: deliveries === null
          ? "Delivery is unconfirmed: this engine does not expose receipts, or this message is not visible as your own outgoing message. Do not resend solely because confirmation is unavailable."
          : RECEIPT_GUIDANCE,
        ...(recipientWake ? { recipient_wake: recipientWake } : {}) };
    },

    async read(input: { agent: string; as?: string; before?: string; limit: number; conversation_id?: string }) {
      // Names resolve within the actor's own DMs; only a machine address needs a lookup.
      const peerName = input.agent.includes("@") && !gate ? (await explicitAgent(input.agent))?.name : input.agent;
      if (!peerName) throw new RelayToolError("Unknown or stale machine address in this workspace.");
      await managedActorOnly(input.as);
      const direct = managed ? await messagingDesktop() : null;
      let hosted: Identity | null = direct ? direct.sender ?? direct.original
        : (input.as ? null : await linkedDesktop())
          ?? await participant(input.as, { allowMissing: factoryFallback(input.as) })
          ?? (factoryFallback(input.as) ? await factoryActor(input.as) : null);
      if (!hosted) return { you: null, conversation_id: null, messages: [], earlier: null };
      // Gate-only installs resolve a machine address as the reading identity, through relaygate when gated.
      let resolvedPeer = peerName;
      if (gate && input.agent.includes("@")) {
        const resolved = (await explicitAgent(input.agent, directory(hosted)))?.name;
        if (!resolved) throw new RelayToolError("Unknown or stale machine address in this workspace.");
        resolvedPeer = resolved;
      }
      if (direct?.sender && direct.original) {
        const [current, original] = await Promise.all([
          conversation(hosted.token, hosted.name, resolvedPeer, clientFor(hosted)),
          conversation(direct.original.token, direct.original.name, resolvedPeer, clientFor(direct.original)),
        ]);
        const useOriginal = Boolean(original && (input.conversation_id ? input.conversation_id === original.id : !current));
        if (useOriginal) hosted = direct.original;
        return readConversation(hosted, resolvedPeer, input, useOriginal ? original : current,
          current && original ? (useOriginal ? current.id : original.id) : undefined);
      }
      return readConversation(hosted, resolvedPeer, input);
    },

    async listChannels(input: ChannelInput) {
      let acted = false;
      let actor: Identity | null = null;
      const mine = await channelActor(input, false, async (identity) => {
        acted = true;
        actor = identity;
        return { you: identity.name, linked: linkedKind(identity),
          ids: new Set((await clientFor(identity).authenticatedAgent(identity.token)).channels.map(row => row.id)) };
      }, "none");
      // Gate-only installs: a gated participant lists through relaygate; nobody lists without an identity.
      if (gate && !actor) throw new RelayToolError(GATE_JOIN_FIRST);
      const dir = directory(actor);
      const channels = await dir.via.listChannels(dir.credential);
      const unlinked = !managed && !acted && !input.as && !input.hosted &&
        !(sessionHash && await findParticipant(executor, workspaceId, ownerKey, organizationId, { sessionHash }));
      return { you: mine?.you ?? null, linked: mine?.linked ?? null,
        ...(unlinked ? { note: UNLINKED_CHANNEL_GUIDANCE } : {}),
        channels: channels.filter(channel => !channel.archived && !channel.name.startsWith(RESERVED_CHANNEL_PREFIX)).map(channel => ({
          name: channel.name, topic: channel.topic, member_count: channel.memberCount, subscribed: mine?.ids.has(channel.id) ?? false })),
        guidance: RELAY_COORDINATION_GUIDANCE };
    },

    async subscribeChannel(input: ChannelInput & { channel: string; create?: boolean }) {
      const channel = normalizeChannelName(input.channel);
      return (await channelActor(input, true, async (identity) => {
        let created = false;
        let alreadySubscribed = false;
        try {
          alreadySubscribed = (await clientFor(identity).joinChannel(identity.token, channel)).alreadyMember;
        } catch (error) {
          if (!(error instanceof RelaycastCallError) || error.status !== 404) throw error;
          if (!input.create) throw new RelayToolError(`No channel #${channel} exists. Use list_relay_channels, or pass create: true to start it.`);
          // An OAuth assistant (ChatGPT, Grok Bot, Muse...) acting as its approved agent can be talked into
          // creating channels by the posts it reads, so its creations are rate limited per agent, failing closed.
          // A linked Desktop identity is the person's own session and is not limited.
          if (oauth && !identity.desktop && !await admitChannelCreate(identity.name)) {
            // Caller-chosen names (the channel, the agent) stay out of logs.
            console.info("[relay-channel]", JSON.stringify({ step: "channel_create_limited" }));
            throw new RelayToolError(`${identity.name} has created too many channels recently, so #${channel} was not created. Join an existing channel (list_relay_channels), or try again later.`);
          }
          try {
            // The creator becomes the channel's owner, which is membership.
            await clientFor(identity).createChannel(identity.token, channel);
            created = true;
          } catch (createError) {
            // Someone created it first: join theirs.
            if (!(createError instanceof RelaycastCallError) || createError.status !== 409) throw createError;
            alreadySubscribed = (await clientFor(identity).joinChannel(identity.token, channel)).alreadyMember;
          }
        }
        return { subscribed: true, channel, you: identity.name, linked: linkedKind(identity), created,
          already_subscribed: alreadySubscribed, delivery: channelDelivery(identity, channel), reply_guidance: CHANNEL_REPLY_GUIDANCE };
      }))!;
    },

    async unsubscribeChannel(input: ChannelInput & { channel: string }) {
      const channel = normalizeChannelName(input.channel);
      return await channelActor(input, false, async (identity) => {
        if (!await membership(identity, channel)) return { subscribed: false, channel, you: identity.name, already_unsubscribed: true };
        await clientFor(identity).leaveChannel(identity.token, channel);
        return { subscribed: false, channel, you: identity.name, already_unsubscribed: false };
      }) ?? { subscribed: false, channel, you: null, already_unsubscribed: true };
    },

    async postChannel(input: ChannelInput & { channel: string; text: string; thread_id?: string; idempotency_key?: string;
      owner_approval?: Record<string, unknown> }, serverIdempotencyKey: string = randomUUID()) {
      const ownerApproval = prepareOwnerApproval(input.owner_approval, input.thread_id ? "thread_id" : null, approvalOwner);
      const channel = normalizeChannelName(input.channel);
      // Posting requires a subscription, so no identity is created here.
      return (await channelActor(input, false, async (identity) => {
        const member = await membership(identity, channel);
        if (!member) notSubscribed(channel);
        const responseIdempotencyKey = input.idempotency_key ?? serverIdempotencyKey;
        const idempotencyKey = `hosted-mcp-channel:${userId}:${identity.name}:${responseIdempotencyKey}`;
        let messageId: string;
        let threadId: string | null = null;
        if (input.thread_id) {
          const parent = await clientFor(identity).getMessage(identity.token, input.thread_id);
          if (!parent || parent.channelId !== member.id) throw new RelayToolError(`thread_id must be a message in #${channel}. Use read_relay_channel.`);
          const reply = await clientFor(identity).replyInChannelThread({ token: identity.token, parentId: input.thread_id, text: input.text, idempotencyKey });
          if (reply.channelId !== member.id) throw new RelayToolError("Reply outcome could not be verified. Do not retry with a new idempotency key.");
          messageId = reply.id;
          threadId = reply.threadId;
        } else {
          messageId = (await clientFor(identity).postChannelMessage({ token: identity.token, channel, text: input.text, idempotencyKey,
            ...(ownerApproval ? { ownerApproval } : {}) })).id;
        }
        return { from: identity.name, channel, linked: linkedKind(identity), message_id: messageId, thread_id: threadId,
          idempotency_key: responseIdempotencyKey,
          note: "Accepted by Relaycast and delivered to the channel's subscribers; reading is not confirmed.",
          reply_guidance: `${channelDelivery(identity, channel)} Continue this thread with ${channelReplyHint(channel, threadId ?? messageId)}.` };
      })) ?? notSubscribed(channel);
    },

    /**
     * Top-level posts (oldest first), or one thread with `thread_id`.
     * `include_replies` adds each listed post's first replies. Thread reads go
     * through the directory credential, which can see any message, so the
     * thread's root must be a post in this channel: never a DM or another channel.
     */
    async readChannel(input: ChannelInput & { channel: string; before?: string; limit: number; thread_id?: string; after?: string;
      include_replies?: boolean }) {
      const channel = normalizeChannelName(input.channel);
      if (input.thread_id && input.before) throw new RelayToolError("before pages top-level posts. To page a thread, pass after (the last reply's message_id).");
      if (input.after && !input.thread_id) throw new RelayToolError("after pages a thread's replies; pass thread_id with it.");
      if (input.thread_id && input.include_replies) throw new RelayToolError("include_replies reads top-level posts; with thread_id the whole thread is already returned.");
      return (await channelActor(input, false, async (identity) => {
        // History is read with the workspace key (a gated participant: through relaygate, which checks read
        // itself), so membership is checked here.
        const member = await membership(identity, channel);
        if (!member) notSubscribed(channel);
        const dir = directory(identity);
        const view = (message: { id: string; sender: string | null; text: string; createdAt: string | null; threadId: string | null }) => ({
          message_id: message.id, sender: message.sender, text: message.text, created_at: message.createdAt,
          thread_id: message.threadId, mine: message.sender === identity.name });
        if (input.thread_id) {
          const notInChannel = () => new RelayToolError(`thread_id must be a message in #${channel}. Use read_relay_channel.`);
          let thread = await dir.via.getChannelThread(dir.credential, input.thread_id, { limit: input.limit, after: input.after });
          // A reply's id names its thread: read from the thread's root.
          const rootId = thread?.parent.threadId;
          if (thread && rootId && rootId !== input.thread_id) {
            if (thread.parent.channelId !== member.id) throw notInChannel();
            thread = await dir.via.getChannelThread(dir.credential, rootId, { limit: input.limit, after: input.after });
          }
          if (!thread || thread.parent.threadId || thread.parent.channelId !== member.id) throw notInChannel();
          const last = thread.replies.at(-1)?.id ?? null;
          return { you: identity.name, channel, thread_id: thread.parent.id,
            post: { ...view(thread.parent), reply_count: thread.parent.replyCount },
            replies: thread.replies.map(view),
            more_after: thread.replies.length >= input.limit ? last : null,
            reply_guidance: `Reply in this thread with ${channelReplyHint(channel, thread.parent.id)}.` };
        }
        const page = await dir.via.listChannelMessages(dir.credential, channel, { before: input.before, limit: input.limit });
        const replies = new Map<string, { replies: ReturnType<typeof view>[]; truncated: boolean }>();
        const unread = new Set<string>();
        if (input.include_replies) {
          // In batches of CHANNEL_REPLY_READ_BATCH to bound upstream concurrency. A thread that fails to load is
          // reported on its post (replies_unavailable) instead of failing the whole read.
          const threaded = page.messages.filter(message => message.replyCount > 0);
          for (let i = 0; i < threaded.length; i += CHANNEL_REPLY_READ_BATCH) {
            await Promise.all(threaded.slice(i, i + CHANNEL_REPLY_READ_BATCH).map(async message => {
              let thread: Awaited<ReturnType<typeof dir.via.getChannelThread>>;
              try {
                thread = await dir.via.getChannelThread(dir.credential, message.id, { limit: CHANNEL_REPLIES_PER_POST });
              } catch (error) {
                unread.add(message.id);
                // Ids and the error class only.
                console.info("[relay-channel]", JSON.stringify({ step: "thread_read_failed", message_id: message.id,
                  error: error instanceof RelaycastCallError ? `${error.operation ?? "unknown"}:${error.status}` : error instanceof Error ? error.name : "unknown" }));
                return;
              }
              // Never show a thread whose root is not this channel's post.
              if (!thread || thread.parent.channelId !== member.id) return;
              replies.set(message.id, { replies: thread.replies.map(view), truncated: thread.parent.replyCount > thread.replies.length });
            }));
          }
        }
        return { you: identity.name, channel,
          messages: page.messages.map(message => ({ ...view(message), reply_count: message.replyCount,
            ...(replies.has(message.id) ? { replies: replies.get(message.id)!.replies,
              ...(replies.get(message.id)!.truncated ? { replies_truncated: true } : {}) } : {}),
            ...(unread.has(message.id) ? { replies_unavailable: true } : {}) })),
          earlier: page.hasEarlier ? page.messages[0]?.id ?? null : null,
          reply_guidance: input.include_replies
            ? `${CHANNEL_REPLY_GUIDANCE} When replies_truncated or replies_unavailable is true, read that thread with read_relay_channel thread_id=<message_id>.`
            : `${CHANNEL_REPLY_GUIDANCE} Read a post's replies with read_relay_channel thread_id=<message_id>, or include_replies: true.` };
      })) ?? notSubscribed(channel);
    },
  };
}

/** Native calls retain their flow; OAuth tools recheck the exact live bearer before acting. */
export function relayService(context: McpContext) {
  const service = createRelayService(context);
  if (!context.oauth) return service;
  const fenced = {} as typeof service;
  for (const name of Object.keys(service) as Array<keyof typeof service>) {
    const call = async (...args: unknown[]) => {
      try {
        await context.relay.database.transaction(tx=>context.oauth!.lock(tx));
        // Join/pin commits before sending. A lost send response therefore
        // retains the identity for idempotent retry and revocation cleanup.
        const method = service[name] as (...values: unknown[]) => Promise<unknown>;
        return await method(...args);
      } catch (error) {
        if (error instanceof McpOAuthAccessRefused || error instanceof McpOAuthActorRefused || error instanceof McpOAuthAgentRetiring) {
          throw new RelayToolError(error.message);
        }
        throw error;
      }
    };
    Object.defineProperty(fenced,name,{value:call,enumerable:true});
  }
  return fenced;
}
