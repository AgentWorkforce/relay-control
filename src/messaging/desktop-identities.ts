import { createHash, randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import { lockUser } from "../tenancy.js";
import { decryptSecret, encryptSecret, hashSecret, secureEqual, type EncryptionKeyring } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { normalizeDesktopSourceId } from "../desktop-source-id.js";
import {
  type ClaudeSenderBinding, CLAUDE_ATTESTATION_MAX_PROOF_BYTES, ClaudeAttestationError, isClaudeToolUseId, postgresClaudeHandoffStore,
  verifyClaudeHandoff,
} from "../mcp/claude-attestation.js";
import { nativeContextRefusalReason } from "../mcp/native-context-refusal.js";
import {
  attestationKeyId, COPILOT_ATTESTATION_CAPABILITY, decodeBase64Url, postgresAttestationStore,
} from "../mcp/copilot-attestation.js";
import { currentDesktopOwner } from "./desktop-owner-policy.js";
import { desktopRecoveryApprovals, requiresDesktopBinding, OwnershipConflict, recoveryRequest, restoreDesktopOwner } from "./desktop-owner-recovery.js";
import { MessagingHttpError } from "./http.js";
import { createRelaycastClient, RelaycastCallError, type RelaycastClient } from "./relaycast.js";
import { workerTable, launchReceipts, currentSpawnedNodeClaim, verifySpawnedDesktopActor } from "./spawned-desktop-actors.js";

/**
 * Desktop identity sync, ported from Cloud's
 * `packages/web/app/api/v1/workspaces/[workspaceId]/messaging/desktop-identities/route.ts`
 * and `lib/messaging/desktop-identities.ts`.
 *
 * Agent Relay Desktop registers each native chat as a relay agent with its own
 * token (metadata.source "relay-desktop", owner_hash sha256(user id)) and
 * syncs that identity here so the MCP endpoint can act as it. A row is kept
 * only after Relaycast confirms the token controls exactly the named agent
 * and that the agent belongs to the caller. Tokens are encrypted at rest and
 * never returned. The optional Ed25519 attestation key verifies Claude Code
 * and Copilot tool-call proofs for that Desktop source. It is the
 * installation's key, so a sync that omits `attestation_key` leaves the
 * registered key as it is (the Desktop syncs identities before its key slot
 * is loaded); an explicit key replaces it, an explicit null removes it and an
 * empty identity list clears the source, key included.
 *
 * Gate-only installs (relaygatePublicUrl set): the Desktop enrols each chat
 * at relaygate and holds an rg_ token. relaygate's GET /v1/whoami then
 * confirms the token (agent id, name and, when relaygate reports it, the
 * enrolling user); whoami is the proof. The upstream Relaycast agent card of
 * that name is advisory: relaygate stamps metadata.relaygate.agent_id only
 * when it first registers the upstream agent (a takeover or a metadata
 * update can leave it missing), so the card may be absent or lack the field,
 * and only a field naming a different agent id rejects the identity. The
 * stored agent_remote_id is relaygate's agent id.
 *
 * Every skipped or rejected identity logs "desktop identity skipped" with
 * the agent name, reason and failed check; never the token.
 *
 * A hosted MCP session links to one synced identity with join_relay
 * desktop_address (table desktop_relay_session_bindings, migration 0035);
 * sync reports that link back to the Desktop as linked_mcp / linked_at.
 */

export const DESKTOP_SOURCE = "relay-desktop";
/** Cloud's LINKED_MCP: what identity sync reports for an identity a hosted MCP session is linked to. */
export const LINKED_MCP = "agent-relay-sessions";
export const NATIVE_SESSION_IDENTITY_CAPABILITY_VERSION = 1;
export const CLAUDE_SESSION_ATTESTATION_CAPABILITY_VERSION = 1;
export const COPILOT_SESSION_ATTESTATION_CAPABILITY_VERSION = 1;
export const CURSOR_SESSION_ATTESTATION_CAPABILITY_VERSION = 1;
export const ANTIGRAVITY_SESSION_IDENTITY_CAPABILITY_VERSION = 1;
export const CLAUDE_ATTESTATION_HANDOFF_CAPABILITY_VERSION = 1;
/** Desktop reads this as `== 1`, so it stays 1. */
export const CLAUDE_ATTESTATION_ASYNC_HANDOFF_CAPABILITY_VERSION = 1;

/**
 * What GET advertises. Each attestation flag exists because MCP verifies and
 * enforces that proof (src/mcp/claude-attestation.ts, src/mcp/copilot-attestation.ts).
 */
export const DESKTOP_IDENTITY_CAPABILITIES = {
  native_session_identity: NATIVE_SESSION_IDENTITY_CAPABILITY_VERSION,
  codex_active_sender: 1,
  spawned_native_session_identity: 1,
  provider_native_session_identity: 1,
  claude_active_alias: 1,
  claude_session_attestation: CLAUDE_SESSION_ATTESTATION_CAPABILITY_VERSION,
  copilot_session_attestation: COPILOT_SESSION_ATTESTATION_CAPABILITY_VERSION,
  cursor_session_attestation: CURSOR_SESSION_ATTESTATION_CAPABILITY_VERSION,
  antigravity_session_identity: ANTIGRAVITY_SESSION_IDENTITY_CAPABILITY_VERSION,
  // POST .../desktop-identities/attestations takes a Claude Code proof ahead of its call.
  claude_attestation_handoff: CLAUDE_ATTESTATION_HANDOFF_CAPABILITY_VERSION,
  // The same route also takes {"async_handoff": true} and {"unattested": "<tool_use_id>"}: a call from a declared
  // Desktop that arrives before its proof waits briefly for the proof or the marker.
  claude_attestation_async_handoff: CLAUDE_ATTESTATION_ASYNC_HANDOFF_CAPABILITY_VERSION,
} as const;

const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const uuid = z.string().regex(UUID).transform(value => value.toLowerCase());
const sourceId = z.string().min(1).max(200).transform(normalizeDesktopSourceId);

const nativeSession = z.union([
  // codex_sender is a sync-only role, never an MCP native call kind.
  z.object({ kind: z.enum(["codex", "codex_sender", "grok", "pi", "claude", "copilot", "cursor", "antigravity"]), id: uuid }).strict(),
  z.object({ kind: z.literal("opencode"), id: z.string().regex(/^ses_[A-Za-z0-9]{4,128}$/) }).strict(),
]);

const identity = z.object({
  name: z.string().regex(NAME),
  address: z.string().min(3).max(512),
  agent_id: z.string().min(1).max(200),
  token: z.string().min(12).max(512),
  // Accepted for Cloud wire compatibility; self-host has no Claude web-session binding.
  web_session_id: z.string().max(200).optional(),
  native_session: nativeSession.optional(),
  spawn_invocation_id: z.string().min(1).max(256).optional(),
  spawn_node_id: z.string().regex(/^[A-Za-z0-9._:-]{1,200}$/).optional(),
}).strict().refine(value => value.address.startsWith(`${value.name}@`), { message: "address must belong to name" })
  .refine(value => !value.spawn_invocation_id || !!value.spawn_node_id)
  .refine(value => !value.spawn_node_id || (!value.web_session_id &&
    (value.native_session?.kind === "codex" || (value.native_session?.kind === "claude" && !!value.spawn_invocation_id))),
    { message: "a spawned identity requires a native Codex thread or a receipted Claude session" });

const attestationKey = z.object({
  kid: z.string().regex(/^[A-Za-z0-9_-]{22}$/),
  alg: z.literal("Ed25519"),
  public_key: z.string().max(64),
}).strict().refine(value => {
  const raw = decodeBase64Url(value.public_key);
  return Boolean(raw && raw.byteLength === 32 && attestationKeyId(raw) === value.kid);
}, { message: "attestation key does not match kid" });

const syncBody = z.object({
  source_id: sourceId,
  identities: z.array(identity).max(200),
  // Omitted: the registered key is unchanged. null: removed. A key: replaced.
  attestation_key: attestationKey.nullable().optional(),
  claude_attestation_version: z.literal(2).optional(),
}).strict();

/** Exactly one of: a proof, an async declare, or a marker for a call no proof is coming for. */
const handoffBody = z.union([
  z.object({ attestation: z.string().min(1).max(CLAUDE_ATTESTATION_MAX_PROOF_BYTES) }).strict(),
  z.object({ async_handoff: z.literal(true) }).strict(),
  z.object({ unattested: z.string() }).strict(),
]);

/**
 * Operator log line for each handoff, by outcome: stored, repeat, conflict,
 * invalid or rejected for a proof; declared for an async declare; unattested
 * for a marker (reason exists or spent when nothing was stored); unbound for a
 * declare or marker from a session with no token family.
 */
export const CLAUDE_HANDOFF_LOG = "claude attestation handoff";

/** Verifier reasons that mean a well-formed proof was refused (403), not a malformed one (400). */
const HANDOFF_REJECTED = new Set(["unknown key", "bad signature", "expired", "issued in the future"]);

type Identity = z.infer<typeof identity>;
type AttestationKey = z.infer<typeof attestationKey>;

type Access = {
  token?: string;
  principal: { sessionId?: string; userId: string; scopes: string[]; pendingHandoff?: boolean; handoff?: boolean; tokenFamilyId?: string };
  workspace: { id: string; organizationId: string; relaycastWorkspaceId: string; relaycastApiKey: string };
};

export const ownerHash = (userId: string) => createHash("sha256").update(userId).digest("hex");

const transient = (error: unknown) =>
  error instanceof RelaycastCallError && (error.status === 0 || error.status === 429 || error.status >= 500);
const refused = (error: unknown) =>
  error instanceof RelaycastCallError && (error.status === 401 || error.status === 403 || error.status === 404);

class SyncError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

type Verified = Identity & { remoteId: string; nodeClaimId?: string; spawnId?: string };
type Skipped = { agent_id: string; reason: "unverified" | "not_owned" | "invalid_codex_sender" };
/** Why one identity was skipped: the public reason plus the failed check (logged only, never returned). */
type SkipCause = { reason: Skipped["reason"]; check: string; status?: number };

/** Operator log sink; fields never carry a token, a whoami body or any secret. */
export type DesktopIdentityLog = (message: string, fields: Record<string, unknown>) => void;
export const DESKTOP_IDENTITY_SKIPPED = "desktop identity skipped";
const defaultLog: DesktopIdentityLog = (message, fields) => console.warn(`[selfhost-api] ${message}`, fields);

/** The first failing check of an ordered [failed, check] list, or null. */
function firstFailed(checks: Array<readonly [boolean, string]>): string | null {
  for (const [failed, check] of checks) if (failed) return check;
  return null;
}

/** The upstream HTTP status of a refused Relaycast or relaygate call, else undefined. */
const refusedStatus = (error: unknown) => (error instanceof RelaycastCallError ? error.status : undefined);

/** The relaygate agent id on an upstream Relaycast agent card (metadata.relaygate.agent_id), or null. */
export function relaygateAgentId(metadata: Record<string, unknown>): string | null {
  const gate = metadata.relaygate;
  if (!gate || typeof gate !== "object" || Array.isArray(gate)) return null;
  const id = (gate as Record<string, unknown>).agent_id;
  return typeof id === "string" && id.length > 0 ? id : null;
}

function unavailable(outcomes: PromiseSettledResult<unknown>[]): void {
  for (const outcome of outcomes) {
    if (outcome.status === "rejected") {
      if (transient(outcome.reason)) {
        throw new SyncError(503, "upstream_unavailable", "Agent Relay could not verify desktop identities right now. Try again shortly.");
      }
      throw outcome.reason;
    }
  }
}

/**
 * Gate-only installs: the Desktop enrolled the chat at relaygate and holds an
 * rg_ token Relaycast does not accept. relaygate's whoami is the proof: it
 * must name the same agent id and name (and the caller, once relaygate
 * reports user_id). The upstream Relaycast agent card is checked only when it
 * carries metadata.relaygate.agent_id: a different id there rejects the
 * identity; a missing card or field does not (relaygate stamps it only on
 * first registration).
 */
async function verifyGated(
  gate: RelaycastClient, client: RelaycastClient, access: Access, item: Identity,
): Promise<SkipCause | null> {
  const [whoami, remote] = await Promise.allSettled([
    gate.whoami(item.token),
    client.getAgent(access.workspace.relaycastApiKey, item.name),
  ]);
  if (whoami.status === "rejected" && refused(whoami.reason)) {
    const status = refusedStatus(whoami.reason);
    return { reason: "unverified", check: `whoami_refused:${status}`, ...(status !== undefined ? { status } : {}) };
  }
  unavailable([whoami, remote]);
  const who = (whoami as PromiseFulfilledResult<Awaited<ReturnType<RelaycastClient["whoami"]>>>).value;
  const named = (remote as PromiseFulfilledResult<Awaited<ReturnType<RelaycastClient["getAgent"]>>>).value;
  if (who.agentId !== item.agent_id) return { reason: "unverified", check: "whoami_agent_id" };
  if (who.name !== item.name) return { reason: "unverified", check: "whoami_name" };
  if (who.userId !== null && who.userId !== access.principal.userId) return { reason: "not_owned", check: "whoami_user_id" };
  const carded = named ? relaygateAgentId(named.metadata) : null;
  if (carded !== null && carded !== item.agent_id) return { reason: "unverified", check: "card_relaygate_agent_id" };
  return null;
}

async function verify(
  database: SqlExecutor, client: RelaycastClient, access: Access, items: Identity[], gate: RelaycastClient | undefined,
  log: DesktopIdentityLog | undefined, sourceId: string,
): Promise<{ verified: Verified[]; skipped: Skipped[] }> {
  const owner = ownerHash(access.principal.userId);
  const verified: Verified[] = [];
  const skipped: Skipped[] = [];
  // A full-source snapshot can briefly retain an orphaned or duplicate sender.
  // Omit those roles without preventing unrelated identities/token rotations.
  // Never choose an arbitrary winner from ambiguous registrations or senders.
  const receiptsByNode = new Map<string, Awaited<ReturnType<typeof launchReceipts>>>();
  const workerSessions = new Map<string, number>();
  const registrations = new Map<string, number>();
  const senders = new Map<string, number>();
  const senderAddresses = new Map<string, number>();
  const senderAgents = new Map<string, number>();
  const addresses = new Set<string>();
  const agents = new Set<string>();
  const count = (counts: Map<string, number>, id: string) => counts.set(id, (counts.get(id) ?? 0) + 1);
  for (const item of items) {
    const native = item.native_session;
    if (native?.kind === "codex_sender") {
      count(senders, native.id);
      count(senderAddresses, item.address);
      count(senderAgents, item.agent_id);
    } else {
      if (addresses.has(item.address) || agents.has(item.agent_id)) {
        throw new SyncError(400, "invalid_request", "Desktop identities must have unique addresses and agent IDs.");
      }
      addresses.add(item.address);
      agents.add(item.agent_id);
      if (native?.kind === "codex") count(registrations, native.id);
      if (native?.kind === "codex" || native?.kind === "claude") count(workerSessions, `${native.kind}:${native.id}`);
    }
  }
  const skip = (item: Identity, cause: SkipCause) => {
    skipped.push({ agent_id: item.agent_id, reason: cause.reason });
    log?.(DESKTOP_IDENTITY_SKIPPED, {
      workspace_id: access.workspace.id, user_id: access.principal.userId, source_id: sourceId,
      agent_name: item.name, agent_id: item.agent_id, reason: cause.reason, check: cause.check,
      ...(cause.status !== undefined ? { status: cause.status } : {}),
    });
  };
  for (const item of items) {
    const native = item.native_session;
    if (item.spawn_node_id) {
      if (gate || (native?.kind !== "codex" && native?.kind !== "claude") ||
          workerSessions.get(`${native.kind}:${native.id}`) !== 1 || (native.kind === "codex" && senders.has(native.id))) {
        skip(item, { reason: "unverified", check: "spawn_scope" });
        continue;
      }
      const scope = { workspaceId: access.workspace.id, userId: access.principal.userId,
        relayWorkspaceId: access.workspace.relaycastWorkspaceId };
      const nodeClaimId = await currentSpawnedNodeClaim(database, scope, item.spawn_node_id);
      if (!nodeClaimId) {
        skip(item, { reason: "not_owned", check: "spawn_node_claim" });
        continue;
      }
      let spawnId: string | undefined;
      if (item.spawn_invocation_id) {
        const receipts = receiptsByNode.get(item.spawn_node_id) ?? await launchReceipts(
          database, scope, item.spawn_node_id,
          items.flatMap(i => i.spawn_node_id === item.spawn_node_id && i.spawn_invocation_id ? [i.spawn_invocation_id] : []),
        );
        receiptsByNode.set(item.spawn_node_id, receipts);
        const matches = receipts
          .filter(r => r.invocation_id === item.spawn_invocation_id);
        const receipt = matches[0];
        if (matches.length !== 1 || !receipt || receipt.kind !== native.kind || receipt.agent_id !== item.agent_id ||
            receipt.name !== item.name || receipt.address !== item.address) {
          skip(item, { reason: "not_owned", check: "spawn_receipt" });
          continue;
        }
        spawnId = receipt.spawn_id;
      } else if ((await database.query(
        "SELECT 1 FROM relay_spawns WHERE relaycast_workspace_id=$1 AND worker_id=$2 LIMIT 1",
        [scope.relayWorkspaceId, item.agent_id])).rows.length) {
        // A journaled launch cannot opt down to the legacy Codex path.
        skip(item, { reason: "not_owned", check: "spawn_receipt_missing" });
        continue;
      }
      if (!await verifySpawnedDesktopActor(client, access.workspace.relaycastApiKey, scope.relayWorkspaceId, item.spawn_node_id,
        { agentId: item.agent_id, name: item.name, address: item.address, token: item.token })) {
        skip(item, { reason: "unverified", check: "spawn_agent" });
        continue;
      }
      verified.push({ ...item, remoteId: item.agent_id, nodeClaimId, spawnId });
      continue;
    }
    if (native?.kind === "codex_sender") {
      const check = senders.get(native.id) !== 1 ? "codex_sender_ambiguous"
        : registrations.get(native.id) !== 1 ? "codex_sender_registration"
        : addresses.has(item.address) || agents.has(item.agent_id) ||
          senderAddresses.get(item.address) !== 1 || senderAgents.get(item.agent_id) !== 1 ? "codex_sender_collision" : null;
      if (check) {
        skip(item, { reason: "invalid_codex_sender", check });
        continue;
      }
    }
    if (gate) {
      const cause = await verifyGated(gate, client, access, item);
      if (cause) skip(item, cause);
      else verified.push({ ...item, remoteId: item.agent_id });
      continue;
    }
    const [authenticated, remote] = await Promise.allSettled([
      client.authenticatedAgent(item.token),
      client.getAgent(access.workspace.relaycastApiKey, item.name),
    ]);
    if (authenticated.status === "rejected" && refused(authenticated.reason)) {
      const status = refusedStatus(authenticated.reason);
      skip(item, { reason: "unverified", check: `authenticated_refused:${status}`, ...(status !== undefined ? { status } : {}) });
      continue;
    }
    unavailable([authenticated, remote]);
    const auth = (authenticated as PromiseFulfilledResult<Awaited<ReturnType<RelaycastClient["authenticatedAgent"]>>>).value;
    const named = (remote as PromiseFulfilledResult<Awaited<ReturnType<RelaycastClient["getAgent"]>>>).value;
    const unverified = firstFailed([
      [!named, "card_missing"],
      [auth.id !== item.agent_id || named?.id !== item.agent_id, "agent_id"],
      [auth.name !== item.name, "name"],
      [auth.address !== item.address, "address"],
      [auth.metadata.source !== DESKTOP_SOURCE || named?.metadata.source !== DESKTOP_SOURCE, "source"],
    ]);
    if (unverified) {
      skip(item, { reason: "unverified", check: unverified });
      continue;
    }
    // Refuse the whole snapshot before replace. Dropping an unbound identity
    // here would also drop the historical credential needed to repair it.
    if (!await currentDesktopOwner({
      workspaceId: access.workspace.id, relayWorkspaceId: access.workspace.relaycastWorkspaceId,
      userId: access.principal.userId, agentId: auth.id, name: item.name, address: item.address,
      sessionKind: native?.kind, sessionId: native?.id,
    }).catch(() => { throw new SyncError(503, "upstream_unavailable", "Desktop verification unavailable."); })) {
      throw new SyncError(409, "identity_conflict", "Desktop ownership could not be established.");
    }
    if (auth.metadata.owner_hash !== owner) {
      skip(item, { reason: "not_owned", check: "owner_hash" });
      continue;
    }
    verified.push({ ...item, remoteId: auth.id });
  }
  // The registration can fail credential verification even for a structurally
  // valid pair. Never store a sender with no admitted canonical registration.
  const admitted = new Set(verified.flatMap(item => !item.nodeClaimId && item.native_session?.kind === "codex" ? [item.native_session.id] : []));
  for (let index = verified.length - 1; index >= 0; index--) {
    const item = verified[index]!;
    if (item.native_session?.kind === "codex_sender" && !admitted.has(item.native_session.id)) {
      skip(item, { reason: "invalid_codex_sender", check: "codex_sender_registration_unverified" });
      verified.splice(index, 1);
    }
  }
  return { verified, skipped };
}

async function replace(
  database: Database,
  keyring: EncryptionKeyring,
  access: Access,
  sourceId: string,
  rows: Verified[],
  key: AttestationKey | null | undefined,
  codexSenderThreads: string[] = [],
  claudeVersion?: 2,
): Promise<void> {
  const { workspace, principal } = access;
  await database.transaction(async (tx: SqlExecutor) => {
    // Credential changes lock the user before revoking sessions and
    // clearing bindings. Never restore a worker with a pre-revocation PUT.
    const hasWorker = rows.some(row => row.nodeClaimId);
    if (hasWorker) await lockUser(tx, principal.userId);
    // Serialize syncs for one owner+source.
    await tx.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [`desktop-identities:${workspace.id}:${principal.userId}:${sourceId}`]);
    if (hasWorker || requiresDesktopBinding(workspace.id)) {
      const live = access.token && principal.sessionId && principal.tokenFamilyId &&
        (await tx.query(`SELECT id FROM token_sessions
          WHERE id=$1 AND user_id=$2 AND organization_id=$3 AND workspace_id=$4
            AND token_family_id=$5 AND access_token_hash=$6 AND revoked_at IS NULL
            AND access_token_expires_at > clock_timestamp() AND 'cli:auth'=ANY(scopes)
          FOR SHARE`, [principal.sessionId, principal.userId, workspace.organizationId,
          workspace.id, principal.tokenFamilyId, hashSecret(access.token)])).rows[0];
      if (!live) throw new SyncError(401, "unauthorized", "Desktop session is no longer current.");
    }
    const ordinary = rows.filter(row => !row.nodeClaimId);
    await tx.query("DELETE FROM spawned_claude_actors WHERE workspace_id=$1 AND user_id=$2 AND source_id=$3",
      [workspace.id, principal.userId, sourceId]);
    await tx.query("DELETE FROM spawned_desktop_actors WHERE workspace_id=$1 AND user_id=$2 AND source_id=$3",
      [workspace.id, principal.userId, sourceId]);
    for (const row of rows) {
      if (!row.nodeClaimId) continue;
      if (row.spawnId) {
        // A launch may have been released during remote token verification.
        // Do not acknowledge a stale row in the accepted snapshot.
        const current = await tx.query(`SELECT l.id FROM relay_spawns l
          JOIN fleet_node_owners n ON n.id=$2 AND n.node_id=l.node_id AND n.created_at<=l.created_at
          WHERE l.id=$1 AND l.state='ready' AND l.worker_id=$3 AND l.invocation_id=$4
            AND l.workspace_id=$5 AND l.user_id=$6 AND l.relaycast_workspace_id=$7
            AND l.cli=$8 AND l.worker_address=$9 AND l.agent_name=$10
            AND NOT EXISTS (SELECT 1 FROM relay_spawn_retirements r WHERE r.spawn_id=l.id)
          FOR SHARE OF n,l`, [row.spawnId, row.nodeClaimId, row.remoteId, row.spawn_invocation_id,
          workspace.id, principal.userId, workspace.relaycastWorkspaceId, row.native_session!.kind, row.address, row.name]);
        if (!current.rows.length) throw new SyncError(409, "identity_conflict", "Launch changed during sync.");
      }
      await tx.query(`INSERT INTO ${workerTable(row.native_session!.kind)}
        (node_claim_id, workspace_id, user_id, relaycast_workspace_id, source_id, thread_id, agent_id, name, address, token_ciphertext, spawn_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
      [row.nodeClaimId, workspace.id, principal.userId, workspace.relaycastWorkspaceId, sourceId,
        row.native_session!.id, row.remoteId, row.name, row.address, encryptSecret(row.token, keyring.active), row.spawnId ?? null]);
    }
    if (ordinary.length > 0) {
      const conflict = await tx.query<{ id: string }>(
        `SELECT id FROM desktop_relay_identities
          WHERE relaycast_workspace_id = $1 AND agent_remote_id = ANY($2::text[])
            AND NOT (workspace_id = $3 AND user_id = $4 AND source_id = $5)
          LIMIT 1`,
        [workspace.relaycastWorkspaceId, ordinary.map(row => row.remoteId), workspace.id, principal.userId, sourceId],
      );
      if (conflict.rows.length > 0) {
        throw new SyncError(409, "identity_conflict", "That relay identity is already synced by another owner or desktop.");
      }
    }
    await tx.query(
      `DELETE FROM desktop_relay_identities
        WHERE workspace_id = $1 AND user_id = $2 AND source_id = $3
          AND NOT (agent_remote_id = ANY($4::text[]) AND relaycast_workspace_id = $5)`,
      [workspace.id, principal.userId, sourceId, ordinary.map(row => row.remoteId), workspace.relaycastWorkspaceId],
    );
    for (const row of ordinary) {
      const nativeKind = row.native_session?.kind === "claude" && claudeVersion === 2 ? "claude_bound" : row.native_session?.kind ?? null;
      const nativeId = row.native_session?.id ?? null;
      // An omitted native session breaks continuity for existing links.
      // Lock the changed row so a bind cannot race the invalidation.
      const previous = await tx.query<{ id: string }>(
        `SELECT id FROM desktop_relay_identities
          WHERE workspace_id = $1 AND user_id = $2 AND source_id = $3 AND agent_remote_id = $4
            AND (native_session_kind, native_session_id) IS DISTINCT FROM ($5::text, $6::text)
          FOR UPDATE`,
        [workspace.id, principal.userId, sourceId, row.remoteId, nativeKind, nativeId],
      );
      if (previous.rows[0]) {
        await tx.query("DELETE FROM desktop_relay_session_bindings WHERE desktop_identity_id = $1", [previous.rows[0].id]);
      }
      await tx.query(
        `INSERT INTO desktop_relay_identities
           (id, workspace_id, organization_id, user_id, relaycast_workspace_id, source_id, agent_name,
            agent_remote_id, address, token_ciphertext, native_session_kind, native_session_id)
         VALUES ($12, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (workspace_id, user_id, source_id, agent_remote_id) DO UPDATE
           SET relaycast_workspace_id = EXCLUDED.relaycast_workspace_id,
               agent_name = EXCLUDED.agent_name,
               address = EXCLUDED.address,
               token_ciphertext = EXCLUDED.token_ciphertext,
               codex_sender_required = CASE
                 WHEN EXCLUDED.native_session_kind = 'codex'
                   AND desktop_relay_identities.native_session_kind = 'codex'
                   AND desktop_relay_identities.native_session_id IS NOT DISTINCT FROM EXCLUDED.native_session_id
                   AND desktop_relay_identities.relaycast_workspace_id = EXCLUDED.relaycast_workspace_id
                 THEN desktop_relay_identities.codex_sender_required ELSE false END,
               native_session_kind = EXCLUDED.native_session_kind,
               native_session_id = EXCLUDED.native_session_id,
               updated_at = now()`,
        [
          workspace.id, workspace.organizationId, principal.userId, workspace.relaycastWorkspaceId, sourceId,
          row.name, row.remoteId, row.address, encryptSecret(row.token, keyring.active),
          nativeKind, nativeId, randomUUID(),
        ],
      );
    }
    if (codexSenderThreads.length) {
      // Even a rejected sender role demonstrates this exact source/thread has
      // adopted the protocol. Missing or malformed later snapshots cannot
      // silently restore legacy-original sends for its admitted registration.
      await tx.query(`UPDATE desktop_relay_identities SET codex_sender_required = true
        WHERE workspace_id = $1 AND user_id = $2 AND source_id = $3 AND relaycast_workspace_id = $4
          AND native_session_kind = 'codex' AND native_session_id = ANY($5::text[])`,
      [workspace.id, principal.userId, sourceId, workspace.relaycastWorkspaceId, codexSenderThreads]);
    }
    // The attestation key is the installation's, not the sync's: only an
    // explicit key (rotation), an explicit null (removal) or an empty identity
    // list (the caller passes null) touches it. A sync without the field keeps
    // the registered key, so the chats the Desktop syncs before its key slot
    // is loaded stay verifiable.
    if (key !== undefined) {
      await tx.query(
        `DELETE FROM desktop_attestation_keys WHERE workspace_id = $1 AND user_id = $2 AND source_id = $3`,
        [workspace.id, principal.userId, sourceId],
      );
      if (key && rows.length > 0) {
        await tx.query(
          `INSERT INTO desktop_attestation_keys (workspace_id, organization_id, user_id, source_id, kid, public_key)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [workspace.id, workspace.organizationId, principal.userId, sourceId, key.kid, key.public_key],
        );
      }
    }
  });
}

export async function syncDesktopIdentities(input: {
  database: Database;
  keyring: EncryptionKeyring;
  client: RelaycastClient;
  /** Gate-only installs: the client bound to relaygate's origin; identities then hold rg_ tokens. */
  gate?: RelaycastClient;
  access: Access;
  sourceId: string;
  identities: Identity[];
  /** Omitted: the registered key stays. null: it is removed. A key: it is replaced. Ignored with no identities (cleared). */
  attestationKey?: AttestationKey | null;
  claudeVersion?: 2;
  /** Logs each skipped identity ("desktop identity skipped"); never given the token. */
  log?: DesktopIdentityLog;
}): Promise<{ synced: number; claude_attestation_version?: 2; skipped?: Skipped[]; identities: DesktopIdentityLink[] }> {
  const { access } = input;
  const source = normalizeDesktopSourceId(input.sourceId);
  if (input.identities.length === 0) {
    // An empty list clears the source, its attestation key included.
    await replace(input.database, input.keyring, access, source, [], null);
    return { synced: 0, identities: [] };
  }
  if (!access.workspace.relaycastWorkspaceId || !access.workspace.relaycastApiKey) {
    throw new SyncError(409, "relay_not_connected", "This workspace is not connected to Agent Relay.");
  }
  const { verified, skipped } = await verify(input.database, input.client, access, input.identities, input.gate, input.log, source);
  const senderThreads = [...new Set(input.identities.flatMap(item =>
    item.native_session?.kind === "codex_sender" ? [item.native_session.id] : []))];
  await replace(input.database, input.keyring, access, source, verified, input.attestationKey, senderThreads, input.claudeVersion);
  const syncedIds = new Set(verified.map(item => item.remoteId));
  const skippedById = new Map(skipped.filter(item => !syncedIds.has(item.agent_id)).map(item => [item.agent_id, item]));
  const links = await desktopIdentityLinks(input.database, access.workspace.id, access.principal.userId, source);
  return {
    synced: verified.length,
    ...(input.claudeVersion && verified.some(row => !row.nodeClaimId && row.native_session?.kind === "claude") ? { claude_attestation_version: input.claudeVersion } : {}),
    ...(skippedById.size > 0 ? { skipped: [...skippedById.values()] } : {}),
    identities: reportLinks(verified.map(row => row.remoteId), links),
  };
}

export type DesktopIdentityLink = { agent_id: string; linked_mcp: typeof LINKED_MCP | null; linked_at: string | null };

/** The newest hosted MCP session link of each identity one Desktop source has synced, by agent id. */
async function desktopIdentityLinks(database: SqlExecutor, workspaceId: string, userId: string, sourceId: string) {
  const rows = await database.query<{ agent_remote_id: string; linked_at: Date | string }>(
    `SELECT i.agent_remote_id, max(b.created_at) AS linked_at
       FROM desktop_relay_session_bindings b
       JOIN desktop_relay_identities i ON i.id = b.desktop_identity_id
      WHERE b.workspace_id = $1 AND b.user_id = $2
        AND i.workspace_id = $1 AND i.user_id = $2 AND i.source_id = $3
      GROUP BY i.agent_remote_id`,
    [workspaceId, userId, sourceId],
  );
  return new Map(rows.rows.map(row => [row.agent_remote_id, new Date(row.linked_at)] as const));
}

function reportLinks(agentIds: string[], links: Map<string, Date>): DesktopIdentityLink[] {
  return agentIds.map(agentId => {
    const linkedAt = links.get(agentId);
    return { agent_id: agentId, linked_mcp: linkedAt ? LINKED_MCP : null, linked_at: linkedAt?.toISOString() ?? null };
  });
}

type JsonWriter = (response: ServerResponse, status: number, body: unknown, noStore?: boolean) => void;

export async function handleDesktopIdentityRoutes(
  request: IncomingMessage,
  response: ServerResponse,
  path: string,
  method: string,
  deps: {
    workspaceAccess: (request: IncomingMessage, workspaceId: string) => Promise<Access>;
    requestObject: (request: IncomingMessage) => Promise<Record<string, unknown>>;
    json: JsonWriter;
    database: Database;
    keyring: EncryptionKeyring;
    fetchImpl?: typeof fetch;
    relaycastUrl: string;
    relaycastInternalSecret?: string | null;
    /** Gate-only installs: relaygate's public URL; desktop identities are then verified through it. */
    relaygatePublicUrl?: string | null;
    /** True for a header bearer, or a /cloud cookie request from an allowed origin. */
    csrfAllowed: (request: IncomingMessage) => boolean;
    /** Logs each skipped identity; defaults to console.warn with the [selfhost-api] prefix. */
    log?: DesktopIdentityLog;
  },
): Promise<boolean> {
  const match = /^\/api\/v1\/workspaces\/([^/]+)\/messaging\/desktop-identities(\/attestations)?$/.exec(path);
  if (!match) return false;
  const handoff = match[2] !== undefined;
  if (handoff ? method !== "POST" : method !== "GET" && method !== "PUT") {
    response.setHeader("allow", handoff ? "POST" : "GET, PUT");
    throw new MessagingHttpError(405, "method_not_allowed", "Method not allowed");
  }
  let workspaceId: string;
  try {
    workspaceId = decodeURIComponent(match[1]!);
  } catch {
    throw new MessagingHttpError(404, "workspace_not_found", "Workspace not found");
  }
  const access = await deps.workspaceAccess(request, workspaceId);
  if (!access.principal.scopes.includes("cli:auth")) {
    throw new MessagingHttpError(403, "forbidden", "Desktop identities require a browser session or cli:auth");
  }
  // The Desktop sign-in's redirect token is never a capability bearer, before
  // or after its PKCE exchange (as the MCP route and the other cli:auth gates).
  if (access.principal.pendingHandoff) {
    throw new MessagingHttpError(403, "handoff_not_exchanged", "Exchange the sign-in handoff first");
  }
  if (access.principal.handoff) {
    throw new MessagingHttpError(403, "forbidden", "Desktop identities require the exchanged Desktop session");
  }

  if (handoff) {
    await handOffClaudeAttestation(request, response, access, { ...deps, log: deps.log ?? defaultLog });
    return true;
  }

  if (method === "GET") {
    const parsedSourceId = sourceId.safeParse(new URL(request.url ?? "/", "http://local").searchParams.get("source_id"));
    if (!parsedSourceId.success) {
      throw new MessagingHttpError(400, "invalid_request", "source_id must be 1 to 200 characters");
    }
    const source = parsedSourceId.data;
    try {
      const rows = await deps.database.query<{ agent_remote_id: string }>(
        `SELECT agent_remote_id FROM (
           SELECT agent_remote_id, created_at FROM desktop_relay_identities
            WHERE workspace_id=$1 AND user_id=$2 AND source_id=$3 AND relaycast_workspace_id=$4
           UNION ALL
           SELECT agent_id, NULL FROM spawned_claude_actors
            WHERE workspace_id=$1 AND user_id=$2 AND source_id=$3 AND relaycast_workspace_id=$4
           UNION ALL
           SELECT agent_id, NULL FROM spawned_desktop_actors
            WHERE workspace_id=$1 AND user_id=$2 AND source_id=$3 AND relaycast_workspace_id=$4
         ) actors ORDER BY created_at, agent_remote_id`,
        [access.workspace.id, access.principal.userId, source, access.workspace.relaycastWorkspaceId],
      );
      const links = await desktopIdentityLinks(deps.database, access.workspace.id, access.principal.userId, source);
      const params = new URL(request.url ?? "/", "http://local").searchParams;
      const node = params.get("spawn_node_id");
      const requested = params.getAll("spawn_invocation_id");
      const valid = requested.length <= 200 && requested.every(id => id.length > 0 && id.length <= 256);
      const receipts = valid && !deps.relaygatePublicUrl && node && /^[A-Za-z0-9._:-]{1,200}$/.test(node)
        ? await launchReceipts(deps.database, { workspaceId: access.workspace.id, userId: access.principal.userId,
          relayWorkspaceId: access.workspace.relaycastWorkspaceId }, node, requested.length ? requested : undefined) : undefined;
      deps.json(response, 200, {
        ...(receipts && { spawn_receipts: receipts.map(({ spawn_id: _id, ...row }) => row) }),
        identities: reportLinks(rows.rows.map(row => row.agent_remote_id), links),
        capabilities: {
          ...DESKTOP_IDENTITY_CAPABILITIES,
          spawned_native_session_identity: deps.relaygatePublicUrl ? undefined : 1,
        },
      }, true);
    } catch {
      throw new MessagingHttpError(502, "upstream_unavailable", "Desktop identity links are unavailable");
    }
    return true;
  }

  if (!deps.csrfAllowed(request)) {
    throw new MessagingHttpError(403, "csrf_rejected", "Cross-origin desktop identity sync refused");
  }
  const body = await deps.requestObject(request);
  // A repair is a separate operation. Never interpret one as an empty sync,
  // reconcile the source or discard any of its historical registrations.
  if (Object.hasOwn(body, "owner_recovery")) {
    const parsed = recoveryRequest.safeParse(body);
    if (!parsed.success) throw new MessagingHttpError(400, "invalid_request", "Invalid owner recovery");
    const { workspace, principal, token } = access;
    const { sessionId, tokenFamilyId, userId } = principal;
    if (!token || !sessionId || !tokenFamilyId || request.headers.authorization !== "Bearer " + token || deps.relaygatePublicUrl) {
      throw new MessagingHttpError(403, "forbidden", "An exchanged direct Desktop session is required");
    }
    const secret = deps.relaycastInternalSecret;
    if (!requiresDesktopBinding(workspace.id) || !secret) {
      throw new MessagingHttpError(503, "upstream_unavailable", "Owner recovery is unavailable");
    }
    try {
      const result = await deps.database.transaction(async tx => {
        const live = await tx.query(`SELECT id FROM token_sessions
          WHERE id=$1 AND user_id=$2 AND organization_id=$3 AND workspace_id=$4
            AND token_family_id=$5 AND access_token_hash=$6 AND revoked_at IS NULL
            AND access_token_expires_at > clock_timestamp() AND 'cli:auth'=ANY(scopes)
          FOR SHARE`, [sessionId, userId, workspace.organizationId, workspace.id, tokenFamilyId, hashSecret(token)]);
        if (!live.rows[0]) throw new MessagingHttpError(401, "unauthorized", "Desktop session is no longer current");
        const { rows } = await tx.query(`SELECT ${IDENTITY_COLUMNS} FROM desktop_relay_identities i
          WHERE workspace_id=$1 AND organization_id=$2 AND user_id=$3 AND relaycast_workspace_id=$4
            AND source_id=$5 AND agent_remote_id=$6 FOR SHARE`,
        [workspace.id, workspace.organizationId, userId, workspace.relaycastWorkspaceId,
          parsed.data.source_id, parsed.data.owner_recovery.agent_id]);
        if (rows.length !== 1 || !rows[0]) throw new OwnershipConflict();
        const row = identityRow(rows[0]);
        return restoreDesktopOwner({
          request: parsed.data, userId, workspaceId: workspace.id, relayWorkspaceId: workspace.relaycastWorkspaceId,
          history: {
            agentId: row.agentRemoteId, name: row.agentName, address: row.address,
            sessionKind: row.nativeSessionKind ?? null, sessionId: row.nativeSessionId ?? null,
            token: decryptSecret(row.tokenCiphertext, deps.keyring),
          },
          origin: deps.relaycastUrl, secret, fetchImpl: deps.fetchImpl, approvals: desktopRecoveryApprovals(),
        });
      });
      deps.json(response, 200, result, true);
    } catch (error) {
      if (error instanceof MessagingHttpError) throw error;
      if (error instanceof OwnershipConflict) throw new MessagingHttpError(409, "identity_conflict", error.message);
      throw new MessagingHttpError(503, "upstream_unavailable", "Owner recovery is unavailable");
    }
    return true;
  }
  if (requiresDesktopBinding(access.workspace.id) &&
    (deps.relaygatePublicUrl || !access.token || request.headers.authorization !== "Bearer " + access.token)) {
    throw new MessagingHttpError(403, "forbidden", "An exchanged direct Desktop session is required");
  }
  const parsed = syncBody.safeParse(body);
  if (!parsed.success) throw new MessagingHttpError(400, "invalid_request", "Invalid desktop identity sync");
  const client = createRelaycastClient({ internalOrigin: deps.relaycastUrl, fetchImpl: deps.fetchImpl });
  const gate = deps.relaygatePublicUrl
    ? createRelaycastClient({ internalOrigin: deps.relaygatePublicUrl, fetchImpl: deps.fetchImpl })
    : undefined;
  try {
    const result = await syncDesktopIdentities({
      database: deps.database,
      keyring: deps.keyring,
      client,
      ...(gate ? { gate } : {}),
      access,
      sourceId: parsed.data.source_id,
      identities: parsed.data.identities,
      attestationKey: parsed.data.attestation_key,
      claudeVersion: parsed.data.claude_attestation_version,
      log: deps.log ?? defaultLog,
    });
    deps.json(response, 200, result, true);
  } catch (error) {
    if (error instanceof SyncError) throw new MessagingHttpError(error.status, error.code, error.message);
    throw new MessagingHttpError(502, "upstream_unavailable", "Desktop identity sync failed");
  }
  return true;
}

/**
 * POST .../messaging/desktop-identities/attestations: Desktop hands a Claude
 * Code hook proof over ahead of its call, so the hook never rewrites the
 * call's input (Claude Code's auto mode refuses rewritten input). The proof's
 * format, lifetime, key and signature are checked here; its tool and tool use
 * are bound, and the tool use spent, only when the MCP call with that
 * `claudecode/toolUseId` takes it. Same auth as identity sync. 204 on success,
 * also for the same proof again; another proof for a stored tool use, or a
 * proof whose tool use a call already spent, is 409.
 *
 * The body may instead be `{"async_handoff": true}`, which declares that this
 * session's token family deposits proofs in the background (its sentinel row
 * lives two hours; Desktop refreshes it at identity sync), or
 * `{"unattested": "<tool_use_id>"}`, a marker that no proof is coming for that
 * call, so it does not wait. All three handoff forms need a token family
 * (400 `unbound`) and answer 204 on success. A marker never replaces a
 * stored row and is a no-op for a spent tool use.
 * Neither the proof, a marker's tool-use id nor key material is ever echoed or logged.
 */
async function handOffClaudeAttestation(
  request: IncomingMessage,
  response: ServerResponse,
  access: Access,
  deps: {
    requestObject: (request: IncomingMessage) => Promise<Record<string, unknown>>;
    database: Database;
    csrfAllowed: (request: IncomingMessage) => boolean;
    log: DesktopIdentityLog;
  },
): Promise<void> {
  if (!deps.csrfAllowed(request)) {
    throw new MessagingHttpError(403, "csrf_rejected", "Cross-origin attestation handoff refused");
  }
  const owner = { workspaceId: access.workspace.id, userId: access.principal.userId };
  // Outcome and a fixed reason only: never the proof, the tool-use id or key material.
  const log = (outcome: string, reason?: string) => deps.log(CLAUDE_HANDOFF_LOG, {
    outcome, ...(reason ? { reason } : {}), workspace_id: owner.workspaceId, user_id: owner.userId,
  });
  const invalid = (reason: string) => {
    log("invalid", reason);
    return new MessagingHttpError(400, "invalid_attestation", "Invalid attestation handoff");
  };
  const noContent = () => {
    response.writeHead(204, { "cache-control": "no-store" });
    response.end();
  };
  let body: Record<string, unknown>;
  try {
    body = await deps.requestObject(request);
  } catch {
    throw invalid("malformed_body");
  }
  const parsed = handoffBody.safeParse(body);
  if (!parsed.success) throw invalid("malformed_body");
  const data = parsed.data;
  if ("unattested" in data && !isClaudeToolUseId(data.unattested)) throw invalid("malformed_tool_use_id");
  // No MCP call can redeem a handoff deposited without a token family.
  const tokenFamilyId = access.principal.tokenFamilyId;
  if (!tokenFamilyId) {
    log("unbound");
    throw new MessagingHttpError(400, "unbound", "This session cannot hand off attestations");
  }
  const handoffs = postgresClaudeHandoffStore(deps.database);
  if (!("attestation" in data)) {
    if ("async_handoff" in data) {
      await handoffs.declareAsync({ ...owner, tokenFamilyId });
      log("declared");
    } else {
      const marked = await handoffs.markUnattested({ ...owner, toolUseId: data.unattested, tokenFamilyId });
      log("unattested", marked === "stored" ? undefined : marked);
    }
    noContent();
    return;
  }
  let verified: { toolUseId: string; expiresAt: Date };
  try {
    verified = await verifyClaudeHandoff({ proof: data.attestation, ...owner },
      postgresAttestationStore(deps.database));
  } catch (error) {
    if (!(error instanceof ClaudeAttestationError)) throw error;
    const reason = nativeContextRefusalReason("claude_attestation", error);
    if (HANDOFF_REJECTED.has(error.reason)) {
      log("rejected", reason);
      throw new MessagingHttpError(403, "attestation_rejected", "The attestation was not accepted");
    }
    throw invalid(reason);
  }
  const stored = await handoffs.put({
    ...owner, toolUseId: verified.toolUseId, proof: data.attestation, expiresAt: verified.expiresAt,
    tokenFamilyId,
  });
  if (stored === "conflict" || stored === "spent") {
    log("conflict", stored === "spent" ? "spent" : "other_proof");
    throw new MessagingHttpError(409, "conflict", stored === "spent"
      ? "This tool use was already used by a call"
      : "Another attestation is already handed off for this tool use");
  }
  log(stored === "exists" ? "repeat" : "stored");
  noContent();
}

export class DesktopIdentityUnavailable extends Error {
  constructor(message: string, readonly failure: "invalid" | "unavailable" = "invalid",
    readonly identityReason?: "identity_changed" | "released",
    readonly expectedActor?: { id: string; name: string }) {
    super(message);
    this.name = "DesktopIdentityUnavailable";
  }
}

export class CodexSenderLinkError extends DesktopIdentityUnavailable {
  constructor() {
    super("This Codex DM sender is reserved for its native chat. Link the original Desktop registration address.");
  }
}

/** Positive storage evidence contradicts the canonical proof held by this call. */
export class CanonicalDesktopIdentityChanged extends DesktopIdentityUnavailable {
  constructor(expectedActor?: { id: string; name: string }) {
    super("This desktop identity changed. Retry after Agent Relay Desktop re-syncs it.", "invalid", "identity_changed", expectedActor);
  }
}

export const DESKTOP_IDENTITY_MESSAGES = {
  unverified: "Agent Relay cannot verify this chat's desktop identity. This call does not say which registered chat made it. "
    + "Relay tools act as a chat only after Agent Relay Desktop has registered that chat on this computer and the chat calls "
    + "through Desktop's integration for its client. Turn that integration on in Agent Relay Desktop (or reconnect it), then retry from this chat.",
  cursorUnverified: "Agent Relay cannot verify this chat's desktop identity. This Cursor call carried no signed chat proof. "
    + "A Cursor chat sends and reads relay messages as its own agent only through Agent Relay Desktop's Cursor helper: turn on "
    + "the Cursor integration in Agent Relay Desktop so Cursor's agent-relay MCP server runs the helper and the chat is registered, "
    + "then retry from this chat.",
  duplicate: "This chat is synced by multiple desktops. Resolve the duplicate before using relay tools.",
  sourceMismatch: "The native chat does not match this desktop identity.",
  otherRelay: "The desktop identity does not belong to this workspace's current relay.",
  gone: "The synced desktop identity is no longer available. Open Agent Relay Desktop to re-sync it.",
  notSynced: "This native chat is not synced to your desktop account and workspace. Agent Relay Desktop registers and syncs a chat "
    + "when it starts or first joins through its integration; check the app is signed in to this workspace, then retry.",
} as const;

export type LinkedDesktopIdentity = {
  /** Status observed on the token proof; only leadership adds a released refusal. */
  released?: boolean;
  id: string; name: string; address: string; agentId: string; token: string; sourceId: string;
  /** Authenticated markers can veto an already verified pair, never select an identity. */
  forwardingTo: string | null; aliasOf: string | null; markersKnown: boolean;
  codexSenderRequired: boolean;
};

function verifiedLink(row: DesktopIdentityRow, token: string, metadata?: Record<string, unknown>): LinkedDesktopIdentity {
  const marker = (value: unknown) => typeof value === "string" ? value.trim() || null : null;
  return { id: row.id, name: row.agentName, address: row.address, agentId: row.agentRemoteId, token,
    sourceId: row.sourceId, forwardingTo: marker(metadata?.renamed_to), aliasOf: marker(metadata?.alias_of),
    markersKnown: metadata !== undefined, codexSenderRequired: row.codexSenderRequired === true };
}

/** One owner's stored desktop identity row; the token stays encrypted until verified. */
export type DesktopIdentityRow = {
  id: string;
  sourceId: string;
  relaycastWorkspaceId: string;
  agentName: string;
  agentRemoteId: string;
  address: string;
  tokenCiphertext: string;
  nativeSessionKind?: string | null;
  nativeSessionId?: string | null;
  codexSenderRequired?: boolean;
};

const IDENTITY_COLUMNS = `i.id, i.source_id, i.relaycast_workspace_id, i.agent_name, i.agent_remote_id, i.address, i.token_ciphertext, i.native_session_kind, i.native_session_id, i.codex_sender_required`;

function identityRow(row: Record<string, unknown>): DesktopIdentityRow {
  return {
    id: String(row.id),
    sourceId: String(row.source_id),
    relaycastWorkspaceId: String(row.relaycast_workspace_id),
    agentName: String(row.agent_name),
    agentRemoteId: String(row.agent_remote_id),
    address: String(row.address),
    tokenCiphertext: String(row.token_ciphertext),
    nativeSessionKind: typeof row.native_session_kind === "string" ? row.native_session_kind : null,
    nativeSessionId: typeof row.native_session_id === "string" ? row.native_session_id : null,
    codexSenderRequired: row.codex_sender_required === true,
  };
}

/** This owner's synced identity at an exact address; workspace and user are always in the predicate. */
export async function findDesktopIdentityByAddress(
  database: SqlExecutor, workspaceId: string, userId: string, address: string,
): Promise<DesktopIdentityRow | null> {
  const result = await database.query(
    `SELECT ${IDENTITY_COLUMNS} FROM desktop_relay_identities i
      WHERE i.workspace_id = $1 AND i.user_id = $2 AND i.address = $3
      ORDER BY i.updated_at DESC, i.id
      LIMIT 1`,
    [workspaceId, userId, address],
  );
  return result.rows[0] ? identityRow(result.rows[0]) : null;
}

/** An address hint is safe only when the current relay has one matching registration. */
export async function findDesktopIdentityByName(
  database: SqlExecutor, workspaceId: string, userId: string, relaycastWorkspaceId: string, name: string,
): Promise<DesktopIdentityRow | null> {
  const result = await database.query(
    `SELECT ${IDENTITY_COLUMNS} FROM desktop_relay_identities i
      WHERE i.workspace_id = $1 AND i.user_id = $2 AND i.relaycast_workspace_id = $3 AND i.agent_name = $4
        AND i.native_session_kind IS DISTINCT FROM 'codex_sender'
      LIMIT 2`,
    [workspaceId, userId, relaycastWorkspaceId, name],
  );
  return result.rows.length === 1 ? identityRow(result.rows[0]!) : null;
}

/** The synced identity a hosted MCP session (by the hash of its Mcp-Session-Id) is linked to. */
export async function findDesktopIdentityBySession(
  database: SqlExecutor, workspaceId: string, userId: string, sessionHash: string,
): Promise<DesktopIdentityRow | null> {
  const result = await database.query(
    `SELECT ${IDENTITY_COLUMNS} FROM desktop_relay_session_bindings b
       JOIN desktop_relay_identities i ON i.id = b.desktop_identity_id
      WHERE b.workspace_id = $1 AND b.user_id = $2 AND b.session_hash = $3
        AND i.workspace_id = $1 AND i.user_id = $2
      LIMIT 1`,
    [workspaceId, userId, sessionHash],
  );
  return result.rows[0] ? identityRow(result.rows[0]) : null;
}

export const DESKTOP_BINDING_GONE = "The desktop identity is no longer synced to this owner and workspace.";

/**
 * Links a hosted MCP session to one of this owner's synced identities. The
 * identity row is locked so a concurrent sync that drops it either runs
 * first (this refuses) or waits and cascades the new binding away. A re-link
 * refreshes created_at: sync reports it to the Desktop as linked_at.
 */
export async function bindDesktopSession(database: Database | SqlExecutor, input: {
  workspaceId: string; userId: string; sessionHash: string; identityId: string;
  expected?: Pick<DesktopIdentityRow, "nativeSessionId" | "nativeSessionKind">;
}): Promise<void> {
  const run = async (tx: SqlExecutor) => {
    const owned = await tx.query(
      `SELECT native_session_kind, native_session_id FROM desktop_relay_identities WHERE id = $1 AND workspace_id = $2 AND user_id = $3 FOR UPDATE`,
      [input.identityId, input.workspaceId, input.userId],
    );
    const row = owned.rows[0];
    if (!row || (input.expected && (
      row.native_session_kind !== input.expected.nativeSessionKind ||
      row.native_session_id !== input.expected.nativeSessionId
    ))) throw new DesktopIdentityUnavailable(DESKTOP_BINDING_GONE);
    if (row.native_session_kind === "codex_sender") throw new CodexSenderLinkError();
    await tx.query(
      `INSERT INTO desktop_relay_session_bindings (id, workspace_id, user_id, session_hash, desktop_identity_id)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (workspace_id, user_id, session_hash) DO UPDATE
         SET desktop_identity_id = EXCLUDED.desktop_identity_id, created_at = now()`,
      [randomUUID(), input.workspaceId, input.userId, input.sessionHash, input.identityId],
    );
  };
  // Inside a caller's transaction the row lock is held until it commits.
  return "transaction" in database ? database.transaction(run) : run(database);
}

/** Removes a hosted MCP session's desktop link; the synced identity is unchanged. */
export async function unbindDesktopSession(database: SqlExecutor, input: {
  workspaceId: string; userId: string; sessionHash: string;
}): Promise<void> {
  await database.query(
    `DELETE FROM desktop_relay_session_bindings WHERE workspace_id = $1 AND user_id = $2 AND session_hash = $3`,
    [input.workspaceId, input.userId, input.sessionHash],
  );
}

/**
 * Rechecks missing-sender legacy authorization in one database snapshot.
 * A source sync can adopt (but skip) a sender after the original was proved.
 * Its absence must never be combined with that earlier adoption flag. Pin
 * the recheck to the same verified registration and credential as well.
 */
export async function codexMissingSenderReason(input: {
  database: SqlExecutor; keyring: EncryptionKeyring; workspaceId: string; userId: string;
  relaycastWorkspaceId: string; nativeSessionId: string; original: LinkedDesktopIdentity;
}): Promise<"legacy_original" | "codex_sender_not_synced" | "codex_sender_unverified"> {
  const result = await input.database.query(`SELECT ${IDENTITY_COLUMNS}, EXISTS (
      SELECT 1 FROM desktop_relay_identities sender
      WHERE sender.workspace_id=$1 AND sender.user_id=$2
        AND sender.native_session_kind='codex_sender' AND sender.native_session_id=$4
    ) AS has_sender, EXISTS (
      SELECT 1 FROM desktop_relay_identities canonical
      WHERE canonical.workspace_id=$1 AND canonical.user_id=$2
        AND canonical.native_session_kind='codex' AND canonical.native_session_id=$4
        AND canonical.id<>i.id
    ) AS competing_canonical
    FROM desktop_relay_identities i
    WHERE i.workspace_id=$1 AND i.user_id=$2 AND i.id=$3
      AND i.native_session_kind='codex' AND i.native_session_id=$4`,
  [input.workspaceId, input.userId, input.original.id, input.nativeSessionId]);
  const stored = result.rows[0];
  if (!stored || stored.competing_canonical === true) throw new CanonicalDesktopIdentityChanged({ id: input.original.agentId, name: input.original.name });
  const row = identityRow(stored);
  if (row.relaycastWorkspaceId !== input.relaycastWorkspaceId ||
      normalizeDesktopSourceId(row.sourceId) !== normalizeDesktopSourceId(input.original.sourceId) ||
      row.agentRemoteId !== input.original.agentId || row.agentName !== input.original.name || row.address !== input.original.address) {
    throw new CanonicalDesktopIdentityChanged({ id: input.original.agentId, name: input.original.name });
  }
  let token: string;
  try { token = decryptSecret(row.tokenCiphertext, input.keyring); }
  catch { throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.gone, "unavailable"); }
  if (!secureEqual(token, input.original.token)) throw new CanonicalDesktopIdentityChanged({ id: input.original.agentId, name: input.original.name });
  if (stored.has_sender === true) return "codex_sender_unverified";
  return row.codexSenderRequired ? "codex_sender_not_synced" : "legacy_original";
}

/**
 * Re-checks a stored identity with Relaycast: on this workspace's current
 * relay, and its token still controls the same relay-desktop agent owned by
 * this user. With `gate` (gate-only installs) the stored rg_ token is checked
 * with relaygate's whoami instead (the proof); the upstream Relaycast agent
 * card is compared only when it carries metadata.relaygate.agent_id, and a
 * missing card or field is accepted. Throws DesktopIdentityUnavailable; on
 * the gate path each rejection is logged ("desktop identity skipped").
 * Read-only: it never renews, enrols or rewrites the row. The approval
 * request poll (get_owner_approval_request) relies on that to write nothing.
 */
export async function verifyDesktopIdentity(input: {
  keyring: EncryptionKeyring;
  client: RelaycastClient;
  /** Gate-only installs: the client bound to relaygate's origin. */
  gate?: RelaycastClient;
  /** The workspace Relaycast key; required with `gate` for the upstream agent card. */
  relaycastApiKey?: string;
  userId: string;
  relaycastWorkspaceId: string;
  row: DesktopIdentityRow;
  /** Claude v2 needs authenticated rename markers on both the sender and its original link. */
  requireClaudeBinding?: boolean;
  /** Only the internal native Codex DM selector may authenticate this role. */
  allowCodexSender?: boolean;
  /** Product scope for the authenticated owner receipt. */
  workspaceId: string;
  /** Logs each rejected gate identity ("desktop identity skipped"); never given the token. */
  log?: DesktopIdentityLog;
}): Promise<LinkedDesktopIdentity> {
  const { row } = input;
  if (row.nativeSessionKind === "codex_sender" && !input.allowCodexSender) throw new CodexSenderLinkError();
  if (row.relaycastWorkspaceId !== input.relaycastWorkspaceId) {
    throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.otherRelay);
  }
  let token: string;
  try {
    token = decryptSecret(row.tokenCiphertext, input.keyring);
  } catch {
    throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.gone, "unavailable");
  }
  if (input.gate && requiresDesktopBinding(input.workspaceId)) {
    throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.unverified, "invalid");
  }
  if (input.gate) {
    const reject = (message: string, cause: SkipCause): never => {
      input.log?.(DESKTOP_IDENTITY_SKIPPED, {
        ...(input.workspaceId !== undefined ? { workspace_id: input.workspaceId } : {}),
        user_id: input.userId, agent_name: row.agentName, agent_id: row.agentRemoteId,
        reason: cause.reason, check: cause.check, ...(cause.status !== undefined ? { status: cause.status } : {}),
      });
      throw new DesktopIdentityUnavailable(message,
        cause.check === "whoami_unavailable" || cause.check === "card_unavailable" ? "unavailable" : "invalid");
    };
    if (!input.relaycastApiKey) {
      return reject(DESKTOP_IDENTITY_MESSAGES.unverified, { reason: "unverified", check: "relaycast_api_key_missing" });
    }
    const [whoami, remote] = await Promise.allSettled([
      input.gate.whoami(token),
      // A name lookup can refer to a replacement. For Claude v2, read
      // markers through the same credential as the gate identity proof.
      input.requireClaudeBinding ? input.gate.authenticatedAgent(token)
        : input.client.getAgent(input.relaycastApiKey, row.agentName),
    ]);
    if (whoami.status === "rejected") {
      if (refused(whoami.reason)) {
        const status = refusedStatus(whoami.reason);
        return reject(DESKTOP_IDENTITY_MESSAGES.gone,
          { reason: "unverified", check: `whoami_refused:${status}`, ...(status !== undefined ? { status } : {}) });
      }
      return reject(DESKTOP_IDENTITY_MESSAGES.unverified, { reason: "unverified", check: "whoami_unavailable" });
    }
    if (remote.status === "rejected") {
      return reject(DESKTOP_IDENTITY_MESSAGES.unverified, { reason: "unverified", check: "card_unavailable" });
    }
    const who = whoami.value;
    const carded = remote.value ? relaygateAgentId(remote.value.metadata) : null;
    const failed = firstFailed([
      [who.agentId !== row.agentRemoteId, "whoami_agent_id"],
      [who.name !== row.agentName, "whoami_name"],
      [who.userId !== null && who.userId !== input.userId, "whoami_user_id"],
      [(input.requireClaudeBinding || carded !== null) && carded !== row.agentRemoteId, "card_relaygate_agent_id"],
      [!!input.requireClaudeBinding && remote.value?.name !== row.agentName, "authenticated_name"],
      [!!input.requireClaudeBinding && !!remote.value && "workspaceId" in remote.value &&
        remote.value.workspaceId !== null && remote.value.workspaceId !== input.relaycastWorkspaceId, "authenticated_workspace"],
    ]);
    if (failed) {
      return reject(DESKTOP_IDENTITY_MESSAGES.gone, { reason: failed === "whoami_user_id" ? "not_owned" : "unverified", check: failed });
    }
    const verified = verifiedLink(row, token, remote.value?.metadata);
    if (input.requireClaudeBinding && remote.value && "status" in remote.value && remote.value.status === "released") {
      return { ...verified, released: true };
    }
    return verified;
  }
  let agent;
  try {
    agent = await input.client.authenticatedAgent(token);
  } catch (error) {
    if (refused(error)) throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.gone);
    throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.unverified, "unavailable");
  }
  const bound = await currentDesktopOwner({
    workspaceId: input.workspaceId, relayWorkspaceId: input.relaycastWorkspaceId, userId: input.userId,
    agentId: row.agentRemoteId, name: row.agentName, address: row.address,
    sessionKind: row.nativeSessionKind, sessionId: row.nativeSessionId,
  }).catch(() => { throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.unverified, "unavailable"); });
  if (!bound || agent.id !== row.agentRemoteId || agent.name !== row.agentName || agent.address !== row.address ||
      agent.metadata.source !== DESKTOP_SOURCE || agent.metadata.owner_hash !== ownerHash(input.userId)) {
    throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.gone, "invalid", "identity_changed", { id: row.agentRemoteId, name: row.agentName });
  }
  return { ...verifiedLink(row, token, agent.metadata), released: agent.status === "released" };
}

/**
 * The synced identity one verified native chat acts as. Re-checks the stored
 * token with Relaycast on every call (still the same relay-desktop agent,
 * still owned by this user). Throws DesktopIdentityUnavailable; never falls
 * back to a hosted participant.
 */
export async function linkedDesktopIdentity(input: {
  database: SqlExecutor;
  keyring: EncryptionKeyring;
  client: RelaycastClient;
  /** Gate-only installs: the client bound to relaygate's origin. */
  gate?: RelaycastClient;
  /** The workspace Relaycast key; required with `gate`. */
  relaycastApiKey?: string;
  workspaceId: string;
  userId: string;
  relaycastWorkspaceId: string;
  nativeSession: { kind: string; id: string };
  sourceId?: string;
  /** Opt in only at the internal native Codex DM sender lookup. */
  allowCodexSender?: boolean;
  claudeSender?: ClaudeSenderBinding;
  /** Logs each rejected gate identity; passed to verifyDesktopIdentity. */
  log?: DesktopIdentityLog;
}): Promise<LinkedDesktopIdentity> {
  // Only ordinary Claude sessions have two on-disk proof modes. Keep the
  // single-kind lookup for other providers, including the Codex sender.
  const allNativeRows = () => input.nativeSession.kind === "claude" ? input.database.query(
    `SELECT ${IDENTITY_COLUMNS} FROM desktop_relay_identities i
      WHERE i.workspace_id = $1 AND i.user_id = $2 AND i.native_session_kind IN ('claude', 'claude_bound') AND i.native_session_id = $3`,
    [input.workspaceId, input.userId, input.nativeSession.id],
  ) : input.database.query(
    `SELECT ${IDENTITY_COLUMNS} FROM desktop_relay_identities i
      WHERE i.workspace_id = $1 AND i.user_id = $2 AND i.native_session_kind = $3 AND i.native_session_id = $4`,
    [input.workspaceId, input.userId, input.nativeSession.kind, input.nativeSession.id],
  );
  const source = input.sourceId === undefined ? undefined : normalizeDesktopSourceId(input.sourceId);
  // Apply the same verified source selection on the post-verification read.
  // A Codex sender must remain unique across sources.
  const nativeRows = async () => {
    const result = await allNativeRows();
    if (!result.rows.length) throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.notSynced);
    const rows = source === undefined || input.nativeSession.kind === "codex_sender" ? result.rows
      : result.rows.filter(row => normalizeDesktopSourceId(String(row.source_id)) === source);
    return { rows };
  };
  const result = await nativeRows();
  if (result.rows.length > 1) throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.duplicate);
  const row = result.rows[0] ? identityRow(result.rows[0]) : null;
  if (!row || (source !== undefined && normalizeDesktopSourceId(row.sourceId) !== source)) {
    throw new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.sourceMismatch);
  }
  const binding = input.claudeSender;
  const refuse = () => new DesktopIdentityUnavailable(DESKTOP_IDENTITY_MESSAGES.unverified);
  if ((result.rows[0]?.native_session_kind === "claude_bound") !== Boolean(binding)) throw refuse();
  const actor = await verifyDesktopIdentity({ keyring: input.keyring, client: input.client,
    requireClaudeBinding: Boolean(binding), allowCodexSender: input.nativeSession.kind === "codex_sender" && input.allowCodexSender === true,
    ...(input.gate ? { gate: input.gate } : {}),
    ...(input.relaycastApiKey !== undefined ? { relaycastApiKey: input.relaycastApiKey } : {}),
    ...(input.log ? { log: input.log } : {}),
    userId: input.userId, workspaceId: input.workspaceId, relaycastWorkspaceId: input.relaycastWorkspaceId, row });
  if (!binding) {
    if (input.nativeSession.kind === "claude") {
      const latest = await nativeRows();
      if (latest.rows.length !== 1 || latest.rows[0]?.id !== row.id || latest.rows[0]?.native_session_kind !== "claude" ||
          latest.rows[0]?.token_ciphertext !== row.tokenCiphertext) throw refuse();
    }
    return actor;
  }
  const digest = createHash("sha256").update(binding.toolUseId).update(Buffer.from([0])).update(actor.token).digest("base64url");
  if (actor.released || binding.agentId !== actor.agentId || !secureEqual(digest, binding.credentialDigest) ||
      !actor.markersKnown || actor.forwardingTo) throw refuse();
  if (binding.linkAddress === actor.address) {
    if (actor.aliasOf) throw refuse();
  } else {
    // Only markers from the authenticated pair can confirm a link. An agent
    // card looked up separately by name could now describe another token.
    const original = await findDesktopIdentityByAddress(input.database, input.workspaceId, input.userId, binding.linkAddress);
    if (!original || original.sourceId !== row.sourceId || original.relaycastWorkspaceId !== row.relaycastWorkspaceId ||
        actor.aliasOf !== original.agentName) throw refuse();
    const stable = await verifyDesktopIdentity({ ...input, row: original, allowCodexSender: false, requireClaudeBinding: true });
    if (!stable.markersKnown || stable.forwardingTo !== actor.name) throw refuse();
  }
  // A snapshot may change while the external identity checks are in flight.
  const latest = await nativeRows();
  if (latest.rows.length !== 1 || latest.rows[0]?.id !== row.id || latest.rows[0]?.native_session_kind !== "claude_bound" ||
      latest.rows[0]?.token_ciphertext !== row.tokenCiphertext) {
    throw refuse();
  }
  return actor;
}

export { COPILOT_ATTESTATION_CAPABILITY };
