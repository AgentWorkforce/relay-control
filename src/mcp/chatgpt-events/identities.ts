import { createHash, createHmac } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { secureEqual, type EncryptionKeyring } from "../../crypto.js";
import type { SqlExecutor } from "../../database.js";
import { ChatEventsError, DAY_MS } from "./protocol.js";

export const MAX_CHAT_NAMES = 100;
const MAX_IDLE_SESSIONS_PER_NAME = 20;
export const MAX_CHAT_SESSION_TOMBSTONES = 256;

export function logChatDefaultChange(grant: string, reason: string) {
  console.info("[relay-events]", JSON.stringify({ step: "grant_default_changed",
    grant: createHash("sha256").update(`grant:${grant}`).digest("hex").slice(0, 16), reason }));
}

export async function assertChatSessionNotPruned(tx: SqlExecutor, grant: string, session: string) {
  const pruned = await tx.query(`SELECT 1 FROM mcp_oauth_grants g WHERE g.id=$1
    AND g.chat_identity_tombstones ? $2
    AND NOT EXISTS (SELECT 1 FROM mcp_chat_identities i WHERE i.grant_id=$1 AND i.session_hash=$2)`, [grant, session]);
  if (pruned.rows.length) throw new ChatEventsError(
    "This chat's identity binding was pruned. Call use_relay_identity to choose its identity again before continuing.");
}

export type ChatIdentity = {
  id: string;
  participant_id: string;
  agent_name: string;
  agent_remote_id: string;
  relaycast_workspace_id: string;
  session_hash: string;
};

const IDENTITY_SELECT = `SELECT i.id, i.participant_id, i.session_hash, p.agent_name, p.agent_remote_id, p.relaycast_workspace_id
  FROM mcp_chat_identities i JOIN hosted_relay_participants p ON p.id = i.participant_id AND p.chat_grant_id = i.grant_id
  WHERE i.grant_id = $1 AND i.session_hash NOT LIKE 'restore:%'`;

export async function chatIdentityForSession(tx: SqlExecutor, grant: string, sessionHash: string, relay: string, now: Date) {
  const identity = (await tx.query<ChatIdentity>(`${IDENTITY_SELECT} AND i.session_hash = $2 AND p.relaycast_workspace_id = $3`,
    [grant, sessionHash, relay])).rows[0] ?? null;
  if (identity) {
    await tx.query("UPDATE mcp_chat_identities SET last_seen_at = GREATEST(last_seen_at, $2) WHERE id = $1", [identity.id, now]);
  }
  return identity;
}

type GrantDefault = { identityId: string; agentName: string; keyHash: string };

function defaultKeyHash(keyring: EncryptionKeyring, grant: string, identity: ChatIdentity) {
  return createHash("sha256").update(chatChannelKey(keyring, grant, identity)).digest("hex");
}

/** Called under the same grant lock as naming, including repeated selection. */
export async function setChatIdentityDefault(tx: SqlExecutor, grant: string, session: string, relay: string,
  keyring: EncryptionKeyring, now: Date, makeDefault = false) {
  const identity = makeDefault ? await chatIdentityForSession(tx, grant, session, relay, now) : null;
  if (identity && !identity.agent_remote_id) {
    throw new ChatEventsError("This named identity has no verified remote identity, so it could not be selected as the messaging default. The existing default was not changed. Choose another identity or retry after this identity is repaired.");
  }
  const value: GrantDefault | null = identity ? { identityId: identity.id, agentName: identity.agent_name,
    keyHash: defaultKeyHash(keyring, grant, identity) } : null;
  const before = makeDefault ? (await tx.query<{ value: GrantDefault | null }>(
    "SELECT chat_identity_default AS value FROM mcp_oauth_grants WHERE id=$1", [grant])).rows[0]?.value : undefined;
  const changed = await tx.query(`UPDATE mcp_oauth_grants SET chat_identity_default = CASE WHEN $4 THEN $2::jsonb ELSE chat_identity_default END,
    chat_identity_tombstones = coalesce(chat_identity_tombstones, '{}'::jsonb) - $3::text WHERE id = $1
      AND (($4 AND chat_identity_default IS DISTINCT FROM $2::jsonb) OR chat_identity_tombstones ? $3::text) RETURNING id`, [grant, value, session, makeDefault]);
  if (makeDefault && changed.rows.length && !isDeepStrictEqual(before, value)) logChatDefaultChange(grant, value ? "selected" : "original_selected");
}

/** Only messaging inherits the default. Event subscriptions keep their explicit bindings. */
export async function chatIdentityForMessaging(tx: SqlExecutor, grant: string, session: string, relay: string,
  keyring: EncryptionKeyring, now: Date) {
  const explicit = await chatIdentityForSession(tx, grant, session, relay, now);
  if (explicit) return explicit;
  await assertChatSessionNotPruned(tx, grant, session);
  // Selecting the consent actor is also an explicit choice, never an unbound chat.
  if ((await tx.query("SELECT 1 FROM mcp_chat_identities WHERE grant_id = $1 AND session_hash = $2", [grant, session])).rows.length) return null;
  const value = (await tx.query<{ chat_identity_default: GrantDefault | null }>(
    "SELECT chat_identity_default FROM mcp_oauth_grants WHERE id = $1 AND revoked_at IS NULL", [grant])).rows[0]?.chat_identity_default;
  if (!value) return null;
  const identity = (await tx.query<ChatIdentity>(`${IDENTITY_SELECT} AND i.id = $2 AND p.relaycast_workspace_id = $3`,
    [grant, value.identityId, relay])).rows[0];
  if (identity && identity.agent_remote_id && identity.agent_name === value.agentName) {
    // A process-local key mismatch cannot prove the shared selection is stale.
    // Refuse it here without erasing another instance's valid default.
    if (defaultKeyHash(keyring, grant, identity) !== value.keyHash) return null;
    await tx.query("UPDATE mcp_chat_identities SET last_seen_at = GREATEST(last_seen_at, $2) WHERE id = $1", [identity.id, now]);
    return identity;
  }
  // Compare the snapshot so a concurrent successful naming cannot be cleared.
  const cleared = await tx.query("UPDATE mcp_oauth_grants SET chat_identity_default = NULL WHERE id = $1 AND chat_identity_default = $2::jsonb RETURNING id", [grant, value]);
  if (cleared.rows.length) logChatDefaultChange(grant, !identity ? "missing_identity" : identity.agent_name !== value.agentName ? "name_changed" : "missing_remote_identity");
  return null;
}

export async function chatIdentityStillBound(tx: SqlExecutor, grant: string, identity: ChatIdentity): Promise<boolean> {
  return (await tx.query(`${IDENTITY_SELECT} AND i.id = $2 AND i.participant_id = $3 AND p.agent_name = $4
    AND p.agent_remote_id = $5 AND p.relaycast_workspace_id = $6`,
    [grant, identity.id, identity.participant_id, identity.agent_name, identity.agent_remote_id, identity.relaycast_workspace_id])).rows.length > 0;
}

export function chatListenKey(keyring: EncryptionKeyring, sessionHash: string): string {
  const key = createHmac("sha256", keyring.active.key).update("mcp-chat-listen-key:v1").digest();
  return `rck1_${createHmac("sha256", key).update(sessionHash).digest("hex").slice(0, 32)}`;
}

export const CHAT_CHANNEL_KEY_PATTERN = /^rcc1_[0-9a-f]{32}$/;

/** A proof for the live binding and immutable Relaycast actor, independent of the wake key. */
export function chatChannelKey(keyring: EncryptionKeyring, grant: string, chat: ChatIdentity): string {
  const key = createHmac("sha256", keyring.active.key).update("mcp-chat-channel-key:v1").digest();
  return `rcc1_${createHmac("sha256", key).update(JSON.stringify([grant, chat.session_hash, chat.id, chat.agent_remote_id])).digest("hex").slice(0, 32)}`;
}

export async function chatIdentityForChannelKey(tx: SqlExecutor, grant: string, relay: string,
  session: string | null, key: string, keyring: EncryptionKeyring, now: Date) {
  const live = session ? await chatIdentityForSession(tx, grant, session, relay, now) : null;
  if (live) return secureEqual(key, chatChannelKey(keyring, grant, live)) ? live : null;
  if (session) await assertChatSessionNotPruned(tx, grant, session);
  if (session && (await tx.query("SELECT 1 FROM mcp_chat_identities WHERE grant_id = $1 AND session_hash = $2", [grant, session])).rows.length) return null;
  const rows = (await tx.query<ChatIdentity>(`${IDENTITY_SELECT} AND p.relaycast_workspace_id = $2`, [grant, relay])).rows;
  const identity = rows.find(row => secureEqual(key, chatChannelKey(keyring, grant, row)));
  if (!identity) return null;
  await tx.query("UPDATE mcp_chat_identities SET last_seen_at = GREATEST(last_seen_at, $2) WHERE id = $1", [identity.id, now]);
  return identity;
}

export async function resolveStickyChatIdentity(tx: SqlExecutor, grant: string, relay: string,
  binding: { chat_identity_id: string | null; agent_name: string } | undefined,
  session: ChatIdentity | null, sessionHash: string | null, key: string | undefined, keyring: EncryptionKeyring) {
  // A refresh may omit its key. A stale key (for example after rotation)
  // falls through to the same row-based resolution.
  if (!key && session) return session;
  if (key && sessionHash && secureEqual(key, chatListenKey(keyring, sessionHash))) return session;
  if (!key && !binding) return null;
  const rows = (await tx.query<ChatIdentity>(`${IDENTITY_SELECT} AND p.relaycast_workspace_id = $2`,
    [grant, relay])).rows;
  const keyed = key ? rows.find(identity => secureEqual(key, chatListenKey(keyring, identity.session_hash))) : undefined;
  if (session && keyed && session.id !== keyed.id) throw new ChatEventsError("This listen key belongs to another chat.");
  if (session || keyed) return session ?? keyed ?? null;
  if (binding?.chat_identity_id) return rows.find(identity => identity.id === binding.chat_identity_id) ?? null;
  // A legacy row can keep its old name while a chat holds it. Its caller
  // must preserve the null identity id until it receives an explicit bind.
  return binding ? rows.find(identity => identity.agent_name === binding.agent_name) ?? null : null;
}

/** Explicit provider keys never use Relay's stale-key or default-agent fallback. */
export async function providerChatIdentity(tx: SqlExecutor, grant: string, relay: string,
  session: ChatIdentity | null, key: string, keyring: EncryptionKeyring) {
  const candidates = session ? [session] : (await tx.query<ChatIdentity>(
    `${IDENTITY_SELECT} AND p.relaycast_workspace_id = $2`, [grant, relay])).rows;
  const identity = candidates.find(row => secureEqual(key, chatListenKey(keyring, row.session_hash)));
  if (!identity) throw new ChatEventsError("Use the current listen key for this chat.");
  return identity;
}

export async function pruneChatSessions(tx: SqlExecutor, grant: string, participant: string, sessionHash: string, now: Date,
  wakeOnlyIds: readonly string[] = [], rememberPruned = false) {
  // Do not wait on an in-flight bind and then use its older snapshot to
  // remove the newly linked identity. Skip it, then check routes in a fresh
  // statement snapshot while holding the other identity rows stable.
  const locked = await tx.query<{ id: string }>(`SELECT id FROM mcp_chat_identities
    WHERE grant_id=$1 AND participant_id=$2 AND session_hash NOT LIKE 'restore:%' FOR UPDATE SKIP LOCKED`, [grant, participant]);
  if (!locked.rows.length) return;
  await tx.query(`WITH candidates AS (
    SELECT i.id, i.last_seen_at, row_number() OVER (ORDER BY i.last_seen_at DESC, i.id DESC) AS rank
    FROM mcp_chat_identities i
    WHERE i.grant_id = $1 AND i.participant_id = $2 AND i.session_hash <> $3 AND i.id=ANY($9::uuid[])
      AND i.last_seen_at < $4
      -- A person's selected default can be a reused row, not the creator.
      AND NOT EXISTS (SELECT 1 FROM mcp_oauth_grants g WHERE g.id = $1
        AND g.chat_identity_default->>'identityId' = i.id::text)
      -- Explicit wake-only identities have no subscription of their own.
      -- Exclude them before both the age and idle-count eviction rules.
      AND NOT (i.id = ANY($8::uuid[]))
      -- A selected native destination must survive idle identity cleanup.
      AND NOT EXISTS (SELECT 1 FROM claude_chat_routes r WHERE r.identity_id = i.id)
      AND NOT EXISTS (SELECT 1 FROM mcp_chat_event_subscriptions s WHERE s.chat_identity_id = i.id AND s.refresh_before > $7
        AND s.status IN ('active', 'superseded'))
      AND i.id <> (SELECT first.id FROM mcp_chat_identities first WHERE first.grant_id = $1 AND first.participant_id = $2
        ORDER BY first.created_at, first.id LIMIT 1)
  )
  , deleted AS (DELETE FROM mcp_chat_identities WHERE id IN (
    SELECT id FROM candidates WHERE rank > $5 OR last_seen_at < $6) RETURNING session_hash)
  UPDATE mcp_oauth_grants SET chat_identity_tombstones = (
    SELECT jsonb_object_agg(key, value) FROM (
      SELECT key, value FROM jsonb_each(coalesce(chat_identity_tombstones, '{}'::jsonb) ||
        (SELECT jsonb_object_agg(session_hash, $10::text) FROM deleted))
      ORDER BY value DESC, key DESC LIMIT $11
    ) bounded)
  WHERE $12::boolean AND id=$1 AND EXISTS (SELECT 1 FROM deleted)`,
  [grant, participant, sessionHash, new Date(now.getTime() - 60 * 60_000), MAX_IDLE_SESSIONS_PER_NAME - 1, new Date(now.getTime() - 30 * DAY_MS), now, wakeOnlyIds, locked.rows.map(row => row.id), now.toISOString(), MAX_CHAT_SESSION_TOMBSTONES, rememberPruned]);
}
