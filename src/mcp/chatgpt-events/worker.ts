import { triageEnabled } from "../../shepherd/event-triage.js";
import { redundantPrEdit } from "../../shepherd/pr-edits.js";
import { ingestWorkerReport } from "../../shepherd/reports.js";
import { existingWakeToken, issueWake, wakeAudiences, WAKE_RECOVERY_AFTER_MS } from "./shepherd-wake.js";
import { READABLE_EVENT_WORKSPACE, EVENT_WORKSPACE, PROVIDER_WITHHELD, WORKSPACE_RECHECK_MS, deliveryWorkspace, RELAY_WAKE_ALLOWED } from "./workspace.js";
import { assigned, type ShepherdBinding } from "../../shepherd/bindings.js";
import { enqueueHistory } from "../../shepherd/history.js";
import { eventRecord } from "../../shepherd/history-records.js";
import { messageSteps, reportLike } from "./replies.js";
import { callbackWasNotSent, postCallback } from "./callback.js";
import { decryptSecret, encryptSecret, hashSecret, type EncryptionKeyring } from "../../crypto.js";
import type { Database, SqlExecutor } from "../../database.js";
import { isChannelDelivery, ownerHash, HOSTED_SOURCE } from "../relay-participants.js";
import { RelaycastCallError, type RelaycastClient, type WakeConversations } from "../../messaging/relaycast.js";
import { enrolHostedAtGate, freshAtGate } from "../hosted-gate.js";
import { underOwnerLock } from "../owner-lock-deadline.js";
import { deliveryAttemptLimit, isShepherdWake, SHEPHERD_MAX_DELIVERY_ATTEMPTS, deliveryRetryDelay, MAX_EVENT_BODY_BYTES, hasOtherSenderFilter, senderFilterKey, CHECK_TTL_MS, DAY_MS, MAX_DELIVERY_ATTEMPTS, RELAY_CHANNEL_MESSAGE_EVENT } from "./protocol.js";
import { ChatEvents, providerAllowed, relayEvent, type RelayEvent, type StoredRelayEvent } from "./service.js";
import { catalogEvent, exceededFieldLimit, matchesEvent, type EventCatalog } from "./event-catalog.js";
import { jsonbEventFields, truncateEventText } from "./event-text.js";
import { SLACK_MESSAGE_CREATED_EVENT, storedBySlackChannelName } from "./slack-message.js";

import { wakeDiagnostic } from "./wake-diagnostic.js";
import { withinChannelLimit } from "./channel-policy.js";

import { retireChatCallbacks } from "./retire.js";

import { destinationHeaders, type CallbackDestination } from "./destination.js";

import type { McpOAuthConnection } from "../oauth/admission.js";
import { chatIdentityForSession } from "./identities.js";
import { ChatEventsError, MCP_EVENTS_ERRORS } from "./protocol.js";

type PullScope = { oauth: McpOAuthConnection; session: string | null; relay: string };

type InboxRow = {
  id: string;
  grant_id: string;
  organization_id: string;
  chat_grant_id: string | null;
  chat_event_cursor: string | number | null;
  user_id: string;
  workspace_id: string;
  agent_name: string;
  agent_remote_id: string;
  relaycast_workspace_id: string;
  relaygate_agent_id: string | null;
  token_ciphertext: string;
  updated_at: string | Date;
};
type Claim = {
  event_seq: string;
  check_subscription_id: string | null;
  event_id: string;
  subscription_id: string;
  attempts: number;
  grant_id: string;
  participant_id: string;
  destination_ciphertext: string;
  chat_identity_id: string | null;
  payload: StoredRelayEvent;
};

const AVAILABLE_INBOX = `
  JOIN mcp_oauth_grants g ON g.id = s.grant_id AND g.revoked_at IS NULL AND g.chatgpt_events
  JOIN workspaces w ON w.id = g.workspace_id AND w.organization_id = g.organization_id
  JOIN organization_memberships m ON m.user_id = g.user_id AND m.organization_id = g.organization_id AND m.role <> 'guest'
  JOIN hosted_relay_participants p ON p.id = s.participant_id AND p.workspace_id = w.id AND p.user_id = g.user_id
    AND p.relaycast_workspace_id = w.relaycast_workspace_id AND p.agent_name = s.agent_name
    AND (p.chat_grant_id = g.id OR (p.chat_grant_id IS NULL AND p.agent_remote_id = g.agent_remote_id))
  WHERE s.status = 'active' AND s.refresh_before > $1 AND nullif(btrim(s.relay_workspace_id), '') = nullif(btrim(w.relaycast_workspace_id), '')
    AND (s.chat_identity_id IS NULL OR EXISTS (
      SELECT 1 FROM mcp_chat_identities i WHERE i.id = s.chat_identity_id AND i.grant_id = g.id AND i.participant_id = p.id))
`;

// A participant can be rebound in place. Its current name/id cannot readdress
// a provider fact that was originally queued in a different Relay workspace.
const EVENT_ORIGIN_ALLOWED = `AND EXISTS (SELECT 1 FROM mcp_chat_events e
  WHERE e.id = d.event_id AND ${EVENT_WORKSPACE} = nullif(btrim(p.relaycast_workspace_id), '')
    AND ${EVENT_WORKSPACE} = nullif(btrim(s.relay_workspace_id), '') AND NOT ${PROVIDER_WITHHELD} AND ${RELAY_WAKE_ALLOWED})`;

type CallbackScope = {
  grant_id: string; participant_id: string; agent_name: string; chat_identity_id: string | null;
  user_id: string; workspace_id: string; agent_remote_id: string; chat_grant_id: string | null;
  relaycast_workspace_id: string;
  arguments: Record<string, unknown>; event_name: string;
};

const CALLBACK_SCOPE = `s.grant_id, s.participant_id, s.agent_name, s.chat_identity_id, g.user_id, g.workspace_id,
  p.agent_remote_id, p.chat_grant_id, p.relaycast_workspace_id, s.arguments, s.event_name`;

// Saved subscriptions can predate enrollment or a narrowed source policy.
// Only the primary chat can own a callback. Automation identities may read
// authenticated events, but they cannot host this inbox's destination.
function callbackAllowed(bindings: readonly ShepherdBinding[], sub: CallbackScope,
  event?: Pick<RelayEvent, "name" | "data" | "detail">) {
  const binding = bindings.find(b => b.participantId === sub.participant_id ||
    (b.workspaceId === sub.workspace_id && (b.agentId === sub.agent_remote_id ||
      b.agentName.toLowerCase() === sub.agent_name.toLowerCase())));
  const wake = event?.name === "relay.message" && event.data.shepherdWake === true;
  if (!binding) return !wake;
  return binding.grantId === sub.grant_id && binding.grantId === sub.chat_grant_id &&
    binding.participantId === sub.participant_id && binding.identityId === sub.chat_identity_id &&
    binding.agentId === sub.agent_remote_id && binding.agentName === sub.agent_name &&
    binding.workspaceId === sub.workspace_id && binding.userId === sub.user_id &&
    providerAllowed(binding, sub.event_name, sub.arguments) &&
    (!event || providerAllowed(binding, event.name, event.data)) &&
    (!wake || event.detail?.repoId === binding.repoId);
}

// Keep sender-controlled DM text out of the pre-read decision. The
// authenticated event still carries the original summary and text.
function pinnedWakeData(name: string, data: Record<string, unknown>) {
  if (name !== "relay.message" || data.threadId != null || data.shepherdWake || data.identityCheck) return data;
  return { ...data, summary: "Direct message. Call get_event now with this eventId before any other tool. Follow its nextSteps." };
}

// Mirror verifiedMember and ownedSenders for the current event and preference.
// This predicate runs before LIMIT and again in the atomic reservation. Keep
// messageSteps as the final application-level check (including draft handling).
const REMINDER_SENDER_ALLOWED = `EXISTS (
  SELECT 1 FROM mcp_chat_reply_preferences pref
  JOIN (
    SELECT workspace_id, relaycast_workspace_id, agent_remote_id, user_id, false AS agent FROM person_identities
    UNION ALL SELECT workspace_id, relaycast_workspace_id, agent_remote_id, user_id, true FROM hosted_relay_participants
    UNION ALL SELECT workspace_id, relaycast_workspace_id, agent_remote_id, user_id, true FROM desktop_relay_identities
    UNION ALL SELECT workspace_id, relaycast_workspace_id, agent_remote_id, user_id, true FROM amp_bindings WHERE state='bound'
    UNION ALL SELECT workspace_id, relaycast_workspace_id, agent_remote_id, user_id, true FROM capy_bindings WHERE state='bound'
  ) sender ON true
  WHERE pref.grant_id=e.grant_id AND pref.participant_id=e.participant_id AND pref.reply
    AND sender.workspace_id=p.workspace_id AND sender.relaycast_workspace_id=p.relaycast_workspace_id
    AND sender.agent_remote_id=nullif(e.payload#>>'{data,senderAgentId}', '')
    AND jsonb_typeof(e.payload#>'{data,senderAgentId}')='string'
    AND CASE WHEN pref.workspace_senders THEN EXISTS (
      SELECT 1 FROM organization_memberships member
      WHERE member.organization_id=g.organization_id AND member.user_id=sender.user_id AND member.role <> 'guest'
    ) ELSE sender.agent AND sender.user_id=p.user_id END
)`;

const PAGE = 30;
const RECOVERY_SCAN_MS = 15_000;
const EARLY_PR_LIMIT = 5;
const REQUEST_TIMEOUT_MS = 5_000;
const SOURCE_CLOCK_SKEW_MS = 60_000;

/** One normalized provider event, before it is addressed to an inbox. */
export type ProviderEvent = {
  name: string;
  /** Stable across retries and ingress routes: with the grant and inbox it decides the event id. */
  sourceId: string;
  occurredAt: Date | null;
  /** The wake payload without `agent`. Subscription filters read it. */
  data: Record<string, unknown>;
  detail?: Record<string, unknown>;
  recordRef?: RelayEvent["recordRef"];
  /** The provider's own id for the installation, such as a Slack team or GitHub installation. */
  providerAccountId?: string;
};

/**
 * A stored event's data after a repeat, or the same object when nothing changed. A repeat may add fields, or raise an
 * upgradable one from false to true, as a Slack mention does after its plain message. Nothing else changes, and
 * additions that would take the event over the field limits are left out, which sets `truncated`.
 */
function mergeRepeat(stored: Record<string, unknown>, repeat: Record<string, unknown>, upgradable: readonly string[] = []) {
  const raised = Object.fromEntries(upgradable.filter(key => stored[key] === false && repeat[key] === true).map(key => [key, true]));
  const added = Object.fromEntries(Object.entries(repeat).filter(([key]) => !Object.hasOwn(stored, key)));
  const { agent: _agent, summary: _summary, truncated: _truncated, ...fields } = { ...stored, ...raised, ...added };
  const changes = Object.keys(added).length && exceededFieldLimit(fields)
    ? { ...raised, ...(stored.truncated ? {} : { truncated: true }) } : { ...raised, ...added };
  return Object.keys(changes).length ? { ...stored, ...changes } : stored;
}

function providerEventId(grant: string, participant: string, name: string, sourceId: string) {
  return `evt_${hashSecret(JSON.stringify([grant, participant, name, sourceId])).slice(0, 32)}`;
}

// Repeats can lack an occurrence timestamp. A named callback may have used
// the default inbox or several prior names, including released participants.
// Seek one retained ID per inbox via mcp_chat_events_inbox, without scanning
// payloads. Page both axes to bound each delivery PK lookup to 64 x 32 pairs.
async function priorProviderDeliveries(tx: SqlExecutor, subscriptions: (CallbackScope & { id: string })[], event: ProviderEvent) {
  const seen = new Set<string>();
  // A previously named PR callback can return to the default inbox.
  // Retained IDs (including coalesced edits) must stay in their original inbox.
  const named = subscriptions.filter(s => s.chat_identity_id || event.name === "github.pull_request");
  const inboxPage = 32;
  for (let i = 0; i < named.length; i += 64) {
    const batch = named.slice(i, i + 64);
    const starts = new Map<string, string | null>(batch.map(s => [s.grant_id, null]));
    while (starts.size) {
      const inboxes = (await tx.query<{ grant_id: string; participant_id: string; n: number }>(`
        WITH RECURSIVE inbox(grant_id,participant_id,n) AS (
          SELECT g.id,e.participant_id,1 FROM unnest($1::uuid[], $2::uuid[]) g(id,start_id)
          CROSS JOIN LATERAL (
            SELECT participant_id FROM mcp_chat_events WHERE grant_id = g.id
              AND participant_id >= coalesce(g.start_id,'00000000-0000-0000-0000-000000000000'::uuid)
            ORDER BY participant_id LIMIT 1
          ) e
          UNION ALL
          SELECT p.grant_id,e.participant_id,p.n+1 FROM inbox p
          CROSS JOIN LATERAL (
            SELECT participant_id FROM mcp_chat_events WHERE grant_id = p.grant_id
              AND participant_id > p.participant_id ORDER BY participant_id LIMIT 1
          ) e WHERE p.n <= $3
        ) SELECT * FROM inbox`, [[...starts.keys()], [...starts.values()], inboxPage])).rows;
      starts.clear();
      const ids: string[] = [];
      const callbacks: string[] = [];
      for (const row of inboxes) {
        if (row.n > inboxPage) {
          starts.set(row.grant_id, row.participant_id);
          continue;
        }
        const id = providerEventId(row.grant_id, row.participant_id, event.name, event.sourceId);
        for (const sub of batch) {
          if (sub.grant_id !== row.grant_id || sub.participant_id === row.participant_id || seen.has(sub.id)) continue;
          ids.push(id);
          callbacks.push(sub.id);
        }
      }
      if (!ids.length) continue;
      const delivered = await tx.query<{ subscription_id: string }>(`
        SELECT d.subscription_id FROM unnest($1::text[], $2::text[]) AS prior(event_id, subscription_id)
        JOIN mcp_chat_event_deliveries d USING (event_id, subscription_id)`, [ids, callbacks]);
      for (const row of delivered.rows) seen.add(row.subscription_id);
    }
  }
  return seen;
}

export async function ingestProviderEvent(database: Database, workspaceId: string, now: Date, event: ProviderEvent,
  shepherds: readonly ShepherdBinding[], catalog: EventCatalog) {
  const { name } = event;
  const entry = catalogEvent(name, catalog);
  if (!entry) return 0;
  // Subscribers name this server's connection. The publisher's connection id is its own and never compared.
  const connectionId = event.providerAccountId ? (await database.query<{ id: string }>(`SELECT id FROM integration_connections
    WHERE workspace_id = $1 AND provider = $2 AND COALESCE(installation_id, account_id) = $3`,
  [workspaceId, entry.providerId, event.providerAccountId])).rows[0]?.id ?? null : null;
  const data: Record<string, unknown> = { ...event.data, ...("connectionId" in event.data ? { connectionId } : {}) };
  return database.transaction(async tx => {
    const grants = (await tx.query<{ id: string }>(`SELECT id FROM mcp_oauth_grants WHERE id IN (
      SELECT g.id FROM mcp_chat_event_subscriptions s ${AVAILABLE_INBOX} AND g.workspace_id = $2 AND s.event_name = $3)
      ORDER BY id FOR UPDATE`, [now, workspaceId, name])).rows.map(row => row.id);
    if (!grants.length) return 0;
    const subscriptions = (await tx.query<CallbackScope & { id: string }>(`
      SELECT s.id, ${CALLBACK_SCOPE}
      FROM mcp_chat_event_subscriptions s ${AVAILABLE_INBOX} AND g.workspace_id = $2 AND s.event_name = $3
      AND g.id = ANY($4::uuid[]) AND s.created_at <= $5 ORDER BY s.id`,
    [now, workspaceId, name, grants, event.occurredAt ?? now])).rows;
    const priorInbox = await priorProviderDeliveries(tx, subscriptions, event);
    let queued = 0;
    // One stored copy per inbox. The grant locks above keep a concurrent repeat out until this one commits.
    const copies = new Map<string, { data: Record<string, unknown>; stored: boolean; connectionId: string | null }>();
    for (const sub of subscriptions) {
      // Before the merge, so an event outside a shepherd's assignment cannot add to one it already has.
      if (!callbackAllowed(shepherds, sub, { name, data })) continue;
      const id = providerEventId(sub.grant_id, sub.participant_id, name, event.sourceId);
      let copy = copies.get(id);
      if (!copy) {
        const prior = (await tx.query<{ payload: StoredRelayEvent; provider_relay_workspace_id: string | null }>(
          "SELECT payload, provider_relay_workspace_id FROM mcp_chat_events WHERE id = $1", [id])).rows[0];
        // A participant can be rebound in place. A repeat cannot re-address its older fact to the new Relay workspace.
        if (prior?.provider_relay_workspace_id && prior.provider_relay_workspace_id !== sub.relaycast_workspace_id) continue;
        const stored = prior?.payload;
        // A repeat may supply a previously unresolved account, but cannot rebind an existing fact.
        if (stored?.providerConnectionId && connectionId && stored.providerConnectionId !== connectionId) continue;
        copy = { data: stored?.data ?? data, stored: Boolean(stored), connectionId: stored?.providerConnectionId ?? connectionId };
        copies.set(id, copy);
        if (stored) {
          const merged = mergeRepeat(stored.data, data, entry.upgradable);
          if (merged !== stored.data || (copy.connectionId && !stored.providerConnectionId)) {
            copy.data = merged;
            await tx.query("UPDATE mcp_chat_events SET payload = $2 WHERE id = $1", [id, { ...stored, data: jsonbEventFields(merged),
              ...(copy.connectionId ? { providerConnectionId: copy.connectionId } : {}) }]);
          }
        }
      }
      // A repeat can enrich a copy already held here. It must never create
      // a destination copy or a new wake for the moved callback.
      if (priorInbox.has(sub.id)) continue;
      if (!matchesEvent(entry, sub.arguments, { ...copy.data, connectionId: copy.connectionId })) continue;
      if (!copy.stored) {
        const payload: StoredRelayEvent = { ...relayEvent(id, event.occurredAt ?? now, { ...data, agent: sub.agent_name }, name, event.detail, event.recordRef),
          ...(copy.connectionId ? { providerConnectionId: copy.connectionId } : {}) };
        await tx.query(`INSERT INTO mcp_chat_events (id, grant_id, participant_id, agent_name, created_at, payload, provider_relay_workspace_id, relay_workspace_id)
          VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`, [id, sub.grant_id, sub.participant_id, sub.agent_name, now, payload, sub.relaycast_workspace_id]);
        copy.stored = true;
      }
      // Keep the inbox entry, cursor and explicit replay, even for redundant
      // callbacks. The scope and subscription filters above still apply.
      if (name === "github.pull_request" && copy.data.action === "edited") {
        const b = shepherds.find(binding => binding.participantId === sub.participant_id);
        if (b?.coalescePrEdits && b.wakeSubscriptionIds?.includes(sub.id)
            && Object.keys(sub.arguments).every(key => key === "repo")
            && await redundantPrEdit(tx, b, sub.id, id, copy.data, now)) {
          // Retain the subscription/source association across retries and
          // inbox moves. Zero attempts, no send proof and no delivery credit.
          await tx.query(`INSERT INTO mcp_chat_event_deliveries
            (event_id, subscription_id, next_attempt_at, status, disposition)
            VALUES ($1, $2, $3, 'failed', 'coalesced_pr_edit') ON CONFLICT DO NOTHING`, [id, sub.id, now]);
          continue;
        }
      }
      const added = await tx.query(`INSERT INTO mcp_chat_event_deliveries (event_id, subscription_id, next_attempt_at)
        VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING event_id`, [id, sub.id, now]);
      queued += added.rows.length;
    }
    return queued;
  });
}

export class ChatEventsWorker {
  private timer?: ReturnType<typeof setTimeout>;
  private active?: Promise<void>;
  private stopping = false;
  private controller = new AbortController();
  private afterInbox: string | null = null;
  private afterRelease: string | null = null;
  private cleanupAfter = 0;
  private wakeRecoveryAfter = 0;
  private wakeDiagnosticsAfter = 0;
  private readonly events: ChatEvents;

  constructor(readonly options: { database: Database; keyring: EncryptionKeyring; client: RelaycastClient;
    historyOrigin?: string; shepherds?: readonly ShepherdBinding[]; gate?: RelaycastClient; fetchImpl?: typeof fetch; now?: () => Date; pumpEnabled?: boolean }) {
    this.events = new ChatEvents(options.database, options.keyring, options.now, false, undefined, options.shepherds);
  }

  private now(): Date { return this.options.now?.() ?? new Date(); }

  start() {
    if (this.timer || this.active || this.stopping) return;
    void this.reportNameSubscriptions().catch(() => console.warn("[chatgpt-events] could not check Slack subscriptions stored by name"));
    const cycle = () => {
      this.timer = undefined;
      this.active = this.runOnce().catch(() => console.warn("[chatgpt-events] wake worker deferred")).finally(() => {
        this.active = undefined;
        if (!this.stopping) this.timer = setTimeout(cycle, this.options.pumpEnabled === false ? 15_000 : 2_000).unref();
      });
    };
    cycle();
  }

  /** One line for each live Slack subscription stored by channel name, which can no longer match. */
  async reportNameSubscriptions() {
    const rows = (await this.options.database.query<{ id: string; arguments: Record<string, unknown> }>(`SELECT id, arguments
      FROM mcp_chat_event_subscriptions WHERE event_name = $1 AND status = 'active' AND refresh_before > $2 ORDER BY id`,
    [SLACK_MESSAGE_CREATED_EVENT, this.now()])).rows;
    for (const row of rows) if (storedBySlackChannelName(row.arguments)) {
      console.warn("[chatgpt-events] Slack subscription stored by channel name needs renewal", { subscription: row.id });
    }
  }

  async stop() {
    this.stopping = true;
    clearTimeout(this.timer);
    this.controller.abort();
    await this.active;
  }

  private requestSignal() {
    return AbortSignal.any([this.controller.signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]);
  }

  async runOnce() {
    if (this.options.pumpEnabled === false) {
      await this.releaseUnused();
      return;
    }
    await this.deliver();
    const now = this.now();
    const rows = (await this.options.database.query<InboxRow>(`SELECT DISTINCT p.*, w.organization_id
      FROM mcp_chat_event_subscriptions s ${AVAILABLE_INBOX} AND s.event_name = 'relay.message' AND s.relay_left_at IS NULL AND ($2::uuid IS NULL OR p.id > $2)
      ORDER BY p.id LIMIT $3`, [now, this.afterInbox, PAGE])).rows;
    this.afterInbox = rows.length === PAGE ? rows.at(-1)!.id : null;
    await this.inBatches(rows, row => this.ingest(row));
    await this.deliver();
    if (now.getTime() >= this.cleanupAfter) {
      await this.retain(now);
      this.cleanupAfter = now.getTime() + 60 * 60_000;
    }
    await this.releaseUnused();
  }

  private async inBatches<T>(rows: readonly T[], task: (row: T) => Promise<void>) {
    for (let offset = 0; offset < rows.length && !this.stopping; offset += 5) {
      const results = await Promise.allSettled(rows.slice(offset, offset + 5).map(task));
      if (results.some(result => result.status === "rejected")) console.warn("[chatgpt-events] a wake task will retry");
    }
  }

  private async retain(now: Date) {
    const { database } = this.options;
    await database.query(`DELETE FROM mcp_chat_events WHERE id IN (
      SELECT id FROM mcp_chat_events WHERE created_at < $1 ORDER BY created_at LIMIT 1000)`,
    [new Date(now.getTime() - 30 * DAY_MS)]);
    await database.query(`DELETE FROM mcp_chat_event_subscriptions WHERE id IN (
      SELECT id FROM mcp_chat_event_subscriptions WHERE refresh_before < $1 AND NOT retired ORDER BY refresh_before LIMIT 500)`,
    [new Date(now.getTime() - DAY_MS)]);
  }

  async releaseUnused(target?: { grantId: string; participantId: string }) {
    const { database, keyring, gate, client } = this.options;
    const rows = (await database.query<InboxRow>(`SELECT p.*, g.id AS grant_id FROM hosted_relay_participants p
      JOIN mcp_oauth_grants g ON g.id = p.chat_grant_id
      WHERE ($1::uuid IS NULL OR p.id > $1)
        AND ($2::uuid IS NULL OR (g.id = $2 AND p.id = $3))
        AND (g.revoked_at IS NOT NULL OR NOT EXISTS (SELECT 1 FROM mcp_chat_identities i WHERE i.participant_id = p.id))
      ORDER BY p.id LIMIT 15`, [target ? null : this.afterRelease, target?.grantId ?? null, target?.participantId ?? null])).rows;
    if (!target) this.afterRelease = rows.length === 15 ? rows.at(-1)!.id : null;
    const release = async (row: InboxRow) => {
      await database.transaction(async tx => {
        await tx.query("SELECT id FROM mcp_oauth_grants WHERE id = $1 FOR UPDATE", [row.grant_id]);
        await tx.query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))", ["selfhost-hosted-mcp", `${row.workspace_id}:${row.user_id}`]);
        // Operator abandonment deletes the participant without taking the
        // owner advisory lock. Fence that deletion before attempting release.
        const current = (await tx.query<{ relaycast_api_key_ciphertext: string; token_ciphertext: string }>(`
          SELECT w.relaycast_api_key_ciphertext, p.token_ciphertext FROM hosted_relay_participants p
          JOIN mcp_oauth_grants g ON g.id = p.chat_grant_id
          JOIN workspaces w ON w.id = p.workspace_id AND w.relaycast_workspace_id = p.relaycast_workspace_id
          WHERE p.id = $1 AND g.id = $2 AND p.agent_remote_id = $3 AND p.agent_name = $4
            AND g.workspace_id = p.workspace_id AND g.user_id = p.user_id
            AND g.agent_remote_id IS DISTINCT FROM p.agent_remote_id AND g.agent_name <> p.agent_name
            AND (g.revoked_at IS NOT NULL OR NOT EXISTS (SELECT 1 FROM mcp_chat_identities i WHERE i.participant_id = p.id))
            AND NOT EXISTS (SELECT 1 FROM hosted_relay_participants other WHERE other.id <> p.id
              AND other.relaycast_workspace_id = p.relaycast_workspace_id AND other.agent_remote_id = p.agent_remote_id)
          FOR NO KEY UPDATE OF p`,
        [row.id, row.grant_id, row.agent_remote_id, row.agent_name])).rows[0];
        if (!current) return;
        const key = decryptSecret(current.relaycast_api_key_ciphertext, keyring);
        await underOwnerLock(async () => {
          const remote = await client.getRosterAgent(key, row.agent_name);
          if (remote?.id === row.agent_remote_id && remote.status !== "released" && remote.name === row.agent_name
            && remote.metadata.chat_grant_id === row.grant_id && remote.metadata.owner_hash === ownerHash(row.user_id)
            && remote.metadata.cloud_workspace_id === row.workspace_id && remote.metadata.source === HOSTED_SOURCE) {
            let released = false;
            if (row.relaygate_agent_id && gate) {
              const token = decryptSecret(current.token_ciphertext, keyring);
              released = await gate.authenticatedAgent(token).then(async actor => {
                if (actor.id !== row.agent_remote_id || actor.workspaceId !== row.relaycast_workspace_id || actor.name !== row.agent_name) return false;
                await gate.releaseOwnAgent(token);
                return true;
              }).catch(error => {
                if (error instanceof RelaycastCallError && error.status === 401) return false;
                throw error;
              });
            }
            if (!released) await client.releaseHosted(key, remote.name, remote.id);
          }
        });
        await retireChatCallbacks(tx, row.grant_id, row.id);
        await tx.query("DELETE FROM hosted_relay_participants WHERE id = $1", [row.id]);
      });
    };
    if (target) {
      if (rows[0]) await release(rows[0]);
      const pending = await database.query("SELECT 1 FROM hosted_relay_participants WHERE id = $1 AND chat_grant_id = $2 AND NOT EXISTS (SELECT 1 FROM mcp_chat_identities WHERE participant_id = $1)", [target.participantId, target.grantId]);
      if (pending.rows.length) throw new Error("Named chat actor release remains pending.");
    } else await this.inBatches(rows, release);
  }

  async refresh(oauth: McpOAuthConnection, session: string | null, relay: string, participant: string) {
    const pull: PullScope = { oauth, session, relay };
    const row = await this.options.database.transaction(async tx => {
      await oauth.lock(tx);
      const selected = (await tx.query<InboxRow>(`SELECT p.*, g.organization_id FROM hosted_relay_participants p
        JOIN mcp_oauth_grants g ON g.id = $1 AND p.workspace_id = g.workspace_id AND p.user_id = g.user_id
        JOIN workspaces w ON w.id = g.workspace_id AND w.organization_id = g.organization_id
        WHERE p.id = $2 AND p.relaycast_workspace_id = $3 AND w.relaycast_workspace_id = $3
          AND (p.chat_grant_id = g.id OR (p.chat_grant_id IS NULL AND p.agent_remote_id = g.agent_remote_id))`,
      [oauth.access.grantId, participant, relay])).rows[0];
      if (!selected || !await this.pullStillBound(tx, pull, selected)) throw new ChatEventsError("Stream authorization changed. Reconnect.", MCP_EVENTS_ERRORS.forbidden);
      return selected;
    });
    await this.ingest(row, pull);
  }

  private async pullStillBound(tx: SqlExecutor, pull: PullScope, row: InboxRow) {
    const identity = pull.session ? await chatIdentityForSession(tx, pull.oauth.access.grantId, pull.session, pull.relay, this.now()) : null;
    const binding = this.events.shepherds.find(b => b.participantId === row.id ||
      (b.workspaceId === row.workspace_id && (b.agentId === row.agent_remote_id || b.agentName.toLowerCase() === row.agent_name.toLowerCase())));
    if (binding && assigned(this.events.shepherds, pull.oauth, identity) !== binding) return false;
    if (identity) return identity.participant_id === row.id;
    return row.chat_grant_id === null && (await tx.query(`SELECT 1 FROM mcp_oauth_grants g
      JOIN hosted_relay_participants p ON p.agent_remote_id = g.agent_remote_id AND p.workspace_id = g.workspace_id AND p.user_id = g.user_id
      WHERE g.id = $1 AND p.id = $2 AND p.chat_grant_id IS NULL AND p.relaycast_workspace_id = $3`,
    [pull.oauth.access.grantId, row.id, pull.relay])).rows.length > 0;
  }

  private async ingest(row: InboxRow, pull?: PullScope) {
    const { client, gate, database, keyring } = this.options;
    const via = row.relaygate_agent_id ? gate : client;
    if (!via) return;
    const signal = this.requestSignal();
    let token = decryptSecret(row.token_ciphertext, keyring);
    let remote: Awaited<ReturnType<RelaycastClient["authenticatedAgent"]>>;
    try {
      if (row.relaygate_agent_id && new Date(row.updated_at).getTime() < this.now().getTime() - DAY_MS / 2) {
        const refreshed = await database.transaction(async tx => {
          const current = (await tx.query<{ token_ciphertext: string }>(
            "SELECT token_ciphertext FROM hosted_relay_participants WHERE id = $1 FOR UPDATE", [row.id])).rows[0];
          if (!current) return null;
          if (current.token_ciphertext !== row.token_ciphertext) return decryptSecret(current.token_ciphertext, keyring);
          const fresh = await via.refreshGateToken(token, signal);
          await tx.query("UPDATE hosted_relay_participants SET token_ciphertext = $2, updated_at = $3 WHERE id = $1",
            [row.id, encryptSecret(fresh, keyring.active), this.now()]);
          return fresh;
        });
        if (!refreshed) return;
        token = refreshed;
      }
      remote = await via.authenticatedAgent(token, signal);
    } catch (error) {
      if (!row.relaygate_agent_id || !gate || !(error instanceof RelaycastCallError) || error.status !== 401) throw error;
      await this.recoverGateInbox(row, gate);
      return;
    }
    if (remote.id !== row.agent_remote_id || remote.workspaceId !== row.relaycast_workspace_id || remote.name !== row.agent_name
      || remote.status === "released" || remote.metadata.source !== HOSTED_SOURCE || remote.metadata.owner_hash !== ownerHash(row.user_id)
      || remote.metadata.cloud_workspace_id !== row.workspace_id
      || (remote.metadata.chat_grant_id ?? null) !== row.chat_grant_id) return;
    if (via === client) await via.heartbeat(token, signal);
    const cursor = pull && !row.chat_grant_id
      ? Number((await database.query<{ last_seq: string | number }>("SELECT last_seq FROM mcp_chat_event_pull_positions WHERE grant_id = $1 AND participant_id = $2", [pull.oauth.access.grantId, row.id])).rows[0]?.last_seq ?? 0)
      : Number(row.chat_event_cursor ?? 0);
    const pilot = this.events.shepherds.find(b => b.participantId === row.id && b.wakeSubscriptionIds?.length);
    const wakeConversations: WakeConversations | undefined = pilot ? new WeakMap() : undefined;
    const messages = await via.readHostedInbox(token, { signal, afterSeq: cursor, wake: wakeConversations });
    if (!messages.length) return;
    const channelData = new Map<string, { channel: string; channelId: string; addressed: "mention" | "bot-thread"; senderKind: string | null; replyThreadId: string }>();
    let workspaceKey: string | undefined;
    const senders = new Map<string, string | null>();
    const parents = new Map<string, Awaited<ReturnType<RelaycastClient["getMessage"]>>>();
    for (const delivery of messages) {
      if (!delivery.channel_id || (delivery.reason !== "mention" && delivery.reason !== "thread-reply")) continue;
      const channel = remote.channels.find(candidate => candidate.id === delivery.channel_id)?.name;
      if (!channel || delivery.sender_id === remote.id || delivery.sender === remote.name) continue;
      let senderKind: string | null = null;
      if (delivery.sender && delivery.sender_id) {
        if (!senders.has(delivery.sender_id)) {
          if (!workspaceKey) {
            const workspace = (await database.query<{ relaycast_api_key_ciphertext: string }>(
              "SELECT relaycast_api_key_ciphertext FROM workspaces WHERE id = $1 AND relaycast_workspace_id = $2",
              [row.workspace_id, row.relaycast_workspace_id])).rows[0];
            if (!workspace) return;
            workspaceKey = decryptSecret(workspace.relaycast_api_key_ciphertext, keyring);
          }
          const sender = await client.getRosterAgent(workspaceKey, delivery.sender);
          senders.set(delivery.sender_id, sender?.id === delivery.sender_id ? sender.kind ?? null : null);
        }
        senderKind = senders.get(delivery.sender_id) ?? null;
      }
      if (delivery.reason === "thread-reply") {
        if (senderKind !== "human" || !delivery.thread_id) continue;
        if (!parents.has(delivery.thread_id)) parents.set(delivery.thread_id, await via.getMessage(token, delivery.thread_id, signal));
        const parent = parents.get(delivery.thread_id);
        if (parent && !parent.agentId) console.warn("[chatgpt-events] channel reply skipped without immutable parent author");
        if (parent?.agentId !== remote.id || parent.channelId !== delivery.channel_id) continue;
      }
      channelData.set(delivery.message_id, { channel, channelId: delivery.channel_id,
        addressed: delivery.reason === "mention" ? "mention" : "bot-thread", senderKind,
        replyThreadId: delivery.thread_id ?? delivery.message_id });
    }
    const position = messages.at(-1)?.seq ?? cursor;
    const stored = await database.transaction(async tx => {
      const now = this.now();
      // The default inbox can be shared by several grants. Journal each
      // grant's event before acknowledging the shared Relaycast delivery.
      const grants = (await tx.query<{ id: string }>(`SELECT id FROM mcp_oauth_grants WHERE id IN (
        SELECT g.id FROM mcp_chat_event_subscriptions s ${AVAILABLE_INBOX} AND p.id = $2 AND p.agent_remote_id = $3 AND s.event_name = 'relay.message' AND s.relay_left_at IS NULL)
        OR id = $4::uuid ORDER BY id FOR UPDATE`, [now, row.id, row.agent_remote_id, pull?.oauth.access.grantId ?? null])).rows.map(grant => grant.id);
      if (pull) {
        // All participating grants were locked in sorted order above. Recheck
        // the exact bearer and chat binding after the upstream read, before
        // journaling or acknowledging anything.
        await pull.oauth.lock(tx);
        if (!await this.pullStillBound(tx, pull, row)) throw new ChatEventsError("Stream authorization changed. Reconnect.", MCP_EVENTS_ERRORS.forbidden);
      }
      if (!grants.length) return null;
      // The source was authenticated before remote I/O. A same-id rebind or
      // refresh during that I/O cannot authorize the old source under a new
      // subscription. Fence both mutable rows through journal/History commit.
      const sourceStillBound = await tx.query(`SELECT p.id FROM hosted_relay_participants p
        JOIN workspaces w ON w.id=p.workspace_id AND w.organization_id=$4
        WHERE p.id=$1 AND p.workspace_id=$2 AND p.user_id=$5 AND p.agent_remote_id=$3
          AND p.agent_name=$6 AND p.chat_grant_id IS NOT DISTINCT FROM $7::uuid
          AND p.relaycast_workspace_id=$8 AND w.relaycast_workspace_id=$8 FOR SHARE OF p,w`,
      [row.id,row.workspace_id,row.agent_remote_id,row.organization_id,row.user_id,row.agent_name,row.chat_grant_id,row.relaycast_workspace_id]);
      if (!sourceStillBound.rows.length) {
        if (pull) throw new ChatEventsError("Stream authorization changed. Reconnect.", MCP_EVENTS_ERRORS.forbidden);
        return null;
      }
      const liveCursor = pull ? Number((await tx.query<{ chat_event_cursor: string | number | null }>(
        "SELECT chat_event_cursor FROM hosted_relay_participants WHERE id = $1", [row.id])).rows[0]?.chat_event_cursor ?? 0)
        : Number(row.chat_event_cursor ?? 0);
      const subscriptions: { id: string | null; grant_id: string; sender_filter: string | null;
        created_at: string | Date; relay_rebound_at?: string | Date | null; connection_wake_after?: string | Date | null; callback?: CallbackScope & { can_capture: boolean } }[] = (await tx.query<CallbackScope & {
          id: string; sender_filter: string | null; created_at: string | Date; relay_rebound_at: string | Date | null; connection_wake_after: string | Date | null; can_capture: boolean }>(`SELECT DISTINCT ON (g.id)
        s.id, ${CALLBACK_SCOPE}, s.sender_filter, s.created_at, s.relay_rebound_at, w.mcp_relay_wake_after AS connection_wake_after,
        (g.scopes @> ARRAY['relay:events','relay:mcp']::text[] AND NOT s.retired) AS can_capture FROM mcp_chat_event_subscriptions s ${AVAILABLE_INBOX} AND p.id = $2
        AND p.agent_remote_id = $3 AND g.id = ANY($4::uuid[]) AND s.event_name = 'relay.message' AND s.relay_left_at IS NULL
        ORDER BY g.id, s.created_at DESC, s.id DESC`,
      [now, row.id, row.agent_remote_id, grants])).rows.filter(sub => callbackAllowed(this.events.shepherds, sub))
        .map(sub => ({ ...sub, callback: sub }));
      if (pull && !subscriptions.some(sub => sub.grant_id === pull.oauth.access.grantId)) {
        subscriptions.push({ id: null, grant_id: pull.oauth.access.grantId, sender_filter: null, created_at: now });
      }
      if (!subscriptions.length) return null;
      const acknowledged: string[] = [];
      for (const delivery of messages) {
        const channel = channelData.get(delivery.message_id);
        if (isChannelDelivery(delivery) && !channel) continue;
        if (row.chat_grant_id) acknowledged.push(delivery.delivery_id);
        if (delivery.sender_id === remote.id || (delivery.sender && senderFilterKey(delivery.sender) === senderFilterKey(remote.name))) continue;
        for (const sub of subscriptions) {
          const id = `evt_${hashSecret(JSON.stringify([sub.grant_id, row.id, delivery.message_id])).slice(0, 32)}`;
          const sourceTime = delivery.created_at ? new Date(delivery.created_at) : now;
          const occurredAt = Number.isNaN(sourceTime.getTime()) ? now : sourceTime;
          const full = relayEvent(id, occurredAt, {
            messageId: delivery.message_id, from: delivery.sender, senderAgentId: delivery.sender_id, agent: remote.name, text: delivery.text,
            summary: truncateEventText(delivery.text, 200), conversationId: delivery.conversation_id, threadId: delivery.thread_id,
            ...channel,
          }, channel ? RELAY_CHANNEL_MESSAGE_EVENT : undefined);
          if (sub.callback && !callbackAllowed(this.events.shepherds, sub.callback, full)) continue;
          // Pulling history cannot revive old wakes through a later cursor
          // renewal. Persist this property separately from the public payload.
          const freshForWake = (!sub.connection_wake_after || (Boolean(delivery.created_at) && !Number.isNaN(sourceTime.getTime()) && occurredAt >= new Date(sub.connection_wake_after))) && (!sub.relay_rebound_at || occurredAt >= new Date(sub.relay_rebound_at)) && (!pull || (Boolean(sub.id) && Number(delivery.seq ?? 0) > liveCursor
            && occurredAt.getTime() >= new Date(sub.created_at).getTime() - SOURCE_CLOCK_SKEW_MS));
          // Pin at ingress, even for a DM queued before the observer becomes a
          // writer. Leave history-only events, worker reports and threads alone.
          const senderMatches = !hasOtherSenderFilter(sub.sender_filter, remote.name)
            || (delivery.sender && sub.sender_filter && senderFilterKey(delivery.sender) === senderFilterKey(sub.sender_filter));
          if (freshForWake && senderMatches && sub.id && sub.callback?.can_capture &&
              pilot?.grantId === sub.grant_id && pilot.wakeSubscriptionIds?.includes(sub.id) && !channel &&
              !delivery.thread_id && !reportLike(full.data.text)) {
            full.data.conversationId = wakeConversations?.get(delivery) ?? null;
          }
          const inserted = await tx.query(`INSERT INTO mcp_chat_events (id, grant_id, participant_id, agent_name, created_at, payload, history_only, relay_workspace_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING RETURNING id`,
          [id, sub.grant_id, row.id, remote.name, now, full, !freshForWake, row.relaycast_workspace_id.trim()]);
          if (freshForWake && sub.id && inserted.rows.length && (!channel || await withinChannelLimit(tx, row.id, channel, now, delivery.message_id))
            && senderMatches) {
            // The callback and durable capture become visible together. On
            // failure roll back before either callback or Relay acknowledgement.
            const binding = !channel && sub.callback?.can_capture && this.events.shepherds.find(
              b => b.grantId === sub.grant_id && b.participantId === row.id,
            );
            if (binding && sub.callback && sub.callback.relaycast_workspace_id === row.relaycast_workspace_id)
              await ingestWorkerReport(tx, binding, row.relaycast_workspace_id, sub.id, full, now);
            if (binding && binding.historySync === "messages") {
              const steps = await messageSteps(tx, sub.grant_id, row.id, {
                userId: binding.userId, workspaceId: binding.workspaceId, relaycastWorkspaceId: row.relaycast_workspace_id,
              }, full.data, true);
              // An app's question is not the person's coordination history.
              if (steps.trustedSender && !("draftRequestId" in steps)) {
                const record = eventRecord({ ...binding, organizationId: row.organization_id }, { ...full, trustedSender: true, timestamp: delivery.created_at ?? full.timestamp });
                if (record) await enqueueHistory(tx, binding, [record], now, this.options.keyring, this.options.historyOrigin, row.relaycast_workspace_id);
              }
            }
            await tx.query("INSERT INTO mcp_chat_event_deliveries (event_id, subscription_id, next_attempt_at) VALUES ($1, $2, $3)", [id, sub.id, now]);
          }
        }
      }
      // The default participant can have a native inbox reader. Keep its
      // deliveries unread and advance only this worker's independent cursor.
      if (!row.chat_grant_id) {
        await this.advanceCursor(tx, row, position);
        if (pull) await tx.query(`INSERT INTO mcp_chat_event_pull_positions (grant_id, participant_id, last_seq) VALUES ($1, $2, $3)
          ON CONFLICT (grant_id, participant_id) DO UPDATE SET last_seq = GREATEST(mcp_chat_event_pull_positions.last_seq, EXCLUDED.last_seq)`,
        [pull.oauth.access.grantId, row.id, position]);
      }
      return acknowledged;
    });
    if (!stored || !row.chat_grant_id) return;
    const ackSignal = this.requestSignal();
    for (const id of stored) await via.acknowledgeDelivery(token, id, ackSignal);
    await this.advanceCursor(database, row, position);
  }

  private async advanceCursor(tx: SqlExecutor, row: InboxRow, position: number) {
    if (!Number.isSafeInteger(position) || position <= Number(row.chat_event_cursor ?? 0)) return;
    await tx.query(`UPDATE hosted_relay_participants SET chat_event_cursor = GREATEST(chat_event_cursor, $2)
      WHERE id = $1 AND agent_remote_id = $3 AND relaycast_workspace_id=$4`, [row.id, position, row.agent_remote_id, row.relaycast_workspace_id]);
  }

  private async recoverGateInbox(row: InboxRow, gate: RelaycastClient) {
    const { database, keyring, client } = this.options;
    const workspace = (await database.query<{ relaycast_api_key_ciphertext: string }>(`SELECT relaycast_api_key_ciphertext FROM workspaces
      WHERE id = $1 AND organization_id = $2 AND relaycast_workspace_id = $3`,
    [row.workspace_id, row.organization_id, row.relaycast_workspace_id])).rows[0];
    if (!workspace) return;
    const key = decryptSecret(workspace.relaycast_api_key_ciphertext, keyring);
    const upstream = await client.getRosterAgent(key, row.agent_name);
    if (!upstream || upstream.status === "released" || upstream.id !== row.agent_remote_id
      || upstream.metadata.source !== HOSTED_SOURCE || upstream.metadata.owner_hash !== ownerHash(row.user_id)
      || upstream.metadata.cloud_workspace_id !== row.workspace_id || (upstream.metadata.chat_grant_id ?? null) !== row.chat_grant_id) return;
    const enrollment = await enrolHostedAtGate({ database, gate }, { workspaceId: row.workspace_id, organizationId: row.organization_id,
      userId: row.user_id, agentName: row.agent_name, client: "chatgpt" });
    if (enrollment.relaycastAgentId !== row.agent_remote_id) {
      if (freshAtGate(enrollment)) await gate.releaseOwnAgent(enrollment.token);
      return;
    }
    await database.query(`UPDATE hosted_relay_participants SET token_ciphertext = $2, updated_at = $3,
      relaygate_agent_id = $6, admitted_clients = ARRAY['chatgpt']::text[]
      WHERE id = $1 AND token_ciphertext = $4 AND relaygate_agent_id = $5 AND agent_remote_id = $7`,
    [row.id, encryptSecret(enrollment.token, keyring.active), this.now(), row.token_ciphertext,
      row.relaygate_agent_id, enrollment.relaygateAgentId, row.agent_remote_id]);
  }

  private async claim(tx: SqlExecutor, now: Date) {
    // Keep replacement callbacks pending until the operator enrolls them.
    // Filter before LIMIT so they cannot starve other inboxes or spend attempts.
    const pins = Object.fromEntries(this.events.shepherds.filter(b => b.wakeSubscriptionIds)
      .map(b => [b.participantId, b.wakeSubscriptionIds]));
    return (await tx.query<Claim>(`WITH due AS (
      SELECT CASE WHEN ($7::jsonb -> p.id::text) ? s.id::text
        AND e.payload->>'name'='relay.message' AND e.payload#>>'{data,shepherdWake}' IS DISTINCT FROM 'true'
        AND e.payload#>>'{data,threadId}' IS NULL AND e.check_subscription_id IS NULL
        AND d.next_attempt_at > $1::timestamptz - interval '15 seconds'
        THEN d.next_attempt_at - interval '15 seconds' ELSE d.next_attempt_at END AS priority_at, d.next_attempt_at AS due_at,
        d.event_id, positions.seq::text AS event_seq, d.subscription_id, e.check_subscription_id, e.payload || jsonb_build_object('cursor',
        coalesce((SELECT (min(owed_position.seq) - 1)::text FROM mcp_chat_event_deliveries owed
          JOIN mcp_chat_event_positions owed_position ON owed_position.event_id = owed.event_id
          WHERE owed.subscription_id = s.id AND owed.status IN ('pending', 'sending')), positions.seq::text)) AS payload,
        e.grant_id, e.participant_id, s.destination_ciphertext, s.chat_identity_id
      FROM mcp_chat_event_deliveries d JOIN mcp_chat_events e ON e.id = d.event_id
      JOIN mcp_chat_event_positions positions ON positions.event_id = e.id
      JOIN mcp_chat_event_subscriptions s ON s.id = d.subscription_id AND s.grant_id = e.grant_id
      ${AVAILABLE_INBOX}
      ${EVENT_ORIGIN_ALLOWED}
      AND e.participant_id = p.id AND d.status IN ('pending', 'sending') AND d.next_attempt_at <= $1 AND d.attempts < CASE WHEN e.payload->>'name' = 'relay.message'
        AND e.payload->'data'->'shepherdWake' = 'true'::jsonb THEN $6::int ELSE $3::int END
      AND (e.check_subscription_id IS NOT NULL OR NOT ($7::jsonb ? p.id::text)
        OR ($7::jsonb -> p.id::text) ? s.id::text)
      AND (e.check_subscription_id IS NULL OR (e.check_subscription_id = s.id AND e.created_at >= s.created_at AND e.created_at > $4))
      ORDER BY priority_at,
        d.next_attempt_at, d.event_id LIMIT $2 FOR UPDATE OF d SKIP LOCKED
    ), claimed AS (
    UPDATE mcp_chat_event_deliveries d SET status = 'sending', attempts = d.attempts + 1, next_attempt_at = $5
    FROM due WHERE d.event_id = due.event_id AND d.subscription_id = due.subscription_id
    RETURNING due.priority_at, due.due_at, d.event_id, d.subscription_id, d.attempts, due.event_seq, due.check_subscription_id, due.payload, due.grant_id, due.participant_id, due.destination_ciphertext, due.chat_identity_id
    ) SELECT * FROM claimed ORDER BY priority_at, due_at, event_id`,
    [now, PAGE, MAX_DELIVERY_ATTEMPTS, new Date(now.getTime() - CHECK_TTL_MS), new Date(now.getTime() + 60_000), SHEPHERD_MAX_DELIVERY_ATTEMPTS, JSON.stringify(pins)])).rows;
  }

  private async recoverMovedClaims() {
    const { database } = this.options;
    const now = this.now();
    const rows = (await database.query<{ event_id: string; subscription_id: string; grant_id: string; participant_id: string; payload: RelayEvent }>(`
      SELECT d.event_id, d.subscription_id, e.grant_id, e.participant_id, e.payload FROM mcp_chat_event_deliveries d
      JOIN mcp_chat_events e ON e.id = d.event_id
      JOIN mcp_chat_event_subscriptions s ON s.id = d.subscription_id AND s.grant_id = e.grant_id
      WHERE d.status = 'sending' AND d.next_attempt_at <= $1
        AND (s.status <> 'active' OR s.participant_id <> e.participant_id OR s.refresh_before <= $1)
      ORDER BY d.next_attempt_at, d.event_id LIMIT $2`, [now, PAGE])).rows;
    for (const row of rows) await database.transaction(async tx => {
      await tx.query("SELECT id FROM mcp_oauth_grants WHERE id = $1 AND revoked_at IS NULL FOR UPDATE", [row.grant_id]);
      const status = (await tx.query<{ status: string }>(`UPDATE mcp_chat_event_deliveries SET status =
        CASE WHEN attempts < $4 THEN 'pending' ELSE 'failed' END
        WHERE event_id = $1 AND subscription_id = $2 AND next_attempt_at <= $3 AND status = 'sending' RETURNING status`,
      [row.event_id, row.subscription_id, now, deliveryAttemptLimit(row.payload)])).rows[0]?.status;
      if (status === "pending") await this.events.retryReplaced(tx, row.grant_id, row.subscription_id, row.participant_id, now);
    });
  }

  private async settleWorkspaceMoves() {
    const now = this.now();
    await this.options.database.transaction(async tx => {
      // Record a departure without relabelling the subscription. On returning,
      // pending source history is readable but is not a fresh wake. New messages resume.
      await tx.query(`WITH moved AS (SELECT g.id FROM mcp_oauth_grants g
        JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
        WHERE g.revoked_at IS NULL AND nullif(btrim(w.relaycast_workspace_id),'') IS NOT NULL
          AND EXISTS (SELECT 1 FROM mcp_chat_event_subscriptions s WHERE s.grant_id=g.id
            AND s.status='active' AND s.refresh_before>$1 AND NOT s.retired AND s.relay_left_at IS NULL
            AND nullif(btrim(s.relay_workspace_id),'') IS NOT NULL AND btrim(s.relay_workspace_id)<>btrim(w.relaycast_workspace_id))
        ORDER BY g.id LIMIT $2 FOR UPDATE OF g SKIP LOCKED)
        UPDATE mcp_chat_event_subscriptions s SET relay_left_at=$1,last_error='relay_workspace_moved'
        FROM moved,mcp_oauth_grants g JOIN workspaces w ON w.id=g.workspace_id
        WHERE s.grant_id=moved.id AND g.id=moved.id AND s.status='active' AND s.refresh_before>$1 AND NOT s.retired
          AND s.relay_left_at IS NULL AND nullif(btrim(s.relay_workspace_id),'') IS NOT NULL
          AND btrim(s.relay_workspace_id)<>btrim(w.relaycast_workspace_id)`,[now,PAGE]);
      await tx.query(`WITH returned AS (SELECT g.id FROM mcp_oauth_grants g
        JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
        WHERE g.revoked_at IS NULL AND EXISTS (SELECT 1 FROM mcp_chat_event_subscriptions s WHERE s.grant_id=g.id
          AND s.status='active' AND s.refresh_before>$1 AND NOT s.retired AND s.relay_left_at IS NOT NULL
          AND nullif(btrim(s.relay_workspace_id),'')=nullif(btrim(w.relaycast_workspace_id),''))
        ORDER BY g.id LIMIT $2 FOR UPDATE OF g SKIP LOCKED)
        UPDATE mcp_chat_event_subscriptions s SET relay_left_at=NULL,relay_rebound_at=$1
        FROM returned,mcp_oauth_grants g JOIN workspaces w ON w.id=g.workspace_id
        WHERE s.grant_id=returned.id AND g.id=returned.id AND s.status='active' AND s.refresh_before>$1 AND NOT s.retired
          AND s.relay_left_at IS NOT NULL AND nullif(btrim(s.relay_workspace_id),'')=nullif(btrim(w.relaycast_workspace_id),'')`,[now,PAGE]);
      const rows = (await tx.query<{ event_id: string; subscription_id: string; refresh_before: Date | string }>(`SELECT d.event_id, d.subscription_id, s.refresh_before
        FROM mcp_chat_event_deliveries d JOIN mcp_chat_event_subscriptions s ON s.id = d.subscription_id
        JOIN mcp_chat_events e ON e.id = d.event_id AND e.grant_id = s.grant_id
        JOIN mcp_oauth_grants g ON g.id = e.grant_id AND g.revoked_at IS NULL
        JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
        WHERE d.status IN ('pending', 'sending') AND (d.next_attempt_at <= $1 OR
          (d.status='pending' AND (s.refresh_before <= $1 OR (nullif(btrim(w.relaycast_workspace_id),'') IS NOT NULL AND (
            (${EVENT_WORKSPACE} IS NULL OR ${EVENT_WORKSPACE}<>btrim(w.relaycast_workspace_id))
            OR (nullif(btrim(s.relay_workspace_id),'') IS NOT NULL AND btrim(s.relay_workspace_id)<>btrim(w.relaycast_workspace_id))
            OR ${PROVIDER_WITHHELD} OR NOT ${RELAY_WAKE_ALLOWED})))))
          AND s.status = 'active' AND NOT s.retired
        ORDER BY d.next_attempt_at, d.event_id LIMIT $2 FOR UPDATE OF d SKIP LOCKED`, [now, PAGE])).rows;
      for (const row of rows) {
        const state = await deliveryWorkspace(tx, row.event_id, row.subscription_id, now);
        if (state === "moved") continue;
        else if (state === "origin_unknown") {
          await tx.query(`UPDATE mcp_chat_event_deliveries SET status='failed',disposition='event_origin_unknown'
            WHERE event_id=$1 AND subscription_id=$2 AND status IN ('pending','sending')`,[row.event_id,row.subscription_id]);
        } else if (new Date(row.refresh_before) <= now) {
          await tx.query(`UPDATE mcp_chat_event_deliveries SET status='failed',disposition='subscription_expired'
            WHERE event_id=$1 AND subscription_id=$2 AND status IN ('pending','sending')`,[row.event_id,row.subscription_id]);
        } else if (state === "unknown") await tx.query(`UPDATE mcp_chat_event_deliveries SET next_attempt_at = $3
          WHERE event_id = $1 AND subscription_id = $2`, [row.event_id, row.subscription_id, new Date(+now + WORKSPACE_RECHECK_MS)]);
      }
    });
  }

  async deliver() {
    const { database, keyring } = this.options;
    await this.events.restoreExpired();
    await this.recoverMovedClaims();
    await this.settleWorkspaceMoves();
    const rows = await database.transaction(tx => this.claim(tx, this.now()));
    await this.inBatches(rows, async row => {
      let status = row.attempts < deliveryAttemptLimit(row.payload) ? "pending" : "failed";
      const now = this.now();
      let gone = false;
      let attempted = false;
      let lastError: string | null = null;
      let deliveryFailed = false;
      let definitelyUnsent = false;
      let dispatchAt: Date | undefined;
      let callbackStartedAt: Date | null = null;
      let callbackAcceptedAt: Date | null = null;
      let stampedOwnReceipt = false;
      let postingWake = false;
      let renewalId: string | null = null;
      const clearUnsentReceipt = async () => {
        if (!stampedOwnReceipt) return;
        await database.query(`UPDATE mcp_chat_event_deliveries SET send_started_at = NULL
          WHERE event_id = $1 AND subscription_id = $2 AND attempts = $3 AND send_started_at = $4`,
        [row.event_id, row.subscription_id, row.attempts, dispatchAt]);
      };
      try {
        // Release can retire a claimed callback before any network write.
        const current = await database.query<CallbackScope & { send_started_at: Date | null; renewal_id: string | null }>(`SELECT ${CALLBACK_SCOPE}, d.send_started_at, s.renewal_id FROM mcp_chat_event_deliveries d
          JOIN mcp_chat_event_subscriptions s ON s.id = d.subscription_id ${AVAILABLE_INBOX}
          ${EVENT_ORIGIN_ALLOWED}
          AND d.event_id = $2 AND d.subscription_id = $3 AND d.attempts = $4
          AND d.status = 'sending' AND NOT s.retired AND s.destination_ciphertext = $5 AND p.id = $6
          AND s.chat_identity_id IS NOT DISTINCT FROM $7::uuid`,
        [now, row.event_id, row.subscription_id, row.attempts, row.destination_ciphertext, row.participant_id, row.chat_identity_id]);
        const sub = current.rows[0];
        if (!sub) return;
        renewalId = sub.renewal_id;
        if (!callbackAllowed(this.events.shepherds, sub, row.payload)) {
          status = "failed";
          return;
        }
        const destination = JSON.parse(decryptSecret(row.destination_ciphertext, keyring)) as CallbackDestination;

        const { text: _text, ...data } = row.payload.data;
        const { detail: _detail, recordRef: _recordRef, providerConnectionId: _connection, ...event } = row.payload;
        let body = JSON.stringify({ ...event, data });
        const pilot = this.events.shepherds.find(b=>b.participantId===sub.participant_id && b.wakeSubscriptionIds);
        const scoped = pilot && row.check_subscription_id === null;
        if (scoped && !pilot.wakeSubscriptionIds?.includes(row.subscription_id)) {
          status = "failed";
          return;
        }
        if (Buffer.byteLength(body, "utf8") > MAX_EVENT_BODY_BYTES) {
          status = "failed";
          attempted = true;
          lastError = "event_body_too_large";
          deliveryFailed = true;
          return;
        }
        // Record this row's own dispatch, before the callback can read the event.
        // Handover copies inherit attempts, but never this nullable receipt.
        dispatchAt = this.now();
        const started = await database.query<CallbackScope & { renewal_id: string | null }>(`UPDATE mcp_chat_event_deliveries d
          SET send_started_at = COALESCE(d.send_started_at, $1)
          FROM mcp_chat_event_subscriptions s ${AVAILABLE_INBOX}
          ${EVENT_ORIGIN_ALLOWED}
          AND s.id = d.subscription_id AND d.event_id = $2 AND d.subscription_id = $3 AND d.attempts = $4
          AND d.status = 'sending' AND NOT s.retired AND s.destination_ciphertext = $5 AND p.id = $6
          AND s.chat_identity_id IS NOT DISTINCT FROM $7::uuid RETURNING ${CALLBACK_SCOPE}, s.renewal_id`,
        [dispatchAt, row.event_id, row.subscription_id, row.attempts, row.destination_ciphertext, row.participant_id, row.chat_identity_id]);
        if (!started.rows.length) return;
        // The queue claim may predate a renewal. Fence responses against the
        // subscription observed at dispatch, not the generation at enqueue.
        renewalId = started.rows[0]!.renewal_id;
        // COALESCE may retain an older real send, even at this same timestamp.
        stampedOwnReceipt = sub.send_started_at === null;
        if (!callbackAllowed(this.events.shepherds, started.rows[0]!, row.payload)) {
          status = "failed";
          await clearUnsentReceipt();
          return;
        }
        if (scoped) {
          const alias = await issueWake(database, pilot, sub.relaycast_workspace_id, { ...row, cursor: row.payload.cursor }, dispatchAt, keyring);
          if (!alias) {
            status = "failed";
            await clearUnsentReceipt();
            return;
          }
          body = JSON.stringify({ ...event, eventId:alias.token, cursor:alias.cursor ?? event.cursor, data: pinnedWakeData(event.name, data) });
          if (Buffer.byteLength(body,"utf8") > MAX_EVENT_BODY_BYTES) {
            status = "failed";
            await clearUnsentReceipt();
            return;
          }
        }
        attempted = true;
        if (scoped) {
          postingWake = true;
          wakeDiagnostic("callback_attempt");
        }
        const headers = { ...destinationHeaders(destination, row.event_id, now, body),
          "X-MCP-Subscription-Id": row.subscription_id };
        // send_started_at can belong to an earlier attempt. Time this request
        // and its response before body cleanup or the settlement transaction.
        callbackStartedAt = this.now();
        const response = await postCallback(destination.url, headers, body, this.requestSignal(), false, this.options.fetchImpl);
        if (response.ok) callbackAcceptedAt = this.now();
        if (postingWake) {
          postingWake = false;
          wakeDiagnostic(response.ok ? "callback_accepted" : "callback_refused");
        }
        lastError = response.ok ? null : `http_${response.status}`;
        deliveryFailed = !response.ok;
        if (response.ok) status = "delivered";
        else if (isShepherdWake(row.payload)) {
          // Synthetic reconciliation wakes retain main's retry-on-any-refusal policy.
        } else if (row.payload.name === RELAY_CHANNEL_MESSAGE_EVENT) {
          // A refused channel post must never disable this chat's DMs.
          if (response.status >= 400 && response.status < 500 && response.status !== 408 && response.status !== 429) status = "failed";
        } else {
          if (response.status === 410 || response.status === 413) status = "failed";
          gone = response.status === 410;
        }
        await response.body?.cancel();
      } catch (error) {
        if (callbackWasNotSent(error)) { definitelyUnsent = true; await clearUnsentReceipt(); }
        lastError = "connection_refused";
        deliveryFailed = true;
        if (postingWake) wakeDiagnostic("callback_error");
        throw error;
      } finally {
        await database.transaction(async tx => {
          await tx.query("SELECT id FROM mcp_oauth_grants WHERE id = $1 AND revoked_at IS NULL FOR UPDATE", [row.grant_id]);
          const completedAt = this.now();
          const realm = !attempted || definitelyUnsent ? await deliveryWorkspace(tx, row.event_id, row.subscription_id, completedAt, row.attempts) : "current";
          if (realm === "moved") {
            return;
          }
          if (realm === "origin_unknown") {
            await tx.query(`UPDATE mcp_chat_event_deliveries SET status='failed',disposition='event_origin_unknown'
              WHERE event_id=$1 AND subscription_id=$2 AND attempts=$3 AND status='sending'`,[row.event_id,row.subscription_id,row.attempts]);
            return;
          }
          if (realm === "unknown") {
            await tx.query(`UPDATE mcp_chat_event_deliveries SET status = 'pending', attempts = attempts - 1, next_attempt_at = $4
              WHERE event_id = $1 AND subscription_id = $2 AND attempts = $3 AND status = 'sending'`,
            [row.event_id, row.subscription_id, row.attempts, new Date(+completedAt + WORKSPACE_RECHECK_MS)]);
            return;
          }
          const updated = await tx.query(`UPDATE mcp_chat_event_deliveries SET status = $4, next_attempt_at = $5,
            callback_started_at = $6, callback_accepted_at = $7
            WHERE event_id = $1 AND subscription_id = $2 AND attempts = $3 AND status = 'sending' RETURNING event_id`,
          [row.event_id, row.subscription_id, row.attempts, status, new Date((isShepherdWake(row.payload) ? now : completedAt).getTime() + deliveryRetryDelay(row.attempts, row.payload)),
            definitelyUnsent ? null : callbackStartedAt, callbackAcceptedAt]);
          if (gone && updated.rows.length) await this.events.stopCallback(tx, row, renewalId, completedAt);
          if (status === "delivered" && updated.rows.length) await tx.query(`UPDATE mcp_chat_events
            SET provider_delivered_at=coalesce(provider_delivered_at,$2) WHERE id=$1
              AND payload->>'name' NOT IN ('relay.message','relay.channel_message')`,[row.event_id,completedAt]);
          if (attempted && updated.rows.length) await tx.query(`UPDATE mcp_chat_event_subscriptions
            SET delivery_revision = delivery_revision + 1, last_error = CASE WHEN status = 'cancelled' THEN last_error ELSE $6 END, last_delivery_at = CASE WHEN $7 THEN $8 ELSE last_delivery_at END
            WHERE id = $1 AND grant_id = $2 AND participant_id = $3
              AND chat_identity_id IS NOT DISTINCT FROM $4::uuid AND destination_ciphertext = $5
              AND renewal_id IS NOT DISTINCT FROM $9::uuid
              AND (status <> 'cancelled' OR last_error = 'http_410')`,
          [row.subscription_id, row.grant_id, row.participant_id, row.chat_identity_id, row.destination_ciphertext,
            lastError, status === "delivered", completedAt, renewalId]);
          if (deliveryFailed && updated.rows.length) await tx.query(`INSERT INTO mcp_chat_event_failures (event_id, first_failed_at)
            VALUES ($1, $2) ON CONFLICT DO NOTHING`, [row.event_id, completedAt]);
          if (status === "pending" && updated.rows.length) {
            await this.events.retryReplaced(tx, row.grant_id, row.subscription_id, row.participant_id, this.now());
          }
        });
      }
    });
    if (+this.now() >= this.wakeRecoveryAfter) {
      this.wakeRecoveryAfter = +this.now() + RECOVERY_SCAN_MS;
      const diagnosticsDue = +this.now() >= this.wakeDiagnosticsAfter;
      if (diagnosticsDue) this.wakeDiagnosticsAfter = +this.now() + 60_000;
      await this.recoverUnreadWakes(diagnosticsDue);
    }
  }

  /** A callback receipt is not a read receipt. Retry its original live proof
   * once if still unread or explicitly enrolled for a pending reply reminder.
   * Both share one reservation and the original session and deadline.
   * The durable reservation precedes I/O: crashes fail closed, then alert. */
  async recoverUnreadWakes(includeDiagnostics = true) {
    const bindings = this.events.shepherds.filter(b => b.wakeSubscriptionIds?.length);
    if (!bindings.length) return;
    const { database, keyring } = this.options;
    const now = this.now();
    const pins = Object.fromEntries(bindings.map(b => [b.participantId, b.wakeSubscriptionIds]));
    // Audience checks precede the candidate limit. A rotated callback or
    // binding must not fill every page with proofs it can no longer redeem.
    const scopes = (await database.query<CallbackScope & { id: string; destination_ciphertext: string }>(
      `SELECT s.id,s.destination_ciphertext,${CALLBACK_SCOPE} FROM mcp_chat_event_subscriptions s ${AVAILABLE_INBOX}
       AND p.id=ANY(ARRAY(SELECT jsonb_object_keys($2::jsonb))::uuid[])
       AND ($2::jsonb -> p.id::text) ? s.id::text`, [now, JSON.stringify(pins)])).rows;
    const audiences: Record<string, { audience: [string, string?, string?]; destination: string }> = {};
    for (const scope of scopes) {
      const binding = bindings.find(b => b.participantId === scope.participant_id);
      if (binding && callbackAllowed(bindings, scope))
        audiences[scope.id] = { audience: wakeAudiences(binding, scope.relaycast_workspace_id, scope.destination_ciphertext),
          destination: scope.destination_ciphertext };
    }
    // The five-minute fallback stays in force for transport retries and
    // background activity. Never use another pin's earlier send for an
    // accelerated retry. Recheck the same cutoff at atomic reservation.
    const rootDM = `e.payload->>'name'='relay.message'
      AND e.payload#>>'{data,threadId}' IS NULL
      AND e.payload#>>'{data,shepherdWake}' IS DISTINCT FROM 'true'
      AND e.payload#>>'{data,identityCheck}' IS DISTINCT FROM 'true'`;
    const early = `d.attempts=1 AND (
      ((${rootDM}) AND d.send_started_at <= $1::timestamptz - interval '60 seconds')
      OR (e.payload->>'name'='github.pull_request' AND d.send_started_at <= $1::timestamptz - interval '120 seconds'))`;
    type Recovery = Claim & CallbackScope & { early_pr: boolean; token_hash: string; audience_hash: string; cursor: string; renewal_id: string | null };
    const reminderPins = bindings.filter(b => b.stagingReplyReminder && triageEnabled(b)).map(b => b.participantId);
    const recover = async (reminder: boolean) => {
      const route = reminder ? `c.session_hash IS NOT NULL AND c.session_hash NOT LIKE 'done:%'
        AND d.attempts=1 AND (${rootDM}) AND s.event_name='relay.message'
        AND e.wake_read_at <= $1::timestamptz - interval '45 seconds'
        AND e.wake_reply_message_id IS NULL
        AND e.participant_id=ANY($3::uuid[])
        AND ${REMINDER_SENDER_ALLOWED}
        AND ($4::jsonb -> s.id::text -> 'audience' ->> 0)=c.audience_hash
        AND EXISTS (SELECT 1 FROM shepherd_reply_watch w
          WHERE w.event_id=e.id AND w.subscription_id=s.id)`
        : `c.session_hash IS NULL AND e.wake_read_at IS NULL AND (d.send_started_at <= $3 OR (${early}))`;
      const routeParameter = reminder ? reminderPins : new Date(+now - WAKE_RECOVERY_AFTER_MS);
      const eligible = `FROM shepherd_wake_claims c
        JOIN mcp_chat_event_deliveries d USING(event_id,subscription_id)
        JOIN mcp_chat_events e ON e.id=c.event_id
        JOIN mcp_chat_event_positions positions ON positions.event_id=e.id
        JOIN mcp_chat_event_subscriptions s ON s.id=c.subscription_id AND s.grant_id=e.grant_id
        ${AVAILABLE_INBOX} ${EVENT_ORIGIN_ALLOWED}
        AND NOT s.retired AND e.participant_id=p.id AND e.agent_name=p.agent_name
        AND e.participant_id=ANY(ARRAY(SELECT jsonb_object_keys($2::jsonb))::uuid[])
        AND g.scopes @> ARRAY['relay:events','relay:mcp']::text[]
        AND ($2::jsonb -> p.id::text) ? s.id::text
        AND d.status='delivered' AND d.attempts=c.attempt AND d.send_started_at IS NOT NULL
        AND d.disposition IS DISTINCT FROM 'handed_over'
        AND NOT e.history_only AND e.check_subscription_id IS NULL
        AND e.wake_reply_reserved_at IS NULL
        AND NOT EXISTS (SELECT 1 FROM shepherd_wake_claims prior
          WHERE prior.event_id=c.event_id AND prior.replied_at IS NOT NULL)
        AND c.replied_at IS NULL AND c.expires_at>$1
        AND e.wake_started_at IS NOT NULL AND c.dispatch_cursor IS NOT NULL
        AND ${route}
        AND ($4::jsonb -> s.id::text -> 'audience') ? c.audience_hash
        AND s.destination_ciphertext=($4::jsonb -> s.id::text ->> 'destination')`;
      const due = (await database.query<Recovery>(`SELECT c.token_hash,c.audience_hash,
        ${reminder ? "false" : "(d.send_started_at > $3 AND e.payload->>'name'='github.pull_request')"} AS early_pr,
        d.event_id,d.subscription_id,d.attempts,positions.seq::text AS event_seq,
        s.destination_ciphertext,s.renewal_id,e.payload,e.check_subscription_id,${CALLBACK_SCOPE},
        least(c.dispatch_cursor,coalesce((SELECT min(owed_position.seq)-1 FROM mcp_chat_event_deliveries owed
          JOIN mcp_chat_event_positions owed_position ON owed_position.event_id=owed.event_id
          WHERE owed.subscription_id=s.id AND owed.status IN ('pending','sending')),c.dispatch_cursor))::text AS cursor
        ${eligible} AND c.recovery_attempted_at IS NULL
        ORDER BY early_pr, e.wake_started_at, e.id, d.subscription_id LIMIT $5`,
      [now, JSON.stringify(pins), routeParameter, JSON.stringify(audiences), PAGE])).rows;
      // Keep accelerated PR recovery to one concurrent batch per sweep.
      // Older recoveries and DMs sort first and retain the full page.
      let earlyPRs = 0;
      let reminders = 0;
      const selected = due.filter(row => !row.early_pr || ++earlyPRs <= EARLY_PR_LIMIT);
      await this.inBatches(selected, async row => {
        const binding = bindings.find(b => b.participantId === row.participant_id);
        if (!binding || !callbackAllowed(bindings, row, row.payload)) return;
        if (reminder) {
          if (reminders >= 5) return;
          // Recheck current consent before notifying. The authenticated read and
          // the single-use send still enforce the original session and all gates.
          const steps = await messageSteps(database, binding.grantId, binding.participantId, {
            workspaceId: binding.workspaceId, userId: binding.userId, relaycastWorkspaceId: row.relaycast_workspace_id,
          }, row.payload.data, true);
          // Budget eligible callbacks, not rows. A sender who lost membership
          // must not consume the other observer's reminder slot.
          if (!steps.trustedSender || steps.replyMode !== "answer" || "draftRequestId" in steps) return;
          if (reminders >= 5) return;
          reminders++;
        }
        // Re-evaluate all live gates while atomically reserving this attempt.
        // Reads keep seeing delivered throughout; no cursor or attempt rewrites.
        const reserved = await database.query(`UPDATE shepherd_wake_claims claim SET recovery_attempted_at=$1
          WHERE claim.token_hash=$5 AND claim.recovery_attempted_at IS NULL
            AND ${reminder ? "claim.session_hash IS NOT NULL AND claim.session_hash NOT LIKE 'done:%'" : "claim.session_hash IS NULL"}
            AND claim.replied_at IS NULL AND claim.expires_at>$1 AND EXISTS (
            SELECT 1 ${eligible} AND c.token_hash=claim.token_hash AND s.destination_ciphertext=$6)
          RETURNING token_hash`, [this.now(), JSON.stringify(pins), routeParameter, JSON.stringify(audiences), row.token_hash, row.destination_ciphertext]);
        if (!reserved.rows.length) return;
        const token = existingWakeToken(binding, row.relaycast_workspace_id, row, keyring);
        if (!token) {
          // A removed signing key is not a reason to create new authority. The
          // reservation also prevents unreconstructable rows starving later work.
          console.warn("[shepherd-wake] recovery proof unavailable");
          return;
        }
        const { text: _text, ...data } = row.payload.data;
        const { detail: _detail, recordRef: _recordRef, providerConnectionId: _connection, ...event } = row.payload;
        const preview = reminder
          ? { ...data, summary: "Previously read DM. Call get_event now with this eventId. If already handled, intentionally skipped or uncertain, stop. Otherwise follow its nextSteps. Never send manually." }
          : pinnedWakeData(event.name, data);
        const body = JSON.stringify({ ...event, eventId: token, cursor: row.cursor, data: preview });
        if (Buffer.byteLength(body, "utf8") > MAX_EVENT_BODY_BYTES) return;
        try {
          const destination = JSON.parse(decryptSecret(row.destination_ciphertext, keyring)) as CallbackDestination;
          const response = await postCallback(destination.url,
            { ...destinationHeaders(destination, row.event_id, this.now(), body), "X-MCP-Subscription-Id": row.subscription_id },
            body, this.requestSignal(), false, this.options.fetchImpl);
          await response.body?.cancel().catch(() => {});
          if (response.status === 410 && row.payload.name === "relay.message" && !isShepherdWake(row.payload)) {
            await database.transaction(async tx => {
              await tx.query("SELECT id FROM mcp_oauth_grants WHERE id=$1 AND revoked_at IS NULL FOR UPDATE", [row.grant_id]);
              await this.events.stopCallback(tx, row, row.renewal_id, this.now());
            });
          }
          console.info("[shepherd-wake] recovery", { outcome: response.ok ? (reminder ? "accepted_reminder" : "accepted_unread") : "refused" });
        } catch {
          console.warn("[shepherd-wake] recovery outcome unknown");
        }
      });
    };
    await recover(false);
    if (reminderPins.length) {
      try { await recover(true); }
      catch { console.warn("[shepherd-wake] reply_reminder_unavailable"); }
    }
    // Leave the larger historical sweeps at their original cadence.
    if (!includeDiagnostics) return;
    // Event-level evidence survives subscription/claim cleanup. A later read
    // resolves the unread state, but never turns a send reservation into success.
    for (const binding of bindings) {
      const stalled = await database.query(`WITH due AS (SELECT id FROM mcp_chat_events
        WHERE grant_id=$1 AND participant_id=$2 AND agent_name=$3
          AND wake_started_at <= $5 AND wake_stalled_at IS NULL
          AND (wake_read_at IS NULL OR (wake_reply_reserved_at IS NOT NULL AND wake_reply_message_id IS NULL))
        ORDER BY created_at,id LIMIT $6 FOR UPDATE SKIP LOCKED)
        UPDATE mcp_chat_events e SET wake_stalled_at=$4 FROM due WHERE e.id=due.id
        RETURNING e.id`, [binding.grantId, binding.participantId, binding.agentName, now, new Date(+now - 2 * WAKE_RECOVERY_AFTER_MS), PAGE]);
      if (stalled.rows.length) console.warn("[shepherd-wake] stalled", { count: stalled.rows.length });
    }
    // A diagnostic outage must never prevent recovery or stalled reporting.
    try {
      // This is an observation, never a resend. A manual response may exist.
      // Keep the log free of message IDs, private text and routing details.
      const overdue = await database.query(`WITH due AS (
        SELECT r.event_id FROM shepherd_reply_watch r
        JOIN mcp_chat_events e ON e.id=r.event_id
        JOIN shepherd_wake_claims c ON c.event_id=r.event_id AND c.subscription_id=r.subscription_id
        JOIN mcp_chat_event_deliveries d ON d.event_id=r.event_id AND d.subscription_id=r.subscription_id
        JOIN mcp_chat_event_subscriptions s ON s.id=r.subscription_id AND s.grant_id=e.grant_id
        WHERE r.warned_at IS NULL AND r.due_at<=$1 AND r.due_at>$4 AND e.wake_read_at IS NOT NULL
          AND e.wake_reply_reserved_at IS NULL AND e.wake_reply_message_id IS NULL
          AND c.replied_at IS NULL AND d.status='delivered' AND d.attempts=c.attempt
          AND s.participant_id=e.participant_id AND s.agent_name=e.agent_name
          AND ($2::jsonb -> s.id::text -> 'audience') ? c.audience_hash
          AND s.destination_ciphertext=($2::jsonb -> s.id::text ->> 'destination')
          AND ${READABLE_EVENT_WORKSPACE} AND ${RELAY_WAKE_ALLOWED}
        ORDER BY r.due_at,r.event_id LIMIT $3 FOR UPDATE OF r SKIP LOCKED)
        UPDATE shepherd_reply_watch r SET warned_at=$1 FROM due WHERE r.event_id=due.event_id
        AND r.warned_at IS NULL RETURNING 1`, [now,JSON.stringify(audiences),PAGE,new Date(+now-3_600_000)]);
      if (overdue.rows.length) console.warn("[shepherd-wake] read_without_reply", { count: overdue.rows.length });
    } catch {
      console.warn("[shepherd-wake] reply_watch_unavailable");
    }
  }
}
