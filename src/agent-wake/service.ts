import { timingFields, type CallbackTimes } from "../messaging/delivery-timing.js";
import { setTimeout as delay } from "node:timers/promises";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { signWebhook, verifyWebhook } from "../amp/webhook.js";
import { decryptSecret, encryptSecret, type EncryptionKeyring } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import type { RelaycastClient } from "../messaging/relaycast.js";

// Agent wake webhooks (docs/agent-wake-webhooks.md). An owner or admin points
// one Relay agent's DMs, @mentions and chosen channel posts at an https
// callback on an operator-allowed origin (SELFHOST_AGENT_WAKE_CALLBACK_ORIGINS).
// A suspended agent host (a layered agent on a Freestyle VM) is woken by it.
//
// Control creates the Relaycast subscriptions with the workspace key, which
// never leaves Control, pointed at its own receiver. Each matching message is
// forwarded to the callback as an MCP Events-shaped event, the same body
// Control's MCP Events webhooks send ({eventId, name, timestamp, cursor,
// data}, name relay.message or relay.channel_message, data without the
// message text), signed with Standard Webhooks and the subscriber's secret.
// A failed or slow callback answers Relaycast 503 so Relaycast retries it with
// its own durable backoff; the event id is derived from the webhook and the
// message, so every retry carries the same webhook-id.

export const DM_EVENT = "relay.message";
export const CHANNEL_EVENT = "relay.channel_message";
export const MAX_WEBHOOKS_PER_WORKSPACE = 10;
export const MAX_CHANNELS = 10;
/** Below Relaycast's own 10 s delivery timeout, so a slow callback is a retry, not a lost lease. */
export const CALLBACK_TIMEOUT_MS = 8_500;
const SUMMARY_CHARS = 200;
const AGENT_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const CHANNEL_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const GENERIC = "The agent wake webhook could not be changed. Try again in a minute.";

export class AgentWakeError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) { super(message); }
}

export type AgentWakeActor = { userId: string; workspaceId: string; organizationId: string };
export type AgentWakeDeps = {
  database: Database;
  keyring: EncryptionKeyring;
  relaycast: Pick<RelaycastClient, "createSubscription" | "deleteSubscription" | "getAgent" | "getMessage">;
  /** Control's public origin (and base path); Relaycast delivers to the receiver under it. */
  publicBaseUrl: string;
  /** Origins a callback may be on. Empty: the feature is off. */
  callbackOrigins: readonly string[];
  fetchImpl?: typeof fetch;
  now: () => Date;
};

type Row = {
  id: string;
  organization_id: string;
  workspace_id: string;
  relaycast_workspace_id: string;
  created_by: string;
  agent_name: string;
  agent_remote_id: string;
  channels: string[];
  callback_origin: string;
  callback_ciphertext: string;
  hook_secret_ciphertext: string;
  relaycast_subscription_ids: string[];
  status: "creating" | "active" | "cleanup";
  created_at: string | Date;
};

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function str(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

/** A whsec_ secret of 24 to 64 bytes, the size MCP Events subscribers use. */
function validSecret(value: unknown): value is string {
  if (typeof value !== "string" || !value.startsWith("whsec_")) return false;
  const encoded = value.slice("whsec_".length);
  if (!/^[A-Za-z0-9+/]{32,88}={0,2}$/.test(encoded)) return false;
  const bytes = Buffer.from(encoded, "base64").length;
  return bytes >= 24 && bytes <= 64;
}

/** The callback, or a refusal: https, no credentials, default port, on an allowed origin. */
export function parseCallbackUrl(value: unknown, origins: readonly string[]): URL {
  const refuse = () => new AgentWakeError(400, "invalid_callback",
    "url must be an https URL on an origin this install allows (SELFHOST_AGENT_WAKE_CALLBACK_ORIGINS).");
  if (typeof value !== "string" || value.length > 2048) throw refuse();
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw refuse();
  }
  if (url.protocol !== "https:" || url.username || url.password || url.port || url.hash || !origins.includes(url.origin)) {
    throw refuse();
  }
  return url;
}

function parseCreate(body: unknown, origins: readonly string[]) {
  const input = record(body);
  const unknown = Object.keys(input).filter(key => !["agent", "url", "secret", "channels"].includes(key));
  if (unknown.length) throw new AgentWakeError(400, "invalid_request", `Unknown field: ${unknown[0]}.`);
  const agent = typeof input.agent === "string" ? input.agent.trim().replace(/^@/, "") : "";
  if (!AGENT_NAME.test(agent)) throw new AgentWakeError(400, "invalid_agent", "agent must be a Relay agent name.");
  const url = parseCallbackUrl(input.url, origins);
  if (!validSecret(input.secret)) {
    throw new AgentWakeError(400, "invalid_secret", "secret must be whsec_ followed by base64 of 24 to 64 bytes.");
  }
  const rawChannels = input.channels === undefined ? [] : input.channels;
  if (!Array.isArray(rawChannels) || rawChannels.length > MAX_CHANNELS) {
    throw new AgentWakeError(400, "invalid_channels", `channels must be a list of at most ${MAX_CHANNELS} channel names.`);
  }
  const channels = [...new Set(rawChannels.map(channel => typeof channel === "string" ? channel.trim().replace(/^#/, "") : ""))];
  if (channels.some(channel => !CHANNEL_NAME.test(channel))) {
    throw new AgentWakeError(400, "invalid_channels", "Each channel must be a Relay channel name.");
  }
  return { agent, url: url.href, origin: url.origin, secret: input.secret, channels };
}

/** A current owner or admin of the workspace's organization, re-read on every call. */
async function requireAdmin(executor: SqlExecutor, actor: AgentWakeActor): Promise<{ relaycastWorkspaceId: string; key: string }> {
  const row = (await executor.query<{ role: string; relaycast_workspace_id: string | null; relaycast_api_key_ciphertext: string | null }>(
    `SELECT m.role, w.relaycast_workspace_id, w.relaycast_api_key_ciphertext FROM workspaces w
       JOIN organization_memberships m ON m.organization_id = w.organization_id AND m.user_id = $3
      WHERE w.id = $1 AND w.organization_id = $2`,
    [actor.workspaceId, actor.organizationId, actor.userId],
  )).rows[0];
  if (row?.role !== "owner" && row?.role !== "admin") {
    throw new AgentWakeError(403, "forbidden", "Only current owners and admins can manage agent wake webhooks.");
  }
  if (!row.relaycast_workspace_id || !row.relaycast_api_key_ciphertext) {
    throw new AgentWakeError(409, "relay_unavailable", "This workspace has no Relay workspace.");
  }
  return { relaycastWorkspaceId: row.relaycast_workspace_id, key: row.relaycast_api_key_ciphertext };
}

function view(deps: AgentWakeDeps, row: Row) {
  const callback = JSON.parse(decryptSecret(row.callback_ciphertext, deps.keyring)) as { url: string };
  return {
    id: row.id,
    agent: row.agent_name,
    channels: row.channels,
    url: callback.url,
    status: row.status,
    created_by: row.created_by,
    created_at: new Date(row.created_at).toISOString(),
  };
}

export function relayEventsUrl(deps: Pick<AgentWakeDeps, "publicBaseUrl">, id: string): string {
  return `${deps.publicBaseUrl.replace(/\/+$/, "")}/api/v1/agent-wake/relay-events/${id}`;
}

/**
 * The Relaycast subscriptions one webhook needs: its DMs and thread replies
 * (by recipient, name or immutable id), its @mentions and each chosen channel.
 * The receiver checks the immutable id again on every delivery.
 */
function subscriptionsFor(agent: string, agentId: string, channels: readonly string[]) {
  return [
    { events: ["dm.received", "thread.reply"], filter: { recipients: [agent, agentId] } },
    { events: ["message.created"], filter: { mentions: agent } },
    ...channels.map(channel => ({ events: ["message.created", "thread.reply"], filter: { channel } })),
  ];
}

export async function listAgentWakeWebhooks(deps: AgentWakeDeps, actor: AgentWakeActor, includeTiming = false) {
  await requireAdmin(deps.database, actor);
  const rows = (await deps.database.query<Row>(
    "SELECT * FROM agent_wake_webhooks WHERE workspace_id = $1 AND organization_id = $2 ORDER BY created_at, id",
    [actor.workspaceId, actor.organizationId])).rows;
  const recent = includeTiming && rows.length ? (await deps.database.query<CallbackTimes & { webhook_id: string; event_id: string }>(
    `SELECT t.webhook_id,t.event_id,t.callback_started_at,t.callback_accepted_at
       FROM agent_wake_webhooks w CROSS JOIN LATERAL (
         SELECT * FROM agent_wake_delivery_timing WHERE webhook_id=w.id ORDER BY callback_started_at DESC LIMIT 50
       ) t WHERE w.workspace_id=$1 AND w.organization_id=$2 ORDER BY t.callback_started_at DESC`,
    [actor.workspaceId, actor.organizationId])).rows : [];
  return { webhooks: rows.map(row => ({ ...view(deps, row),
    ...(includeTiming && { deliveries: recent.filter(item => item.webhook_id === row.id).map(item => ({
      eventId: item.event_id, ...timingFields(true, "webhook", item.callback_started_at, item.callback_accepted_at) })) }) })) };
}

export async function createAgentWakeWebhook(deps: AgentWakeDeps, actor: AgentWakeActor, body: unknown) {
  const input = parseCreate(body, deps.callbackOrigins);
  const relay = await requireAdmin(deps.database, actor);
  const key = decryptSecret(relay.key, deps.keyring);
  let agent: Awaited<ReturnType<AgentWakeDeps["relaycast"]["getAgent"]>>;
  try {
    agent = await deps.relaycast.getAgent(key, input.agent);
  } catch {
    throw new AgentWakeError(502, "relay_unavailable", "Relay could not be reached to check the agent. Try again.");
  }
  if (!agent || agent.name !== input.agent || !agent.id) {
    throw new AgentWakeError(404, "unknown_agent", "No Relay agent with that name in this workspace.");
  }
  const agentId = agent.id;
  const id = randomUUID();
  const hookSecret = `whsec_${randomBytes(32).toString("base64")}`;
  const now = deps.now();
  await deps.database.transaction(async tx => {
    // Serialize creates per workspace so the cap holds under concurrency.
    await tx.query("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE", [actor.workspaceId]);
    const count = (await tx.query<{ count: number }>(
      "SELECT count(*)::int AS count FROM agent_wake_webhooks WHERE workspace_id = $1", [actor.workspaceId])).rows[0]!.count;
    if (count >= MAX_WEBHOOKS_PER_WORKSPACE) {
      throw new AgentWakeError(409, "limit_reached", `A workspace can have at most ${MAX_WEBHOOKS_PER_WORKSPACE} agent wake webhooks.`);
    }
    await tx.query(`INSERT INTO agent_wake_webhooks (id, organization_id, workspace_id, relaycast_workspace_id, created_by,
        agent_name, agent_remote_id, channels, callback_origin, callback_ciphertext, hook_secret_ciphertext, status, created_at)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'creating', $12)`,
    [id, actor.organizationId, actor.workspaceId, relay.relaycastWorkspaceId, actor.userId, input.agent, agentId, input.channels,
      input.origin, encryptSecret(JSON.stringify({ url: input.url, secret: input.secret }), deps.keyring.active),
      encryptSecret(hookSecret, deps.keyring.active), now]);
  });
  // Relaycast calls happen outside any transaction. Each subscription id is
  // recorded as soon as Relaycast returns it, so a restart or a failed
  // rollback leaves a row a delete can finish cleaning up.
  try {
    for (const subscription of subscriptionsFor(input.agent, agentId, input.channels)) {
      const made = await deps.relaycast.createSubscription(key, { ...subscription, url: relayEventsUrl(deps, id), secret: hookSecret });
      const recorded = await deps.database.query(`UPDATE agent_wake_webhooks
        SET relaycast_subscription_ids = array_append(relaycast_subscription_ids, $2) WHERE id = $1 RETURNING id`, [id, made]);
      if (!recorded.rows.length) {
        await deps.relaycast.deleteSubscription(key, made).catch(() => {});
        throw new Error("removed");
      }
    }
    const activated = await deps.database.query(
      "UPDATE agent_wake_webhooks SET status = 'active' WHERE id = $1 AND status = 'creating' RETURNING id", [id]);
    // A concurrent delete moved the row to cleanup (or removed it): this create did not succeed.
    if (!activated.rows.length) throw new Error("removed");
  } catch {
    await removeSubscriptions(deps, key, id);
    throw new AgentWakeError(502, "relay_subscription_failed", "Relay could not create the subscriptions for this webhook. Try again.");
  }
  return { id, agent: input.agent, channels: input.channels, url: input.url, status: "active", created_at: now.toISOString() };
}

/**
 * Deletes a webhook's recorded Relaycast subscriptions one by one, forgetting
 * each as it goes. When all are gone the row is removed; otherwise the row is
 * kept in `cleanup` with the ids left, so a later delete can retry. True when
 * the row is gone.
 */
async function removeSubscriptions(deps: AgentWakeDeps, key: string, id: string): Promise<boolean> {
  const row = (await deps.database.query<{ relaycast_subscription_ids: string[] }>(
    "UPDATE agent_wake_webhooks SET status = 'cleanup' WHERE id = $1 RETURNING relaycast_subscription_ids", [id])).rows[0];
  if (!row) return true;
  for (const subscription of row.relaycast_subscription_ids) {
    try {
      await deps.relaycast.deleteSubscription(key, subscription);
    } catch {
      continue;
    }
    await deps.database.query(`UPDATE agent_wake_webhooks
      SET relaycast_subscription_ids = array_remove(relaycast_subscription_ids, $2) WHERE id = $1`, [id, subscription]);
  }
  const removed = await deps.database.query(
    "DELETE FROM agent_wake_webhooks WHERE id = $1 AND cardinality(relaycast_subscription_ids) = 0 RETURNING id", [id]);
  return removed.rows.length > 0;
}

export async function deleteAgentWakeWebhook(deps: AgentWakeDeps, actor: AgentWakeActor, id: string) {
  if (!UUID.test(id)) throw new AgentWakeError(404, "not_found", "No agent wake webhook with that id.");
  const relay = await requireAdmin(deps.database, actor);
  const row = (await deps.database.query<Row>(
    "SELECT * FROM agent_wake_webhooks WHERE id = $1 AND workspace_id = $2 AND organization_id = $3",
    [id, actor.workspaceId, actor.organizationId])).rows[0];
  if (!row) throw new AgentWakeError(404, "not_found", "No agent wake webhook with that id.");
  // The subscriptions live on the Relaycast workspace they were made on. After
  // a rebind Control no longer holds that key, so it can only forget them.
  if (row.relaycast_workspace_id !== relay.relaycastWorkspaceId) {
    await deps.database.query("DELETE FROM agent_wake_webhooks WHERE id = $1", [id]);
    return { id, deleted: true, relaycast_subscriptions_left: row.relaycast_subscription_ids.length };
  }
  if (!await removeSubscriptions(deps, decryptSecret(relay.key, deps.keyring), id)) {
    throw new AgentWakeError(502, "relay_subscription_failed", GENERIC);
  }
  return { id, deleted: true };
}

export type RelayEventResult = { status: number; body: Record<string, unknown> };

function truncate(text: string): string {
  const chars = [...text];
  return chars.length <= SUMMARY_CHARS ? text : `${chars.slice(0, SUMMARY_CHARS - 1).join("")}…`;
}

/** The fields of one Relaycast delivery this module reads. */
function deliveryOf(event: Record<string, unknown>) {
  const data = record(event.data);
  const inner = Object.keys(record(data.message)).length ? record(data.message) : data;
  const channel = str(data.channel_name) ?? str(event.channel) ?? str(data.channel);
  return {
    type: str(event.type),
    data,
    inner,
    messageId: str(inner.id) ?? str(data.id),
    from: str(data.from_name) ?? str(inner.agent_name) ?? str(data.agent_name),
    senderId: str(inner.agent_id) ?? str(data.agent_id) ?? str(data.from_agent_id),
    text: str(inner.text) ?? str(data.text) ?? "",
    channel: channel?.replace(/^#/, "") ?? null,
    threadId: str(data.thread_id) ?? str(data.parent_id),
  };
}

/** A Relaycast recipient object ({agent_id, agent_name, delivery_id}); name/id are accepted too. Id wins when present. */
function recipientMatches(recipient: Record<string, unknown>, row: Pick<Row, "agent_name" | "agent_remote_id">): boolean {
  const id = str(recipient.agent_id) ?? str(recipient.id);
  if (id) return id === row.agent_remote_id;
  return (str(recipient.agent_name) ?? str(recipient.name)) === row.agent_name;
}

function mentions(agent: string, text: string): boolean {
  return new RegExp(`@${agent.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=[._-]*(?:$|[^A-Za-z0-9._-]))`).test(text);
}

/**
 * Whether a delivery names this agent as a recipient. The webhook is bound to
 * the agent's immutable id: when Relaycast names recipients by id, only that
 * id counts, since a name (data.to or a recipient's agent_name) can belong to
 * a later agent that reused it. Name matching is for deliveries without ids.
 */
function addressedTo(row: Pick<Row, "agent_name" | "agent_remote_id">, data: Record<string, unknown>): boolean {
  const recipients = Array.isArray(data.recipients) ? data.recipients : [];
  const recipientIds = recipients.flatMap(recipient => {
    const id = str(record(recipient).agent_id) ?? str(record(recipient).id);
    return id ? [id] : [];
  });
  return recipientIds.length > 0
    ? recipientIds.includes(row.agent_remote_id) || recipients.includes(row.agent_remote_id)
    : data.to === row.agent_name || recipients.some(recipient => recipient === row.agent_name
      || recipient === row.agent_remote_id || recipientMatches(record(recipient), row));
}

/**
 * A thread reply inside a DM or group DM. Relaycast's webhook sends these as
 * thread.reply on the conversation's own channel (dm-<pair> or group-dm-<id>)
 * with its conversation_id; that id, not the channel name, marks a DM, since a
 * user channel may also be named dm-* and lists every member as a recipient.
 * It wakes the agent only as a DM addressed to it, and needs no parent lookup.
 */
function dmThreadReply(delivery: ReturnType<typeof deliveryOf>): boolean {
  return delivery.type === "thread.reply" && (!delivery.channel || str(delivery.data.conversation_id) !== null);
}

/**
 * Whether the receiver must look up a channel thread reply's parent: the
 * reply is in a channel the webhook does not list and does not mention the
 * agent, so it is for the agent only when the agent wrote the parent.
 */
export function needsThreadParent(row: Pick<Row, "agent_name" | "agent_remote_id" | "channels">, event: Record<string, unknown>): string | null {
  const delivery = deliveryOf(event);
  if (dmThreadReply(delivery)) return null;
  return delivery.type === "thread.reply" && delivery.channel && delivery.threadId
    && !row.channels.includes(delivery.channel) && !mentions(row.agent_name, delivery.text) ? delivery.threadId : null;
}

/**
 * The MCP Events event for one Relaycast delivery, or null when it is not for
 * this webhook: a DM or DM thread reply to the agent is relay.message; an
 * @mention of the agent, a reply in a thread the agent started (parentByAgent,
 * resolved by the receiver), or a post or thread reply in a chosen channel is
 * relay.channel_message. The agent's own messages never wake it.
 */
export function wakeEventFor(row: Pick<Row, "id" | "agent_name" | "agent_remote_id" | "channels">, event: Record<string, unknown>,
  now: Date, parentByAgent = false) {
  const delivery = deliveryOf(event);
  const { type, data, inner, messageId, from, senderId, text, channel, threadId } = delivery;
  if (!type || !messageId || !/^[A-Za-z0-9_-]{1,128}$/.test(messageId)) return null;
  // from_name can be a display name; the sender's agent name and id are checked too.
  if (from === row.agent_name || inner.agent_name === row.agent_name || data.agent_name === row.agent_name
    || senderId === row.agent_remote_id) return null;
  const toAgent = addressedTo(row, data);
  const mentioned = mentions(row.agent_name, text);
  const conversationId = str(data.conversation_id);
  const chosen = channel !== null && row.channels.includes(channel);
  let name: typeof DM_EVENT | typeof CHANNEL_EVENT;
  let addressed: "mention" | "thread" | "channel" | null = null;
  const dmThread = dmThreadReply(delivery);
  // A DM thread reply is a DM or nothing: never a channel message by mention,
  // a listed channel or a parent, so a foreign recipient id cannot fall through.
  if (dmThread && !toAgent) return null;
  if ((type === "dm.received" || dmThread) && toAgent) name = DM_EVENT;
  else if ((type === "message.created" || type === "thread.reply") && channel
    && (mentioned || chosen || (type === "thread.reply" && parentByAgent))) {
    name = CHANNEL_EVENT;
    addressed = mentioned ? "mention" : type === "thread.reply" && parentByAgent ? "thread" : "channel";
  } else return null;
  const eventId = `evt_${createHash("sha256").update(JSON.stringify([row.id, name, messageId])).digest("hex").slice(0, 32)}`;
  const createdAt = str(data.created_at) ?? str(inner.created_at);
  const timestamp = createdAt && !Number.isNaN(Date.parse(createdAt)) ? new Date(createdAt).toISOString() : now.toISOString();
  return {
    eventId, name, timestamp, cursor: eventId,
    data: {
      messageId, agent: row.agent_name, from, summary: truncate(text),
      ...(name === DM_EVENT ? { conversationId, threadId } : { channel, threadId, addressed }),
    },
  };
}

/**
 * Relaycast's delivery for one webhook, signed with the whsec_ secret minted
 * at create. A matching message is forwarded to the callback; Relaycast
 * retries a 503.
 */
export async function receiveRelayEvent(
  deps: AgentWakeDeps,
  id: string,
  headers: { id: string | null; timestamp: string | null; signature: string | null },
  rawBody: string,
): Promise<RelayEventResult> {
  if (!UUID.test(id)) return { status: 410, body: { ok: false } };
  const row = (await deps.database.query<Row>("SELECT * FROM agent_wake_webhooks WHERE id = $1", [id])).rows[0];
  if (!row) return { status: 410, body: { ok: false } };
  const now = deps.now();
  if (!verifyWebhook(decryptSecret(row.hook_secret_ciphertext, deps.keyring), headers, rawBody, Math.floor(now.getTime() / 1000))) {
    return { status: 401, body: { ok: false } };
  }
  let event: Record<string, unknown>;
  try {
    event = record(JSON.parse(rawBody));
  } catch {
    return { status: 400, body: { ok: false } };
  }
  // Only a fully created webhook delivers. Still the same Relay workspace,
  // still created by a current owner or admin, still an allowed origin.
  if (row.status !== "active") return { status: 410, body: { ok: false } };
  const workspace = (await deps.database.query<{ relaycast_api_key_ciphertext: string }>(`SELECT w.relaycast_api_key_ciphertext
      FROM workspaces w
      JOIN organization_memberships m ON m.organization_id = w.organization_id AND m.user_id = $3 AND m.role IN ('owner', 'admin')
     WHERE w.id = $1 AND w.organization_id = $2 AND w.relaycast_workspace_id = $4 AND w.relaycast_api_key_ciphertext IS NOT NULL`,
  [row.workspace_id, row.organization_id, row.created_by, row.relaycast_workspace_id])).rows[0];
  if (!workspace || !deps.callbackOrigins.includes(row.callback_origin)) return { status: 410, body: { ok: false } };
  const key = decryptSecret(workspace.relaycast_api_key_ciphertext, deps.keyring);
  let parentByAgent = false;
  const parentId = needsThreadParent(row, event);
  try {
    if (parentId) {
      const parent = await deps.relaycast.getMessage(key, parentId);
      parentByAgent = Boolean(parent && (parent.agentId ? parent.agentId === row.agent_remote_id : parent.agentName === row.agent_name));
    }
    const wake = wakeEventFor(row, event, now, parentByAgent);
    if (!wake) return { status: 200, body: { ok: true, delivered: false } };
    // The webhook belongs to the agent it was made for, not to its name: a
    // later agent that took the name is never woken.
    const agent = await deps.relaycast.getAgent(key, row.agent_name);
    if (!agent || agent.id !== row.agent_remote_id) return { status: 200, body: { ok: true, delivered: false, agent_changed: true } };
    return await forward(deps, row, wake, now);
  } catch {
    // Relaycast unreachable while checking: Relaycast retries.
    return { status: 503, body: { ok: false, retry: true } };
  }
}

async function forward(deps: AgentWakeDeps, row: Row, wake: NonNullable<ReturnType<typeof wakeEventFor>>, now: Date): Promise<RelayEventResult> {
  const callback = JSON.parse(decryptSecret(row.callback_ciphertext, deps.keyring)) as { url: string; secret: string };
  const body = JSON.stringify(wake);
  const timestamp = Math.floor(now.getTime() / 1000);
  const startedAt = deps.now();
  let acceptedAt: Date | null = null;
  try {
    const response = await (deps.fetchImpl ?? fetch)(callback.url, {
      method: "POST", redirect: "error", body, signal: AbortSignal.timeout(CALLBACK_TIMEOUT_MS),
      headers: {
        "content-type": "application/json",
        "webhook-id": wake.eventId,
        "webhook-timestamp": String(timestamp),
        "webhook-signature": signWebhook(callback.secret, wake.eventId, timestamp, body),
      },
    });
    if (response.ok) acceptedAt = deps.now();
    await response.body?.cancel().catch(() => {});
    if (response.ok) return { status: 200, body: { ok: true, delivered: true } };
    // A callback that refuses for good is not retried; anything else is.
    if (response.status >= 400 && response.status < 500 && response.status !== 408 && response.status !== 429) {
      return { status: 200, body: { ok: true, delivered: false, refused: response.status } };
    }
  } catch {
    // Timeout or network failure: retried below.
  } finally {
    // A duplicate or failed retry must never replace an accepted attempt.
    // Give the normal write a chance to commit before returning. A slow
    // insert can finish in the background without forcing another wake.
    const recorded = deps.database.query(`INSERT INTO agent_wake_delivery_timing(webhook_id,event_id,callback_started_at,callback_accepted_at)
      VALUES ($1,$2,$3,$4) ON CONFLICT (webhook_id,event_id) DO UPDATE SET
        callback_started_at=excluded.callback_started_at,callback_accepted_at=excluded.callback_accepted_at
      WHERE agent_wake_delivery_timing.callback_accepted_at IS NULL AND
        (excluded.callback_accepted_at IS NOT NULL OR excluded.callback_started_at>agent_wake_delivery_timing.callback_started_at)`,
    [row.id, wake.eventId, startedAt, acceptedAt]).catch(() => console.warn("[agent-wake] delivery timing unavailable"));
    await Promise.race([recorded, delay(100, undefined, { ref: false })]);
  }
  return { status: 503, body: { ok: false, retry: true } };
}
