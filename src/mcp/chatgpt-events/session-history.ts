import { createHash, randomUUID } from "node:crypto";
import { drainBody } from "../../drain-body.js";
import type { PushSessionFactory } from "../../amp/history.js";
import { scrubText } from "../../telemetry/technical-foul-scrub.js";
import type { Database } from "../../database.js";

/** Relay-only pilot. No caller-supplied tenant or general ChatGPT transcript. */
export type HistoryOwner = { grantId: string; userId: string; organizationId: string; workspaceId: string };
export type RelayHistoryMessage = { id: string; text: string; at: string | null; direction: "sent" | "received" };
export type RelayHistoryRecord = Record<string, unknown> & { eventId: string; sessionId: string; content: string };
const hash = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const object = (value: unknown): Record<string, unknown> => value && typeof value === "object" && !Array.isArray(value)
  ? value as Record<string, unknown> : {};
const text = (value: unknown) => typeof value === "string" ? value : null;
const RELAY_TOOLS = new Set(["send_relay_message", "get_event", "get_recent_events", "read_relay_conversation",
  "list_relay_agents", "relay_events_status", "use_relay_identity", "list_relay_identities", "release_relay_identity"]);
const MAX_TEXT = 16_384;

/** Bound before scrubbing; omit URLs entirely (they can be bearer capabilities). */
export function historyText(value: string): string {
  const scrubbed = scrubText(value.slice(0, 262_144).replace(/(?:[a-z][a-z0-9+.-]*:\/\/|(?:data|mailto|blob):)[^\s<>"']+/giu, "[link omitted]"));
  const bytes = Buffer.from(scrubbed);
  if (bytes.length <= MAX_TEXT) return scrubbed;
  let end = MAX_TEXT;
  while ((bytes[end]! & 0xc0) === 0x80) end--;
  return bytes.subarray(0, end).toString("utf8");
}

/** One native Relay message has one identity across callback/tool overlap and days. */
export function messageRecord(owner: HistoryOwner, message: RelayHistoryMessage): RelayHistoryRecord | null {
  const at = message.at ? new Date(message.at) : null;
  if (!message.id || (at && !Number.isFinite(at.getTime())) || (!at && message.direction === "received")) return null;
  const connection = hash(["relay-events-session", owner.grantId]).slice(0, 24);
  // Preserve daily session/retention boundaries. A receipt without native
  // time gets a source-keyed session, so retry time cannot move its identity.
  const partition = at ? at.toISOString().slice(0, 10) : `sent-${hash(message.id).slice(0, 16)}`;
  return { v: 1, lens: "history", source: "chatgpt", sessionId: `chatgpt-${connection}-${partition}`,
    eventId: `relay-message:${hash([owner.workspaceId, owner.grantId, message.direction, message.id])}`,
    kind: message.direction === "sent" ? "assistant" : "user", type: "relay_message",
    actorRole: message.direction === "sent" ? "assistant" : "user", ...(at ? { ts: at.toISOString() } : {}),
    taskTitle: "ChatGPT · Agent Relay", content: historyText(message.text),
    record: { connector: "chatgpt", direction: message.direction, sourceId: hash(message.id) } };
}

/** Only native Relay message fields are read; provider events and identity checks are excluded. */
export function eventMessage(value: unknown): RelayHistoryMessage | null {
  const event = object(value), data = object(event.data), detail = object(event.detail);
  if (event.name !== "relay.message" || data.identityCheck || data.shepherdWake || data.owner_approval != null
    || data.channel != null || data.channelId != null) return null;
  const id = text(data.messageId), body = text(detail.text) ?? text(data.text) ?? text(event.text);
  const at = text(event.timestamp);
  return id && body && at ? { id, text: body, at, direction: "received" } : null;
}

/** Tool activity stores name, status and duration only; never arbitrary arguments/results. */
export function toolRecords(owner: HistoryOwner, tool: string, args: Record<string, unknown>,
  response: Record<string, unknown>, startedAt: Date, finishedAt: Date): RelayHistoryRecord[] {
  if (!RELAY_TOOLS.has(tool)) return [];
  const result = object(response.result), data = object(result.structuredContent);
  const failed = Boolean(response.error) || result.isError === true;
  const messages: RelayHistoryMessage[] = [];
  if (!failed && tool === "send_relay_message") {
    const id = text(data.message_id) ?? text(data.messageId) ?? text(data.id);
    const body = text(args.text);
    if (id && body) messages.push({ id, text: body, at: text(data.created_at), direction: "sent" });
  }
  if (!failed && tool === "get_event") {
    const message = eventMessage(data);
    if (message) messages.push(message);
  }
  if (!failed && tool === "get_recent_events") {
    for (const event of Array.isArray(data.events) ? data.events.slice(0, 100) : []) {
      const message = eventMessage(event);
      if (message) messages.push(message);
    }
  }
  const records = messages.map(message => messageRecord(owner, message)).filter((r): r is RelayHistoryRecord => r !== null);
  const callId = randomUUID();
  const connection = hash(["relay-events-session", owner.grantId]).slice(0, 24);
  records.push({ v: 1, lens: "history", source: "chatgpt",
    sessionId: `chatgpt-${connection}-${startedAt.toISOString().slice(0, 10)}`, eventId: `relay-tool:${callId}`,
    kind: "tool_result", type: "tool_result", actorRole: "tool_result", toolName: tool,
    ts: finishedAt.toISOString(), taskTitle: "ChatGPT · Agent Relay", content: `${tool}: ${failed ? "error" : "ok"}`,
    toolStatus: failed ? "error" : "ok", durationMs: Math.max(0, finishedAt.getTime() - startedAt.getTime()),
    record: { status: failed ? "error" : "ok", durationMs: Math.max(0, finishedAt.getTime() - startedAt.getTime()) } });
  return records;
}

/** Bound non-HTTP admission work too; a late result cannot start an upload. */
async function withinBudget<T>(signal: AbortSignal, run: () => Promise<T>): Promise<T> {
  signal.throwIfAborted();
  let abort: () => void = () => {};
  const stopped = new Promise<never>((_resolve, reject) => {
    abort = () => reject(signal.reason);
    signal.addEventListener("abort", abort, { once: true });
  });
  try { return await Promise.race([run(), stopped]); }
  finally { signal.removeEventListener("abort", abort); }
}

export type HistoryOutcome = "recorded" | "disabled" | "push_session_unavailable" | "unauthorized" | "failed";

/**
 * Same injected push-session seam as Amp. Production has no background push
 * authority today; absent authority never falls back to a person/service key.
 * The factory must enforce current membership, capture policy and origin.
 */
export class ChatgptSessionHistory {
  private readonly pending = new Set<Promise<unknown>>();
  constructor(readonly options: {
    enabled(workspaceId: string): boolean;
    authorize(owner: HistoryOwner): Promise<boolean>;
    pushSession?: (scope: Parameters<PushSessionFactory>[0], signal?: AbortSignal) => ReturnType<PushSessionFactory>;
    fetchImpl?: typeof fetch;
  }) {}

  readiness(workspaceId: string) {
    return !this.options.enabled(workspaceId) ? "disabled" : this.options.pushSession ? "configured" : "push_session_unavailable";
  }

  async defer(owner: HistoryOwner, records: RelayHistoryRecord[]) {
    while (this.pending.size >= 100) await Promise.race(this.pending);
    const work = this.record(owner, records).then(outcome => {
      if (outcome === "failed") console.warn("[chatgpt-history] upload failed");
    }).finally(() => this.pending.delete(work));
    this.pending.add(work);
    await work;
  }

  async drain() { await Promise.allSettled([...this.pending]); }

  async record(owner: HistoryOwner, records: RelayHistoryRecord[], work?: { deadline: number; signal: AbortSignal }): Promise<HistoryOutcome> {
    if (!records.length || !this.options.enabled(owner.workspaceId)) return "disabled";
    if (!this.options.pushSession) return "push_session_unavailable";
    const deadline = Math.min(Date.now() + 20_000, work?.deadline ?? Infinity);
    const remaining = deadline - Date.now();
    if (remaining <= 0 || work?.signal.aborted) return "failed";
    const signal = work ? AbortSignal.any([work.signal, AbortSignal.timeout(Math.ceil(remaining))]) : AbortSignal.timeout(Math.ceil(remaining));
    try {
      if (!await withinBudget(signal, () => this.options.authorize(owner))) return "unauthorized";
      const session = await withinBudget(signal, () => this.options.pushSession!({ ...owner, bindingId: owner.grantId }, signal));
      if (!session) return "push_session_unavailable";
      const fetchImpl: typeof fetch = this.options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
      for (const request of deliveryRequests(owner, records)) {
        const body = JSON.stringify(request);
        let recorded = false;
        for (let attempt = 0; attempt < 2; attempt++) {
          // Re-check immediately before every write, including the retry.
          if (!this.options.enabled(owner.workspaceId) || !await withinBudget(signal, () => this.options.authorize(owner))) return "unauthorized";
          const remaining = deadline - Date.now();
          if (remaining <= 0) return "failed";
          const response = await fetchImpl(`${session.baseUrl.replace(/\/+$/u, "")}/v1/delivery/batches`, {
            method: "POST", redirect: "manual", signal: AbortSignal.any([signal, AbortSignal.timeout(Math.min(5_000, remaining))]),
            headers: { authorization: `Bearer ${session.accessToken}`, "content-type": "application/json" }, body,
          }).catch(() => new Response(null, { status: 503 }));
          if (!response.ok) {
            if (attempt === 0 && (response.status === 429 || response.status >= 500)) {
              await drainBody(response, "chatgpt-history-retry");
              continue;
            }
            await drainBody(response, "chatgpt-history");
            return "failed";
          }
          const receipt = object(await response.json().catch(() => null));
          const accepted = new Set(Array.isArray(receipt.acceptedRevisionIds) ? receipt.acceptedRevisionIds : []);
          if (receipt.batchId !== request.batch.batch_id || accepted.size !== request.batch.records.length
            || !request.batch.records.every(record => accepted.has(record.revision_id))) return "failed";
          recorded = true;
          break;
        }
        if (!recorded) return "failed";
      }
      return "recorded";
    } catch { return "failed"; }
    return "failed";
  }
}

/** Bound complete UTF-8 JSON requests, including escaped prose, below the edge's 2 MiB limit. */
export function deliveryRequests(owner: HistoryOwner, records: RelayHistoryRecord[]) {
  const chunks: RelayHistoryRecord[][] = [];
  let chunk: RelayHistoryRecord[] = [], bytes = 0;
  for (const record of records) {
    const size = Buffer.byteLength(JSON.stringify(deliveryRequest(owner, [record])));
    if (chunk.length && (chunk.length >= 500 || bytes + size > 1_500_000)) {
      chunks.push(chunk); chunk = []; bytes = 0;
    }
    chunk.push(record); bytes += size;
  }
  if (chunk.length) chunks.push(chunk);
  return chunks.map(chunk => deliveryRequest(owner, chunk));
}

/** Narrow projection of Cloud's relayhistory-delivery-v1 mapper, no legacy ingest writes. */
export function deliveryRequest(owner: HistoryOwner, records: RelayHistoryRecord[]) {
  const origin = "relay-events:chatgpt";
  const projected = [...new Map(records.map(record => [record.eventId, record])).values()].map(record => {
    const id = `chatgpt:${record.sessionId}:${record.eventId}`;
    const user = record.actorRole === "user";
    return { schema_version: 1, origin_id: origin, record_id: id, revision_id: `${id}:1`, revision: 1,
      kind: user ? "history" : "session_event", source: "chatgpt", session_id: record.sessionId, operation: "upsert",
      payload: { ...(typeof record.ts === "string" ? { ts_ms: Date.parse(record.ts) } : {}),
        source_event_id: record.eventId, envelope_type: record.type,
        ...(record.record ? { envelope_record_json: JSON.stringify(record.record) } : {}),
        ...(record.toolName ? { tool_name: record.toolName } : {}),
        ...(user ? { prompt: record.content } : { role: record.actorRole, text: record.content, message_id: record.eventId }) } };
  });
  return { protocolVersion: 1, batch: { schema_version: 1, origin_id: origin,
    batch_id: `relay-pilot:${hash([owner.workspaceId, owner.grantId, projected])}`, job_id: "cloud-history-sync",
    generation: 1, destination_id: "relayhistory", instance_id: origin,
    account_id: `relayhistory:${hash([owner.organizationId, owner.workspaceId])}`,
    mapping_version: "relayhistory-delivery-v1", records: projected } };
}

/** Admission is re-read at upload time; the caller cannot supply a different tenant. */
export function createChatgptSessionHistory(database: Database, workspaces: readonly string[],
  pushSession?: PushSessionFactory, fetchImpl?: typeof fetch) {
  return new ChatgptSessionHistory({
    enabled: workspaceId => workspaces.includes(workspaceId), pushSession, fetchImpl,
    authorize: async owner => (await database.query(`SELECT 1 FROM mcp_oauth_grants g
      JOIN workspaces w ON w.id = g.workspace_id AND w.organization_id = g.organization_id
      JOIN organization_memberships m ON m.user_id = g.user_id AND m.organization_id = g.organization_id
      WHERE g.id = $1 AND g.user_id = $2 AND g.organization_id = $3 AND g.workspace_id = $4
        AND g.revoked_at IS NULL AND g.chatgpt_events AND 'relay:events' = ANY(g.scopes)
        AND EXISTS (SELECT 1 FROM mcp_oauth_sessions s WHERE s.grant_id = g.id AND s.token_family_id = g.token_family_id
          AND s.revoked_at IS NULL AND s.refresh_token_expires_at > now())`,
    [owner.grantId, owner.userId, owner.organizationId, owner.workspaceId])).rows.length > 0,
  });
}
