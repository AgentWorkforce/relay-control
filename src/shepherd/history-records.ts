import { createHash, randomUUID } from "node:crypto";
import { redactShareText } from "../sessions/share-egress.js";
import { scrubText } from "../telemetry/technical-foul-scrub.js";
import type { ShepherdBinding } from "./bindings.js";

/** Derived from the authorized primary pin, never from a host session or tool arguments. */
export type HistoryOwner = Pick<ShepherdBinding,
  "workspaceId" | "userId" | "grantId" | "participantId" | "identityId" | "agentName" | "repoId"
> & { organizationId: string };

const tools = new Set([
  "send_relay_message", "get_relay_message_status", "get_event", "get_recent_events",
  "list_relay_agents", "get_relay_agent_card", "relay_events_status",
  "shepherd_status", "shepherd_ledger", "shepherd_memory", "shepherd_worker", "shepherd_report",
  "shepherd_evidence", "shepherd_changes", "shepherd_github",
]);
type Metadata = { type: "tool_result"; actorRole: "tool_result"; toolName: string; toolStatus: "ok" | "error"; durationMs: number };
type Prose = { type: "relay_message"; actorRole: "user" | "assistant" }
  | { type: "shepherd_handoff" | "shepherd_decision"; actorRole: "assistant" };
export type RelayHistoryRecord = {
  eventId: string; sessionId: string; ts: string; content: string;
} & (Metadata | Prose);

const hash = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const object = (v: unknown): Record<string, unknown> =>
  v && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : {};
const present = (v: unknown): v is string => typeof v === "string" && !!v.trim() && v.length <= 512;
const origin = "relay-events:chatgpt";

function bindingKey(owner: HistoryOwner): string {
  return "chatgpt-" + hash([origin, owner.organizationId, owner.workspaceId, owner.userId,
    owner.grantId, owner.participantId, owner.identityId, owner.repoId]);
}

// Rotate at UTC midnight to bound the canonical manifest of long-lived chats.
// Message and note deduplication keys deliberately span those windows.
export function historySessionId(owner: HistoryOwner, at: Date): string {
  return "chatgpt-" + hash([bindingKey(owner), at.toISOString().slice(0, 10)]);
}

function identity(owner: HistoryOwner, kind: string, key: string, at: Date) {
  const sessionId = historySessionId(owner, at);
  return { sessionId, eventId: "relay-" + kind + ":" + hash([bindingKey(owner), kind, key]), ts: at.toISOString() };
}

/** URLs can be bearer capabilities. Do not truncate in the middle of a
 * credential before scrubbing. Cap the final text on a UTF-8 boundary. */
export function historyText(value: string): string {
  if (value.length > 262_144 || /\[(?:delegate|owner) approval\b|\b(?:apq|huq)_[a-z0-9]{8,}|\bowner_approval\b/i.test(value)) {
    return "[content omitted]";
  }
  const plain = value.replace(/\b(?:[a-z][a-z0-9+.-]{0,31}:\/\/|(?:data|mailto|blob):)[^\s<>"']+/giu, "[link omitted]")
    .replace(/\bsh_hb_[a-zA-Z0-9_-]+/g, "[credential]").replaceAll("\0", "");
  const bytes = Buffer.from(scrubText(redactShareText(plain)));
  let end = Math.min(bytes.length, 16_384);
  while (end < bytes.length && (bytes[end]! & 0xc0) === 0x80) end--;
  return bytes.subarray(0, end).toString("utf8");
}

/** Ingress must set trustedSender itself after checking the immutable sender
 * in this workspace and locking the recipient binding. Never map raw webhooks. */
export function eventRecord(owner: HistoryOwner, event: unknown): RelayHistoryRecord | null {
  const e = object(event), d = object(e.data);
  if (e.name !== "relay.message" || e.trustedSender !== true || d.agent !== owner.agentName
    || d.identityCheck || d.shepherdWake || d.channel != null || d.channelId != null || d.owner_approval != null
    || !present(d.messageId) || !present(d.senderAgentId) || typeof d.text !== "string" || !d.text.trim()
    || typeof e.timestamp !== "string" || !Number.isFinite(Date.parse(e.timestamp))) return null;
  return { ...identity(owner, "received", d.messageId, new Date(e.timestamp)),
    type: "relay_message", actorRole: "user", content: historyText(d.text) };
}

/** includeDm is a server decision after verifying the pinned original event,
 * reply consent, sender and recipient. Normal sends retain receipt metadata
 * only. Incoming DMs are captured at ingress, never from a tool read. */
export function toolRecords(owner: HistoryOwner, tool: string, args: Record<string, unknown>,
  response: unknown, startedAt: Date, finishedAt: Date, includeDm = false): RelayHistoryRecord[] {
  if (!tools.has(tool) || !Number.isFinite(+startedAt) || !Number.isFinite(+finishedAt)) return [];
  const envelope = object(response), result = object(envelope.result), data = object(result.structuredContent);
  const failed = envelope.error != null || result.isError === true || !Object.keys(result).length;
  let key: string = randomUUID();
  if (tool === "send_relay_message") {
    if (failed || args.owner_approval != null || args.as_person || data.from !== owner.agentName
      || !present(data.message_id) || !present(data.to)
      || (data.delivery !== "queued_unconfirmed" && data.delivery !== "queued_offline")) return [];
    key = data.message_id;
    if (includeDm === true && args.as === owner.agentName && typeof args.to === "string" && args.to.trim() === data.to
      && typeof args.automatic_event_id === "string" && /^evt_[a-f0-9]{32}$/.test(args.automatic_event_id)
      && typeof args.reply_to === "string" && /^\d{1,30}$/.test(args.reply_to)
      && typeof args.text === "string" && args.text.trim()) {
      return [{ ...identity(owner, "sent", key, finishedAt), type: "relay_message",
        actorRole: "assistant", content: historyText(args.text.trim()) }];
    }
  }
  // JSON-RPC IDs are caller-controlled and repeat across transport sessions.
  // Generate metadata IDs once at capture. Delivery retries reuse this record.
  const status = failed ? "error" : "ok";
  return [{ ...identity(owner, tool === "send_relay_message" ? "sent" : "tool", key, finishedAt),
    type: "tool_result", actorRole: "tool_result", toolName: tool, toolStatus: status,
    durationMs: Math.max(0, +finishedAt - +startedAt), content: tool + ": " + status }];
}

export function noteRecord(owner: HistoryOwner, kind: "handoff" | "decision", text: string,
  idempotencyKey: string, at: Date): RelayHistoryRecord {
  if ((kind !== "handoff" && kind !== "decision") || !present(idempotencyKey) || !text.trim()) {
    throw new Error("Invalid history note");
  }
  return { ...identity(owner, "note", idempotencyKey, at), type: kind === "handoff" ? "shepherd_handoff" : "shepherd_decision",
    actorRole: "assistant", content: historyText(text) };
}

/** Map only the fixed History delivery fields, never spread persisted JSON.
 * First capture wins on retries of the same native message or note key. */
export function deliveryRequest(owner: HistoryOwner, records: readonly RelayHistoryRecord[]) {
  const sessionId = records[0]?.sessionId;
  const seen = new Set<string>();
  const projected = [];
  for (const record of records) {
    if (!/^relay-(?:received|sent|tool|note):[a-f0-9]{64}$/.test(record.eventId)
      || !Number.isFinite(Date.parse(record.ts)) || record.sessionId !== historySessionId(owner, new Date(record.ts))) throw new Error("Invalid history record binding");
    if (seen.has(record.eventId)) continue;
    if (seen.size) throw new Error("Invalid history batch size");
    seen.add(record.eventId);
    if (!sessionId) throw new Error("Invalid history record binding");
    const id = "chatgpt:" + sessionId + ":" + record.eventId;
    const user = record.actorRole === "user";
    const meta = record.type === "tool_result";
    if (meta && !tools.has(record.toolName)) throw new Error("Invalid history tool");
    const details = meta ? { status: record.toolStatus, durationMs: record.durationMs }
      : { connector: "chatgpt", direction: user ? "received" : record.type === "relay_message" ? "sent" : "note" };
    projected.push({ schema_version: 1, origin_id: origin, record_id: id, revision_id: id + ":1", revision: 1,
      kind: user ? "history" : "session_event", source: "chatgpt", session_id: sessionId, operation: "upsert",
      payload: { ts_ms: Date.parse(record.ts), source_event_id: record.eventId, envelope_type: record.type,
        envelope_record_json: JSON.stringify(details), ...(meta ? { tool_name: record.toolName } : {}),
        ...(user ? { prompt: record.content } : { role: record.actorRole, text: record.content, message_id: record.eventId }) } });
  }
  const request = { protocolVersion: 1, batch: { schema_version: 1, origin_id: origin,
    batch_id: "relay-shepherd:" + hash([sessionId, projected]), job_id: "cloud-history-sync",
    generation: 1, destination_id: "relayhistory", instance_id: origin,
    account_id: "relayhistory:" + hash([owner.organizationId, owner.workspaceId]),
    mapping_version: "relayhistory-delivery-v1", records: projected } };
  if (projected.length !== 1 || Buffer.byteLength(JSON.stringify(request)) > 2_000_000) {
    throw new Error("Invalid history batch size");
  }
  return request;
}

/** Pipeline delivery v1 canonicalizes sorted object keys and retains array order.
 * The shepherd projection uses fixed field names and nonempty session IDs.
 * Hash the wire JSON, never the unsent record or the one-use credential. */
export function historyReceiptId(owner: Pick<HistoryOwner, "organizationId" | "workspaceId">,
  request: ReturnType<typeof deliveryRequest>): string {
  const canonical = JSON.stringify(request, (_key, value: unknown) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return value;
    const fields = value as Record<string, unknown>;
    return Object.fromEntries(Object.keys(fields).sort().map(key => [key, fields[key]]));
  });
  const batchDigest = createHash("sha256").update(canonical).digest("hex");
  return "rhr_" + hash(["relayhistory-receipt-v1", owner.organizationId, owner.workspaceId,
    request.batch.origin_id, request.batch.batch_id, batchDigest]);
}

/** An HTTP success alone never establishes ingestion. Require one exact,
 * duplicate-free accepted revision ID for every record of the same batch. */
export function validReceipt(request: ReturnType<typeof deliveryRequest>, value: unknown): boolean {
  const receipt = object(value);
  if (receipt.protocolVersion !== 1 || receipt.acceptanceLevel !== "durable"
    || typeof receipt.receiptId !== "string" || !/^rhr_[a-f0-9]{64}$/.test(receipt.receiptId)
    || !Array.isArray(receipt.unsupportedRevisionIds) || receipt.unsupportedRevisionIds.length !== 0
    || receipt.batchId !== request.batch.batch_id || !Array.isArray(receipt.acceptedRevisionIds)
    || receipt.acceptedRevisionIds.length !== request.batch.records.length) return false;
  const accepted = new Set(receipt.acceptedRevisionIds);
  return accepted.size === request.batch.records.length && request.batch.records.every(r => accepted.has(r.revision_id));
}
