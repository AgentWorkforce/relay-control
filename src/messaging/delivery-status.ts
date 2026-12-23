import { z } from "zod";

// Relaycast recorded delivery evidence at 7f770455. Validate the projection
// without passing through additional upstream fields.
const evidenceId = z.string().min(1).refine(id => new TextEncoder().encode(id).length <= 256);
const evidenceFields = {
  message_id: evidenceId,
  delivery_id: evidenceId,
  recipient_agent_id: evidenceId,
  evidence_id: evidenceId,
  adapter: evidenceId,
  session_id: evidenceId,
  turn_id: evidenceId.nullable(),
  source_at: z.iso.datetime().nullable(),
  source_authority: evidenceId.nullable(),
  observed_at: z.iso.datetime(),
  recorded_at: z.iso.datetime(),
};
const recordedEvidence = z.discriminatedUnion("kind", [
  z.object({ ...evidenceFields, kind: z.literal("native_accepted") }),
  z.object({ ...evidenceFields, kind: z.literal("explicit_consume"), consume_turn_id: evidenceId.optional() }),
]).refine(value => (value.source_at === null) === (value.source_authority === null));
type EvidenceKind = z.infer<typeof recordedEvidence>["kind"];
// A sender's receipt proves delivery, not access to the recipient's session.
// Validate the complete upstream evidence, then expose only its kind and time.
type SenderEvidence<K extends EvidenceKind> = { kind: K; recorded_at: string };

function parseEvidence<K extends EvidenceKind>(
  value: unknown, kind: K, scope: { messageId: string; deliveryId: string; recipientId: string },
): SenderEvidence<K> | null {
  const parsed = recordedEvidence.safeParse(value);
  if (!parsed.success) return null;
  const row = parsed.data;
  if (row.kind !== kind || row.message_id !== scope.messageId || row.delivery_id !== scope.deliveryId
    || row.recipient_agent_id !== scope.recipientId) return null;
  return { kind, recorded_at: row.recorded_at };
}

/** Sender-scoped Relaycast receipts. Raw status is not proof of acceptance. */
export type DeliveryState = "queued" | "delivered" | "consumed" | "replied" | "failed";
export type MessageDelivery = {
  id: string; agent_id: string; agent_name: string | null; status: string; state: DeliveryState | null;
  created_at: string | null; delivered_at: string | null; accepted_at: string | null;
  acked_at: string | null; replied_at: string | null; reply_message_id: string | null;
  dead_lettered_at: string | null; error: string | null; read_at: string | null;
  settlement?: SenderEvidence<"native_accepted"> | null;
  explicit_consume?: SenderEvidence<"explicit_consume"> | null;
};
const deliveryStates: readonly string[] = ["queued", "delivered", "consumed", "replied", "failed"];
const parseDeliveryState = (value: unknown): DeliveryState | null =>
  typeof value === "string" && deliveryStates.includes(value) ? value as DeliveryState : null;
const nullable = (value: unknown) => typeof value === "string" ? value : null;
const withheldError = (value: unknown) => typeof value === "string" ? "Delivery failed; upstream details withheld." : null;

export type SentDmDelivery = Pick<MessageDelivery, "id" | "status" | "accepted_at" |
  "replied_at" | "reply_message_id" | "error"> & { read_at?: string | null; explicit_consume?: MessageDelivery["explicit_consume"]; state: DeliveryState | null; expires_at: string | null };

/** An absent field is a compatibility gap. An explicit null means no row was created. */
export function parseSentDmDelivery(value: unknown, messageId: string, recipientId: string): SentDmDelivery | null | undefined {
  if (value === null) return null;
  if (!value || typeof value !== "object") return undefined;
  const row = value as Record<string, unknown>;
  if (typeof row.id !== "string" || !row.id || typeof row.status !== "string") return undefined;
  // Older engines expose a stable row handle without a derived state.
  const state = parseDeliveryState(row.state);
  return { id: row.id, status: row.status, state, accepted_at: nullable(row.accepted_at),
    replied_at: nullable(row.replied_at), reply_message_id: nullable(row.reply_message_id),
    error: withheldError(row.error), expires_at: nullable(row.expires_at),
    ...(row.read_at === undefined ? {} : { read_at: nullable(row.read_at) }),
    ...(row.explicit_consume === undefined ? {} : { explicit_consume: (() => {
      const parsed = parseEvidence(row.explicit_consume, "explicit_consume", { messageId, deliveryId: String(row.id), recipientId });
      return parsed;
    })() }),
  };
}

export const RECEIPT_GUIDANCE = "Delivered is recipient session acceptance (accepted_at); Read is explicit consumption (explicit_consume.recorded_at), never ACK or socket delivery. consumed means acknowledged. replied requires an explicitly correlated reply. Legacy read_at alone does not establish explicit consumption. Missing evidence, including unsupported harnesses, is unknown. Reading does not establish human or model understanding. wake_sent only confirms trigger acceptance. An empty list does not confirm delivery.";

export type ReceiptSummary = { deliveredAt: string | null; readAt: string | null; readStatus: "read" | "unknown" };
/** Keep ACKs and legacy read markers out of the Read projection. */
export function receiptSummary(delivery?: Pick<MessageDelivery, "accepted_at" | "explicit_consume"> | null): ReceiptSummary {
  const readAt = delivery?.explicit_consume?.recorded_at ?? null;
  return { deliveredAt: delivery?.accepted_at ?? null, readAt, readStatus: readAt ? "read" : "unknown" };
}

export function parseMessageDeliveries(value: unknown, messageId: string): MessageDelivery[] {
  const data = value as { message_id?: unknown; deliveries?: unknown } | null;
  if (data?.message_id !== messageId || !Array.isArray(data.deliveries)) throw new Error("Invalid delivery receipt response");
  return data.deliveries.map(value => {
    if (!value || typeof value !== "object") throw new Error("Invalid delivery receipt");
    const row = value as Record<string, unknown>;
    if (typeof row.id !== "string" || typeof row.agent_id !== "string" || typeof row.status !== "string"
      || (row.state != null && typeof row.state !== "string")) throw new Error("Invalid delivery receipt");
    const scope = { messageId, deliveryId: row.id, recipientId: row.agent_id };
    return { id: row.id, agent_id: row.agent_id, agent_name: nullable(row.agent_name), status: row.status, state: parseDeliveryState(row.state),
      created_at: nullable(row.created_at), delivered_at: nullable(row.delivered_at), accepted_at: nullable(row.accepted_at),
      acked_at: nullable(row.acked_at), replied_at: nullable(row.replied_at), reply_message_id: nullable(row.reply_message_id),
      dead_lettered_at: nullable(row.dead_lettered_at), error: withheldError(row.error), read_at: nullable(row.read_at),
      ...(row.settlement === undefined ? {} : { settlement: parseEvidence(row.settlement, "native_accepted", scope) }),
      ...(row.explicit_consume === undefined ? {} : { explicit_consume: parseEvidence(row.explicit_consume, "explicit_consume", scope) }),
    };
  });
}
