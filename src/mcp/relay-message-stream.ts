import { RELAY_MESSAGE_EVENT } from "./chatgpt-events/protocol.js";

export const messagePushCapabilities = { extensions: { "io.modelcontextprotocol/events": {} } };
export const messagePushCatalog = {
  resultType: "complete",
  events: [{
    name: RELAY_MESSAGE_EVENT, delivery: ["push"],
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  }],
};

type Resume = { cursor: string | null; maxAgeMs?: number };
type Occurrence = { cursor: string; eventId: string; timestamp: string; data: Record<string, unknown> };

// A future authorized source must bind cursors to the grant and recipient,
// enforce age/retention, revalidate on delivery and stop on abort. Its start
// position precedes replay. It must never consume or ACK the hosted inbox.
type OpenFeed = (resume: Resume, signal: AbortSignal) => Promise<{
  start: string;
  truncated: boolean;
  events: AsyncIterable<Occurrence>;
}>;

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

// Transport only. No OAuth audience, route registration or inbox access.
export async function messagePushResponse(id: string | number, params: unknown, request: AbortSignal, open: OpenFeed) {
  if (!record(params) || params.name !== RELAY_MESSAGE_EVENT ||
      (params.arguments !== undefined && (!record(params.arguments) || Object.keys(params.arguments).length)) ||
      Object.keys(params).some(key => !["name", "arguments", "cursor", "maxAgeMs", "_meta"].includes(key))) {
    throw new TypeError("Invalid relay.message stream parameters");
  }
  const { cursor = null, maxAgeMs } = params;
  if ((cursor !== null && (typeof cursor !== "string" || !cursor || cursor.length > 2048)) ||
      (maxAgeMs !== undefined && (typeof maxAgeMs !== "number" || !Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0))) {
    throw new TypeError("Invalid resume parameters");
  }
  const stop = new AbortController();
  const signal = AbortSignal.any([request, stop.signal]);
  signal.throwIfAborted();
  const feed = await open({ cursor, ...(cursor !== null && maxAgeMs !== undefined ? { maxAgeMs } : {}) }, signal);
  const iterator = feed.events[Symbol.asyncIterator]();
  async function release() {
    try { await iterator.return?.(); } catch { /* Never expose source errors to the client. */ }
  }
  // The request can close while the source is acquiring its subscription.
  // Abort listeners installed after that point would miss the disconnect.
  if (signal.aborted) {
    void release();
    signal.throwIfAborted();
  }
  const encoder = new TextEncoder();
  function frame(method: string, payload: Record<string, unknown>) {
    const params = { ...payload, _meta: { "io.modelcontextprotocol/subscriptionId": id } };
    return encoder.encode(`event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", method, params })}\n\n`);
  }
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(frame("notifications/events/active", { cursor: feed.start, truncated: feed.truncated }));
      signal.addEventListener("abort", () => {
        controller.error(new Error("Stream closed"));
        void release();
      }, { once: true });
    },
    async pull(controller) {
      try {
        const item = await iterator.next();
        if (signal.aborted) return;
        if (item.done) {
          controller.close();
          stop.abort();
          return;
        }
        const { eventId, timestamp, cursor, data } = item.value;
        controller.enqueue(frame("notifications/events/event", { name: RELAY_MESSAGE_EVENT, eventId, timestamp, cursor, data }));
      } catch {
        stop.abort();
      }
    },
    cancel() { stop.abort(); },
  }, { highWaterMark: 0 });
  return new Response(body, { headers: {
    "content-type": "text/event-stream", "cache-control": "no-store", "x-accel-buffering": "no",
  } });
}
