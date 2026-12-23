// Personal assistant partner API client. Node 20+, no dependencies. Server side only: the API key must never reach a browser.
import { createHmac, timingSafeEqual } from "node:crypto";

const sleep = (ms, signal) => new Promise((resolve, reject) => {
  signal?.throwIfAborted();
  const timer = setTimeout(() => { signal?.removeEventListener("abort", stop); resolve(); }, ms);
  const stop = () => { clearTimeout(timer); reject(signal.reason); };
  signal?.addEventListener("abort", stop, { once: true });
});

export class AssistantApiError extends Error {
  constructor(status, code) { super(`${status} ${code}`); this.name = "AssistantApiError"; this.status = status; this.code = code; }
}

/**
 * organizationId and userId are your own opaque IDs. Take them from your signed-in session, never from browser input.
 * retryDelays: waits between tries of one call after a network failure, 429 or 5xx.
 */
export function relayAssistants({ baseUrl, apiKey, organizationId, fetch: send = fetch, timeoutMs = 20_000, retryDelays = [1_000, 4_000, 15_000, 30_000] }) {
  const root = `${baseUrl.replace(/\/+$/, "")}/cloud/api/v1/assistants/organizations/${encodeURIComponent(organizationId)}`;

  async function call(method, path, body, { retry = true, signal } = {}) {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    for (let attempt = 0; ; attempt++) {
      let failure;
      try {
        const limit = AbortSignal.timeout(timeoutMs);
        const response = await send(root + path, { method, body: payload, redirect: "error", signal: signal ? AbortSignal.any([signal, limit]) : limit,
          headers: { authorization: `Bearer ${apiKey}`, ...(payload ? { "content-type": "application/json" } : {}) } });
        const data = await response.json().catch(() => ({}));
        if (response.ok) return data;
        failure = new AssistantApiError(response.status, typeof data.error === "string" ? data.error : data.error?.code ?? "unknown");
        if (response.status !== 429 && response.status < 500) throw failure;
      } catch (error) {
        if (error === failure || signal?.aborted) throw error;
        failure = error;
      }
      if (!retry || attempt >= retryDelays.length) throw failure;
      await sleep(retryDelays[attempt], signal);
    }
  }

  return {
    connections: options => call("GET", "/connections", undefined, options).then(data => data.connections),
    user(userId) {
      const user = `/users/${encodeURIComponent(userId)}`;
      // Safe to retry: the same idempotencyKey, text and expiresAt always name the same question.
      const question = ({ text, idempotencyKey, expiresAt }) => {
        if (!idempotencyKey || !expiresAt) throw new TypeError("Save idempotencyKey and expiresAt with the question before asking");
        return { text, idempotencyKey, expiresAt: new Date(expiresAt).toISOString() };
      };
      const get = (id, options) => call("GET", `${user}/requests/${id}`, undefined, options);
      return {
        /** Send the signed-in customer to `url`. A lost response is not retried: just make another. */
        startConnect: (body = {}, options) => call("POST", `${user}/connect-sessions`, body, { ...options, retry: false }),
        connectStatus: (id, options) => call("GET", `${user}/connect-sessions/${id}`, undefined, options),
        connections: options => call("GET", `${user}/connections`, undefined, options).then(data => data.connections),
        disconnect: (id, options) => call("DELETE", `${user}/connections/${id}`, undefined, options),
        ask: (connectionId, body, options) => call("POST", `${user}/connections/${connectionId}/requests`, question(body), options),
        followUp: (threadId, body, options) => call("POST", `${user}/threads/${threadId}/requests`, question(body), options),
        requests: options => call("GET", `${user}/requests`, undefined, options).then(data => data.requests),
        request: get,
        cancel: (id, options) => call("POST", `${user}/requests/${id}/cancel`, undefined, options),
        /** Polls until the question is answered, cancelled or expired. Use webhooks instead when you can receive them. */
        async settled(id, { signal, minMs = 2_000, maxMs = 30_000 } = {}) {
          for (let wait = minMs; ; wait = Math.min(maxMs, wait * 1.5)) {
            const current = await get(id, { signal });
            if (current.status !== "pending") return current;
            await sleep(wait, signal);
          }
        },
      };
    },
  };
}

/**
 * Checks a webhook against the exact bytes received and returns the event, or null.
 * Then skip event.id values you have already stored, and fetch the request to read an answer: events carry only IDs.
 */
export function readWebhook({ secret, headers, rawBody, nowSeconds = Math.floor(Date.now() / 1000), toleranceSeconds = 300 }) {
  const header = name => headers instanceof Headers ? headers.get(name) : headers[name];
  const id = header("webhook-id"), timestamp = header("webhook-timestamp"), signature = header("webhook-signature");
  if (!id || !signature || !/^\d{1,12}$/.test(timestamp ?? "") || Math.abs(nowSeconds - Number(timestamp)) > toleranceSeconds) return null;
  const expected = createHmac("sha256", Buffer.from(secret.replace(/^whsec_/, ""), "base64")).update(`${id}.${timestamp}.`).update(rawBody).digest();
  const valid = signature.split(" ").some(part => {
    const [version, value] = part.split(",", 2);
    const given = Buffer.from(value ?? "", "base64");
    return version === "v1" && given.length === expected.length && timingSafeEqual(given, expected);
  });
  if (!valid) return null;
  const event = JSON.parse(String(rawBody));
  return event.id === id ? event : null;
}
