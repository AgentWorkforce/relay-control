import { randomBytes } from "node:crypto";
import { request } from "node:https";
import { assertPublicCallbackUrl, chatGptCallbackHost, validatingCallbackLookup } from "./callback-policy.js";
import { hashSecret, secureEqual } from "../../crypto.js";
import { ChatEventsError, eventHeaders } from "./protocol.js";

// Preserve the original transport error/code for callback verification while
// identifying refusals that cannot be evidence of a dispatched HTTPS request.
const notSent = new WeakSet<object>();
function beforeSend(error: unknown): object {
  const failure = error && typeof error === "object" ? error : new Error("Callback failed before send", { cause: error });
  notSent.add(failure);
  return failure;
}
export function callbackWasNotSent(error: unknown): boolean {
  return !!error && typeof error === "object" && notSent.has(error);
}

// Validate all A/AAAA results at socket creation, pinning the returned
// addresses while retaining the URL hostname for certificate verification.
export function postCallback(url: string, headers: Record<string, string>, body: string, signal: AbortSignal,
  readBody: boolean, transport?: typeof fetch): Promise<Response> {
  try { assertPublicCallbackUrl(url); } catch (error) { return Promise.reject(beforeSend(error)); }
  if (signal.aborted) return Promise.reject(beforeSend(signal.reason));
  if (transport) return transport(url, { method: "POST", headers, body, signal, redirect: "error" });
  return new Promise((resolve, reject) => {
    let connected = false;
    const fail = (error: unknown) => reject(connected ? error : beforeSend(error));
    try {
      const req = request(url, {
        method: "POST", headers, signal, agent: false,
        lookup: validatingCallbackLookup(),
      }, res => {
        const status = res.statusCode ?? 500;
        if (!readBody || status < 200 || status >= 300 || status === 204 || status === 205) {
          res.destroy();
          resolve(new Response(null, { status }));
          return;
        }
        let size = 0;
        const chunks: Buffer[] = [];
        res.on("error", reject);
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > 8192) res.destroy(new Error("Oversized callback response"));
          else chunks.push(chunk);
        });
        res.on("end", () => resolve(new Response(Buffer.concat(chunks), { status })));
      });
      req.on("socket", socket => socket.once("secureConnect", () => { connected = true; }));
      req.on("error", fail);
      req.end(body);
    } catch (error) { fail(error); }
  });
}

const CALLBACK_FAILURES: Record<string, { message: string; retryable: boolean }> = {
  challenge_failed: { message: "The callback answered the verification request without echoing its challenge, so no subscription was created.", retryable: false },
  http_4xx: { message: "The callback refused the verification request (HTTP 4xx), so no subscription was created.", retryable: false },
  http_5xx: { message: "The callback failed the verification request (HTTP 5xx), so no subscription was created. Retry later.", retryable: true },
  timeout: { message: "The callback did not answer the verification request in time, so no subscription was created. Retry later.", retryable: true },
  tls_error: { message: "The callback's TLS connection failed during verification, so no subscription was created.", retryable: false },
  connection_refused: { message: "The callback URL could not be reached, so no subscription was created.", retryable: false },
};
export const CHATGPT_CALLBACK_REFUSED = "ChatGPT did not verify this conversation's callback. This usually means the conversation cannot receive pushed events: "
  + "ChatGPT delivers MCP Events only to Work chats (on web, or with Cloud selected on desktop) and to dots. Do not retry the subscription from this chat. "
  + "Read this inbox on request with get_recent_events, or set up live messages in a Work chat or dot.";

export class CallbackError extends ChatEventsError {
  readonly conversationRefused: boolean;
  constructor(readonly reason: string, status?: number, dns = false) {
    const failure = dns ? { message: "The callback URL's host could not be resolved, so no subscription was created. Retry later.", retryable: true }
      : status === 408 || status === 429 ? { message: "The callback asked to try the verification request again later (HTTP 408 or 429), so no subscription was created. Retry later.", retryable: true }
      : status !== undefined && status >= 300 && status < 400 ? { message: "The callback redirected the verification request (HTTP 3xx) instead of answering it, so no subscription was created.", retryable: false }
      : CALLBACK_FAILURES[reason] ?? { message: "The callback could not be verified, so no subscription was created.", retryable: false };
    super(failure.message, -32015, { reason, retryable: failure.retryable, stage: "callback_verification" });
    this.conversationRefused = !failure.retryable && !(status !== undefined && status >= 300 && status < 400)
      && (reason === "challenge_failed" || reason === "http_4xx");
  }
}

export class CallbackVerifier {
  private readonly verified = new Map<string, number>();
  constructor(private readonly transport?: typeof fetch) {}

  forget(grant: string, url: string, secret: string) {
    this.verified.delete(hashSecret(JSON.stringify([grant, url, secret])));
  }

  async verify(grant: string, id: string, url: string, secret: string) {
    const key = hashSecret(JSON.stringify([grant, url, secret]));
    if ((this.verified.get(key) ?? 0) > Date.now()) return;
    const challenge = randomBytes(32).toString("base64url");
    const body = JSON.stringify({ type: "verification", challenge });
    const headers = eventHeaders(secret, "msg_verification_" + randomBytes(16).toString("hex"),
      Math.floor(Date.now() / 1000), body);
    const signal = AbortSignal.timeout(5000);
    try {
      const result = await postCallback(url, { ...headers, "X-MCP-Subscription-Id": id }, body, signal, true, this.transport);
      if (!result.ok) {
        await result.body?.cancel();
        throw new CallbackError(result.status >= 500 ? "http_5xx" : result.status >= 400 ? "http_4xx" : "challenge_failed", result.status);
      }
      let echo: unknown;
      try { echo = (await result.json())?.challenge; } catch { throw new CallbackError("challenge_failed"); }
      if (typeof echo !== "string" || !secureEqual(echo, challenge)) throw new CallbackError("challenge_failed");
    } catch (error) {
      if (error && typeof error === "object" && "code" in error && error.code === "EPRIVATEADDRESS") {
        throw new ChatEventsError("delivery.url must resolve to a public HTTPS address.", -32602, { stage: "delivery", retryable: false });
      }
      if (error instanceof CallbackError) {
        if (error.conversationRefused && chatGptCallbackHost(new URL(url).hostname)) {
          throw new ChatEventsError(`${error.message} ${CHATGPT_CALLBACK_REFUSED}`, error.code,
            { ...error.data, retryable: false, fallback: "get_recent_events" });
        }
        throw error;
      }
      const code = (error as NodeJS.ErrnoException)?.code ?? "";
      const dns = code === "ENOTFOUND" || code === "ENODATA" || code === "EAI_AGAIN";
      const tls = /TLS|CERT|SSL/.test(code);
      throw new CallbackError(signal.aborted ? "timeout" : tls ? "tls_error" : "connection_refused", undefined, dns);
    }
    this.verified.delete(key);
    if (this.verified.size >= 1024) this.verified.delete(this.verified.keys().next().value!);
    this.verified.set(key, Date.now() + 24 * 60 * 60_000);
  }
}
