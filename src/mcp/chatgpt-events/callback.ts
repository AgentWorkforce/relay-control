import { randomBytes } from "node:crypto";
import { request } from "node:https";
import { assertPublicCallbackUrl, validatingCallbackLookup } from "./callback-policy.js";
import { hashSecret, secureEqual } from "../../crypto.js";
import { ChatEventsError, eventHeaders } from "./protocol.js";

// Validate all A/AAAA results at socket creation, pinning the returned
// addresses while retaining the URL hostname for certificate verification.
export function postCallback(url: string, headers: Record<string, string>, body: string, signal: AbortSignal,
  readBody: boolean, transport?: typeof fetch): Promise<Response> {
  try { assertPublicCallbackUrl(url); } catch (error) { return Promise.reject(error); }
  if (transport) return transport(url, { method: "POST", headers, body, signal, redirect: "error" });
  return new Promise((resolve, reject) => {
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
    req.on("error", reject);
    req.end(body);
  });
}

export class CallbackError extends ChatEventsError {
  constructor(readonly reason: string) { super("CallbackEndpointError", -32015); }
}

export class CallbackVerifier {
  private readonly verified = new Map<string, number>();
  constructor(private readonly transport?: typeof fetch) {}

  async verify(grant: string, id: string, url: string, secret: string) {
    const key = hashSecret(JSON.stringify([grant, id, url, secret]));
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
        throw new CallbackError(result.status >= 500 ? "http_5xx" : result.status >= 400 ? "http_4xx" : "challenge_failed");
      }
      const echo = (await result.json())?.challenge;
      if (typeof echo !== "string" || !secureEqual(echo, challenge)) throw new CallbackError("challenge_failed");
    } catch (error) {
      if (error && typeof error === "object" && "code" in error && error.code === "EPRIVATEADDRESS") {
        throw new ChatEventsError("delivery.url must resolve to a public HTTPS address.", -32602, { stage: "delivery", retryable: false });
      }
      if (error instanceof CallbackError) throw error;
      throw new CallbackError(signal.aborted ? "timeout" : "challenge_failed");
    }
    this.verified.delete(key);
    if (this.verified.size >= 1024) this.verified.delete(this.verified.keys().next().value!);
    this.verified.set(key, Date.now() + 300_000);
  }
}
