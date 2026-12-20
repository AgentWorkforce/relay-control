import { randomBytes } from "node:crypto";
import { lookup } from "node:dns";
import { request } from "node:https";
import { BlockList } from "node:net";
import { hashSecret, secureEqual } from "../../crypto.js";
import { ChatEventsError, eventHeaders } from "./protocol.js";

// Pin a public IPv4 address at socket creation. Keep the URL hostname for TLS.
// Fail closed on IPv6-only destinations until their address policy is supported.
const excluded = new BlockList();
for (const cidr of ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
  "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
  "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"]) {
  const [address, bits] = cidr.split("/");
  excluded.addSubnet(address!, Number(bits));
}

export function postCallback(url: string, headers: Record<string, string>, body: string, signal: AbortSignal,
  readBody: boolean, transport?: typeof fetch): Promise<Response> {
  if (transport) return transport(url, { method: "POST", headers, body, signal, redirect: "error" });
  return new Promise((resolve, reject) => {
    const req = request(url, {
      method: "POST", headers, signal, agent: false, family: 4,
      lookup(host, _options, done) {
        lookup(host, 4, (err, address, family) => {
          if (err || excluded.check(address)) return done(new Error("Unavailable callback"), "", 4);
          done(null, address, family);
        });
      },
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
      if (error instanceof CallbackError) throw error;
      throw new CallbackError(signal.aborted ? "timeout" : "challenge_failed");
    }
    this.verified.delete(key);
    if (this.verified.size >= 1024) this.verified.delete(this.verified.keys().next().value!);
    this.verified.set(key, Date.now() + 300_000);
  }
}
