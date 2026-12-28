import WebSocket from "ws";
import { DirectWakeCredentialRefused, type DirectSocket } from "./claude-chat-direct-wake.js";

export class RefusedClaudeChatNodeCredential extends DirectWakeCredentialRefused {}

/** A recipient-bound node connection. Redirects must never forward its token. */
export async function openClaudeChatNodeSocket(baseUrl: string, token: string): Promise<DirectSocket> {
  const url = new URL("/v1/node/ws", baseUrl);
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("Claude push unavailable");
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, {
      headers: { authorization: `Bearer ${token}` },
      followRedirects: false, maxPayload: 4 * 1024 * 1024, handshakeTimeout: 10_000,
    });
    ws.once("unexpected-response", (_request, response) => {
      response.resume();
      ws.terminate();
      reject(response.statusCode === 401 || response.statusCode === 403
        ? new RefusedClaudeChatNodeCredential() : new Error("Claude push unavailable"));
    });
    ws.once("error", () => reject(new Error("Claude push unavailable")));
    ws.once("open", () => resolve({
      send: text => ws.send(text), close: () => ws.close(1000, "closed"),
      onMessage: callback => ws.on("message", (data, binary) => callback(binary ? null : data.toString())),
      onClose: callback => ws.on("close", callback), onError: callback => ws.on("error", callback),
    }));
  });
}
