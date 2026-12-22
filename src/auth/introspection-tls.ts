import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import type { RequestListener } from "node:http";
import { createServer } from "node:https";
import type { Duplex } from "node:stream";
import { INTROSPECT_PATH } from "./introspect.js";
import { MEMBERSHIP_PATH } from "./membership.js";
import { HISTORY_CHECK } from "../shepherd/history.js";

export const INTROSPECTION_TLS_PORT = 8443;
const paths = new Set([INTROSPECT_PATH, HISTORY_CHECK, MEMBERSHIP_PATH]);

/** A second, internal transport for the same authenticated handlers. Never
 * mount the public router or its WebSocket bridge on this listener. */
export function createIntrospectionTlsServer(
  handle: RequestListener,
  env: NodeJS.ProcessEnv = process.env,
) {
  const certFile = env.RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE;
  const keyFile = env.RELAYCONTROL_INTROSPECTION_TLS_KEY_FILE;
  if (certFile === undefined && keyFile === undefined) return;
  if (!certFile?.trim() || !keyFile?.trim()) {
    throw new Error("Set both RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE and RELAYCONTROL_INTROSPECTION_TLS_KEY_FILE");
  }
  try {
    const cert = readFileSync(certFile);
    const key = readFileSync(keyFile);
    const leaf = new X509Certificate(cert);
    const now = Date.now();
    if (now < Date.parse(leaf.validFrom) || now >= Date.parse(leaf.validTo)) throw new Error();
    // Node validates the key pair synchronously. Match the original request
    // target before any URL normalization, alias handling or body reads.
    const listener = createServer({
      cert, key, minVersion: "TLSv1.2", handshakeTimeout: 5_000,
      headersTimeout: 10_000, requestTimeout: 15_000,
    }, (request, response) => {
      if (request.method !== "POST" || request.headers.upgrade !== undefined || !paths.has(request.url ?? "")) {
        response.writeHead(404, { "cache-control": "no-store", connection: "close" });
        response.end();
        return;
      }
      handle(request, response);
    });
    // Track raw TCP connections too. closeAllConnections only knows sockets
    // that made it through the TLS handshake to the HTTP parser.
    const sockets = new Set<Duplex>();
    listener.on("connection", socket => {
      sockets.add(socket);
      socket.once("close", () => sockets.delete(socket));
    });
    let draining: Promise<void> | undefined;
    return Object.assign(listener, {
      drain(): Promise<void> {
        if (draining) return draining;
        if (!listener.listening) return Promise.resolve();
        draining = new Promise<void>(resolve => {
          const deadline = setTimeout(() => {
            for (const socket of sockets) socket.destroy();
          }, 2_000).unref();
          listener.close(() => {
            clearTimeout(deadline);
            resolve();
          });
        });
        return draining;
      },
    });
  } catch {
    // Do not expose key paths, file content or OpenSSL diagnostics in logs.
    throw new Error("Could not load a valid Control introspection TLS certificate and private key");
  }
}
