import { admitIntrospectionPeer } from "./introspection-peer.js";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import type { IncomingMessage, RequestListener, ServerResponse } from "node:http";
import { createServer } from "node:https";
import { Socket } from "node:net";
import { INTROSPECT_PATH } from "./introspect.js";
import { MEMBERSHIP_PATH } from "./membership.js";
import { SESSION_CREATED_PATH } from "../sessions/session-created.js";
import { HISTORY_CHECK } from "../shepherd/history.js";

export const INTROSPECTION_TLS_PORT = 8443;
const paths = new Set([INTROSPECT_PATH, HISTORY_CHECK, MEMBERSHIP_PATH, SESSION_CREATED_PATH]);

// "connection" sees the raw TCP socket, whereas a request carries its TLS
// wrapper. Both expose the same TCP endpoints without private Node fields.
function connectionId(socket: Socket): string {
  return JSON.stringify([socket.localAddress, socket.localPort, socket.remoteAddress, socket.remotePort]);
}

/** A second, internal transport for the same authenticated handlers. Never
 * mount the public router or its WebSocket bridge on this listener. */
export function createIntrospectionTlsServer(
  handle: RequestListener,
  env: NodeJS.ProcessEnv = process.env,
) {
  const certFile = env.RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE;
  const keyFile = env.RELAYCONTROL_INTROSPECTION_TLS_KEY_FILE;
  const clientCA = env.RELAYCONTROL_INTROSPECTION_CLIENT_CA_FILE;
  if (certFile === undefined && keyFile === undefined && clientCA === undefined) return;
  if (!certFile?.trim() || !keyFile?.trim()) {
    throw new Error("Set both RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE and RELAYCONTROL_INTROSPECTION_TLS_KEY_FILE");
  }
  try {
    const cert = readFileSync(certFile);
    const key = readFileSync(keyFile);
    const leaf = new X509Certificate(cert);
    const now = Date.now();
    if (now < Date.parse(leaf.validFrom) || now >= Date.parse(leaf.validTo)) throw new Error();
    const ca = clientCA === undefined ? undefined : readFileSync(clientCA);
    if (ca) {
      const issuer = new X509Certificate(ca);
      if (!issuer.ca || now < Date.parse(issuer.validFrom) || now >= Date.parse(issuer.validTo)) throw new Error();
    }
    let draining: Promise<void> | undefined;
    const pending = new Map<ServerResponse, IncomingMessage>();
    // Node validates the key pair synchronously. Match the original request
    // target before any URL normalization, alias handling or body reads.
    const listener = createServer({
      ...(ca ? { ca, requestCert: true, rejectUnauthorized: true } : {}),
      cert, key, minVersion: "TLSv1.2", handshakeTimeout: 5_000,
      headersTimeout: 10_000, requestTimeout: 15_000,
    }, (request, response) => {
      if (ca && !admitIntrospectionPeer(request)) {
        response.writeHead(403, { "cache-control": "no-store", connection: "close" });
        response.end();
        return;
      }
      // A previously opened keep-alive connection must not start another
      // redemption once the listener has begun draining.
      if (draining) {
        response.writeHead(503, { "cache-control": "no-store", connection: "close" });
        response.end();
        return;
      }
      if (request.method !== "POST" || request.headers.upgrade !== undefined || !paths.has(request.url ?? "")) {
        response.writeHead(404, { "cache-control": "no-store", connection: "close" });
        response.end();
        return;
      }
      pending.set(response, request);
      response.once("close", () => pending.delete(response));
      handle(request, response);
    });
    // Track raw TCP connections too. closeAllConnections only knows sockets
    // that made it through the TLS handshake to the HTTP parser.
    const sockets = new Set<Socket>();
    listener.on("connection", socket => {
      if (!(socket instanceof Socket)) return;
      sockets.add(socket);
      socket.once("close", () => sockets.delete(socket));
    });
    return Object.assign(listener, {
      drain(): Promise<void> {
        if (draining) return draining;
        if (!listener.listening) return Promise.resolve();
        draining = new Promise<void>(resolve => {
          for (const response of pending.keys()) {
            if (!response.headersSent) response.setHeader("connection", "close");
          }
          const deadline = setTimeout(() => {
            // A complete request may already have spent a one-use credential.
            // Let its verdict flush within the process shutdown budget. Only
            // stalled handshakes, headers and incomplete bodies are cut short.
            const admitted = new Set<string>();
            for (const request of pending.values()) {
              if (request.complete) admitted.add(connectionId(request.socket));
            }
            for (const socket of sockets) {
              if (!admitted.has(connectionId(socket))) socket.destroy();
            }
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
