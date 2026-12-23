import type { IncomingMessage } from "node:http";
import { TLSSocket } from "node:tls";

// Only the private TLS listener marks a request. Neither a forwarded header
// nor a connection to the ordinary HTTP listener can select a caller.
const peers = new WeakMap<IncomingMessage, "gate" | "ingest">();

export function admitIntrospectionPeer(request: IncomingMessage) {
  const socket = request.socket;
  if (!(socket instanceof TLSSocket) || !socket.authorized) return false;
  const peer = socket.getPeerX509Certificate();
  if (!peer || peer.ca || !peer.keyUsage?.includes("1.3.6.1.5.5.7.3.2")) return false;
  if (peer.subject === "CN=relaygate") peers.set(request, "gate");
  else if (peer.subject === "CN=ingest-edge") peers.set(request, "ingest");
  else return false;
  return true;
}

export function introspectionPeer(request: IncomingMessage) {
  return peers.get(request);
}
