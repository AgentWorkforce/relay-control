import { eventHeaders } from "./protocol.js";

export type CallbackDestination = { url: string; secret: string; previous?: { secret: string; expiresAt: string } };
const ROTATION_GRACE_MS = 24 * 60 * 60_000;

/** Cloud keeps exactly the immediately preceding key for a day. */
export function rotateDestination(url: string, secret: string, prior: CallbackDestination | undefined, now: Date): CallbackDestination {
  const previous = prior?.url === url
    ? prior.secret !== secret ? { secret: prior.secret, expiresAt: new Date(now.getTime() + ROTATION_GRACE_MS).toISOString() }
      : prior.previous && Date.parse(prior.previous.expiresAt) > now.getTime() ? prior.previous : undefined
    : undefined;
  return { url, secret, ...(previous ? { previous } : {}) };
}

export function destinationHeaders(destination: CallbackDestination, id: string, now: Date, body: string) {
  const timestamp = Math.floor(now.getTime() / 1000);
  const headers = eventHeaders(destination.secret, id, timestamp, body);
  if (destination.previous && Date.parse(destination.previous.expiresAt) > now.getTime()) {
    headers["webhook-signature"] += " " + eventHeaders(destination.previous.secret, id, timestamp, body)["webhook-signature"];
  }
  return headers;
}
