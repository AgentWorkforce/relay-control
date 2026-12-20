/**
 * What a `guest` organization member may call (docs/identity.md, "Guests").
 *
 * Guests are denied by default: ControlPlaneStore.authenticateAccessToken
 * refuses a guest's session unless its caller passes `allowGuest`, and the API
 * then admits only the routes below. A new route is closed to guests until it
 * is listed here. List one only when it serves the person's own account or
 * something explicitly shared with them, never workspace or organization data.
 */
const GUEST_ROUTES: readonly (readonly [method: string, path: RegExp])[] = [
  // Their own account.
  ["GET", /^\/api\/v1\/auth\/whoami$/],
  ["GET", /^\/api\/v1\/auth\/methods$/],
  ["POST", /^\/api\/v1\/me\/password$/],
  ["GET", /^\/api\/v1\/capabilities$/],
  // The organizations they belong to (id, name, own role), and creating their own.
  ["GET", /^\/api\/v1\/organizations$/],
  ["POST", /^\/api\/v1\/organizations$/],
  // Sessions someone shared with them by link. Not creating shares.
  ["POST", /^\/api\/v1\/session-shares\/claim$/],
  ["GET", /^\/api\/v1\/session-shares\/received$/],
  ["GET", /^\/api\/v1\/session-shares\/received\/[^/]+(?:\/events)?$/],
  ["DELETE", /^\/api\/v1\/session-shares\/received\/[^/]+$/],
];

/** `path` is the normalized route path (no /cloud prefix, no trailing slash). */
export function guestRouteAllowed(method: string, path: string): boolean {
  return GUEST_ROUTES.some(([allowed, pattern]) => allowed === method && pattern.test(path));
}

export const GUEST_REFUSAL = "Guests can open only what has been shared with them";
