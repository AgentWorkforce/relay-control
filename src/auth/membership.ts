import type { IncomingMessage } from "node:http";
import type { SelfhostConfig } from "../config.js";
import type { SqlExecutor } from "../database.js";
import type { Principal } from "../store.js";
import { boundedBody, presentedSecret, secretMatches, type IntrospectionLog } from "./introspect.js";

/**
 * POST /internal/v1/auth/membership: relaygate asks whether the people behind
 * its long-lived agent tokens are still in their organizations. A launched or
 * hosted agent enrols once with a one-time credential and then renews its own
 * relaygate token, so nothing it presents later is introspected here.
 *
 * - Request `{members: [{user, org}]}`, 1 to MEMBERSHIP_MAX distinct uuids.
 *   `org` may be null for an agent enrolled before relaygate kept it: the
 *   answer is then the person's highest role in any organization here.
 * - Response `{members: [{user, org, role}]}` in request order; `role` is the
 *   current organization role, or null when the person is not a member (or the
 *   person or organization does not exist).
 * - Authenticated by RELAYCONTROL_INTROSPECT_SECRET, like introspection;
 *   unset = 404. Never cached or held: a database error is a 5xx, and the
 *   caller keeps denying until it gets an answer.
 */
export const MEMBERSHIP_PATH = "/internal/v1/auth/membership";
export const MEMBERSHIP_MAX = 100;
const RANK: ReadonlyArray<Principal["role"]> = ["guest", "member", "admin", "owner"];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Member = { user: string; org: string | null };
export type MembershipOutcome =
  | { status: 200; body: { members: Array<Member & { role: Principal["role"] | null }> } }
  | { status: 400 | 401 | 404; error: string; message: string };

function parseMembers(raw: string | null): Member[] | null {
  if (raw === null) return null;
  let parsed: unknown;
  try { parsed = JSON.parse(raw); } catch { return null; }
  const members = parsed && typeof parsed === "object" ? (parsed as { members?: unknown }).members : undefined;
  if (!Array.isArray(members) || members.length < 1 || members.length > MEMBERSHIP_MAX) return null;
  const result: Member[] = [];
  for (const entry of members) {
    const { user, org } = (entry ?? {}) as Record<string, unknown>;
    if (typeof user !== "string" || !UUID.test(user) || (org !== null && (typeof org !== "string" || !UUID.test(org)))) return null;
    result.push({ user, org });
  }
  return result;
}

export async function handleMembership(config: SelfhostConfig, database: SqlExecutor, request: IncomingMessage,
  log: IntrospectionLog = (message, fields) => console.warn(message, fields)): Promise<MembershipOutcome> {
  if (!config.introspectSecret) {
    request.resume();
    return { status: 404, error: "not_found", message: "Route not found" };
  }
  const presented = presentedSecret(request);
  if (!presented || !secretMatches(presented, config.introspectSecret)) {
    request.resume();
    log("[selfhost-api] membership check rejected", { reason: presented ? "wrong_secret" : "missing_secret" });
    return { status: 401, error: "unauthorized", message: "Authentication required" };
  }
  const members = parseMembers(await boundedBody(request));
  if (!members) {
    return { status: 400, error: "invalid_request",
      message: `Body must be {"members": [{"user": uuid, "org": uuid or null}]} with 1 to ${MEMBERSHIP_MAX} entries (at most 16 KiB)` };
  }
  const rows = await database.query<{ organization_id: string; user_id: string; role: Principal["role"] }>(
    "SELECT organization_id, user_id, role FROM organization_memberships WHERE user_id = ANY($1::uuid[])",
    [[...new Set(members.map(member => member.user))]]);
  const role = ({ user, org }: Member) => rows.rows
    .filter(row => row.user_id === user.toLowerCase() && (org === null || row.organization_id === org.toLowerCase()))
    .map(row => row.role).sort((a, b) => RANK.indexOf(b) - RANK.indexOf(a))[0] ?? null;
  return { status: 200, body: { members: members.map(member => ({ ...member, role: role(member) })) } };
}
