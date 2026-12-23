import type { IncomingMessage } from "node:http";
import type { SelfhostConfig } from "../config.js";
import type { SqlExecutor } from "../database.js";
import type { Principal } from "../store.js";
import { capturePolicyForCaller, capturePolicyFromRow, sharingDeployment, type CapturePolicy } from "../capture-policy.js";
import { boundedBody, presentedSecret, secretMatches, type IntrospectionLog } from "./introspect.js";

/**
 * POST /internal/v1/auth/capture-policy: the sessions pipeline asks for the capture policy of a person whose upload
 * it holds without a bearer to introspect: a presigned direct-to-S3 upload, admitted later from the upload inbox. The
 * ingest edge judges "share only new sessions" per session (relayhistory-pipeline capture-policy-hold.ts), and needs
 * the same policy introspection would have served that person.
 *
 * - Request `{members: [{user, org}]}`, 1 to CAPTURE_POLICY_LOOKUP_MAX distinct uuid pairs (`org` required: the
 *   policy is the organization's).
 * - Response `{members: [{user, org, role, capture_policy}]}` in request order. `role` is the person's current
 *   organization role, or null when the person is not a member (or the person or organization does not exist).
 *   `capture_policy` is the policy as served to that role, exactly as introspection's `capture_policy`
 *   (capturePolicyForCaller: the deployment default sharing mode and the override roles applied), or null for a
 *   non-member.
 * - Authenticated by RELAYCONTROL_INTROSPECT_SECRET, like introspection; unset = 404. Never cached or held: a
 *   database error is a 5xx, and the caller retries the upload rather than store it unjudged.
 */
export const CAPTURE_POLICY_LOOKUP_PATH = "/internal/v1/auth/capture-policy";
export const CAPTURE_POLICY_LOOKUP_MAX = 100;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Member = { user: string; org: string };
export type CapturePolicyLookupOutcome =
  | { status: 200; body: { members: Array<Member & { role: Principal["role"] | null; capture_policy: CapturePolicy | null }> } }
  | { status: 400 | 401 | 404; error: string; message: string };

function parseMembers(raw: string | null): Member[] | null {
  if (raw === null) return null;
  let parsed: unknown;
  try { parsed = JSON.parse(raw); } catch { return null; }
  const members = parsed && typeof parsed === "object" ? (parsed as { members?: unknown }).members : undefined;
  if (!Array.isArray(members) || members.length < 1 || members.length > CAPTURE_POLICY_LOOKUP_MAX) return null;
  const result: Member[] = [];
  for (const entry of members) {
    const { user, org } = (entry ?? {}) as Record<string, unknown>;
    if (typeof user !== "string" || !UUID.test(user) || typeof org !== "string" || !UUID.test(org)) return null;
    result.push({ user, org });
  }
  return result;
}

export async function handleCapturePolicyLookup(config: SelfhostConfig, database: SqlExecutor, request: IncomingMessage,
  log: IntrospectionLog = (message, fields) => console.warn(message, fields)): Promise<CapturePolicyLookupOutcome> {
  if (!config.introspectSecret) {
    request.resume();
    return { status: 404, error: "not_found", message: "Route not found" };
  }
  const presented = presentedSecret(request);
  if (!presented || !secretMatches(presented, config.introspectSecret)) {
    request.resume();
    log("[selfhost-api] capture policy lookup rejected", { reason: presented ? "wrong_secret" : "missing_secret" });
    return { status: 401, error: "unauthorized", message: "Authentication required" };
  }
  const members = parseMembers(await boundedBody(request));
  if (!members) {
    return { status: 400, error: "invalid_request",
      message: `Body must be {"members": [{"user": uuid, "org": uuid}]} with 1 to ${CAPTURE_POLICY_LOOKUP_MAX} entries (at most 16 KiB)` };
  }
  const users = [...new Set(members.map((member) => member.user.toLowerCase()))];
  const orgs = [...new Set(members.map((member) => member.org.toLowerCase()))];
  // One statement, so the role and the policy come from the same committed state (as introspection's joined read):
  // a role change and a policy save between two reads could otherwise pair a role with a policy it never had.
  const rows = await database.query<{ organization_id: string; user_id: string; role: Principal["role"];
    revision: number | string | null; settings: unknown; sharing_mode_since: Date | string | null }>(
    `SELECT m.organization_id, m.user_id, m.role, p.revision, p.settings, p.sharing_mode_since
       FROM organization_memberships m
       LEFT JOIN capture_policies p ON p.organization_id = m.organization_id
      WHERE m.user_id = ANY($1::uuid[]) AND m.organization_id = ANY($2::uuid[])`,
    [users, orgs]);
  const deployment = sharingDeployment(config);
  return {
    status: 200,
    body: {
      members: members.map((member) => {
        const org = member.org.toLowerCase();
        const row = rows.rows.find((candidate) => candidate.user_id === member.user.toLowerCase() && candidate.organization_id === org);
        if (!row) return { ...member, role: null, capture_policy: null };
        // An organization that never saved a policy has the unset one, as introspection serves it.
        const stored = capturePolicyFromRow(row.revision === null ? undefined
          : { revision: row.revision, settings: row.settings, sharing_mode_since: row.sharing_mode_since });
        return { ...member, role: row.role, capture_policy: capturePolicyForCaller(stored, row.role, deployment) };
      }),
    },
  };
}
