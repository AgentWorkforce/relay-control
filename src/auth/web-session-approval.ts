import { createHash, timingSafeEqual } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import { normalizeUserCode } from "../crypto.js";
import { recordAudit } from "../admin/audit.js";
import { lockOrganization, lockUser } from "../tenancy.js";
import { PERSON_APPROVALS_PER_WINDOW } from "./web-session-limits.js";

/**
 * approve_relay_device: a Claude Code on the web session approves its own
 * device sign-in through the person's OAuth MCP connection. Port of
 * AgentWorkforce/cloud#6898 and its review follow-up cloud#6902
 * (packages/web/lib/auth/device-authorization.ts approveDeviceForWebSession).
 *
 * The binding is the core defense against device-code phishing. A code is
 * approved only if:
 * - the device named `web_session_id` (its CLAUDE_CODE_REMOTE_SESSION_ID) at
 *   POST /api/v1/auth/device/start, and
 * - that id equals the X-Agent-Relay-Web-Session of the MCP call, which the
 *   client's configuration sets, not the model.
 * A code from any other machine, including one a peer message or a prompt
 * injection hands the agent, was started without this session's id and is
 * refused. Every refusal leaves the request pending for the approval page.
 *
 * Web session ids are effectively public: the claude.ai/code session URL
 * carries the same id. So:
 * - A second pending request for a session contests every pending one, and
 *   none of them can then be approved from the session.
 * - A session this person already signed in from, within the device
 *   session's refresh lifetime, is not signed in again from the session,
 *   even after revocation.
 * - Only the caller's own approvals count, so nobody else can switch this
 *   off for a session.
 * - A request naming another workspace is refused.
 *
 * The grant is exactly what the approval page grants a device (DEVICE_SCOPES
 * at poll), in the OAuth connection's own workspace, while the person is a
 * member there. Each person can approve once per web session during the
 * refresh window, subject to a daily per-person cap. Revoking the approving
 * OAuth grant revokes the device session
 * (src/mcp/oauth/revocations.ts).
 */

/** A Claude Code on the web session id (CLAUDE_CODE_REMOTE_SESSION_ID), as Cloud validates it. */
export const CLAUDE_WEB_SESSION_ID = /^cse_[A-Za-z0-9]{8,64}$/;
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** `approved_via` of a request approve_relay_device approved. */
export const WEB_SESSION_APPROVAL_CHANNEL = "mcp_web_session";
export { PERSON_APPROVALS_PER_WINDOW };
export const DEVICE_APPROVAL_WINDOW_MS = 24 * 60 * 60 * 1_000;

/** Advisory-lock class for device approval (RFC 8628); the two-key form stays out of other features' keys. */
const LOCK_CLASS = 8628;

export type WebSessionApprovalRefusal =
  | "invalid_user_code" | "not_found" | "expired" | "already_decided"
  | "web_session_missing" | "device_not_bound" | "web_session_mismatch"
  | "person_limit" | "web_session_contested" | "web_session_signed_in"
  | "workspace_mismatch" | "not_member" | "conflict" | "connector_revoked";

export type WebSessionApprovalResult =
  | { kind: "approved"; id: string; clientName: string | null }
  | { kind: "refused"; reason: WebSessionApprovalRefusal };

/** sha256 prefix: correlates a value in logs without carrying it. */
export function shortHash(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 16);
}

/**
 * Share-locks the MCP OAuth grant that approved (or is approving) a device and
 * reports whether it is still live. revokeMcpOAuthGrantRows takes this row
 * FOR UPDATE first, so approval and collection either finish before a
 * revocation (which then sees their final session) or wait and refuse.
 * Lock order: grant, then session, then device row.
 */
export async function lockLiveOauthGrant(tx: SqlExecutor, grantId: string): Promise<boolean> {
  const live = await tx.query<{ id: string }>(
    "SELECT id FROM mcp_oauth_grants WHERE id = $1 AND revoked_at IS NULL FOR SHARE", [grantId]);
  return Boolean(live.rows[0]);
}

export async function lockWebSession(tx: SqlExecutor, webSessionId: string): Promise<void> {
  await tx.query("SELECT pg_advisory_xact_lock($1::int, hashtext($2))", [LOCK_CLASS, `web-session:${webSessionId}`]);
}

async function lockApprover(tx: SqlExecutor, userId: string): Promise<void> {
  await tx.query("SELECT pg_advisory_xact_lock($1::int, hashtext($2))", [LOCK_CLASS, `approver:${userId}`]);
}

function sameId(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

/**
 * Inside startDeviceAuthorization's transaction, before the new row is
 * inserted: contest every unexpired pending request already bound to this web
 * session. Returns how many were contested; the caller marks the new row
 * contested too when any were. Nothing is denied, so the person can still
 * approve their own code on the approval page.
 */
export async function contestPendingForWebSession(tx: SqlExecutor, webSessionId: string): Promise<number> {
  await lockWebSession(tx, webSessionId);
  const contested = await tx.query<{ id: string }>(
    `UPDATE device_authorizations SET web_session_contested_at = now(), updated_at = now()
      WHERE web_session_id = $1 AND status = 'pending' AND expires_at > now()
      RETURNING id`,
    [webSessionId],
  );
  return contested.rows.length;
}

export async function approveDeviceForWebSession(database: Database, input: {
  userCode: string;
  /** The validated X-Agent-Relay-Web-Session of the MCP call; absent refuses. */
  webSessionId: string | null | undefined;
  userId: string;
  organizationId: string;
  workspaceId: string;
  /** The MCP OAuth grant making the call: revoking it revokes the device session. */
  oauthGrantId: string;
  /** Device session refresh lifetime: a session counts as signed in this long after approval. */
  signedInWindowMs: number;
  /** A token-level OAuth consent proof; missing means not personal. */
  approverPersonalSignIn?: boolean;
  sharePersonalOriginAvailable?: (executor: Pick<SqlExecutor, "query">) => Promise<boolean>;
  /** Runs after the tenancy locks inside the approval transaction; throws when the caller's credential is no longer live. */
  fence?: (tx: SqlExecutor) => Promise<void>;
  now?: () => Date;
}): Promise<WebSessionApprovalResult> {
  const refused = (reason: WebSessionApprovalRefusal) => ({ kind: "refused", reason }) as const;
  const webSessionId = input.webSessionId;
  if (!webSessionId || !CLAUDE_WEB_SESSION_ID.test(webSessionId)) return refused("web_session_missing");
  const userCode = normalizeUserCode(input.userCode);
  if (!userCode) return refused("invalid_user_code");
  const now = input.now?.() ?? new Date();

  type Row = {
    id: string; status: string; expires_at: Date | string; expired: boolean; client_name: string | null;
    web_session_id: string | null; web_session_contested_at: Date | string | null; requested_workspace_id: string | null;
  };
  const read = async (executor: Pick<SqlExecutor, "query">) => (await executor.query<Row>(
    `SELECT id, status, expires_at, expires_at <= clock_timestamp() AS expired, client_name, web_session_id, web_session_contested_at, requested_workspace_id
       FROM device_authorizations WHERE user_code = $1`, [userCode])).rows[0];
  const existing = await read(database);
  if (!existing) return refused("not_found");
  const lapsed = existing.expired || new Date(existing.expires_at).getTime() <= now.getTime();
  if (existing.status === "pending" && lapsed) return refused("expired");
  if (existing.status !== "pending") return refused(existing.status === "expired" ? "expired" : "already_decided");
  if (!existing.web_session_id) return refused("device_not_bound");
  if (!sameId(existing.web_session_id, webSessionId)) return refused("web_session_mismatch");
  if (existing.web_session_contested_at) return refused("web_session_contested");
  if (existing.requested_workspace_id && existing.requested_workspace_id.toLowerCase() !== input.workspaceId.toLowerCase()) {
    return refused("workspace_mismatch");
  }

  const outcome = await database.transaction(async (tx) => {
    const personalColumns = await input.sharePersonalOriginAvailable?.(tx) ?? false;
    // The OAuth grant must still be live (user and organization locks), then
    // session, then person: serializes starts, approvals and the person cap.
    // Tenancy locks first (user, then organization), as organization
    // departure and the OAuth fence take them, so a departure that deleted
    // the membership row and waits on this grant cannot deadlock with us.
    // The fence takes them too; advisory locks are reentrant in a session.
    await lockUser(tx, input.userId);
    await lockOrganization(tx, input.organizationId);
    if (input.fence) await input.fence(tx);
    if (!await lockLiveOauthGrant(tx, input.oauthGrantId)) return "connector_revoked" as const;
    await lockWebSession(tx, webSessionId);
    await lockApprover(tx, input.userId);
    // Membership deletion cascades to device rows. The approval audit is
    // independent of membership and records only a hash of the public web
    // session ID. Count a device once even when both records are present.
    // A manual approval prevents another sign-in but never spends the MCP cap.
    const history = await tx.query<{ signed_in: boolean; approvals: string | number }>(
      `WITH approvals AS (
         SELECT id::text AS device, web_session_id = $2 AS same_session,
                approved_via IS NOT NULL AS automated, approved_at AS approved
           FROM device_authorizations
          WHERE approved_by_user_id = $1::uuid AND approved_at > LEAST($3::timestamptz, $4::timestamptz)
            AND (status IN ('approved','consumed') OR (status IN ('denied','expired') AND approved_via IS NOT NULL))
         UNION ALL
         SELECT split_part(split_part(target, ' ', 1), ':', 2),
                split_part(target, 'web_session:', 2) = $5,
                action = 'device.approve_from_web_session', created_at
           FROM admin_audit_events
          WHERE actor_kind = 'user' AND actor_id = $1::uuid::text
            AND action IN ('device.approve_from_web_session', 'device.approve_bound_manually')
            AND created_at > LEAST($3::timestamptz, $4::timestamptz)
       )
       SELECT COALESCE(bool_or(same_session AND approved > $3), false) AS signed_in,
              count(DISTINCT device) FILTER (WHERE automated AND approved > $4) AS approvals
         FROM approvals`,
      [input.userId, webSessionId, new Date(now.getTime() - input.signedInWindowMs),
        new Date(now.getTime() - DEVICE_APPROVAL_WINDOW_MS), shortHash(webSessionId)],
    );
    if (history.rows[0]!.signed_in) return "web_session_signed_in" as const;
    if (Number(history.rows[0]!.approvals) >= PERSON_APPROVALS_PER_WINDOW) return "person_limit" as const;
    // Membership in the connection's workspace, in its organization, read under a share lock.
    const member = await tx.query<{ id: string }>(
      `SELECT w.id FROM workspaces w
         JOIN organization_memberships m ON m.organization_id = w.organization_id AND m.user_id = $2 AND m.role <> 'guest'
        WHERE w.id = $1 AND w.organization_id = $3
        FOR SHARE OF m`,
      [input.workspaceId, input.userId, input.organizationId],
    );
    if (!member.rows[0]) return "not_member" as const;
    // PostgreSQL can evaluate an UPDATE predicate before waiting for a
    // concurrent row lock. Acquire it first, then compare with the live clock.
    await tx.query("SELECT id FROM device_authorizations WHERE id = $1 FOR UPDATE", [existing.id]);
    const updated = await tx.query<{ id: string }>(
      `UPDATE device_authorizations
          SET status = 'approved', approved_at = $2, approved_by_user_id = $3,
              organization_id = $4, workspace_id = $5, approved_via = $6, approved_by_oauth_grant_id = $7,
              desktop_host_name = CASE WHEN desktop_proof_required THEN NULL ELSE desktop_host_name END,
              desktop_consent_checked_at = CASE WHEN desktop_proof_required THEN clock_timestamp() END,
              updated_at = $2
              ${personalColumns ? ", approved_by_personal_sign_in = $9" : ""}
        WHERE id = $1 AND status = 'pending' AND expires_at > $2 AND expires_at > clock_timestamp()
          AND web_session_id = $8 AND web_session_contested_at IS NULL
        RETURNING id`,
      [existing.id, now, input.userId, input.organizationId, input.workspaceId,
        WEB_SESSION_APPROVAL_CHANNEL, input.oauthGrantId, webSessionId,
        ...(personalColumns ? [input.approverPersonalSignIn === true] : [])],
    );
    if (!updated.rows[0]) return "lost" as const;
    // Durable audit, in the same transaction as the approval. Never a code or the raw session id.
    await recordAudit(tx, {
      organizationId: input.organizationId,
      workspaceId: input.workspaceId,
      actor: { kind: "user", userId: input.userId },
      action: "device.approve_from_web_session",
      target: `device:${existing.id} grant:${input.oauthGrantId} web_session:${shortHash(webSessionId)}`,
    });
    return "approved" as const;
  });

  if (outcome === "approved") return { kind: "approved", id: existing.id, clientName: existing.client_name };
  if (outcome !== "lost") return refused(outcome);
  // The conditioned write lost. Name the cause only when it is known.
  const current = await read(database);
  if (current && current.status === "pending" && (current.expired || new Date(current.expires_at).getTime() <= now.getTime())) return refused("expired");
  if (current && current.status !== "pending") return refused("already_decided");
  if (current?.web_session_contested_at) return refused("web_session_contested");
  return refused("conflict");
}
