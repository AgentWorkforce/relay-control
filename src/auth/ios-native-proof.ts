import { createHash, timingSafeEqual } from "node:crypto";
import type { SqlExecutor } from "../database.js";

export const IOS_NATIVE_INBOX_SCOPE = "owner-inbox:access";
export const IOS_NATIVE_CLIENT = "ios_native";
export const IOS_NATIVE_CLIENT_NAME = "Agent Relay for iOS (Owner Inbox)";
/**
 * The client name an ios_native grant takes when the person approves it on
 * the current consent page, which discloses workspace device access as well
 * as Owner Inbox access. Start always records IOS_NATIVE_CLIENT_NAME, so a
 * grant approved under the older Inbox-only page keeps that name and is still
 * issued only IOS_NATIVE_INBOX_SCOPE. Server-written only; it also labels the
 * issued session.
 */
export const IOS_NATIVE_DEVICE_CLIENT_NAME = "Agent Relay for iOS";
/**
 * The consent version the current approve_ios_native page posts (`consent`).
 * Only a submission carrying it records device-access consent; a form loaded
 * from the earlier Inbox-only page (no `consent`) stays Inbox-only, whichever
 * server version receives it.
 */
export const IOS_NATIVE_DEVICE_CONSENT = "workspace_and_owner_inbox";

/** Any ios_native session, whichever consent it was issued under. */
export function iosNativeSession(scopes: readonly string[]): boolean {
  return scopes.includes(IOS_NATIVE_INBOX_SCOPE);
}

/**
 * An ios_native session issued under the Inbox-only consent (or refreshed
 * from one): no device scopes, so generic person routes refuse it.
 */
export function iosInboxOnlySession(scopes: readonly string[]): boolean {
  return scopes.includes(IOS_NATIVE_INBOX_SCOPE) && !scopes.includes("cli:auth");
}
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/u;
export function validIosDeviceChallenge(challenge: unknown): challenge is string {
  return typeof challenge === "string" && CHALLENGE.test(challenge);
}

const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/u;

export function parseIosDeviceStart(body: Record<string, unknown> | null):
  { kind: "legacy" } | { kind: "invalid" } | { kind: "ios_native"; challenge: string } {
  if (!body || !("client_kind" in body || "code_challenge" in body || "code_challenge_method" in body)) {
    return { kind: "legacy" };
  }
  if (body.client_kind !== IOS_NATIVE_CLIENT || !validIosDeviceChallenge(body.code_challenge) || body.code_challenge_method !== "S256" ||
      body.web_session_id != null || ["desktop_host_name", "desktop_code_challenge", "desktop_code_challenge_method"]
        .some(field => field in body)) {
    return { kind: "invalid" };
  }
  return { kind: "ios_native", challenge: body.code_challenge };
}

export function matchesIosDeviceVerifier(challenge: string | null, verifier: unknown): boolean {
  if (!challenge || !CHALLENGE.test(challenge) || typeof verifier !== "string" || !VERIFIER.test(verifier)) return false;
  const actual = createHash("sha256").update(verifier).digest("base64url");
  return timingSafeEqual(Buffer.from(challenge), Buffer.from(actual));
}

/** Recheck the exact consented session before changing a device or dispatching an alert. */
export async function isLiveIosPushSession(
  db: SqlExecutor, workspaceId: string, userId: string, sessionId: string,
): Promise<boolean> {
  const result = await db.query(
    `SELECT d.id FROM token_sessions s
       JOIN device_authorizations d ON d.api_token_session_id = s.id
         AND d.approved_by_user_id = s.user_id AND d.workspace_id = s.workspace_id
         AND d.organization_id = s.organization_id
      WHERE s.id = $1 AND s.workspace_id = $2 AND s.user_id = $3
        AND s.revoked_at IS NULL AND s.access_token_expires_at > clock_timestamp()
        AND s.desktop_exchange_challenge IS NULL AND s.provisioned_by_token_id IS NULL
        AND 'cli:auth' = ANY(s.scopes) AND $4 = ANY(s.scopes) AND NOT ('mcp:desktop' = ANY(s.scopes))
        AND d.client_kind = $5 AND d.status = 'consumed' AND d.approved_by_oauth_grant_id IS NULL
        AND d.ios_code_challenge IS NOT NULL AND d.ios_consented_at IS NOT NULL AND d.ios_verified_at IS NOT NULL
        AND (d.requested_workspace_id IS NULL OR d.requested_workspace_id = s.workspace_id)`,
    [sessionId, workspaceId, userId, IOS_NATIVE_INBOX_SCOPE, IOS_NATIVE_CLIENT],
  );
  return result.rows.length === 1;
}
