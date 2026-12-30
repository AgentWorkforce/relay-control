import { createHash } from "node:crypto";
import type { SqlExecutor } from "../database.js";
import { DEVICE_SESSION_SQL } from "../fleet/view.js";
import { IOS_NATIVE_INBOX_SCOPE } from "../auth/ios-native-proof.js";

/**
 * GET /api/v1/support/workspace-status (docs/support-status.md): one
 * workspace's Desktop machines for our support staff. No person, email, host
 * name, organization, workspace or session id, and no session content.
 */
export const SUPPORT_STATUS_AUDIT_ACTION = "support_status.viewed";
export const SUPPORT_STATUS_MACHINES_MAX = 200;
/** Ended sign-ins are listed for as long as the fleet view lists them. */
const ENDED_WINDOW_MS = 30 * 86_400_000;

/**
 * CLI and iOS sign-ins carry the same device scopes as Desktop's. These are the
 * marks only Desktop leaves on a row (alias `s`): its session scope, its host
 * name, an enrollment key, or the version from its own User-Agent.
 */
const DESKTOP_MARK_SQL = `('desktop:workspaces' = ANY(s.scopes) OR s.desktop_host_name IS NOT NULL
        OR s.provisioned_by_token_id IS NOT NULL OR s.client_version IS NOT NULL)`;

type Row = {
  id: string;
  client_version: string | null;
  client_platform: string | null;
  last_seen_at: Date | string;
  revoked_at: Date | string | null;
  refresh_token_expires_at: Date | string;
};

export async function supportWorkspaceStatus(executor: SqlExecutor, workspaceId: string, now: Date) {
  const rows = (await executor.query<Row>(
    `SELECT s.id, s.client_version, s.client_platform, s.revoked_at, s.refresh_token_expires_at,
            COALESCE(s.policy_seen_at, s.last_refreshed_at, s.created_at) AS last_seen_at
       FROM token_sessions s
      WHERE s.workspace_id = $1
        AND ${DEVICE_SESSION_SQL}
        AND NOT ($4 = ANY(s.scopes))
        AND ${DESKTOP_MARK_SQL}
        AND COALESCE(s.revoked_at, s.refresh_token_expires_at) > $2
      ORDER BY last_seen_at DESC, s.id
      LIMIT $3`,
    [workspaceId, new Date(now.getTime() - ENDED_WINDOW_MS), SUPPORT_STATUS_MACHINES_MAX + 1, IOS_NATIVE_INBOX_SCOPE],
  )).rows;
  // A CLI, or a Desktop too old to leave a mark: counted, so an empty list isn't read as "no Desktop".
  const unidentified = (await executor.query<{ count: number }>(
    `SELECT count(*)::int AS count
       FROM token_sessions s
      WHERE s.workspace_id = $1
        AND ${DEVICE_SESSION_SQL}
        AND NOT ($3 = ANY(s.scopes))
        AND NOT ${DESKTOP_MARK_SQL}
        AND s.revoked_at IS NULL AND s.refresh_token_expires_at > $2`,
    [workspaceId, now, IOS_NATIVE_INBOX_SCOPE],
  )).rows[0]!.count;
  return {
    as_of: now.toISOString(),
    machines: rows.slice(0, SUPPORT_STATUS_MACHINES_MAX).map((row) => ({
      // Stable while the machine stays signed in, and useless as a credential or an id.
      ref: createHash("sha256").update(`support-status:${row.id}`).digest("hex").slice(0, 12),
      platform: row.client_platform,
      client_version: row.client_version,
      last_seen_at: new Date(row.last_seen_at).toISOString(),
      sign_in: row.revoked_at !== null ? "revoked"
        : new Date(row.refresh_token_expires_at).getTime() <= now.getTime() ? "expired" : "active",
    })),
    unidentified_sign_ins: unidentified,
    truncated: rows.length > SUPPORT_STATUS_MACHINES_MAX,
  };
}
