import { createHash } from "node:crypto";
import type { SqlExecutor } from "../database.js";
import { DEVICE_SESSION_SQL } from "../fleet/view.js";

/**
 * GET /api/v1/support/workspace-status (docs/support-status.md): one
 * workspace's Desktop machines for our support staff. No person, email, host
 * name, organization, workspace or session id, and no session content.
 */
export const SUPPORT_STATUS_AUDIT_ACTION = "support_status.viewed";
export const SUPPORT_STATUS_MACHINES_MAX = 200;
/** Ended sign-ins are listed for as long as the fleet view lists them. */
const ENDED_WINDOW_MS = 30 * 86_400_000;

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
        AND COALESCE(s.revoked_at, s.refresh_token_expires_at) > $2
      ORDER BY last_seen_at DESC, s.id
      LIMIT $3`,
    [workspaceId, new Date(now.getTime() - ENDED_WINDOW_MS), SUPPORT_STATUS_MACHINES_MAX + 1],
  )).rows;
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
    truncated: rows.length > SUPPORT_STATUS_MACHINES_MAX,
  };
}
