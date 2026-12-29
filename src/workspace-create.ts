import type { SqlExecutor } from "./database.js";
import { NEW_WORKSPACE_AUDIENCE, type DefaultAudience } from "./teams/directory-sync.js";

/** How a new workspace's session audience starts (docs/team-scoped-sessions.md). */
export type NewWorkspaceOptions = {
  /**
   * Team sync on from creation. The server sets it when per-session access is
   * configured (relaygate serves session reads, `sessionAccessConfigured`); an
   * installation without it never reads team groups, and a direct Reader
   * refuses team-scoped workspaces, so there it stays off (no row), as before.
   * A function decides per organization (docs/gated-organizations.md).
   */
  teamSync?: boolean | ((organizationId: string) => boolean);
  /** The default audience written with team sync on, by organization; undefined is `single_team`. */
  defaultAudience?: (organizationId: string) => DefaultAudience | undefined;
};

/**
 * Create a workspace, its initial delegation policy and, with
 * `options.teamSync`, its session audience settings in the caller's
 * transaction.
 *
 * With team sync on the workspace gets the `single_team` default
 * (docs/team-scoped-sessions.md), or `private` in a gated organization (docs/gated-organizations.md). The setting is an explicit row, not an
 * implicit default, so its history trigger records it as of creation: the
 * as-of decision for a session accepted in this workspace reads that row.
 * Without it, or for a workspace made before this, there is no row: it stays
 * off until an operator turns it on (PATCH .../session-audience), or the
 * opt-in backfill does (SELFHOST_TEAM_SYNC_BACKFILL, src/teams/team-sync-backfill.ts),
 * which records the switch at that instant.
 */
export async function insertWorkspace(tx: SqlExecutor, workspace: {
  id: string;
  organizationId: string;
  name: string;
  relaycastWorkspaceId: string;
  relaycastApiKeyCiphertext: string;
}, options: NewWorkspaceOptions = {}): Promise<void> {
  await tx.query(
    `INSERT INTO workspaces
       (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
     VALUES ($1, $2, $3, $4, $5)`,
    [workspace.id, workspace.organizationId, workspace.name, workspace.relaycastWorkspaceId, workspace.relaycastApiKeyCiphertext],
  );
  await tx.query(
    "INSERT INTO delegation_policies (workspace_id, delegation_enabled) VALUES ($1, true)",
    [workspace.id],
  );
  const teamSync = typeof options.teamSync === "function"
    ? options.teamSync(workspace.organizationId) : options.teamSync;
  if (!teamSync) return;
  await tx.query(
    `INSERT INTO workspace_session_audience (workspace_id, team_sync, default_audience)
     VALUES ($1, $2, $3)`,
    [workspace.id, NEW_WORKSPACE_AUDIENCE.teamSync,
      options.defaultAudience?.(workspace.organizationId) ?? NEW_WORKSPACE_AUDIENCE.defaultAudience],
  );
}
