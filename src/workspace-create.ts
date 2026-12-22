import type { SqlExecutor } from "./database.js";
import { NEW_WORKSPACE_AUDIENCE } from "./teams/directory-sync.js";

/**
 * Create a workspace, its initial delegation policy and its session audience
 * settings in the caller's transaction.
 *
 * A new workspace has team sync on with the `single_team` default
 * (docs/team-scoped-sessions.md). The setting is an explicit row, not an
 * implicit default, so its history trigger records it as of creation: the
 * as-of decision for a session accepted in this workspace reads that row. A
 * workspace made before this has no row and stays off until an operator turns
 * it on (PATCH .../session-audience), which records the switch at that instant.
 */
export async function insertWorkspace(tx: SqlExecutor, workspace: {
  id: string;
  organizationId: string;
  name: string;
  relaycastWorkspaceId: string;
  relaycastApiKeyCiphertext: string;
}): Promise<void> {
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
  await tx.query(
    `INSERT INTO workspace_session_audience (workspace_id, team_sync, default_audience)
     VALUES ($1, $2, $3)`,
    [workspace.id, NEW_WORKSPACE_AUDIENCE.teamSync, NEW_WORKSPACE_AUDIENCE.defaultAudience],
  );
}
