import type { SqlExecutor } from "./database.js";

/** Create a workspace and its initial delegation policy in the caller's transaction. */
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
}
