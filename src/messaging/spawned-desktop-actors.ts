import type { SqlExecutor } from "../database.js";
import { decryptSecret, type EncryptionKeyring } from "../crypto.js";
import { RelaycastCallError, type RelaycastClient } from "./relaycast.js";

type Scope = { workspaceId: string; userId: string; relayWorkspaceId: string };
type Actor = { agentId: string; name: string; address: string; token: string };
type Relay = Pick<RelaycastClient, "authenticatedAgent" | "getSpawnedAgent">;

export async function currentSpawnedNodeClaim(database: SqlExecutor, scope: Scope, nodeId: string): Promise<string | null> {
  const [row] = (await database.query<{ id: string }>(
    `SELECT id FROM fleet_node_owners
      WHERE workspace_id=$1 AND user_id=$2 AND relaycast_workspace_id=$3 AND node_id=$4`,
    [scope.workspaceId, scope.userId, scope.relayWorkspaceId, nodeId],
  )).rows;
  return row?.id ?? null;
}

/** The workspace roster supplies the server-stamped origin node. The agent's
 * token independently proves control of that exact immutable identity. */
export async function verifySpawnedDesktopActor(client: Relay, workspaceKey: string,
  relayWorkspaceId: string, nodeId: string, actor: Actor): Promise<boolean> {
  try {
    const [token, agent] = await Promise.all([
      client.authenticatedAgent(actor.token), client.getSpawnedAgent(workspaceKey, actor.name),
    ]);
    return token.workspaceId === relayWorkspaceId && token.id === actor.agentId &&
      agent?.id === actor.agentId && agent.name === actor.name && agent.address === actor.address &&
      agent.originNodeId === nodeId && agent.status !== "released";
  } catch (error) {
    if (error instanceof RelaycastCallError && (error.status === 401 || error.status === 403 || error.status === 404)) return false;
    throw error;
  }
}

export async function resolveSpawnedDesktopActor(input: Scope & { database: SqlExecutor; keyring: EncryptionKeyring;
  threadId: string; client: Relay; workspaceKey: string }): Promise<Actor | null> {
  const lookup = () => input.database.query<{
    node_claim_id: string; source_id: string; agent_id: string; name: string; address: string; token_ciphertext: string; node_id: string;
  }>(`SELECT s.node_claim_id, s.source_id, s.agent_id, s.name, s.address, s.token_ciphertext, n.node_id
       FROM spawned_desktop_actors s
       JOIN fleet_node_owners n ON n.id=s.node_claim_id AND n.workspace_id=s.workspace_id
        AND n.user_id=s.user_id AND n.relaycast_workspace_id=s.relaycast_workspace_id
      WHERE s.workspace_id=$1 AND s.user_id=$2 AND s.relaycast_workspace_id=$3 AND s.thread_id=$4 LIMIT 2`,
    [input.workspaceId, input.userId, input.relayWorkspaceId, input.threadId]);
  const { rows } = await lookup();
  if (rows.length !== 1) return null;
  const binding = rows[0]!;
  const actor = { agentId: binding.agent_id, name: binding.name, address: binding.address,
    token: decryptSecret(binding.token_ciphertext, input.keyring) };
  if (!await verifySpawnedDesktopActor(input.client, input.workspaceKey, input.relayWorkspaceId, binding.node_id, actor)) return null;
  const { rows: live } = await lookup();
  // Reconciliation may have cleared or rebound the thread during Relaycast verification.
  return live.length === 1 && live[0]!.token_ciphertext === binding.token_ciphertext &&
    live[0]!.node_claim_id === binding.node_claim_id && live[0]!.source_id === binding.source_id &&
    live[0]!.agent_id === binding.agent_id && live[0]!.name === binding.name && live[0]!.address === binding.address ? actor : null;
}
