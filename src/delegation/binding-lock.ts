import type { SqlExecutor } from "../database.js";

/**
 * Serializes every write that can create an agent's Control binding for one
 * Relaycast agent id (a claim completing, a launch recorded ready from its
 * worker's proof), so each sees the other's committed row before it decides.
 * Transaction-scoped: take it inside the writing transaction, after any
 * network call.
 */
export async function lockAgentBinding(tx: Pick<SqlExecutor, "query">, relaycastWorkspaceId: string, agentId: string): Promise<void> {
  await tx.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`agent-binding:${relaycastWorkspaceId}:${agentId}`]);
}
