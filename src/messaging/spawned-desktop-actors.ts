import type { SqlExecutor } from "../database.js";
import { decryptSecret, type EncryptionKeyring } from "../crypto.js";
import { RelaycastCallError, type RelaycastClient } from "./relaycast.js";

type Scope = { workspaceId: string; userId: string; relayWorkspaceId: string };
export type SpawnedActorProof = { nodeClaimId: string; nodeId: string; sourceId: string; address: string; tokenCiphertext: string };
type Native = { threadId: string; sourceId?: string; kind?: "codex" | "claude" };
type Actor = { agentId: string; name: string; address: string; token: string; proof?: SpawnedActorProof };
type Relay = Pick<RelaycastClient, "authenticatedAgent" | "getSpawnedAgent">;

export async function currentSpawnedNodeClaim(database: SqlExecutor, scope: Scope, nodeId: string): Promise<string | null> {
  const [row] = (await database.query<{ id: string }>(
    `SELECT id FROM fleet_node_owners
      WHERE workspace_id=$1 AND user_id=$2 AND relaycast_workspace_id=$3 AND node_id=$4`,
    [scope.workspaceId, scope.userId, scope.relayWorkspaceId, nodeId],
  )).rows;
  return row?.id ?? null;
}

/** Only the authenticated launch journal can supply missing spawn-time
 * ownership. A subsequent claim on the same node cannot inherit a launch.
 * Return no credentials, authority hashes, tasks or other owners' rows. */
export async function launchReceipts(database: SqlExecutor, scope: Scope, nodeId: string, invocations?: string[]) {
  return (await database.query<{
    relay_workspace_id: string; spawn_id: string; invocation_id: string; node_id: string; agent_id: string; name: string; address: string; kind: string;
  }>(`SELECT relay_workspace_id, spawn_id, invocation_id, node_id, agent_id, name, address, kind FROM (
    SELECT s.relaycast_workspace_id AS relay_workspace_id, s.id AS spawn_id, s.invocation_id, s.node_id, s.worker_id AS agent_id, s.agent_name AS name,
           s.worker_address AS address, s.cli AS kind, s.created_at,
           count(*) OVER (PARTITION BY s.invocation_id) AS matches
      FROM relay_spawns s JOIN fleet_node_owners n
        ON n.node_id=s.node_id AND n.workspace_id=s.workspace_id AND n.user_id=s.user_id
        AND n.relaycast_workspace_id=s.relaycast_workspace_id AND n.created_at<=s.created_at
      WHERE s.workspace_id=$1 AND s.user_id=$2 AND s.relaycast_workspace_id=$3 AND s.node_id=$4
        AND ($5::text[] IS NULL OR s.invocation_id = ANY($5::text[]))
        AND s.state='ready' AND s.cli IN ('codex','claude') AND s.invocation_id IS NOT NULL
        AND s.worker_id IS NOT NULL AND s.worker_address IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM relay_spawn_retirements r WHERE r.spawn_id=s.id)
       ) candidates WHERE matches=1
    ORDER BY created_at DESC, spawn_id LIMIT 512`,
    [scope.workspaceId, scope.userId, scope.relayWorkspaceId, nodeId, invocations ?? null])).rows;
}

// Only these two constant table names reach the SQL templates.
export function workerTable(kind?: string) {
  if (kind === "claude") return "spawned_claude_actors";
  if (kind === undefined || kind === "codex") return "spawned_desktop_actors";
  throw new Error("Unsupported scoped provider");
}

// Legacy Codex bindings have no journal id. Receipted workers lose access
// immediately when release begins, including between admission and a write.
// NULL also covers pre-upgrade rows. Do not grandfather a binding once
// Control knows this agent belongs to a launch, even if it has since ended.
const liveLaunch = (lock: boolean) => `((s.spawn_id IS NULL AND NOT EXISTS (
  SELECT 1 FROM relay_spawns known
    WHERE known.relaycast_workspace_id=s.relaycast_workspace_id AND known.worker_id=s.agent_id
)) OR EXISTS (
  SELECT 1 FROM relay_spawns l WHERE l.id=s.spawn_id AND l.state='ready'
    AND l.workspace_id=s.workspace_id AND l.user_id=s.user_id AND l.worker_id=s.agent_id
    AND l.relaycast_workspace_id=s.relaycast_workspace_id
    AND NOT EXISTS (SELECT 1 FROM relay_spawn_retirements r WHERE r.spawn_id=l.id)
    ${lock ? "FOR SHARE OF l" : ""}))`;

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

export async function resolveSpawnedDesktopActor(input: Scope & Native & { database: SqlExecutor; keyring: EncryptionKeyring;
  client: Relay; workspaceKey: string }): Promise<Actor | null> {
  if (input.kind === "claude" && !input.sourceId) return null;
  const lookup = () => input.database.query<{
    node_claim_id: string; source_id: string; agent_id: string; name: string; address: string; token_ciphertext: string; node_id: string;
  }>(`SELECT s.node_claim_id, s.source_id, s.agent_id, s.name, s.address, s.token_ciphertext, n.node_id
       FROM ${workerTable(input.kind)} s
       JOIN fleet_node_owners n ON n.id=s.node_claim_id AND n.workspace_id=s.workspace_id
        AND n.user_id=s.user_id AND n.relaycast_workspace_id=s.relaycast_workspace_id
      WHERE s.workspace_id=$1 AND s.user_id=$2 AND s.relaycast_workspace_id=$3 AND s.thread_id=$4
        AND ($5::text IS NULL OR s.source_id=$5) AND ${liveLaunch(false)} LIMIT 2`,
    [input.workspaceId, input.userId, input.relayWorkspaceId, input.threadId, input.sourceId ?? null]);
  const { rows } = await lookup();
  if (rows.length !== 1) return null;
  const binding = rows[0]!;
  const actor = { agentId: binding.agent_id, name: binding.name, address: binding.address,
    token: decryptSecret(binding.token_ciphertext, input.keyring) };
  if (!await verifySpawnedDesktopActor(input.client, input.workspaceKey, input.relayWorkspaceId, binding.node_id, actor)) return null;
  const { rows: live } = await lookup();
  // Reconciliation may have cleared or rebound the thread during Relaycast verification.
  const unchanged = live.length === 1 && live[0]!.node_id === binding.node_id && live[0]!.token_ciphertext === binding.token_ciphertext &&
    live[0]!.node_claim_id === binding.node_claim_id && live[0]!.source_id === binding.source_id &&
    live[0]!.agent_id === binding.agent_id && live[0]!.name === binding.name && live[0]!.address === binding.address;
  return unchanged ? { ...actor, proof: { nodeClaimId: binding.node_claim_id, nodeId: binding.node_id,
    sourceId: binding.source_id, address: binding.address, tokenCiphertext: binding.token_ciphertext } } : null;
}

/** Recheck a previously verified proof under live custody locks. Network
 * verification must finish before the caller enters its inbox transaction. */
export async function verifySpawnedDesktopActorInTransaction(input: Scope & Native,
  expected: { agentId: string; name: string; proof?: SpawnedActorProof }, tx: Pick<SqlExecutor, "query">): Promise<boolean> {
  const proof = expected.proof;
  if ((input.kind === "claude" && !input.sourceId) || !proof || (input.sourceId !== undefined && proof.sourceId !== input.sourceId)) return false;
  // Discover the parent without a child lock. Node release locks/deletes the
  // parent first and then cascades to its bindings; retain that lock order.
  const candidates = (await tx.query<{ node_claim_id: string }>(`SELECT node_claim_id FROM ${workerTable(input.kind)} s
    WHERE workspace_id=$1 AND user_id=$2 AND relaycast_workspace_id=$3 AND thread_id=$4
      AND ($5::text IS NULL OR source_id=$5) AND ${liveLaunch(false)} LIMIT 2`,
  [input.workspaceId,input.userId,input.relayWorkspaceId,input.threadId,input.sourceId ?? null])).rows;
  if (candidates.length !== 1 || candidates[0]!.node_claim_id !== proof.nodeClaimId) return false;
  const claims = (await tx.query<{ node_id: string }>(`SELECT node_id FROM fleet_node_owners
    WHERE id=$1 AND workspace_id=$2 AND user_id=$3 AND relaycast_workspace_id=$4 FOR SHARE`,
  [proof.nodeClaimId,input.workspaceId,input.userId,input.relayWorkspaceId])).rows;
  if (claims.length !== 1 || claims[0]!.node_id !== proof.nodeId) return false;
  const bindings = (await tx.query<{ name: string; address: string; token_ciphertext: string }>(
    `SELECT name,address,token_ciphertext FROM ${workerTable(input.kind)} s
      WHERE workspace_id=$1 AND user_id=$2 AND relaycast_workspace_id=$3 AND thread_id=$4
        AND node_claim_id=$5 AND agent_id=$6 AND source_id=$7 AND ${liveLaunch(true)} LIMIT 2 FOR SHARE`,
    [input.workspaceId,input.userId,input.relayWorkspaceId,input.threadId,proof.nodeClaimId,expected.agentId,proof.sourceId])).rows;
  return bindings.length === 1 && bindings[0]!.name === expected.name && bindings[0]!.address === proof.address
    && bindings[0]!.token_ciphertext === proof.tokenCiphertext;
}
