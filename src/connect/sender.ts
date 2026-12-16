import { createHash } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import { GATE_ONLY_PERSON_IDENTITY_NAME_PREFIX, withLock } from "../messaging/identity.js";
import { RelaycastCallError, type RelaycastClient, type RemoteAgent } from "../messaging/relaycast.js";

const NAME = "agent-relay-connect";
const PERSONA = "Relay Connect";
const SOURCE = "control-connect-notice";

const metadata = (workspaceId: string) => ({ source: SOURCE, role: "connect", workspace_id: workspaceId });
const owned = (agent: RemoteAgent, workspaceId: string) =>
  agent.metadata.source === SOURCE && agent.metadata.workspace_id === workspaceId;

function names(workspaceId: string, gateOnly: boolean): string[] {
  const base = `${gateOnly ? GATE_ONLY_PERSON_IDENTITY_NAME_PREFIX : ""}${NAME}`;
  const digest = createHash("sha256").update(`${NAME}:${workspaceId}`).digest("hex");
  return [base, `${base}-${digest.slice(0, 6)}`, `${base}-${digest.slice(6, 18)}`];
}

async function acquire(relaycast: RelaycastClient, key: string, workspaceId: string, gateOnly: boolean) {
  const candidates = names(workspaceId, gateOnly);
  const found = await Promise.all(candidates.map(name => relaycast.getAgent(key, name)));
  const existing = found.find(row => row && owned(row, workspaceId));
  const takeBack = async (row: RemoteAgent) => ({ name: row.name,
    token: await relaycast.takeOver(key, row.name, row.id, `selfhost-workspace:${workspaceId}`) });
  if (existing) return takeBack(existing);
  for (const [index, name] of candidates.entries()) {
    if (found[index]) continue;
    try {
      const registered = await relaycast.registerSystemAgent(key, { name, persona: PERSONA, metadata: metadata(workspaceId) });
      return { name: registered.name, token: registered.token };
    } catch (error) {
      if (!(error instanceof RelaycastCallError && (error.status === 409 || error.code === "agent_already_exists")))
        throw error;
    }
    const raced = await relaycast.getAgent(key, name);
    if (raced && owned(raced, workspaceId)) return takeBack(raced);
  }
  throw new Error("connect_sender_unavailable");
}

/** Send from a Connect-specific identity in the recipient's own workspace. */
export async function sendAsConnect(
  deps: { database: Database; relaycast: RelaycastClient; gateOnly: boolean },
  workspace: { id: string; relaycastApiKey: string },
  input: { to: string; address: string; text: string; idempotencyKey: string },
  authorized: (tx: SqlExecutor) => Promise<boolean>,
): Promise<{ from: string } | null> {
  return withLock(deps.database, `${workspace.id}:${NAME}`, async tx => {
    const sender = await acquire(deps.relaycast, workspace.relaycastApiKey, workspace.id, deps.gateOnly);
    if (!(await authorized(tx))) return null;
    await deps.relaycast.sendDirectMessage({ token: sender.token, ...input });
    return { from: sender.name };
  });
}
