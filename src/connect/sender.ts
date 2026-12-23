import { createHash } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import { GATE_ONLY_PERSON_IDENTITY_NAME_PREFIX } from "../messaging/identity.js";
import { RelaycastCallError, type RelaycastClient, type RemoteAgent } from "../messaging/relaycast.js";

const NAME = "agent-relay-connect";
const PERSONA = "Relay Connect";
const SOURCE = "control-connect-notice";
const queues = new Map<string, Promise<unknown>>();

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

/**
 * The Relaycast agent id this workspace's Connect notices come from, or null
 * before the first notice. Desktop compares a notice's sender id with it, so a
 * look-alike agent cannot pass for Control's Connect sender. Read-only: it
 * never registers or takes over the sender.
 */
export async function connectSenderId(relaycast: RelaycastClient, key: string, workspaceId: string,
  gateOnly: boolean): Promise<string | null> {
  const found = await Promise.all(names(workspaceId, gateOnly).map(name => relaycast.getAgent(key, name)));
  return found.find(row => row && owned(row, workspaceId))?.id ?? null;
}

/** Send from a Connect-specific identity in the recipient's own workspace. */
export async function sendAsConnect(
  deps: { database: Database; relaycast: RelaycastClient; gateOnly: boolean },
  workspace: { id: string; relaycastApiKey: string },
  input: { to: string; address: string; text: string; idempotencyKey: string },
  authorized: (tx: SqlExecutor) => Promise<boolean>,
  signal?: AbortSignal,
  onQueueStart?: () => void,
): Promise<{ from: string } | null> {
  const key = workspace.id;
  const previous = queues.get(key) ?? Promise.resolve();
  const task = previous.catch(() => undefined).then(async () => {
    onQueueStart?.();
    const authorizedNow = () => deps.database.transaction(async tx => {
      await tx.query("SELECT set_config('lock_timeout', '2s', true), set_config('statement_timeout', '2s', true)");
      return authorized(tx);
    }, signal);
    for (let attempt = 0; attempt < 3; attempt++) {
      signal?.throwIfAborted();
      if (!(await authorizedNow())) return null;
      signal?.throwIfAborted();
      const sender = await acquire(deps.relaycast, workspace.relaycastApiKey, workspace.id, deps.gateOnly);
      if (!(await authorizedNow())) return null;
      signal?.throwIfAborted();
      try {
        await deps.relaycast.sendDirectMessage({ token: sender.token, ...input });
        return { from: sender.name };
      } catch (error) {
        if (!(error instanceof RelaycastCallError && error.status === 401 && attempt < 2)) throw error;
        await new Promise(resolve => setTimeout(resolve, 25 + Math.floor(Math.random() * 50)));
      }
    }
    throw new Error("connect_wake_unavailable");
  });
  let abort: (() => void) | undefined;
  let releaseTail: (() => void) | undefined;
  const abandoned = signal ? new Promise<void>(resolve => { releaseTail = resolve; }) : undefined;
  let releaseTimer: ReturnType<typeof setTimeout> | undefined;
  let tailDone = false;
  const aborted = signal ? new Promise<never>((_, reject) => {
    abort = () => {
      reject(signal.reason ?? new Error("connect_wake_timeout"));
      void previous.catch(() => undefined).then(() => {
        if (tailDone) return;
        releaseTimer = setTimeout(() => releaseTail?.(), 2_000);
        releaseTimer.unref();
      });
    };
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
  }) : undefined;
  const bounded = aborted ? Promise.race([task, aborted]) : task;
  const tail = abandoned ? Promise.race([task.catch(() => undefined), abandoned]) : task.catch(() => undefined);
  queues.set(key, tail);
  void tail.finally(() => {
    tailDone = true;
    if (releaseTimer) clearTimeout(releaseTimer);
    if (queues.get(key) === tail) queues.delete(key);
  });
  try { return await bounded; }
  finally {
    if (abort) signal?.removeEventListener("abort", abort);
  }
}
