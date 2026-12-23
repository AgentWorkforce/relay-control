import { recordAudit } from "../admin/audit.js";
import { decryptSecret, type EncryptionKeyring } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { RelaycastCallError, type RelaycastClient, type RosterAgent } from "../messaging/relaycast.js";

/**
 * Ends the agents a person launched once that person is removed from the
 * organization or made a guest (docs/agent-launch.md, "When the person
 * leaves"; migration 0134).
 *
 * `queueMemberLaunchRetirementsIn` runs in the membership transaction. The
 * worker then acts with the workspace key, never with the launcher's own
 * token: it revokes the agent's Relaycast token, then releases it. Relaycast
 * lets the agent's own machine, or a saved recovery proof, recover a revoked
 * identity, so an agent whose release is not confirmed by the second attempt
 * is removed outright, which ends recovery too. A row completes only when the
 * agent is gone. Each pass also queues live
 * launches whose person is no longer a member, which covers a launch that was
 * in flight during the removal and people who left before this existed.
 *
 * A queued row is worked off even if the person rejoins in the meantime.
 */
export type LaunchRetirementOutcome = "released" | "absent" | "never_started" | "workspace_mismatch";
export type LaunchRetirementResult = { completed: number; pending: number };

const LIVE = "s.state NOT IN ('failed', 'released')";
/** A launch that never produced an agent is given up after this long. */
export const LAUNCH_NEVER_STARTED_MS = 24 * 3_600_000;
const PAGE = 20;
const PASS_BUDGET_MS = 30_000;
const INTERVAL_MS = 15_000;

/** 60 s doubling, capped at one hour. Later than the worst case of one attempt, so two passes never overlap on a row. */
export function launchRetirementBackoffMs(attempts: number): number {
  return Math.min(60_000 * 2 ** Math.min(Math.max(0, attempts - 1), 10), 3_600_000);
}

/** Queues a person's live launches and drops their unused launch and hosted credentials. */
export async function queueMemberLaunchRetirementsIn(tx: SqlExecutor, member: { organizationId: string; userId: string }): Promise<void> {
  await tx.query(
    `INSERT INTO relay_spawn_retirements (spawn_id)
     SELECT s.id FROM relay_spawns s JOIN workspaces w ON w.id = s.workspace_id
      WHERE w.organization_id = $1 AND s.user_id = $2 AND ${LIVE}
     ON CONFLICT (spawn_id) DO NOTHING`,
    [member.organizationId, member.userId]);
  for (const table of ["relay_launch_credentials", "relay_hosted_credentials"]) {
    await tx.query(`DELETE FROM ${table} WHERE organization_id = $1 AND user_id = $2 AND redeemed_at IS NULL`,
      [member.organizationId, member.userId]);
  }
}

type Claimed = {
  spawnId: string; attempts: number; workspaceId: string; organizationId: string; userId: string; actorId: string;
  relaycastWorkspaceId: string; agentName: string; nodeId: string; invocationId: string | null; workerId: string | null;
  state: string; createdAt: Date; boundRelaycastId: string | null; keyCiphertext: string | null;
};

export class LaunchRetirement {
  private running: Promise<LaunchRetirementResult> | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  private rerun = false;
  private stopped = false;
  private warned = false;

  constructor(readonly deps: {
    database: Database; keyring: EncryptionKeyring; client: RelaycastClient; now?: () => Date;
  }) {}

  start(): void {
    if (this.timer) return;
    this.stopped = false;
    this.timer = setInterval(() => this.kick(), INTERVAL_MS);
    this.timer.unref();
    this.kick();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.rerun = false;
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await this.running?.catch(() => undefined);
  }

  /** Never waits on Relaycast; a removal request returns before the agents are released. */
  kick(): void {
    if (this.stopped) return;
    if (this.running) { this.rerun = true; return; }
    void this.drain().then(() => { this.warned = false; }, (error) => {
      // Once per outage, not every 15 s.
      if (!this.warned) console.error("[launch-retirement] pass failed", { error: error instanceof Error ? error.name : "unknown" });
      this.warned = true;
    });
  }

  drain(): Promise<LaunchRetirementResult> {
    if (this.running) return this.running;
    const task = this.run().finally(() => {
      if (this.running === task) this.running = null;
      if (this.rerun && !this.stopped) { this.rerun = false; this.kick(); }
    });
    this.running = task;
    return task;
  }

  private clock(): Date { return this.deps.now?.() ?? new Date(); }

  private async run(): Promise<LaunchRetirementResult> {
    const started = Date.now();
    await this.deps.database.query(
      `INSERT INTO relay_spawn_retirements (spawn_id)
       SELECT s.id FROM relay_spawns s JOIN workspaces w ON w.id = s.workspace_id
        WHERE ${LIVE}
          AND NOT EXISTS (SELECT 1 FROM organization_memberships m
                           WHERE m.organization_id = w.organization_id AND m.user_id = s.user_id AND m.role <> 'guest')
       ON CONFLICT (spawn_id) DO NOTHING`);
    const result: LaunchRetirementResult = { completed: 0, pending: 0 };
    for (let index = 0; index < PAGE; index += 1) {
      if (index > 0 && Date.now() - started >= PASS_BUDGET_MS) { this.rerun = true; return result; }
      const row = await this.claim();
      if (!row) return result;
      try {
        const outcome = await this.attempt(row);
        if (outcome) { await this.complete(row, outcome); result.completed += 1; } else result.pending += 1;
      } catch (error) {
        result.pending += 1;
        // No names, ids, upstream bodies or tokens.
        console.error("[launch-retirement] deferred", {
          error: error instanceof Error ? error.name : "unknown",
          ...(error instanceof RelaycastCallError ? { status: error.status } : {}),
        });
      }
    }
    this.rerun = true;
    return result;
  }

  /** Takes the next due row and pushes its next attempt out first, so a crash simply retries later. */
  private async claim(): Promise<Claimed | null> {
    const now = this.clock();
    return this.deps.database.transaction(async (tx) => {
      const due = (await tx.query<{ spawn_id: string; attempts: number }>(
        `SELECT spawn_id, attempts FROM relay_spawn_retirements
          WHERE completed_at IS NULL AND (next_attempt_at IS NULL OR next_attempt_at <= $1)
          ORDER BY next_attempt_at NULLS FIRST, created_at, spawn_id LIMIT 1 FOR UPDATE SKIP LOCKED`, [now])).rows[0];
      if (!due) return null;
      const attempts = Number(due.attempts) + 1;
      await tx.query("UPDATE relay_spawn_retirements SET attempts = $2, next_attempt_at = $3 WHERE spawn_id = $1",
        [due.spawn_id, attempts, new Date(now.getTime() + launchRetirementBackoffMs(attempts))]);
      const row = (await tx.query<Record<string, unknown>>(
        `SELECT s.workspace_id, s.user_id, s.actor_id, s.relaycast_workspace_id, s.agent_name, s.node_id, s.invocation_id,
                s.worker_id, s.state, s.created_at, w.organization_id, w.relaycast_workspace_id AS bound_relaycast_id,
                w.relaycast_api_key_ciphertext
           FROM relay_spawns s JOIN workspaces w ON w.id = s.workspace_id WHERE s.id = $1`, [due.spawn_id])).rows[0]!;
      const nullable = (value: unknown) => typeof value === "string" ? value : null;
      return {
        spawnId: due.spawn_id, attempts, workspaceId: String(row.workspace_id), organizationId: String(row.organization_id),
        userId: String(row.user_id), actorId: String(row.actor_id), relaycastWorkspaceId: String(row.relaycast_workspace_id),
        agentName: String(row.agent_name), nodeId: String(row.node_id), invocationId: nullable(row.invocation_id),
        workerId: nullable(row.worker_id), state: String(row.state), createdAt: new Date(row.created_at as string | Date),
        boundRelaycastId: nullable(row.bound_relaycast_id), keyCiphertext: nullable(row.relaycast_api_key_ciphertext),
      };
    });
  }

  /** One attempt, with no lock held. Null leaves the row for its next attempt; so does a throw. */
  private async attempt(row: Claimed): Promise<LaunchRetirementOutcome | null> {
    if (row.state === "released") return "released";
    if (row.state === "failed") return "never_started";
    // The workspace now uses another Relaycast workspace: its key must never act on a same-named agent there.
    if (row.boundRelaycastId !== null && row.boundRelaycastId !== row.relaycastWorkspaceId) return "workspace_mismatch";
    // Not connected right now; it may be again.
    if (!row.boundRelaycastId || !row.keyCiphertext) return null;
    const { client } = this.deps;
    const key = decryptSecret(row.keyCiphertext, this.deps.keyring);
    const agent = await this.find(key, row);
    if (!agent) {
      if (row.workerId) return "absent";
      // Still starting, or it never will.
      return this.clock().getTime() - row.createdAt.getTime() >= LAUNCH_NEVER_STARTED_MS ? "never_started" : null;
    }
    // Recorded before the release, so a later attempt knows which agent this launch became.
    if (!row.workerId) {
      await this.deps.database.query("UPDATE relay_spawns SET worker_id = $2, revision = revision + 1, updated_at = now() WHERE id = $1 AND worker_id IS NULL",
        [row.spawnId, agent.id]);
    }
    if (!await client.revokeAgentToken(key, agent.name, agent.id, `selfhost-user:${row.userId}`, "The person who launched this agent left the organization")) {
      return "absent";
    }
    // A failed release replays its failure under the same key, so each attempt is its own.
    let released = false, refused: unknown;
    try {
      released = await client.releaseAgentAsWorkspace(key, agent.name, agent.id,
        "The person who launched this agent left the organization", `selfhost-owner-left:${row.spawnId}:${row.attempts}`);
    } catch (error) { refused = error; }
    if (released) return "released";
    if (row.attempts < 2) {
      if (refused) throw refused;
      return null;
    }
    // Pending, or failed: the machine reports failures too, so neither may keep the agent. Relaycast deletes by name
    // only, so look again who holds it now.
    const holder = await client.getSpawnedAgent(key, agent.name);
    if (holder?.id !== agent.id) return null;
    await client.deleteAgent(key, agent.name);
    return "released";
  }

  /** The live agent this launch became, matched by immutable id or by its launch's provenance, never by name alone. */
  private async find(key: string, row: Claimed): Promise<RosterAgent | null> {
    const { client } = this.deps;
    const named = await client.getSpawnedAgent(key, row.agentName);
    if (row.workerId) {
      if (named?.id === row.workerId) return named.status === "released" ? null : named;
      return (await client.listAgents(key, "all", { includeStale: true }))
        .find(agent => agent.id === row.workerId && agent.status !== "released") ?? null;
    }
    if (!named || named.status === "released") return null;
    const fleet = named.metadata.fleet;
    if (typeof fleet !== "object" || fleet === null) return null;
    const { invocation_id: invocationId, node_id: nodeId } = fleet as Record<string, unknown>;
    if (typeof invocationId !== "string" || nodeId !== row.nodeId) return null;
    if (row.invocationId) return invocationId === row.invocationId ? named : null;
    // The launch's response was lost. Another launch's agent, such as one made after rejoining, is not this one's.
    // A newer launch by the same actor whose own response is still missing may own it too: leave that to its own row.
    // One that failed without an invocation was never accepted, so it owns nothing and must not hold this one up.
    const other = await this.deps.database.query(
      `SELECT 1 FROM relay_spawns WHERE workspace_id = $1 AND id <> $3 AND (invocation_id = $2
          OR (invocation_id IS NULL AND state <> 'failed' AND actor_id = $7 AND agent_name = $4 AND node_id = $5 AND created_at > $6)) LIMIT 1`,
      [row.workspaceId, invocationId, row.spawnId, row.agentName, row.nodeId, row.createdAt, row.actorId]);
    if (other.rows.length) return null;
    // Ask Relaycast who started this agent.
    const invocation = await client.getRelayInvocation(key, "spawn", invocationId).catch((error: unknown) => {
      if (error instanceof RelaycastCallError && error.status === 404) return null;
      throw error;
    });
    return invocation?.callerId === row.actorId && invocation.nodeId === row.nodeId ? named : null;
  }

  private complete(row: Claimed, outcome: LaunchRetirementOutcome): Promise<void> {
    return this.deps.database.transaction(async (tx) => {
      const done = await tx.query(
        "UPDATE relay_spawn_retirements SET completed_at = $2, outcome = $3 WHERE spawn_id = $1 AND completed_at IS NULL RETURNING spawn_id",
        [row.spawnId, this.clock(), outcome]);
      if (!done.rows.length) return;
      // Terminal, so the launcher's own hosted participant can be cleaned up too.
      // A launch on another Relaycast workspace keeps its state: nothing was done to it.
      if (outcome !== "workspace_mismatch") await tx.query(
        `UPDATE relay_spawns s SET state = $2, revision = revision + 1, updated_at = now(),
                audit = audit || jsonb_build_array(jsonb_build_object('event', 'owner_left', 'at', $3::text, 'outcome', $4::text))
          WHERE id = $1 AND ${LIVE}`,
        [row.spawnId, outcome === "never_started" ? "failed" : "released", this.clock().toISOString(), outcome]);
      await recordAudit(tx, {
        organizationId: row.organizationId, workspaceId: row.workspaceId, actor: { kind: "bootstrap" },
        action: "relay_launch.owner_left", target: `${row.spawnId} agent=${row.agentName} outcome=${outcome}`,
      });
    });
  }
}
