import type { SelfhostConfig } from "../config.js";
import type { Database } from "../database.js";
import type { WorkspaceDirectory } from "../group-directory/store.js";
import { syncTeamDirectory } from "../teams/directory-sync.js";
import { configForOrganization } from "./gated-organizations.js";
import { publishWorkspaceDirectory, workspaceDirectory, type DirectoryPublish } from "./group-share.js";

/** A poll this often leaves at least 20 seconds of a 60-second lease after the 30-second renewal. */
export const DIRECTORY_RENEW_INTERVAL_MS = 10_000;

/** Caps the publish; the snapshot uses a shorter PostgreSQL statement and lock timeout. */
export const DIRECTORY_RENEW_WORKSPACE_MS = 12_000;

/**
 * At most this many workspaces renew at once (two or three short
 * transactions and one PUT each), so renewal never holds more than a few of the pool's 10
 * connections however many workspaces have team sync on.
 */
export const DIRECTORY_RENEW_CONCURRENCY = 4;

/**
 * A backstop for a renewal transaction whose connection died silently (the
 * server-side statement and lock timeouts cannot end it): past this the
 * connection is destroyed, PostgreSQL rolls back, and the queue slot is freed.
 * Well above the server-side deadline, so a live but slow transaction is never
 * cut short by it.
 */
export const DIRECTORY_RENEW_HUNG_MS = 30_000;

/**
 * A FIFO of workspaces waiting to renew, drained by at most `limit` runs at a
 * time. A workspace already queued or running is not queued again, so a slow
 * one never runs twice, and a finished one goes to the back of the line at the
 * next enqueue: none starves. A freed slot is refilled at once, not at the next
 * tick. `run` must not throw; a rejection is swallowed.
 */
export function renewalQueue(limit: number, run: (workspaceId: string) => Promise<void>) {
  const pending: string[] = [];
  const held = new Set<string>();
  let active = 0;
  const pump = (): void => {
    while (active < limit && pending.length > 0) {
      const workspaceId = pending.shift()!;
      active += 1;
      void run(workspaceId).catch(() => undefined).finally(() => {
        active -= 1;
        held.delete(workspaceId);
        pump();
      });
    }
  };
  return {
    enqueue(workspaceIds: readonly string[]): void {
      for (const workspaceId of workspaceIds) {
        if (held.has(workspaceId)) continue;
        held.add(workspaceId);
        pending.push(workspaceId);
      }
      pump();
    },
    get active(): number { return active; },
    get waiting(): number { return pending.length; },
  };
}

export type DirectoryRenewal = {
  /** Workspaces whose issuer-secret publish was accepted. */
  renewed: string[];
  /** Workspaces whose snapshot or publish failed. Their previous lease stays as it is. */
  failed: string[];
};

function bounded<T>(work: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("directory renewal timed out")), timeoutMs);
  });
  return Promise.race([work, timeout]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

/**
 * Refresh workspace directory leases without an access-admin call.
 * Each workspace runs on its own, so a slow peer does not hold the others.
 * A thrown publish, a timeout, or any result other than an accepted one does
 * not count as a renewal.
 */
export async function renewWorkspaceDirectories(input: {
  workspaceIds: readonly string[];
  snapshot: (workspaceId: string) => Promise<WorkspaceDirectory>;
  publish: (snapshot: WorkspaceDirectory) => Promise<DirectoryPublish>;
  timeoutMs?: number;
}): Promise<DirectoryRenewal> {
  const timeoutMs = input.timeoutMs ?? DIRECTORY_RENEW_WORKSPACE_MS;
  const outcomes = await Promise.all(input.workspaceIds.map(async (workspaceId) => {
    try {
      // The snapshot transaction has a PostgreSQL-side deadline. Do not race
      // its client promise: a disconnected client can settle before the server
      // releases its lock wait, and the caller must retain the workspace slot.
      const snapshot = await input.snapshot(workspaceId);
      const published = await bounded(input.publish(snapshot), timeoutMs);
      return published.outcome === "ok" ? (["renewed", workspaceId] as const) : (["failed", workspaceId] as const);
    } catch {
      return ["failed", workspaceId] as const;
    }
  }));
  return {
    renewed: outcomes.filter((outcome) => outcome[0] === "renewed").map((outcome) => outcome[1]),
    failed: outcomes.filter((outcome) => outcome[0] === "failed").map((outcome) => outcome[1]),
  };
}

/** The reader this workspace's directory belongs to (docs/gated-organizations.md). */
async function directoryReader(database: Database, config: SelfhostConfig, workspaceId: string,
  options: { queryTimeoutMs: number; signal: AbortSignal }): Promise<SelfhostConfig> {
  if (!config.sessionGate) return config;
  const { rows } = await database.transaction(async (tx) => {
    await tx.query("SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)", [`${options.queryTimeoutMs}ms`]);
    return tx.query<{ organization_id: string }>("SELECT organization_id FROM workspaces WHERE id = $1", [workspaceId]);
  }, options.signal);
  // Deleted since it was queued: nothing to publish, and never to a guessed reader.
  if (!rows[0]) throw new Error("workspace not found");
  return configForOrganization(config, rows[0].organization_id);
}

/**
 * One workspace's renewal. Every database call is in the snapshot phase, in a
 * transaction whose connection is destroyed at its signal: the publish phase is
 * abandoned at its deadline, so a query there would keep a pool connection
 * after the queue slot is freed.
 */
export async function renewWorkspaceDirectory(database: Database, config: SelfhostConfig, workspaceId: string,
  hungMs = DIRECTORY_RENEW_HUNG_MS): Promise<DirectoryRenewal> {
  let reader: SelfhostConfig | undefined;
  const bounds = () => ({ queryTimeoutMs: (DIRECTORY_RENEW_WORKSPACE_MS - 2_000) / 2, signal: AbortSignal.timeout(hungMs) });
  return renewWorkspaceDirectories({
    workspaceIds: [workspaceId],
    // Team sync first (a no-op when the workspace has it off), so a team change reaches the gate
    // within one renewal interval. A failed sync fails this workspace's renewal; its lease stays.
    snapshot: async (id) => {
      reader = await directoryReader(database, config, id, bounds());
      await syncTeamDirectory(database, id, bounds());
      return workspaceDirectory(database, id).snapshot(bounds());
    },
    publish: (snapshot) => publishWorkspaceDirectory(reader!, snapshot, { leaseOnly: true }),
  });
}
