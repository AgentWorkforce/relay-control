import type { WorkspaceDirectory } from "../group-directory/store.js";
import type { DirectoryPublish } from "./group-share.js";

/** A poll this often leaves at least 20 seconds of a 60-second lease after the 30-second renewal. */
export const DIRECTORY_RENEW_INTERVAL_MS = 10_000;

/** Caps the publish; the snapshot uses a shorter PostgreSQL statement and lock timeout. */
export const DIRECTORY_RENEW_WORKSPACE_MS = 12_000;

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
