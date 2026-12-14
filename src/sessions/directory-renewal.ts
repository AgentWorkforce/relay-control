import type { WorkspaceDirectory } from "../group-directory/store.js";
import type { DirectoryPublish } from "./group-share.js";

/** A poll this often leaves at least 20 seconds of a 60-second lease after the 30-second renewal. */
export const DIRECTORY_RENEW_INTERVAL_MS = 10_000;

export type DirectoryRenewal = {
  /** Workspaces whose issuer-secret publish was accepted. */
  renewed: string[];
  /** Workspaces whose snapshot or publish failed. Their previous lease stays as it is. */
  failed: string[];
};

/**
 * Refresh workspace directory leases without an access-admin call.
 * Uses the caller's snapshot and the existing directory publish. A thrown
 * publish, or any result other than an accepted one, does not count as a renewal.
 */
export async function renewWorkspaceDirectories(input: {
  workspaceIds: readonly string[];
  snapshot: (workspaceId: string) => Promise<WorkspaceDirectory>;
  publish: (snapshot: WorkspaceDirectory) => Promise<DirectoryPublish>;
}): Promise<DirectoryRenewal> {
  const renewed: string[] = [];
  const failed: string[] = [];
  for (const workspaceId of input.workspaceIds) {
    try {
      const snapshot = await input.snapshot(workspaceId);
      const published = await input.publish(snapshot);
      if (published.outcome === "ok") renewed.push(workspaceId);
      else failed.push(workspaceId);
    } catch {
      failed.push(workspaceId);
    }
  }
  return { renewed, failed };
}
