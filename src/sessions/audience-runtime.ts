import { audienceEngineConfig, teamlessAudience } from "./gated-organizations.js";
import type { SelfhostConfig } from "../config.js";
import type { Database } from "../database.js";
import { AudienceEngine } from "./audience-engine.js";
import { relaygateServiceWriters, type ServiceWriters } from "./audience-writers.js";
import { publishWorkspaceDirectory, workspaceDirectory } from "./group-share.js";

/**
 * The default-audience engine for this install, or null while SESSION_AUDIENCE_FENCES_ENABLED is
 * off (docs/proposals/session-created-v1-control.md). Off by default.
 */
export function sessionAudienceEngine(
  installation: SelfhostConfig,
  db: Database,
  options: { writers?: ServiceWriters; log?: (event: string, fields: Record<string, unknown>) => void } = {},
): AudienceEngine | null {
  // Read from the installation's configuration: the engine's own one no longer has the list.
  const teamless = (organizationId: string) => teamlessAudience(installation, organizationId);
  const config = audienceEngineConfig(installation);
  const audience = config.sessionAudience;
  if (!audience) return null;
  const writers = options.writers ?? relaygateServiceWriters(config.sessionReadApi.url, {
    recovery: audience.recoverySecret,
    defaults: audience.intake?.defaultsSecret ?? null,
  });
  return new AudienceEngine({
    db,
    writers,
    teamless,
    directory: async (workspaceId) => {
      const snapshot = await workspaceDirectory(db, workspaceId).snapshot().catch(() => null);
      if (!snapshot) return null;
      const published = await publishWorkspaceDirectory(config, snapshot);
      if (published.outcome !== "ok") return null;
      return {
        gidOf: new Map(published.groups.filter((g) => g.state === "active").map((g) => [g.groupId.toLowerCase(), g.gid])),
        directoryVersion: published.directoryVersion,
      };
    },
    ...(options.log ? { log: options.log } : {}),
  });
}
