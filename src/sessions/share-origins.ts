import type { SelfhostConfig } from "../config.js";

/** Exact public sites that can serve this installation's share links. */
export function sessionShareLinkOrigins(config: SelfhostConfig): string[] {
  return [...new Set([
    new URL(config.publicBaseUrl).origin,
    new URL(config.dashboardUrl).origin,
    ...(config.extraSites ?? []).map(site => new URL(site.dashboardOrigin).origin),
  ])];
}
