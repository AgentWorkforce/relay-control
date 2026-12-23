import type { SelfhostConfig } from "../config.js";

/** Exact public sites that can serve this installation's share links. */
export function sessionShareLinkOrigins(config: SelfhostConfig): string[] {
  return [...new Set([
    new URL(config.publicBaseUrl).origin,
    new URL(config.dashboardUrl).origin,
    ...(config.extraSites ?? []).flatMap(site => [new URL(site.dashboardOrigin).origin, new URL(site.apiOrigin).origin]),
  ])];
}

/** The dashboard address chosen by the same host mapping used for public UI redirects. */
export function sessionShareDashboardUrl(config: SelfhostConfig, requestHost = ""): string {
  const host = requestHost.trim().toLowerCase();
  const site = (config.extraSites ?? []).find(candidate =>
    new URL(candidate.dashboardOrigin).host.toLowerCase() === host ||
    new URL(candidate.apiOrigin).host.toLowerCase() === host);
  if (!site) return config.dashboardUrl;
  const primary = new URL(config.dashboardUrl);
  const dashboard = new URL(site.dashboardOrigin);
  dashboard.pathname = primary.pathname;
  dashboard.search = primary.search;
  return dashboard.toString();
}
