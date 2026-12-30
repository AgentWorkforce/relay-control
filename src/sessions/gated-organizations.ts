import type { SelfhostConfig } from "../config.js";
import { canonicalRelayhistoryOrigin } from "../relayhistory-origin.js";
import type { DefaultAudience } from "../teams/directory-sync.js";
import type { NewWorkspaceOptions } from "../workspace-create.js";
import { sessionAccessConfigured } from "./access.js";
import type { TeamlessAudience } from "./audience-decision.js";

/**
 * Organizations whose sessions are served through relaygate while every other
 * organization keeps the installation's direct reader
 * (docs/gated-organizations.md). Off unless SELFHOST_SESSION_GATE_ORGANIZATIONS
 * names one, or `*` for every organization except
 * SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS. "Listed" below means either.
 *
 * Every History call resolves its configuration here with the organization
 * Control authorized. A listed organization never falls back to the direct
 * reader: an unreachable gate is an outage for it, not a wider read.
 *
 * With `unlistedUnavailable` nobody gets the direct reader: an organization that
 * is not listed was gated by `*` before, so it is refused its history instead.
 */

const gatedConfigs = new WeakMap<SelfhostConfig, SelfhostConfig>();
const unavailableConfigs = new WeakMap<SelfhostConfig, SelfhostConfig>();

export function organizationGated(config: Pick<SelfhostConfig, "sessionGate">, organizationId: string): boolean {
  const gate = config.sessionGate;
  if (!gate) return false;
  const id = organizationId.toLowerCase();
  return gate.exceptOrganizationIds ? !gate.exceptOrganizationIds.includes(id) : gate.organizationIds.includes(id);
}

/**
 * Whether this organization is refused its history for now: neither listed nor allowed on the direct reader.
 * Queued work must wait for it rather than give up: listing the organization, or `*`, ends it.
 */
export function historyRefused(config: Pick<SelfhostConfig, "sessionGate">, organizationId: string): boolean {
  return config.sessionGate?.unlistedUnavailable === true && !organizationGated(config, organizationId);
}

/** Whether new sessions and workspaces of this organization start as a gated one's: a refused organization was gated, and is again once listed. */
function startsGated(config: Pick<SelfhostConfig, "sessionGate">, organizationId: string): boolean {
  return organizationGated(config, organizationId) || historyRefused(config, organizationId);
}

/** The installation's configuration with the gate as its reader. The same object every time: the token caches are keyed on it. */
function gatedConfig(config: SelfhostConfig): SelfhostConfig {
  const gate = config.sessionGate!;
  let gated = gatedConfigs.get(config);
  if (!gated) {
    gated = {
      ...config,
      sessionGate: null,
      relayhistoryUrl: gate.url,
      relayhistoryPublicUrl: gate.publicUrl,
      sessionReadApi: { ...config.sessionReadApi, url: gate.url, publicUrl: gate.publicUrl, mintReaderKind: true },
      sessionReadMcpReads: true,
      sessionReadMintIncludeRole: true,
      directReaderWorkGroups: false,
    };
    gatedConfigs.set(config, gated);
  }
  return gated;
}

/**
 * The gate's configuration, except that no read token can be requested with it (session-read.ts, requestReadSession).
 * It names the gate and never the direct reader, so a caller that forgets this case is still not served by that one.
 */
function unavailableConfig(config: SelfhostConfig): SelfhostConfig {
  let unavailable = unavailableConfigs.get(config);
  if (!unavailable) {
    const gated = gatedConfig(config);
    unavailable = { ...gated, sessionReadApi: { ...gated.sessionReadApi, unavailable: true } };
    unavailableConfigs.set(config, unavailable);
  }
  return unavailable;
}

/** `config` itself, unchanged, unless this organization is listed or refused its history. */
export function configForOrganization(config: SelfhostConfig, organizationId: string): SelfhostConfig {
  if (historyRefused(config, organizationId)) return unavailableConfig(config);
  return organizationGated(config, organizationId) ? gatedConfig(config) : config;
}

/** The configuration of the audience engine, which writes only to a gate. */
export function audienceEngineConfig(config: SelfhostConfig): SelfhostConfig {
  return config.sessionGate ? gatedConfig(config) : config;
}

/** Whether this organization's session access is the audience engine's to write. A refused one's still is: its sessions are behind the gate. */
export function audienceEngineServes(config: SelfhostConfig, organizationId: string): boolean {
  return !config.sessionGate || startsGated(config, organizationId);
}

/** Per-session access as this organization gets it. */
export function sessionAccessForOrganization(config: SelfhostConfig, organizationId: string): boolean {
  return sessionAccessConfigured(configForOrganization(config, organizationId));
}

/**
 * The only History origin a token of this workspace is valid at. A listed
 * organization's is the gate's, whatever an import stored, so its tokens are
 * refused at the direct reader and the direct ingest edge. Null: at none, its
 * history is refused.
 */
export function expectedHistoryOrigin(config: SelfhostConfig, organizationId: string, stored: string | null): string | null {
  const resolved = configForOrganization(config, organizationId);
  if (resolved.sessionReadApi.unavailable) return null;
  return canonicalRelayhistoryOrigin(resolved === config
    ? stored ?? config.relayhistoryPublicUrl : resolved.relayhistoryPublicUrl);
}

/**
 * What a listed organization's workspaces start with when nobody chose: a new session goes to its uploader's groups,
 * and stays private for owners, guests and anyone in no group (audience-decision.ts). Any other organization, and an
 * installation that is behind relaygate as a whole, keeps the product default (`single_team`, and the whole
 * workspace for someone in no team).
 */
const GATED_DEFAULT_AUDIENCE: DefaultAudience = "all_teams";

/** What `single_team` gives this organization's member who is in no team. */
export function teamlessAudience(config: Pick<SelfhostConfig, "sessionGate">, organizationId: string): TeamlessAudience {
  return startsGated(config, organizationId) ? "private" : "workspace";
}

/** How a new workspace starts, by organization. */
export function newWorkspaceOptions(config: SelfhostConfig): NewWorkspaceOptions {
  return {
    teamSync: (organizationId) => sessionAccessForOrganization(config, organizationId),
    defaultAudience: (organizationId) => startsGated(config, organizationId) ? GATED_DEFAULT_AUDIENCE : undefined,
  };
}

/** Which workspaces the team-sync backfill writes, and with what default. With a gate list, only listed organizations'. */
export function teamSyncBackfillScope(config: SelfhostConfig): { organizationIds?: string[]; exceptOrganizationIds?: string[]; defaultAudience?: DefaultAudience } {
  const gate = config.sessionGate;
  if (!gate) return {};
  return { ...(gate.exceptOrganizationIds ? { exceptOrganizationIds: gate.exceptOrganizationIds } : { organizationIds: gate.organizationIds }),
    defaultAudience: GATED_DEFAULT_AUDIENCE };
}
