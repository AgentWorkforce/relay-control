import type { SelfhostConfig } from "../config.js";
import { canonicalRelayhistoryOrigin } from "../relayhistory-origin.js";
import { sessionAccessConfigured } from "./access.js";

/**
 * Organizations whose sessions are served through relaygate while every other
 * organization keeps the installation's direct reader
 * (docs/gated-organizations.md). Off unless SELFHOST_SESSION_GATE_ORGANIZATIONS
 * names one.
 *
 * Every History call resolves its configuration here with the organization
 * Control authorized. A listed organization never falls back to the direct
 * reader: an unreachable gate is an outage for it, not a wider read.
 */

const gatedConfigs = new WeakMap<SelfhostConfig, SelfhostConfig>();

export function organizationGated(config: Pick<SelfhostConfig, "sessionGate">, organizationId: string): boolean {
  return config.sessionGate?.organizationIds.includes(organizationId.toLowerCase()) ?? false;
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

/** `config` itself, unchanged, unless this organization is listed. */
export function configForOrganization(config: SelfhostConfig, organizationId: string): SelfhostConfig {
  return organizationGated(config, organizationId) ? gatedConfig(config) : config;
}

/** The configuration of the audience engine, which writes only to a gate. */
export function audienceEngineConfig(config: SelfhostConfig): SelfhostConfig {
  return config.sessionGate ? gatedConfig(config) : config;
}

/** Whether this organization's session access is the audience engine's to write. */
export function audienceEngineServes(config: SelfhostConfig, organizationId: string): boolean {
  return !config.sessionGate || organizationGated(config, organizationId);
}

/** Per-session access as this organization gets it. */
export function sessionAccessForOrganization(config: SelfhostConfig, organizationId: string): boolean {
  return sessionAccessConfigured(configForOrganization(config, organizationId));
}

/**
 * The only History origin a token of this workspace is valid at. A listed
 * organization's is the gate's, whatever an import stored, so its tokens are
 * refused at the direct reader and the direct ingest edge.
 */
export function expectedHistoryOrigin(config: SelfhostConfig, organizationId: string, stored: string | null): string | null {
  const resolved = configForOrganization(config, organizationId);
  return canonicalRelayhistoryOrigin(resolved === config
    ? stored ?? config.relayhistoryPublicUrl : resolved.relayhistoryPublicUrl);
}
