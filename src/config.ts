import { loadShepherdReadApp, type ShepherdReadApp } from "./shepherd/read-app.js";
import { assistantPartnerWorkspaces } from "./assistants/invitations.js";
import { MemoryPolicyError, parseMemoryPolicy, type MemoryPolicy } from "@agent-relay/spawn-placement";
import { loadMcpOAuthConfig, type McpOAuthConfig } from "./mcp/oauth/config.js";
import { loadCursorCloudConfig, type CursorCloudConfig } from "./mcp/cursor-cloud.js";
import { readFileSync } from "node:fs";
import { createHash, createPrivateKey, type KeyObject } from "node:crypto";
import { isIP } from "node:net";
import type { EncryptionKey, EncryptionKeyring } from "./crypto.js";
import { trustedProxyHops } from "./auth/device-approval.js";
import {
  isAcquisitionIdentifier,
  rawEd25519PublicKey,
  strictRawPublicKey,
} from "./acquisition/assertion.js";

import { loadDesktopReleasesRepo } from "./desktop-releases.js";
import type { GithubAppConfig } from "./admin/github-app.js";
import { canonicalRelayhistoryOrigin } from "./relayhistory-origin.js";
import { privateKeyFromSeed, publicX, type DelegationSigningConfig } from "./delegation/jws.js";
import { issuingApprovalEnvironment } from "./delegation/scope.js";

/** One extra site: a dashboard origin and an API origin (may be equal). */
export type ExtraSite = { dashboardOrigin: string; apiOrigin: string };

export type SelfhostConfig = {
  shepherdReadApp?: ShepherdReadApp | null;
  githubApp?: GithubAppConfig | null;
  databaseUrl: string;
  publicBaseUrl: string;
  /**
   * SELFHOST_ROUTED_SITE_URL: a third site origin whose edge router forwards
   * <site>/cloud/... here and sets x-original-host. Desktop/CLI sign-in
   * answers name it when that header matches; null (unset) keeps the
   * Host-selected origin everywhere.
   */
  routedSiteOrigin?: string | null;
  /**
   * SELFHOST_EXTRA_SITES: more public host sets in front of this deployment.
   * Browser origin checks accept them and Host-selected answers name the one a
   * request arrived on. Absent or empty: only dashboardUrl + publicBaseUrl.
   */
  extraSites?: readonly ExtraSite[];
  relaycastUrl: string;
  relaycastPublicUrl: string;
  /**
   * The sessions pipeline read API's internal URL (equal to
   * sessionReadApi.url). History is served only by the sessions pipeline:
   * relayhistoryUrl and relayhistoryPublicUrl are the read API's, and uploads
   * go to the pipeline ingest edge at the same public origin.
   */
  relayhistoryUrl: string;
  /** RELAYFILE_CONTROL_BROKER_SECRET: Flows credential broker routes. Unset: they 404. */
  relayfileControlBrokerSecret?: string | null;
  /** RELAYCHIEF_CONTROL_RELAY_SECRET: chief agent registration route. Unset: it 404s. */
  chiefRelaySecret?: string | null;
  /**
   * SELFHOST_DELEGATION_SIGNING_KEY (or _FILE, a base64url 32-byte Ed25519
   * seed) + SELFHOST_DELEGATION_SIGNING_KID: the owner-delegate attestation
   * key (docs/owner-delegates.md). SELFHOST_DELEGATION_PREVIOUS_KEYS, a JSON
   * array of {kid, x}, keeps retired public keys in the JWKS. Unset:
   * attestation answers `unavailable` and the JWKS is empty.
   */
  delegationSigning?: DelegationSigningConfig | null;
  /**
   * SELFHOST_DELEGATION_QUOTE_KEY (or _FILE): at least 32 bytes, the server
   * key behind the keyed quote digests in the delegation audit log (§8). Unset:
   * derived from the active encryption key (HKDF), so it never leaves the
   * server; set it to keep digests stable across encryption key rotations.
   */
  delegationQuoteKey?: string | null;
  /**
   * SELFHOST_DELEGATION_OIDC_ISSUERS: comma-separated OIDC issuers (https)
   * whose workflow tokens may redeem through a release gate, in addition to
   * GitHub Actions (https://token.actions.githubusercontent.com), which is
   * always accepted. For example a GitHub Enterprise Server issuer.
   */
  delegationOidcIssuers?: string[];
  /**
   * RELAYFILE_CONTROL_URL + RELAYFILE_CONTROL_WORKSPACE_DELETE_SECRET: deleting
   * a workspace queues the same delete for relayfile-control's Flows data.
   * Unset: nothing is queued (the legacy local Flows rows still cascade).
   */
  flowsWorkspaceDelete?: { url: string; secret: string } | null;
  /** Dedicated relay-agent support HTTP connection; no customer allowlist. */
  customerSupport?: { url: string; token: string } | null;
  /**
   * Independent read service; owns issuance, rotation and verification of its tokens. Required.
   * mintReaderKind: send `reader_kind` in the mint body. An explicit
   * SESSION_READ_MINT_INCLUDE_READER_KIND (true or false) wins; unset, it is
   * true exactly when SELFHOST_RELAYGATE_PUBLIC_URL is set. The receiving
   * service must accept or strip the field: relaygate reads it and strips it
   * before proxying, and the read API's strict mint schema rejects it, which is
   * why it stays off by default without relaygate. Absent means false.
   */
  sessionReadApi: { url: string; publicUrl: string; secret: string; mintReaderKind?: boolean;
    /** Set only by configForOrganization, for an organization whose history is refused: no read token is ever requested. */
    unavailable?: true };
  /**
   * Organizations served through relaygate while the installation's reader
   * stays direct (docs/gated-organizations.md). Null: no organization is.
   * With `exceptOrganizationIds` (the list is `*`) every organization is, new
   * ones included, apart from those; `organizationIds` is then empty.
   * With `unlistedUnavailable` (a list plus SELFHOST_SESSION_GATE_EVERY_ENDED=true)
   * an organization that is not listed has no history, instead of the direct reader.
   */
  sessionGate?: { organizationIds: string[]; exceptOrganizationIds?: string[]; unlistedUnavailable?: true; url: string; publicUrl: string } | null;
  /** Session pipeline per-session erase; null keeps the hard-delete routes at 501. */
  sessionErasureApi?: { url: string; secret: string } | null;
  /** SESSION_READ_API_MCP_READS: MCP session reads use the read API. Default off. */
  sessionReadMcpReads?: boolean;
  /**
   * Default audience at session creation (docs/proposals/session-created-v1-control.md).
   * Null unless SESSION_AUDIENCE_FENCES_ENABLED=true. Off by default.
   */
  sessionAudience?: SessionAudienceConfig | null;
  /** Opt in to viewer-bound work groups on a direct Reader without reader_kind. */
  directReaderWorkGroups?: boolean;
  /**
   * SESSION_READ_API_POINT_SUMMARY_WORKSPACE: one complete workspace UUID
   * whose native point-summary reads (`GET /v1/sessions/{id}/summary`) use
   * the read API even with sessionReadMcpReads off. Lowercase; null (unset,
   * empty or not exactly one UUID) selects nobody. Default null.
   */
  sessionReadPointSummaryWorkspace?: string | null;
  /**
   * SESSION_READ_MINT_INCLUDE_ROLE: send the member's org role in the read API
   * mint/refresh bodies. Default off; enable only after the read API accepts it.
   */
  sessionReadMintIncludeRole?: boolean;
  /**
   * SELFHOST_SESSION_READ_TIMEOUT_MS: deadline in ms for each session read
   * proxied to the read API (GET and POST reads and session access calls),
   * 1000 to 58000, default 15000. Not used for read token mints or live streams.
   * Absent means 15000.
   */
  sessionReadTimeoutMs?: number;
  /** SESSION_SEARCH_AGENT_TOKENS: read `@name` tokens in search text as agent filters. Default off. */
  sessionSearchAgentTokens?: boolean;
  /** The read API's public origin (equal to sessionReadApi.publicUrl). */
  relayhistoryPublicUrl: string;
  bootstrapToken: string;
  encryptionKeyring: EncryptionKeyring;
  /** admin lane: service bearer for /internal/v1 runtime reads; null disables them. */
  internalServiceToken: string | null;
  /** admin lane: OAuth redirect URI registered with each provider's OAuth app. */
  oauthRedirectUrl: string;
  /** admin lane: where the OAuth callback page links back to. */
  dashboardUrl: string;
  /**
   * Whether owners on this install can answer inbox questions and decide
   * approval requests at /dashboard/approvals/<id>.
   * SELFHOST_APPROVALS_PAGE=true|1. When unset, both tools refuse submissions.
   */
  approvalsPageEnabled?: boolean;
  /**
   * Operator-configured integration OAuth apps (installation-wide), from
   * SELFHOST_OAUTH_<PROVIDER>_CLIENT_ID / _CLIENT_SECRET[_FILE] / _SCOPES.
   * They take precedence over per-workspace apps stored through the API.
   */
  operatorOAuthApps?: Record<string, OperatorOAuthApp>;
  /**
   * Bearer secret for POST /internal/v1/auth/introspect (sessions pipeline and
   * relayfile pods only). loadConfig requires it. Unset or null turns the endpoint off (404).
   */
  introspectSecret?: string | null;
  shepherdHistoryRequiresMTLS?: boolean;
  shepherdHistorySecrets?: { gate: string; ingest: string };
  /**
   * General service origins accepted as the introspection `aud`, from
   * SELFHOST_INTROSPECT_AUDIENCES. Defaults to []; History is separate.
   */
  introspectAudiences?: string[];
  /**
   * Canonical History origins allowed to receive a user bearer, from
   * SELFHOST_RELAYHISTORY_AUDIENCES. Defaults to [relayhistoryPublicUrl].
   */
  relayhistoryAudiences?: string[];
  /**
   * SELFHOST_INTROSPECT_OUTAGE_HOLD_MS: how long an `sh_at_` token's last
   * ACTIVE introspection verdict may answer while the database is unreachable
   * (docs/identity.md, "Database outage hold"). Unset or 0: off.
   */
  introspectOutageHoldMs?: number;
  /**
   * Dormant cloud-class acquisition assertion issuer
   * (SELFHOST_ACQUISITION_ISSUER_ENABLED). Unset or null: off, and every
   * /api/v1/acquisition/* route answers 404.
   */
  acquisitionIssuer?: AcquisitionIssuerConfig | null;
  /** Factory sessions (src/factory). Unset or enabled=false: routes 404, worker off. */
  factory?: FactoryConfig;
  /** Hosted MCP module settings; omitted is off. Loading does not mount routes. */
  mcpOAuth?: McpOAuthConfig;
  /** Cursor cloud agents (docs/cursor-cloud-agents.md); needs MCP OAuth. Omitted: on, run identity optional. */
  cursorCloud?: CursorCloudConfig;
  /**
   * Desktop feed (docs/desktop-feed.md). Null or absent turns the feature off
   * and every feed route answers 404 like any unknown path.
   */
  desktopFeed?: DesktopFeedConfig | null;
  /**
   * SELFHOST_DESKTOP_RELEASES_REPO (owner/repository): a public GitHub releases
   * repo whose latest release the downloads card shows when the signed feed
   * has nothing. Null or absent: GET /api/v1/desktop/releases answers 404.
   */
  desktopReleasesRepo?: string | null;
  /** Direct-to-S3 session uploads (docs/sessions-read-api.md). null: the upload-credentials route answers 404. */
  historyUpload?: HistoryUploadConfig | null;
  /**
   * SELFHOST_CAPTURE_POLICY_UPLOADS (docs/capture-policy.md): `report`
   * (default) logs an upload-credentials ask made under a missing or older
   * capture policy revision and answers it; `enforce` refuses it with 409
   * `capture_policy_stale`. Absent means `report`.
   */
  capturePolicyUploads?: "report" | "enforce";
  /**
   * SELFHOST_DEFAULT_SHARING_MODE (docs/capture-policy.md): the deployment
   * default capture `sharing_mode`, served to an organization that has not
   * saved one. Absent: no default (the member chooses).
   */
  defaultSharingMode?: "all" | "new" | "selected";
  /**
   * SELFHOST_SHARING_MODE_OVERRIDE_ROLES (docs/capture-policy.md): the
   * organization roles never served a `sharing_mode` lock (the stored mode or
   * the deployment default). Absent: no role is exempt.
   */
  sharingModeOverrideRoles?: readonly ("owner" | "admin")[];
  /**
   * SELFHOST_UPLOAD_CONTROL_OVERRIDE_ROLES (docs/capture-policy.md): the
   * organization roles never served `upload_control` or `oops_window_seconds`,
   * so they pause and resume their own uploads. Absent: no role is exempt.
   */
  uploadControlOverrideRoles?: readonly ("owner" | "admin")[];
  /**
   * SELFHOST_EVENTS_SHIM_RELAY_ORIGINS (docs/events-shim.md): the Relaycast
   * origins an events-shim inbox may forward wake posts to. Null or absent:
   * the origin of relaycastPublicUrl.
   */
  eventsShimRelayOrigins?: string[] | null;
  /**
   * SELFHOST_AGENT_WAKE_CALLBACK_ORIGINS (docs/agent-wake-webhooks.md): the
   * https origins an agent wake webhook may deliver to. Null or absent: the
   * feature is off and its routes answer 404.
   */
  agentWakeCallbackOrigins?: string[] | null;
  /**
   * SELFHOST_ASSISTANT_WEBHOOK_ORIGINS (docs/assistant-partner-api.md): the
   * https origins a partner application may receive webhooks on. Null or
   * absent: webhooks cannot be configured, and partners poll.
   */
  assistantWebhookOrigins?: string[] | null;
  /** Invite-only partner beta. Empty or absent admits no partner workspaces. */
  assistantPartnerWorkspaces?: string[];
  /**
   * SELFHOST_RELAYGATE_PUBLIC_URL: the public https origin of relaygate, the
   * governance gateway that is the only public way into Relaycast on a
   * gate-only install. Set: GET /api/v1/workspaces/{id}/resolve answers
   * `urls.relaygateUrl` and never the workspace-wide Relaycast key
   * (`relaycastApiKey` is omitted), so a device enrols through the gate
   * instead. Null or absent: resolve hands out the key as before.
   */
  relaygatePublicUrl?: string | null;
  /**
   * SELFHOST_RELAY_NODE_SELF_MINT (docs/relay-node-credential.md, "Member
   * self-mint"): on a gate-only install, whether a member's signed-in Agent
   * Relay Desktop may mint its own relay-node token at
   * POST /api/v1/workspaces/{id}/relay-node/self-tokens. Default true;
   * `false`, `0` or `off` turns it off (403 `self_mint_disabled`), and the
   * owner/admin mint is unchanged either way. Absent means true. Ignored
   * when relaygatePublicUrl is null: those routes are then 404.
   */
  relayNodeSelfMint?: boolean;
  /**
   * The spawn memory policy (docs/specs/spawn-placement-memory.md), from
   * SELFHOST_SPAWN_MEMORY_POLICY (`off|observe|rank|enforce`, default
   * `observe`), SELFHOST_SPAWN_MEMORY_FLOOR, SELFHOST_SPAWN_HARNESS_MEMORY,
   * SELFHOST_SPAWN_AGENT_MEMORY, SELFHOST_SPAWN_DENSITY_CAPS_CONFIGURED and
   * SELFHOST_SPAWN_MEMORY_FRESH_SECONDS. Absent means the package defaults
   * in `observe`.
   */
  spawnMemoryPolicy?: MemoryPolicy;
  /**
   * SELFHOST_ENROLLMENT_SELF_RENEWAL (docs/identity.md, "Member self-mint"):
   * whether a signed-in person may mint a single-use desktop enrollment key
   * for themselves at POST /api/v1/me/enrollment-keys. Default true; `false`,
   * `0` or `off` turns it off (403 `self_mint_disabled`); the owner/admin
   * mint and the list/revoke routes are unchanged either way. Absent means true.
   */
  enrollmentSelfRenewal?: boolean;
  /**
   * SELFHOST_MESSAGING_POLICY_SYNC (docs/messaging-scope.md, "Sync to the
   * engine"): push each workspace's messaging policy to the Relaycast engine.
   * Default false: nothing is pushed. `true` needs RELAYCAST_INTERNAL_SECRET.
   * Absent means false.
   */
  messagingPolicySync?: boolean;
  /**
   * SELFHOST_TEAM_SYNC_BACKFILL (docs/team-scoped-sessions.md, "Backfilling
   * existing workspaces"): turn team sync on, at startup and every 10 minutes,
   * for each workspace that never chose a session-audience setting (no row).
   * A workspace with a row, explicit off included, is never changed. Runs only
   * where per-session access is configured. Default false. Absent means false.
   */
  teamSyncBackfill?: boolean;
  /**
   * SELFHOST_IMAGE_VERSION: the image tag, set by the image (Dockerfile).
   * Null when run from source. Shown by GET /cloud/api/health and telemetry.
   */
  imageVersion?: string | null;
  port: number;
  host: string;
};

export interface HistoryUploadConfig {
  mode: "allowlist" | "on";
  /** User ids allowed when mode is allowlist (empty when mode is on). */
  allowlist: string[];
  bucket: string;
  region: string;
  /** Top-level key root shared with the sessions pipeline (default 96bulls). */
  keyRoot: string;
  /**
   * Public S3-compatible endpoint origin upload clients reach (path-style
   * URLs), or null for AWS S3 (virtual-hosted URLs).
   */
  endpoint: string | null;
  /** Endpoint Control reads privacy journals through; null only when endpoint is null. */
  internalEndpoint: string | null;
  /** Upload role for STS AssumeRole on AWS; null with an endpoint (presigned URLs only). */
  roleArn: string | null;
  /** KMS key ARN on AWS (always set); an optional opaque key id with an endpoint. */
  kmsKeyArn: string | null;
  /** Static keys of the dedicated issuer user of an S3-compatible store (null on AWS). Never logged. */
  storeCredentials: { accessKeyId: string; secretAccessKey: string } | null;
  /** HMAC key bytes for the privacy witness, shared with the pipeline consumer. Never logged. */
  witnessKey: Buffer;
  maxObjectBytes: number;
}

export type DesktopFeedSignerConfig =
  | { kind: "memory"; label: string }
  | { kind: "file"; label: string; keyFiles: Record<string, string> }
  | { kind: "awskms"; region: string; label: string; keyAliases: Record<string, string> };

export type DesktopFeedStorageConfig =
  | { kind: "memory" }
  | { kind: "s3"; bucket: string; region: string; prefix: string }
  | { kind: "gcs"; bucket: string; prefix: string };

export type DesktopFeedConfig = {
  signer: DesktopFeedSignerConfig;
  storage: DesktopFeedStorageConfig;
  /** sha256 hex of each env-configured publisher token, by profile id. */
  publisherTokenHashes?: Record<string, string[]>;
  /**
   * SELFHOST_DESKTOP_FEED_SITE_PROFILES: site-wide profile id to the
   * organization that must own it. Every workspace on the deployment may read
   * such a profile, as if bound, and anyone may download it; publishing and
   * administration stay with that organization.
   */
  siteProfiles?: Record<string, string>;
};

export type Env = Record<string, string | undefined>;

export type AcquisitionPublishedKey = {
  issuerKeyId: string;
  issuerClass: "cloud";
  /** Base64 of the raw 32-byte Ed25519 public key (ACQUISITION_PINNED_KEYS shape). */
  publicKeyBase64: string;
};

export type AcquisitionIssuerConfig = {
  /** SELFHOST_ACQUISITION_ORIGIN as a normalized origin (scheme, lowercase host, port). */
  origin: string;
  /** SELFHOST_ACQUISITION_ISSUER_KEY_ID: stamped into every issued payload. */
  keyId: string;
  /** Ed25519 private key; never logged, never published. */
  privateKey: KeyObject;
  /** Active key first, then SELFHOST_ACQUISITION_ISSUER_PREVIOUS_PUBLIC_KEYS (never used to sign). */
  publishedKeys: AcquisitionPublishedKey[];
};

export type FactoryConfig = {
  enabled: boolean;
  /** Factory API origin; https only, redirects are never followed. */
  apiUrl: string;
  /** Dormant history-intent loop cadence. */
  historyIntervalMs: number;
  /**
   * SELFHOST_ACQUISITION_ORIGIN, read only when Factory is enabled. Set: a
   * Factory connect enrols the workspace with the acquisition service by
   * minting one acquisition-operator token for this audience. Unset: no
   * enrollment.
   */
  acquisitionOrigin?: string;
};

export type OperatorOAuthApp = { clientId: string; clientSecret: string; scopes: string[] | null };

/** The same App registration as Cloud/Nango; never resolve or copy Cloud secrets here. */
export function loadGithubAppConfig(env: Env): GithubAppConfig | null {
  const appId = env.SELFHOST_GITHUB_APP_ID?.trim();
  const pem = readSecret(env, "SELFHOST_GITHUB_APP_PRIVATE_KEY");
  if (!appId && !pem) return null;
  if (!appId || !/^[1-9][0-9]*$/.test(appId) || !pem) {
    throw new Error("SELFHOST_GITHUB_APP_ID and SELFHOST_GITHUB_APP_PRIVATE_KEY (or _FILE) are required together");
  }
  try {
    const privateKey = createPrivateKey(pem);
    if (privateKey.asymmetricKeyType !== "rsa" || (privateKey.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw new Error();
    return { appId, privateKey };
  } catch {
    throw new Error("SELFHOST_GITHUB_APP_PRIVATE_KEY must be an RSA private key of at least 2048 bits");
  }
}

/**
 * SELFHOST_OAUTH_GITHUB_CLIENT_ID + SELFHOST_OAUTH_GITHUB_CLIENT_SECRET (or
 * _CLIENT_SECRET_FILE, a mounted Secret) configure the GitHub app; provider ids
 * are upper-cased with "-" as "_" (google-mail -> GOOGLE_MAIL). Optional
 * _SCOPES overrides the default scopes (space or comma separated).
 */
export function loadOperatorOAuthApps(env: Env): Record<string, OperatorOAuthApp> {
  const apps: Record<string, OperatorOAuthApp> = {};
  for (const key of Object.keys(env)) {
    const found = /^SELFHOST_OAUTH_([A-Z0-9_]+)_CLIENT_ID$/.exec(key);
    if (!found) continue;
    const prefix = `SELFHOST_OAUTH_${found[1]}`;
    const clientId = env[key]?.trim();
    if (!clientId) continue;
    const clientSecret = readSecret(env, `${prefix}_CLIENT_SECRET`);
    if (!clientSecret) throw new Error(`${prefix}_CLIENT_SECRET (or _FILE) is required with ${key}`);
    const scopes = env[`${prefix}_SCOPES`]?.trim();
    apps[found[1]!.toLowerCase().replaceAll("_", "-")] = {
      clientId,
      clientSecret,
      scopes: scopes ? scopes.split(/[\s,]+/).filter(Boolean) : null,
    };
  }
  return apps;
}
export const SELFHOST_API_VERSION = "0.1.0";

export function readSecret(env: Env, name: string): string | undefined {
  const direct = env[name]?.trim();
  const file = env[`${name}_FILE`]?.trim();
  if (direct && file) {
    throw new Error(`${name} and ${name}_FILE are mutually exclusive`);
  }
  if (direct) return direct;
  if (!file) return undefined;
  const value = readFileSync(file, "utf8").trim();
  return value || undefined;
}

function required(env: Env, name: string, secret = false): string {
  const value = secret ? readSecret(env, name) : env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
}

export function serviceUrl(env: Env, name: string): string {
  const value = required(env, name);
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be an absolute URL`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(`${name} must use http or https`);
  }
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (url.pathname !== "" && url.pathname !== "/")
  ) {
    throw new Error(`${name} must be an origin without credentials, query, or fragment`);
  }
  return value.replace(/\/+$/, "");
}

// Optional third site origin (an edge router's site that forwards /cloud
// here). https only: Desktop is told to call it as its API base.
function loadRoutedSiteOrigin(env: Env): string | null {
  const name = "SELFHOST_ROUTED_SITE_URL";
  const value = env[name]?.trim();
  if (!value) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be an https origin without credentials, path, query, or fragment`);
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (url.pathname !== "" && url.pathname !== "/")
  ) {
    throw new Error(`${name} must be an https origin without credentials, path, query, or fragment`);
  }
  return url.origin;
}

const MAX_EXTRA_SITES = 8;

// More public host sets in front of this same deployment, each
// "<dashboard origin>|<API origin>". A host belongs to one site only, so the
// Host header picks exactly one site. Errors name the entry by position, never
// echo it (it could carry credentials).
function loadExtraSites(env: Env, reservedOrigins: readonly (string | null)[]): ExtraSite[] {
  const name = "SELFHOST_EXTRA_SITES";
  const value = env[name]?.trim();
  if (!value) return [];
  const entries = value.split(",").map((entry) => entry.trim()).filter(Boolean);
  if (entries.length > MAX_EXTRA_SITES) throw new Error(`${name} allows at most ${MAX_EXTRA_SITES} sites`);
  const taken = new Set(reservedOrigins.flatMap((origin) => (origin ? [new URL(origin).host] : [])));
  return entries.map((entry, index) => {
    const label = `${name} entry ${index + 1}`;
    const sides = entry.split("|").map((side) => side.trim());
    if (sides.length !== 2) throw new Error(`${label} must be <dashboard origin>|<API origin>`);
    const [dashboardOrigin, apiOrigin] = sides.map((side) => {
      let url: URL;
      try {
        url = new URL(side);
      } catch {
        throw new Error(`${label} must name https origins without credentials, path, query, or fragment`);
      }
      if (
        url.protocol !== "https:" ||
        url.username ||
        url.password ||
        url.search ||
        url.hash ||
        (url.pathname !== "" && url.pathname !== "/")
      ) {
        throw new Error(`${label} must name https origins without credentials, path, query, or fragment`);
      }
      return url.origin;
    }) as [string, string];
    // Both sides may be one origin (a single-host site), as the primary site allows.
    for (const host of new Set([new URL(dashboardOrigin).host, new URL(apiOrigin).host])) {
      if (taken.has(host)) throw new Error(`${label} reuses host ${host}, which already belongs to another site`);
      taken.add(host);
    }
    return { dashboardOrigin, apiOrigin };
  });
}

function publicServiceUrl(env: Env, name: string): string {
  const value = required(env, name);
  const maxOriginLength = 253 + "https://".length + ":65535".length;
  if (value.length > maxOriginLength) {
    throw new Error(`${name} must use a public multi-label DNS hostname`);
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be an absolute URL`);
  }
  if (url.protocol !== "https:") {
    throw new Error(`${name} must use https`);
  }
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (url.pathname !== "" && url.pathname !== "/") ||
    // URL normalizes a trailing bare `?` or `#` to an empty search/hash.
    /[?#]/.test(value)
  ) {
    throw new Error(`${name} must be an origin without credentials, path, query, or fragment`);
  }
  const hostname = url.hostname.toLowerCase();
  const unbracketedHostname = hostname.replace(/^\[|\]$/g, "");
  const labels = hostname.split(".");
  const specialSuffixes = [
    "localhost",
    "local",
    "internal",
    "lan",
    "invalid",
    "test",
    "example",
    "home.arpa",
    "onion",
  ];
  const reservedExampleHosts = ["example.com", "example.net", "example.org"];
  const special = specialSuffixes.some(
    (suffix) => hostname === suffix || hostname.endsWith(`.${suffix}`),
  ) || reservedExampleHosts.some(
    (reserved) => hostname === reserved || hostname.endsWith(`.${reserved}`),
  );
  if (
    isIP(unbracketedHostname) !== 0 ||
    labels.length < 2 ||
    labels.some((label) =>
      !label ||
      label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label)
    ) ||
    special
  ) {
    throw new Error(`${name} must use a public multi-label DNS hostname`);
  }
  return url.origin;
}

function encryptionKey(value: string, name: string): Buffer {
  const decoded = /^[a-f0-9]{64}$/i.test(value)
    ? Buffer.from(value, "hex")
    : Buffer.from(value, "base64");
  if (decoded.length !== 32) {
    throw new Error(`${name} must encode exactly 32 bytes`);
  }
  return decoded;
}

function encryptionKeyId(value: string, name: string): string {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(value)) {
    throw new Error(`${name} must contain 1-64 URL-safe characters`);
  }
  return value;
}

export function loadEncryptionKeyring(env: Env = process.env): EncryptionKeyring {
  const active: EncryptionKey = {
    id: encryptionKeyId(required(env, "SELFHOST_ENCRYPTION_KEY_ID"), "SELFHOST_ENCRYPTION_KEY_ID"),
    key: encryptionKey(required(env, "SELFHOST_ENCRYPTION_KEY", true), "SELFHOST_ENCRYPTION_KEY"),
  };
  const previousIdValue = env.SELFHOST_ENCRYPTION_PREVIOUS_KEY_ID?.trim();
  const previousKeyValue = readSecret(env, "SELFHOST_ENCRYPTION_PREVIOUS_KEY");
  if (Boolean(previousIdValue) !== Boolean(previousKeyValue)) {
    throw new Error(
      "SELFHOST_ENCRYPTION_PREVIOUS_KEY_ID and SELFHOST_ENCRYPTION_PREVIOUS_KEY must be set together",
    );
  }
  if (!previousIdValue || !previousKeyValue) return { active };

  const previous: EncryptionKey = {
    id: encryptionKeyId(
      previousIdValue,
      "SELFHOST_ENCRYPTION_PREVIOUS_KEY_ID",
    ),
    key: encryptionKey(previousKeyValue, "SELFHOST_ENCRYPTION_PREVIOUS_KEY"),
  };
  if (previous.id === active.id) {
    throw new Error("Active and previous encryption key IDs must differ");
  }
  if (previous.key.equals(active.key)) {
    throw new Error("Active and previous encryption key material must differ");
  }
  return { active, previous };
}

function boundedPort(value: string | undefined): number {
  const port = Number(value ?? "3000");
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error("PORT must be an integer from 1 to 65535");
  }
  return port;
}

export function loadConfig(env: Env = process.env): SelfhostConfig {
  issuingApprovalEnvironment(env);
  const bootstrapToken = required(env, "SELFHOST_BOOTSTRAP_TOKEN", true);
  if (Buffer.byteLength(bootstrapToken) < 32) {
    throw new Error("SELFHOST_BOOTSTRAP_TOKEN must be at least 32 bytes");
  }
  // Validated at boot; clientIp (src/auth/device-approval.ts) reads it per request.
  trustedProxyHops(env);

  refuseRemovedHistoryVariables(env);
  // One History origin, the read API's. Nothing may name a second one.
  const relaygatePublicUrl = loadRelaygatePublicUrl(env);
  const sessionReadApi = { ...loadSessionReadApiConfig(env), mintReaderKind: loadSessionReadMintIncludeReaderKind(env, relaygatePublicUrl !== null) };
  const loadedIntrospection = loadIntrospectionConfig(env);
  const sessionGate = loadSessionGate(env, sessionReadApi);
  const relayhistoryAudiences = loadRelayhistoryAudiences(env, sessionReadApi.publicUrl, sessionGate?.publicUrl);
  const relayhistoryAudienceSet = new Set(relayhistoryAudiences);
  const introspectAudiences = loadedIntrospection.introspectAudiences.filter((audience) => {
    const canonicalHistoryAudience = canonicalRelayhistoryOrigin(audience);
    return canonicalHistoryAudience === null || !relayhistoryAudienceSet.has(canonicalHistoryAudience);
  });
  if (introspectAudiences.length !== loadedIntrospection.introspectAudiences.length) {
    console.warn(
      "[selfhost-api] ignoring History origins in SELFHOST_INTROSPECT_AUDIENCES; configure them only in SELFHOST_RELAYHISTORY_AUDIENCES",
    );
  }
  const introspection = { ...loadedIntrospection, introspectAudiences };
  assertHistoryIntrospection(introspection, relayhistoryAudiences, sessionReadApi.publicUrl);
  const mcpOAuth = loadMcpOAuthConfig(env, name => readSecret(env, name), serviceUrl(env, "SELFHOST_PUBLIC_URL"));
  return {
    databaseUrl: loadDatabaseUrl(env),
    publicBaseUrl: serviceUrl(env, "SELFHOST_PUBLIC_URL"),
    routedSiteOrigin: loadRoutedSiteOrigin(env),
    relaycastUrl: serviceUrl(env, "RELAYCAST_URL"),
    relaycastPublicUrl: publicServiceUrl(env, "RELAYCAST_PUBLIC_URL"),
    relayhistoryUrl: sessionReadApi.url,
    relayhistoryPublicUrl: sessionReadApi.publicUrl,
    sessionReadApi,
    sessionGate,
    relayfileControlBrokerSecret: loadBrokerSecret(env),
    chiefRelaySecret: loadChiefRelaySecret(env),
    delegationSigning: loadDelegationSigning(env),
    delegationQuoteKey: loadDelegationQuoteKey(env),
    delegationOidcIssuers: loadDelegationOidcIssuers(env),
    flowsWorkspaceDelete: loadFlowsWorkspaceDelete(env),
    customerSupport: loadCustomerSupportConfig(env),
    sessionErasureApi: loadSessionErasureApiConfig(env),
    sessionReadMcpReads: loadSessionReadMcpReads(env),
    sessionAudience: loadSessionAudienceConfig(env),
    directReaderWorkGroups: env.SESSION_READ_DIRECT_WORK_GROUPS?.trim() === "true",
    sessionReadPointSummaryWorkspace: loadSessionReadPointSummaryWorkspace(env),
    sessionSearchAgentTokens: loadSessionSearchAgentTokens(env),
    sessionReadMintIncludeRole: loadSessionReadMintIncludeRole(env),
    sessionReadTimeoutMs: loadSessionReadTimeoutMs(env),
    ...introspection,
    shepherdHistoryRequiresMTLS: env.RELAYCONTROL_INTROSPECTION_CLIENT_CA_FILE !== undefined,
    shepherdHistorySecrets: mcpOAuth?.shepherds?.some(binding => binding.historySync)
      ? loadShepherdHistorySecrets(env, introspection.introspectSecret) : undefined,
    relayhistoryAudiences,
    acquisitionIssuer: loadAcquisitionIssuerConfig(env, introspection),
    bootstrapToken,
    encryptionKeyring: loadEncryptionKeyring(env),
    ...loadAdminConfig(env, serviceUrl(env, "SELFHOST_PUBLIC_URL")),
    factory: loadFactoryConfig(env, introspection),
    mcpOAuth,
    shepherdReadApp: mcpOAuth.enabled && mcpOAuth.eventsEnabled ? loadShepherdReadApp(env, mcpOAuth.shepherds) : null,
    cursorCloud: loadCursorCloudConfig(env),
    historyUpload: loadHistoryUploadConfig(env),
    capturePolicyUploads: loadCapturePolicyUploads(env),
    ...optionalField("defaultSharingMode", loadDefaultSharingMode(env)),
    ...optionalField("sharingModeOverrideRoles", loadSharingModeOverrideRoles(env)),
    ...optionalField("uploadControlOverrideRoles", loadUploadControlOverrideRoles(env)),
    eventsShimRelayOrigins: loadEventsShimRelayOrigins(env),
    agentWakeCallbackOrigins: loadHttpsOrigins(env, "SELFHOST_AGENT_WAKE_CALLBACK_ORIGINS"),
    assistantWebhookOrigins: loadHttpsOrigins(env, "SELFHOST_ASSISTANT_WEBHOOK_ORIGINS"),
    assistantPartnerWorkspaces: assistantPartnerWorkspaces(env.SELFHOST_ASSISTANT_PARTNER_WORKSPACES),
    relaygatePublicUrl,
    relayNodeSelfMint: loadRelayNodeSelfMint(env),
    spawnMemoryPolicy: loadSpawnMemoryPolicy(env),
    enrollmentSelfRenewal: loadEnrollmentSelfRenewal(env),
    messagingPolicySync: loadMessagingPolicySync(env),
    teamSyncBackfill: loadTeamSyncBackfill(env),
    imageVersion: env.SELFHOST_IMAGE_VERSION?.trim() || null,
    port: boundedPort(env.PORT),
    host: env.HOST?.trim() || "0.0.0.0",
    // Last, so the primary site settings it is checked against validate first.
    extraSites: loadExtraSites(env, [
      serviceUrl(env, "SELFHOST_PUBLIC_URL"),
      absoluteHttpUrl(env, "SELFHOST_DASHBOARD_URL", `${serviceUrl(env, "SELFHOST_PUBLIC_URL")}/`),
      loadRoutedSiteOrigin(env),
    ]),
  };
}

function loadCustomerSupportConfig(env: Env): SelfhostConfig["customerSupport"] {
  const url = env.SELFHOST_CUSTOMER_SUPPORT_URL?.trim();
  const token = readSecret(env, "SELFHOST_CUSTOMER_SUPPORT_TOKEN");
  if (!url && !token) return null;
  if (!url || !token) throw new Error("SELFHOST_CUSTOMER_SUPPORT_URL and SELFHOST_CUSTOMER_SUPPORT_TOKEN are required together");
  if (Buffer.byteLength(token) < 32) throw new Error("SELFHOST_CUSTOMER_SUPPORT_TOKEN must be at least 32 bytes");
  if (["SELFHOST_BOOTSTRAP_TOKEN", "SELFHOST_INTERNAL_TOKEN", "RELAYCONTROL_INTROSPECT_SECRET", "RELAYFILE_CONTROL_BROKER_SECRET"]
    .some(name => readSecret(env, name) === token)) throw new Error("SELFHOST_CUSTOMER_SUPPORT_TOKEN must be a dedicated credential");
  const origin = serviceUrl(env, "SELFHOST_CUSTOMER_SUPPORT_URL");
  const parsed = new URL(origin);
  if (parsed.protocol !== "https:" && !["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname)) {
    throw new Error("SELFHOST_CUSTOMER_SUPPORT_URL must use HTTPS except on loopback");
  }
  return { url: origin, token };
}

function loadSessionSearchAgentTokens(env: Env): boolean {
  const value = env.SESSION_SEARCH_AGENT_TOKENS?.trim();
  if (!value || value === "false") return false;
  if (value !== "true") throw new Error("SESSION_SEARCH_AGENT_TOKENS must be true or false");
  return true;
}

export const DEFAULT_SESSION_READ_TIMEOUT_MS = 15_000;

function loadSessionReadTimeoutMs(env: Env): number {
  const raw = env.SELFHOST_SESSION_READ_TIMEOUT_MS?.trim();
  if (!raw) return DEFAULT_SESSION_READ_TIMEOUT_MS;
  const value = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (!Number.isInteger(value) || value < 1_000 || value > 58_000) {
    throw new Error("SELFHOST_SESSION_READ_TIMEOUT_MS must be an integer from 1000 to 58000");
  }
  return value;
}

function loadSessionReadMintIncludeRole(env: Env): boolean {
  const value = env.SESSION_READ_MINT_INCLUDE_ROLE?.trim();
  if (!value || value === "false") return false;
  if (value !== "true") throw new Error("SESSION_READ_MINT_INCLUDE_ROLE must be true or false");
  return true;
}

function loadSessionReadMintIncludeReaderKind(env: Env, defaultValue: boolean): boolean {
  const value = env.SESSION_READ_MINT_INCLUDE_READER_KIND?.trim();
  if (!value) return defaultValue;
  if (value === "true") return true;
  if (value === "false") return false;
  throw new Error("SESSION_READ_MINT_INCLUDE_READER_KIND must be true or false");
}

function loadSessionReadMcpReads(env: Env): boolean {
  const value = env.SESSION_READ_API_MCP_READS?.trim();
  if (!value || value === "false") return false;
  if (value !== "true") throw new Error("SESSION_READ_API_MCP_READS must be true or false");
  if (!readSecret(env, "SESSION_READ_API_SECRET")) {
    throw new Error("SESSION_READ_API_MCP_READS requires the session read API to be configured");
  }
  return true;
}

export type SessionAudienceConfig = {
  /** RELAYGATE_SESSION_RECOVERY_SECRET: relaygate's deny-only recovery writer (current only). */
  recoverySecret: string;
  /**
   * SESSION_CREATED_INTAKE_ENABLED=true: POST /internal/v1/events/session-created is served, with
   * SESSION_CREATED_INTAKE_SECRET and RELAYGATE_SESSION_DEFAULTS_SECRET. Null: the route answers 503.
   */
  intake: { secret: string; defaultsSecret: string } | null;
};

const SESSION_AUDIENCE_SECRETS = [
  "SESSION_CREATED_INTAKE_SECRET",
  "RELAYGATE_SESSION_RECOVERY_SECRET",
  "RELAYGATE_SESSION_DEFAULTS_SECRET",
] as const;

/**
 * Fences (manual changes and erasure) come first; the intake needs them on. Each secret is its own:
 * at least 32 bytes and different from the other two and from SESSION_READ_API_SECRET.
 */
export function loadSessionAudienceConfig(env: Env): SessionAudienceConfig | null {
  const fences = env.SESSION_AUDIENCE_FENCES_ENABLED?.trim();
  const intake = env.SESSION_CREATED_INTAKE_ENABLED?.trim();
  if (intake === "true" && fences !== "true") {
    throw new Error("SESSION_CREATED_INTAKE_ENABLED=true needs SESSION_AUDIENCE_FENCES_ENABLED=true");
  }
  if (fences !== "true") return null;
  const secrets = new Map<string, string>();
  const needed = intake === "true" ? SESSION_AUDIENCE_SECRETS : (["RELAYGATE_SESSION_RECOVERY_SECRET"] as const);
  for (const name of needed) {
    const value = readSecret(env, name);
    if (!value || Buffer.byteLength(value) < 32) throw new Error(`${name} (or _FILE) must be at least 32 bytes`);
    secrets.set(name, value);
  }
  const others = [readSecret(env, "SESSION_READ_API_SECRET")].filter(Boolean);
  const values = [...secrets.values()];
  if (new Set(values).size !== values.length || values.some((value) => others.includes(value))) {
    throw new Error("The session audience secrets must differ from each other and from SESSION_READ_API_SECRET");
  }
  return {
    recoverySecret: secrets.get("RELAYGATE_SESSION_RECOVERY_SECRET")!,
    intake: intake === "true"
      ? { secret: secrets.get("SESSION_CREATED_INTAKE_SECRET")!, defaultsSecret: secrets.get("RELAYGATE_SESSION_DEFAULTS_SECRET")! }
      : null,
  };
}

const WORKSPACE_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Exactly one workspace, or nobody. The trimmed value must be one complete
 * UUID (compared in lowercase, the form workspace ids are stored in); an
 * empty, malformed, wildcard, prefix or comma-separated value selects no
 * workspace, leaving every read on today's single-reader selection. A set
 * but unusable value logs one warning that never includes the value.
 */
export function loadSessionReadPointSummaryWorkspace(env: Env, warn: (message: string) => void = console.warn): string | null {
  const value = env.SESSION_READ_API_POINT_SUMMARY_WORKSPACE?.trim().toLowerCase() ?? "";
  if (WORKSPACE_UUID.test(value)) return value;
  // One startup warning for a set but unusable value; the value is never echoed.
  if (value) warn("[selfhost-api] SESSION_READ_API_POINT_SUMMARY_WORKSPACE is not one complete workspace UUID; no workspace is selected");
  return null;
}

function loadSessionErasureApiConfig(env: Env): SelfhostConfig["sessionErasureApi"] {
  const secret = readSecret(env, "SESSION_ERASE_API_SECRET");
  if (!secret && !env.SESSION_ERASE_API_URL?.trim()) return null;
  if (!secret || Buffer.byteLength(secret) < 32) {
    throw new Error("SESSION_ERASE_API_SECRET (or _FILE) must be at least 32 bytes");
  }
  return { url: serviceUrl(env, "SESSION_ERASE_API_URL"), secret };
}

export function loadDelegationQuoteKey(env: Env): string | null {
  const key = readSecret(env, "SELFHOST_DELEGATION_QUOTE_KEY");
  if (!key) return null;
  if (Buffer.byteLength(key) < 32) throw new Error("SELFHOST_DELEGATION_QUOTE_KEY (or _FILE) must be at least 32 bytes");
  return key;
}

/**
 * The secret quote digests are derived from (HKDF per workspace, as Cloud):
 * SELFHOST_DELEGATION_QUOTE_KEY when set, else the active credential
 * encryption key. Rotating it changes the digests of new quotes only.
 */
export function delegationQuoteSecret(config: Pick<SelfhostConfig, "delegationQuoteKey" | "encryptionKeyring">): Buffer {
  return config.delegationQuoteKey ? Buffer.from(config.delegationQuoteKey, "utf8") : config.encryptionKeyring.active.key;
}

/** SELFHOST_DELEGATION_OIDC_ISSUERS: extra release-gate OIDC issuers, https origins with an optional path. */
export function loadDelegationOidcIssuers(env: Env): string[] {
  const raw = env.SELFHOST_DELEGATION_OIDC_ISSUERS?.trim();
  if (!raw) return [];
  const issuers = raw.split(",").map(value => value.trim()).filter(Boolean);
  if (issuers.length > 8) throw new Error("SELFHOST_DELEGATION_OIDC_ISSUERS takes at most 8 issuers");
  return [...new Set(issuers.map((value) => {
    // A bare "?" or "#" leaves url.search and url.hash empty: refuse the raw delimiters too.
    if (/[?#]/.test(value)) {
      throw new Error("SELFHOST_DELEGATION_OIDC_ISSUERS must be https URLs without query, fragment or credentials");
    }
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new Error("SELFHOST_DELEGATION_OIDC_ISSUERS must be https URLs");
    }
    if (url.protocol !== "https:" || url.search || url.hash || url.username || url.password) {
      throw new Error("SELFHOST_DELEGATION_OIDC_ISSUERS must be https URLs without query, fragment or credentials");
    }
    return `${url.origin}${url.pathname.replace(/\/+$/, "")}`;
  }))];
}

const DELEGATION_KID = /^[A-Za-z0-9._-]{1,64}$/;
/** As Cloud: retired (or pre-published) public keys kept in the JWKS. */
const MAX_PREVIOUS_DELEGATION_KEYS = 3;

/** RFC 7638 thumbprint of an Ed25519 public key (members in lexicographic order, no whitespace), as Cloud's kid. */
export function delegationKeyThumbprint(x: string): string {
  return createHash("sha256").update(`{"crv":"Ed25519","kty":"OKP","x":"${x}"}`).digest("base64url");
}

/** As Cloud: empty, `unset` and any `*-disabled` placeholder mean "not configured". */
function realDelegationKeyValue(value: string | undefined): string | null {
  const trimmed = value?.trim() ?? "";
  return trimmed && trimmed !== "unset" && !trimmed.endsWith("-disabled") ? trimmed : null;
}

/** A 32-byte Ed25519 seed from a PKCS#8 PEM private key. */
function seedFromPem(pem: string, name: string): Buffer {
  let key;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new Error(`${name} must be a PKCS#8 PEM Ed25519 private key`);
  }
  if (key.asymmetricKeyType !== "ed25519") throw new Error(`${name} must be an Ed25519 key`);
  const der = key.export({ format: "der", type: "pkcs8" });
  return Buffer.from(der.subarray(der.byteLength - 32));
}

function previousDelegationKey(value: unknown, name: string): { kid: string; x: string } {
  const key = value as Record<string, unknown> | null;
  if (!key || typeof key !== "object" || "d" in key || typeof key.x !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(key.x) ||
      (key.kty !== undefined && key.kty !== "OKP") || (key.crv !== undefined && key.crv !== "Ed25519") ||
      (key.kid !== undefined && (typeof key.kid !== "string" || !DELEGATION_KID.test(key.kid)))) {
    throw new Error(`${name} must hold public Ed25519 keys ({kid?, x} or an OKP JWK without "d")`);
  }
  return { kid: typeof key.kid === "string" ? key.kid : delegationKeyThumbprint(key.x), x: key.x };
}

/**
 * The attestation signing key, as Cloud's signing.ts reads its key ring.
 * `SELFHOST_DELEGATION_SIGNING_KEY` (or `_FILE`) is one of:
 *
 * - a PKCS#8 PEM Ed25519 private key (`openssl genpkey -algorithm ed25519`);
 * - Cloud's keyring JSON `{"currentPrivateKeyPem": "<PEM>", "kid"?: "<id>",
 *   "previousPublicJwks"?: [<public OKP Ed25519 JWK>, …]}` (at most 3), used
 *   across a rotation;
 * - a base64url 32-byte seed (the earlier relay-control form).
 *
 * The kid defaults to the RFC 7638 thumbprint of the public key, as Cloud's.
 * `SELFHOST_DELEGATION_SIGNING_KID` (or the keyring's `kid`) may name it
 * explicitly; it is kept as given, because verifiers match a kid exactly and
 * an install that already published one must not change it under them.
 * `SELFHOST_DELEGATION_PREVIOUS_KEYS` may list retired or pre-published public
 * keys (`[{kid?, x}]`), unless the keyring already does.
 *
 * Empty, `unset` or a `*-disabled` placeholder is not configured: attestation
 * answers `unavailable` and the JWKS is empty. A value that is set but
 * malformed stops startup, as every other relay-control secret does.
 */
export function loadDelegationSigning(env: Env): DelegationSigningConfig | null {
  const raw = realDelegationKeyValue(readSecret(env, "SELFHOST_DELEGATION_SIGNING_KEY"));
  const explicitKid = env.SELFHOST_DELEGATION_SIGNING_KID?.trim() || null;
  const previousValue = env.SELFHOST_DELEGATION_PREVIOUS_KEYS?.trim() || null;
  if (!raw) {
    if (explicitKid || previousValue) {
      throw new Error("SELFHOST_DELEGATION_SIGNING_KID and SELFHOST_DELEGATION_PREVIOUS_KEYS need SELFHOST_DELEGATION_SIGNING_KEY (or _FILE)");
    }
    return null;
  }
  let seed: Buffer;
  let ringKid: string | null = null;
  let previousInput: unknown[] = [];
  if (raw.startsWith("{")) {
    let ring: Record<string, unknown>;
    try {
      ring = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      throw new Error("SELFHOST_DELEGATION_SIGNING_KEY keyring must be JSON {currentPrivateKeyPem, kid?, previousPublicJwks?}");
    }
    if (typeof ring.currentPrivateKeyPem !== "string") {
      throw new Error("SELFHOST_DELEGATION_SIGNING_KEY keyring needs currentPrivateKeyPem");
    }
    seed = seedFromPem(ring.currentPrivateKeyPem, "SELFHOST_DELEGATION_SIGNING_KEY currentPrivateKeyPem");
    if (ring.kid !== undefined && ring.kid !== null) {
      if (typeof ring.kid !== "string" || !DELEGATION_KID.test(ring.kid)) {
        throw new Error("SELFHOST_DELEGATION_SIGNING_KEY keyring kid must be 1-64 of A-Z a-z 0-9 . _ -");
      }
      ringKid = ring.kid;
    }
    if (ring.previousPublicJwks !== undefined) {
      if (!Array.isArray(ring.previousPublicJwks)) throw new Error("SELFHOST_DELEGATION_SIGNING_KEY previousPublicJwks must be an array");
      previousInput = ring.previousPublicJwks;
      if (previousValue && previousInput.length) {
        throw new Error("Set previous keys in the keyring or in SELFHOST_DELEGATION_PREVIOUS_KEYS, not both");
      }
    }
  } else if (raw.startsWith("-----BEGIN")) {
    seed = seedFromPem(raw, "SELFHOST_DELEGATION_SIGNING_KEY");
  } else {
    if (!/^[A-Za-z0-9_-]{43}$/.test(raw)) {
      throw new Error("SELFHOST_DELEGATION_SIGNING_KEY must be a PKCS#8 PEM, a keyring JSON, or a base64url 32-byte Ed25519 seed");
    }
    seed = Buffer.from(raw, "base64url");
  }
  if (seed.byteLength !== 32) throw new Error("SELFHOST_DELEGATION_SIGNING_KEY must hold a 32-byte Ed25519 seed");
  const x = publicX(privateKeyFromSeed(seed));
  if (explicitKid && ringKid && explicitKid !== ringKid) {
    throw new Error("SELFHOST_DELEGATION_SIGNING_KID differs from the keyring's kid");
  }
  const kid = explicitKid ?? ringKid ?? delegationKeyThumbprint(x);
  if (!DELEGATION_KID.test(kid)) throw new Error("SELFHOST_DELEGATION_SIGNING_KID must be 1-64 of A-Z a-z 0-9 . _ -");
  if (previousValue) {
    try {
      const parsed = JSON.parse(previousValue) as unknown;
      if (!Array.isArray(parsed)) throw new Error("not an array");
      previousInput = parsed;
    } catch {
      throw new Error("SELFHOST_DELEGATION_PREVIOUS_KEYS must be a JSON array of {kid?, x}");
    }
  }
  if (previousInput.length > MAX_PREVIOUS_DELEGATION_KEYS) {
    throw new Error(`At most ${MAX_PREVIOUS_DELEGATION_KEYS} previous delegation signing keys may be published`);
  }
  // Every published kid is distinct (the active one included): a verifier
  // uses the first key with a matching kid, so a duplicate would hide one.
  const seen = new Set<string>([kid]);
  const previous = previousInput.map(item => previousDelegationKey(item, "SELFHOST_DELEGATION_PREVIOUS_KEYS"))
    .filter(key => !(key.x === x && key.kid === kid));
  for (const key of previous) {
    if (seen.has(key.kid)) throw new Error("Previous delegation signing keys must have distinct kids");
    seen.add(key.kid);
  }
  return { kid, seed, previous };
}

function loadChiefRelaySecret(env: Env): string | null {
  const secret = readSecret(env, "RELAYCHIEF_CONTROL_RELAY_SECRET");
  if (!secret) return null;
  if (Buffer.byteLength(secret) < 32) throw new Error("RELAYCHIEF_CONTROL_RELAY_SECRET (or _FILE) must be at least 32 bytes");
  if (secret === readSecret(env, "RELAYFILE_CONTROL_BROKER_SECRET")) {
    throw new Error("RELAYCHIEF_CONTROL_RELAY_SECRET must differ from RELAYFILE_CONTROL_BROKER_SECRET");
  }
  return secret;
}

function loadFlowsWorkspaceDelete(env: Env): SelfhostConfig["flowsWorkspaceDelete"] {
  const secret = readSecret(env, "RELAYFILE_CONTROL_WORKSPACE_DELETE_SECRET");
  if (!secret && !env.RELAYFILE_CONTROL_URL?.trim()) return null;
  if (!secret) throw new Error("RELAYFILE_CONTROL_WORKSPACE_DELETE_SECRET (or _FILE) is required with RELAYFILE_CONTROL_URL");
  if (Buffer.byteLength(secret) < 32) {
    throw new Error("RELAYFILE_CONTROL_WORKSPACE_DELETE_SECRET (or _FILE) must be at least 32 bytes");
  }
  // relayfile-control holds the broker secret too: sharing it would let either side act in both directions.
  const others = ["SELFHOST_BOOTSTRAP_TOKEN", "SELFHOST_INTERNAL_TOKEN", "RELAYCONTROL_INTROSPECT_SECRET",
    "RELAYFILE_CONTROL_BROKER_SECRET", "RELAYCHIEF_CONTROL_RELAY_SECRET", "SESSION_ERASE_API_SECRET"];
  if (others.some((name) => readSecret(env, name) === secret)) {
    throw new Error("RELAYFILE_CONTROL_WORKSPACE_DELETE_SECRET must be a dedicated credential");
  }
  return { url: serviceUrl(env, "RELAYFILE_CONTROL_URL"), secret };
}

function loadBrokerSecret(env: Env): string | null {
  const secret = readSecret(env, "RELAYFILE_CONTROL_BROKER_SECRET");
  if (!secret) return null;
  if (Buffer.byteLength(secret) < 32) throw new Error("RELAYFILE_CONTROL_BROKER_SECRET (or _FILE) must be at least 32 bytes");
  return secret;
}

/**
 * The standalone RelayHistory service and RelayAuth were removed: History is
 * served only by the sessions pipeline. Startup refuses their variables by
 * name rather than silently ignoring an install that still points at them.
 * RELAYHISTORY_BACKEND may stay unset or `native` (the only backend).
 */
function refuseRemovedHistoryVariables(env: Env): void {
  const backend = env.RELAYHISTORY_BACKEND?.trim() ?? "";
  if (backend !== "" && backend !== "native") {
    throw new Error(
      `RELAYHISTORY_BACKEND=${backend} is no longer supported: the standalone RelayHistory service and RelayAuth were removed; unset it or set native`,
    );
  }
  for (const name of ["RELAYAUTH_URL", "RELAYAUTH_API_KEY", "RELAYAUTH_API_KEY_FILE"]) {
    if (env[name]?.trim()) {
      throw new Error(`${name} is no longer supported: RelayAuth was removed from self-hosted installs; unset it`);
    }
  }
  if (env.RELAYHISTORY_READ_API_URL?.trim()) {
    throw new Error(
      "RELAYHISTORY_READ_API_URL is no longer supported: the read API is configured only through SESSION_READ_API_URL, SESSION_READ_API_PUBLIC_URL and SESSION_READ_API_SECRET; unset it",
    );
  }
}

/**
 * SESSION_READ_API_URL, SESSION_READ_API_PUBLIC_URL (a bare origin) and
 * SESSION_READ_API_SECRET (or _FILE, at least 32 bytes) are required.
 * RELAYHISTORY_URL / RELAYHISTORY_PUBLIC_URL are accepted only as aliases
 * naming the same read API. Uploads use the same public origin: the ingest
 * edge is routed there, so a caller's token is valid at exactly one audience.
 */
function loadSessionReadApiConfig(env: Env): SelfhostConfig["sessionReadApi"] {
  const secret = readSecret(env, "SESSION_READ_API_SECRET");
  const names = ["SESSION_READ_API_URL", "SESSION_READ_API_PUBLIC_URL"] as const;
  if (!secret && !names.some((name) => env[name]?.trim())) {
    throw new Error("SESSION_READ_API_URL, SESSION_READ_API_PUBLIC_URL and SESSION_READ_API_SECRET are required");
  }
  if (!secret || Buffer.byteLength(secret) < 32) {
    throw new Error("SESSION_READ_API_SECRET (or _FILE) must be at least 32 bytes");
  }
  const url = serviceUrl(env, "SESSION_READ_API_URL");
  const publicUrl = publicServiceUrl(env, "SESSION_READ_API_PUBLIC_URL");
  if (new URL(publicUrl).origin !== publicUrl) {
    throw new Error("SESSION_READ_API_PUBLIC_URL must be a bare origin");
  }
  if (env.RELAYHISTORY_URL?.trim() && serviceUrl(env, "RELAYHISTORY_URL") !== url) {
    throw new Error("RELAYHISTORY_URL must equal SESSION_READ_API_URL (or be unset)");
  }
  if (env.RELAYHISTORY_PUBLIC_URL?.trim() && publicServiceUrl(env, "RELAYHISTORY_PUBLIC_URL") !== publicUrl) {
    throw new Error("RELAYHISTORY_PUBLIC_URL must equal SESSION_READ_API_PUBLIC_URL (or be unset)");
  }
  return { url, publicUrl, secret };
}

export type SessionGateEnded = "true" | "everyone-direct" | null;

/** SELFHOST_SESSION_GATE_EVERY_ENDED. A value nobody defined stops startup: it could have been meant to open the direct reader or to keep it shut. */
export function loadSessionGateEnded(env: Env): SessionGateEnded {
  const value = env.SELFHOST_SESSION_GATE_EVERY_ENDED;
  if (!value) return null;
  if (value !== "true" && value !== "everyone-direct") {
    throw new Error("SELFHOST_SESSION_GATE_EVERY_ENDED must be true or everyone-direct");
  }
  return value;
}

/**
 * SELFHOST_SESSION_GATE_ORGANIZATIONS: comma-separated organization UUIDs whose
 * sessions go through relaygate at SESSION_GATE_READ_API_URL (its internal
 * Sessions listener) and SESSION_GATE_READ_API_PUBLIC_URL (its public History
 * origin). Empty: off, and the two URLs are not read. Anything malformed or
 * missing stops startup, so a listed organization is never served ungated.
 * `*` is every organization, new ones included, except those in
 * SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS. SELFHOST_SESSION_GATE_EVERY_ENDED=true
 * with a list closes every organization it leaves out.
 */
function loadSessionGate(env: Env, direct: SelfhostConfig["sessionReadApi"]): SelfhostConfig["sessionGate"] {
  const raw = env.SELFHOST_SESSION_GATE_ORGANIZATIONS?.trim();
  const except = env.SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS?.trim();
  if (except && raw !== "*") {
    throw new Error("SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS needs SELFHOST_SESSION_GATE_ORGANIZATIONS=*");
  }
  const ended = loadSessionGateEnded(env);
  if (!raw) return null;
  if (ended === "everyone-direct") {
    throw new Error("SELFHOST_SESSION_GATE_EVERY_ENDED=everyone-direct ends the gate for everyone, so SELFHOST_SESSION_GATE_ORGANIZATIONS must be empty");
  }
  const list = (value: string, name: string, or = "") => {
    const ids = [...new Set(value.split(",").map((id) => id.trim().toLowerCase()))];
    if (ids.some((id) => !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id))) {
      throw new Error(`${name} must be comma-separated organization UUIDs${or}`);
    }
    return ids;
  };
  const organizations = raw === "*"
    ? { organizationIds: [], exceptOrganizationIds: except ? list(except, "SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS") : [] }
    : { organizationIds: list(raw, "SELFHOST_SESSION_GATE_ORGANIZATIONS", ", or * alone"),
      ...(ended === "true" ? { unlistedUnavailable: true as const } : {}) };
  if (direct.mintReaderKind) {
    throw new Error("SELFHOST_SESSION_GATE_ORGANIZATIONS is only for an installation whose session reader is direct; this one is already behind relaygate");
  }
  const url = serviceUrl(env, "SESSION_GATE_READ_API_URL");
  const publicUrl = publicServiceUrl(env, "SESSION_GATE_READ_API_PUBLIC_URL");
  // The origin is the token audience: sharing it would make a gated token valid at the direct reader.
  if (publicUrl === direct.publicUrl || url === direct.url) {
    throw new Error("SESSION_GATE_READ_API_URL and SESSION_GATE_READ_API_PUBLIC_URL must differ from the direct reader's");
  }
  return { ...organizations, url, publicUrl };
}

/** The ingest edge authorizes every upload through introspection of this audience. */
function assertHistoryIntrospection(
  introspection: { introspectSecret: string | null; introspectAudiences: string[] },
  relayhistoryAudiences: string[],
  publicUrl: string,
): void {
  if (!introspection.introspectSecret) {
    throw new Error("RELAYCONTROL_INTROSPECT_SECRET is required: the sessions pipeline verifies every History token through introspection");
  }
  if (!relayhistoryAudiences.includes(publicUrl)) {
    throw new Error("SELFHOST_RELAYHISTORY_AUDIENCES must include SESSION_READ_API_PUBLIC_URL");
  }
}

/**
 * SELFHOST_FACTORY_ENABLED (default false), SELFHOST_FACTORY_API_URL (https,
 * default https://api.factory.ai) and SELFHOST_FACTORY_HISTORY_INTERVAL_MS
 * (default 300000, minimum 60000).
 *
 * Only when enabled, SELFHOST_ACQUISITION_ORIGIN (the variable shared with the
 * acquisition issuer) turns on acquisition enrollment. It fails closed: the
 * origin needs RELAYCONTROL_INTROSPECT_SECRET and must be listed in
 * SELFHOST_INTROSPECT_AUDIENCES, because the minted token is only useful
 * through introspection against that audience.
 */
export function loadFactoryConfig(
  env: Env,
  introspection: { introspectSecret: string | null; introspectAudiences: string[] } = {
    introspectSecret: null,
    introspectAudiences: [],
  },
): FactoryConfig {
  const flag = env.SELFHOST_FACTORY_ENABLED?.trim().toLowerCase() ?? "";
  if (!["", "true", "1", "false", "0"].includes(flag)) {
    throw new Error("SELFHOST_FACTORY_ENABLED must be true or false");
  }
  const rawUrl = env.SELFHOST_FACTORY_API_URL?.trim() || "https://api.factory.ai";
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error("SELFHOST_FACTORY_API_URL must be an absolute https URL");
  }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error("SELFHOST_FACTORY_API_URL must be an absolute https URL");
  }
  const rawInterval = env.SELFHOST_FACTORY_HISTORY_INTERVAL_MS?.trim();
  const historyIntervalMs = rawInterval ? Number(rawInterval) : 300_000;
  if (!Number.isSafeInteger(historyIntervalMs) || historyIntervalMs < 60_000) {
    throw new Error("SELFHOST_FACTORY_HISTORY_INTERVAL_MS must be an integer of at least 60000");
  }
  const enabled = flag === "true" || flag === "1";
  const config: FactoryConfig = {
    enabled,
    apiUrl: url.toString().replace(/\/+$/, ""),
    historyIntervalMs,
  };
  const rawOrigin = enabled ? env.SELFHOST_ACQUISITION_ORIGIN?.trim() : undefined;
  if (rawOrigin) {
    const origin = new URL(audienceOrigin(rawOrigin, "SELFHOST_ACQUISITION_ORIGIN")).origin;
    if (!introspection.introspectSecret) {
      throw new Error(
        "RELAYCONTROL_INTROSPECT_SECRET is required when SELFHOST_FACTORY_ENABLED=true and SELFHOST_ACQUISITION_ORIGIN is set",
      );
    }
    if (!introspection.introspectAudiences.some((audience) => new URL(audience).origin === origin)) {
      throw new Error(
        "SELFHOST_ACQUISITION_ORIGIN must be listed in SELFHOST_INTROSPECT_AUDIENCES when SELFHOST_FACTORY_ENABLED=true",
      );
    }
    config.acquisitionOrigin = origin;
  }
  return config;
}

/**
 * One http(s) origin without credentials, path, query or fragment, trailing
 * slashes dropped (SELFHOST_INTROSPECT_AUDIENCES entries and
 * SELFHOST_ACQUISITION_ORIGIN). `label` names the variable in errors; the
 * value is never echoed.
 */
function audienceOrigin(value: string, label: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${label} must be an absolute origin`);
  }
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    url.username || url.password || url.search || url.hash ||
    (url.pathname !== "" && url.pathname !== "/") || /[?#]/.test(value)
  ) {
    throw new Error(
      `${label} must be an http(s) origin without credentials, path, query, or fragment`,
    );
  }
  return value.replace(/\/+$/, "");
}

export const INTROSPECT_OUTAGE_HOLD_MIN_MS = 1_000;
export const INTROSPECT_OUTAGE_HOLD_MAX_MS = 3_600_000;

/**
 * SELFHOST_INTROSPECT_OUTAGE_HOLD_MS: unset or `0` is off, otherwise an
 * integer from 1000 to 3600000. Startup fails naming the variable, never
 * its value.
 */
export function loadIntrospectOutageHoldMs(env: Env): number {
  const raw = env.SELFHOST_INTROSPECT_OUTAGE_HOLD_MS?.trim();
  if (!raw) return 0;
  const value = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (value === 0) return 0;
  if (
    !Number.isSafeInteger(value) ||
    value < INTROSPECT_OUTAGE_HOLD_MIN_MS || value > INTROSPECT_OUTAGE_HOLD_MAX_MS
  ) {
    throw new Error(
      "SELFHOST_INTROSPECT_OUTAGE_HOLD_MS must be 0 (off) or an integer from 1000 to 3600000",
    );
  }
  return value;
}

function loadIntrospectionConfig(env: Env): {
  introspectSecret: string | null;
  introspectAudiences: string[];
  introspectOutageHoldMs: number;
} {
  const introspectSecret = readSecret(env, "RELAYCONTROL_INTROSPECT_SECRET") ?? null;
  if (introspectSecret !== null && Buffer.byteLength(introspectSecret) < 32) {
    throw new Error("RELAYCONTROL_INTROSPECT_SECRET must be at least 32 bytes");
  }
  const raw = env.SELFHOST_INTROSPECT_AUDIENCES?.trim();
  const introspectAudiences = raw
    ? raw.split(",").map((value) => value.trim()).filter(Boolean).map((value) =>
      audienceOrigin(value, "each SELFHOST_INTROSPECT_AUDIENCES entry"))
    : [];
  if (raw && introspectAudiences.length === 0) {
    throw new Error("SELFHOST_INTROSPECT_AUDIENCES must name at least one origin");
  }
  return { introspectSecret, introspectAudiences, introspectOutageHoldMs: loadIntrospectOutageHoldMs(env) };
}

function loadRelayhistoryAudiences(env: Env, relayhistoryPublicUrl: string, gatePublicUrl?: string): string[] {
  const raw = env.SELFHOST_RELAYHISTORY_AUDIENCES?.trim();
  const values = raw ? raw.split(",").map((value) => value.trim()).filter(Boolean) : [relayhistoryPublicUrl, ...(gatePublicUrl ? [gatePublicUrl] : [])];
  if (values.length === 0) {
    throw new Error("SELFHOST_RELAYHISTORY_AUDIENCES must name at least one origin");
  }
  const audiences = values.map((value) => {
    const canonical = canonicalRelayhistoryOrigin(value);
    if (canonical === null) {
      throw new Error(
        "each SELFHOST_RELAYHISTORY_AUDIENCES entry must be an HTTPS origin, or HTTP on explicit loopback",
      );
    }
    return canonical;
  });
  if (gatePublicUrl && !audiences.includes(gatePublicUrl)) {
    throw new Error("SELFHOST_RELAYHISTORY_AUDIENCES must include SESSION_GATE_READ_API_PUBLIC_URL");
  }
  return audiences;
}

/**
 * SELFHOST_ACQUISITION_ISSUER_ENABLED (strict `true` / `false` / unset,
 * default off). Off: null, and no other acquisition variable is read, so no
 * key is loaded or parsed. On: every variable must be present and valid, and
 * startup fails naming the variable (never its value) otherwise.
 *
 * The acquisition origin must also be an accepted introspection audience with
 * introspection enabled: acquisition-operator tokens can only be minted for,
 * and only introspect against, an accepted audience, and the pipeline
 * verifies its callers through the same introspection.
 */
export function loadAcquisitionIssuerConfig(
  env: Env,
  introspection: { introspectSecret: string | null; introspectAudiences: string[] },
): AcquisitionIssuerConfig | null {
  const flag = env.SELFHOST_ACQUISITION_ISSUER_ENABLED?.trim() ?? "";
  if (flag !== "" && flag !== "true" && flag !== "false") {
    throw new Error("SELFHOST_ACQUISITION_ISSUER_ENABLED must be true or false");
  }
  if (flag !== "true") return null;

  const originValue = required(env, "SELFHOST_ACQUISITION_ORIGIN");
  const origin = new URL(audienceOrigin(originValue, "SELFHOST_ACQUISITION_ORIGIN")).origin;
  if (!introspection.introspectSecret) {
    throw new Error("RELAYCONTROL_INTROSPECT_SECRET is required when SELFHOST_ACQUISITION_ISSUER_ENABLED=true");
  }
  if (!introspection.introspectAudiences.some((audience) => new URL(audience).origin === origin)) {
    throw new Error("SELFHOST_ACQUISITION_ORIGIN must be listed in SELFHOST_INTROSPECT_AUDIENCES");
  }

  const keyId = env.SELFHOST_ACQUISITION_ISSUER_KEY_ID;
  if (keyId === undefined || keyId === "") throw new Error("SELFHOST_ACQUISITION_ISSUER_KEY_ID is required");
  if (!isAcquisitionIdentifier(keyId)) {
    throw new Error(
      "SELFHOST_ACQUISITION_ISSUER_KEY_ID must be at most 512 UTF-8 bytes without control characters",
    );
  }

  const pem = readSecret(env, "SELFHOST_ACQUISITION_ISSUER_PRIVATE_KEY");
  if (!pem) throw new Error("SELFHOST_ACQUISITION_ISSUER_PRIVATE_KEY (or _FILE) is required");
  let privateKey: KeyObject;
  try {
    if (!pem.startsWith("-----BEGIN PRIVATE KEY-----")) throw new Error("not PKCS#8 PEM");
    privateKey = createPrivateKey({ key: pem, format: "pem" });
  } catch {
    throw new Error("SELFHOST_ACQUISITION_ISSUER_PRIVATE_KEY must be an unencrypted PKCS#8 PEM Ed25519 private key");
  }
  if (privateKey.type !== "private" || privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error("SELFHOST_ACQUISITION_ISSUER_PRIVATE_KEY must be an unencrypted PKCS#8 PEM Ed25519 private key");
  }
  const active: AcquisitionPublishedKey = {
    issuerKeyId: keyId,
    issuerClass: "cloud",
    publicKeyBase64: rawEd25519PublicKey(privateKey).toString("base64"),
  };
  return {
    origin,
    keyId,
    privateKey,
    publishedKeys: [active, ...loadPreviousAcquisitionKeys(env, active)],
  };
}

/** SELFHOST_ACQUISITION_ISSUER_PREVIOUS_PUBLIC_KEYS: JSON [{issuerKeyId, publicKeyBase64}]. */
function loadPreviousAcquisitionKeys(env: Env, active: AcquisitionPublishedKey): AcquisitionPublishedKey[] {
  const name = "SELFHOST_ACQUISITION_ISSUER_PREVIOUS_PUBLIC_KEYS";
  const raw = env[name]?.trim();
  if (!raw) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${name} must be a JSON array`);
  }
  if (!Array.isArray(parsed)) throw new Error(`${name} must be a JSON array`);
  const ids = new Set([active.issuerKeyId]);
  const keys = new Set([active.publicKeyBase64]);
  return parsed.map((entry: unknown) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry) ||
        Object.keys(entry).sort().join(",") !== "issuerKeyId,publicKeyBase64") {
      throw new Error(`${name} entries need exactly issuerKeyId and publicKeyBase64`);
    }
    const { issuerKeyId, publicKeyBase64 } = entry as Record<string, unknown>;
    if (!isAcquisitionIdentifier(issuerKeyId)) throw new Error(`${name} has an invalid issuerKeyId`);
    if (!strictRawPublicKey(publicKeyBase64)) {
      throw new Error(`${name} publicKeyBase64 must be base64 of a raw 32-byte Ed25519 public key`);
    }
    if (ids.has(issuerKeyId)) throw new Error(`${name} repeats an issuerKeyId (or the active one)`);
    if (keys.has(publicKeyBase64 as string)) throw new Error(`${name} repeats a public key (or the active one)`);
    ids.add(issuerKeyId);
    keys.add(publicKeyBase64 as string);
    return { issuerKeyId, issuerClass: "cloud" as const, publicKeyBase64: publicKeyBase64 as string };
  });
}

function absoluteHttpUrl(env: Env, name: string, fallback: string): string {
  const value = env[name]?.trim() || fallback;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be an absolute URL`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(`${name} must use http or https`);
  }
  if (url.username || url.password || url.hash) {
    throw new Error(`${name} must not contain credentials or a fragment`);
  }
  return url.toString();
}

function loadAdminConfig(env: Env, publicBaseUrl: string): {
  githubApp: GithubAppConfig | null;
  internalServiceToken: string | null;
  oauthRedirectUrl: string;
  dashboardUrl: string;
  approvalsPageEnabled: boolean;
  operatorOAuthApps: Record<string, OperatorOAuthApp>;
  desktopFeed: DesktopFeedConfig | null;
  desktopReleasesRepo: string | null;
} {
  const internalServiceToken = readSecret(env, "SELFHOST_INTERNAL_TOKEN") ?? null;
  if (internalServiceToken !== null && Buffer.byteLength(internalServiceToken) < 32) {
    throw new Error("SELFHOST_INTERNAL_TOKEN must be at least 32 bytes");
  }
  const oauthRedirectUrl = absoluteHttpUrl(
    env,
    "SELFHOST_OAUTH_REDIRECT_URL",
    `${publicBaseUrl}/api/v1/integrations/oauth/callback`,
  );
  if (new URL(oauthRedirectUrl).search) {
    throw new Error("SELFHOST_OAUTH_REDIRECT_URL must not contain a query string");
  }
  return {
    internalServiceToken,
    githubApp: loadGithubAppConfig(env),
    oauthRedirectUrl,
    dashboardUrl: absoluteHttpUrl(env, "SELFHOST_DASHBOARD_URL", `${publicBaseUrl}/`),
    approvalsPageEnabled: ["true", "1"].includes(env.SELFHOST_APPROVALS_PAGE?.trim().toLowerCase() ?? ""),
    operatorOAuthApps: loadOperatorOAuthApps(env),
    desktopFeed: loadDesktopFeedConfig(env),
    desktopReleasesRepo: loadDesktopReleasesRepo(env),
  };
}

const FEED_PROFILE_ID = /^[a-z0-9]{1,32}$/;
const KMS_ALIAS = /^alias\/(?!aws\/)[A-Za-z0-9/_-]{1,250}$/;

function feedProfileMap(env: Env, name: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(env[name] ?? "");
  } catch {
    throw new Error(`${name} must be a JSON object keyed by profile id`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${name} must be a JSON object keyed by profile id`);
  }
  for (const profile of Object.keys(parsed)) {
    if (!FEED_PROFILE_ID.test(profile)) throw new Error(`${name} has a profile id that is not ^[a-z0-9]{1,32}$`);
  }
  return parsed as Record<string, unknown>;
}

/**
 * The object key prefix. Unset, empty or only slashes: the default. Segments
 * use only characters that encodeURIComponent and the SigV4/V4 canonical
 * encodings agree on.
 */
function feedStoragePrefix(env: Env, name: string): string {
  const prefix = (env[name] ?? "").trim().replace(/^\/+|\/+$/g, "") || "desktop-feed";
  if (!/^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/.test(prefix)
    || prefix.split("/").some((segment) => segment === "." || segment === "..")) {
    throw new Error(`${name} must be [A-Za-z0-9._-] segments separated by /`);
  }
  return prefix;
}

/**
 * SELFHOST_DESKTOP_FEED_SIGNER (awskms | file | memory) and
 * SELFHOST_DESKTOP_FEED_STORAGE (s3 | gcs | memory) together turn the feed on;
 * with neither set it is off. Setting only one is a configuration error, so a
 * half-configured feed never starts silently disabled.
 */
export function loadDesktopFeedConfig(env: Env = process.env): DesktopFeedConfig | null {
  const signerKind = env.SELFHOST_DESKTOP_FEED_SIGNER?.trim();
  const storageKind = env.SELFHOST_DESKTOP_FEED_STORAGE?.trim();
  if (!signerKind && !storageKind) return null;
  if (!signerKind || !storageKind) {
    throw new Error("SELFHOST_DESKTOP_FEED_SIGNER and SELFHOST_DESKTOP_FEED_STORAGE must be set together");
  }
  // The memory backends lose their key and objects on restart: tests and dev only.
  if (env.NODE_ENV === "production" && (signerKind === "memory" || storageKind === "memory")) {
    throw new Error("The memory desktop feed signer and storage are for tests and development, not NODE_ENV=production");
  }
  const label = env.SELFHOST_DESKTOP_FEED_KEY_LABEL?.trim() || (signerKind === "memory" ? "dev" : signerKind === "file" ? "f1" : "k1");
  if (!/^[a-z0-9]{1,16}$/.test(label)) throw new Error("SELFHOST_DESKTOP_FEED_KEY_LABEL must match ^[a-z0-9]{1,16}$");
  let signer: DesktopFeedSignerConfig;
  if (signerKind === "awskms") {
    const region = env.SELFHOST_DESKTOP_FEED_KMS_REGION?.trim() || env.AWS_REGION?.trim() || "";
    if (!/^[a-z0-9-]+$/.test(region)) {
      throw new Error("SELFHOST_DESKTOP_FEED_KMS_REGION (or AWS_REGION) is required for the awskms feed signer");
    }
    const aliases = feedProfileMap(env, "SELFHOST_DESKTOP_FEED_KMS_KEY_ALIASES");
    if (Object.keys(aliases).length === 0) {
      throw new Error("SELFHOST_DESKTOP_FEED_KMS_KEY_ALIASES must name at least one profile");
    }
    for (const alias of Object.values(aliases)) {
      if (typeof alias !== "string" || !KMS_ALIAS.test(alias)) {
        throw new Error("SELFHOST_DESKTOP_FEED_KMS_KEY_ALIASES values must look like alias/name");
      }
    }
    signer = { kind: "awskms", region, label, keyAliases: aliases as Record<string, string> };
  } else if (signerKind === "file") {
    const files = feedProfileMap(env, "SELFHOST_DESKTOP_FEED_KEY_FILES");
    if (!Object.keys(files).length || Object.values(files).some(path => typeof path !== "string" || !path.startsWith("/"))) {
      throw new Error("SELFHOST_DESKTOP_FEED_KEY_FILES must map at least one profile to an absolute secret file path");
    }
    signer = { kind: "file", label, keyFiles: files as Record<string, string> };
  } else if (signerKind === "memory") {
    signer = { kind: "memory", label };
  } else {
    throw new Error("SELFHOST_DESKTOP_FEED_SIGNER must be awskms, file or memory");
  }
  let storage: DesktopFeedStorageConfig;
  if (storageKind === "s3") {
    const bucket = required(env, "SELFHOST_DESKTOP_FEED_S3_BUCKET");
    // Dots would break TLS on the virtual-hosted host signed URLs point at.
    if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket)) {
      throw new Error("SELFHOST_DESKTOP_FEED_S3_BUCKET must be a bucket name without dots");
    }
    const region = env.SELFHOST_DESKTOP_FEED_S3_REGION?.trim() || env.AWS_REGION?.trim()
      || (signer.kind === "awskms" ? signer.region : "");
    if (!region || !/^[a-z0-9-]+$/.test(region)) {
      throw new Error("SELFHOST_DESKTOP_FEED_S3_REGION (or AWS_REGION) is required for s3 feed storage");
    }
    storage = { kind: "s3", bucket, region, prefix: feedStoragePrefix(env, "SELFHOST_DESKTOP_FEED_S3_PREFIX") };
  } else if (storageKind === "gcs") {
    const bucket = required(env, "SELFHOST_DESKTOP_FEED_GCS_BUCKET");
    // Requests and signed URLs are path-style on storage.googleapis.com, so dots are fine.
    if (!/^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$/.test(bucket) || bucket.includes("..")) {
      throw new Error("SELFHOST_DESKTOP_FEED_GCS_BUCKET must be a GCS bucket name");
    }
    storage = { kind: "gcs", bucket, prefix: feedStoragePrefix(env, "SELFHOST_DESKTOP_FEED_GCS_PREFIX") };
  } else if (storageKind === "memory") {
    storage = { kind: "memory" };
  } else {
    throw new Error("SELFHOST_DESKTOP_FEED_STORAGE must be s3, gcs or memory");
  }
  const publisherTokenHashes: Record<string, string[]> = {};
  if (env.SELFHOST_DESKTOP_FEED_PUBLISHER_TOKEN_HASHES?.trim()) {
    const entries = feedProfileMap(env, "SELFHOST_DESKTOP_FEED_PUBLISHER_TOKEN_HASHES");
    for (const [profile, hashes] of Object.entries(entries)) {
      if (!Array.isArray(hashes) || !hashes.every((hash) => typeof hash === "string" && /^[0-9a-f]{64}$/.test(hash))) {
        throw new Error("SELFHOST_DESKTOP_FEED_PUBLISHER_TOKEN_HASHES values must be arrays of sha256 hex");
      }
      publisherTokenHashes[profile] = hashes as string[];
    }
  }
  return { signer, storage, publisherTokenHashes, siteProfiles: feedSiteProfiles(env) };
}

/**
 * SELFHOST_DESKTOP_FEED_SITE_PROFILES: comma list of `<profileId>:<ownerOrgId>`
 * entries offered to every workspace on the deployment (docs/desktop-feed.md,
 * Site-wide profiles). The owner pins who may register and publish the id.
 * Unset or blank: none. An empty or malformed entry, an id that is not
 * ^[a-z0-9]{1,32}$, an owner that is not a UUID, or one id pinned to two
 * owners is a startup error; errors never echo the value.
 */
function feedSiteProfiles(env: Env): Record<string, string> {
  const raw = env.SELFHOST_DESKTOP_FEED_SITE_PROFILES?.trim();
  if (!raw) return {};
  const sites: Record<string, string> = {};
  for (const entry of raw.split(",")) {
    const match = /^([a-z0-9]{1,32}):([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$/.exec(entry.trim());
    if (!match) {
      throw new Error(
        "SELFHOST_DESKTOP_FEED_SITE_PROFILES must be a comma list of <profileId>:<ownerOrgId> with ids matching ^[a-z0-9]{1,32}$ and UUID owners",
      );
    }
    const [, id, owner] = match as unknown as [string, string, string];
    const organizationId = owner.toLowerCase();
    if (sites[id] !== undefined && sites[id] !== organizationId) {
      throw new Error("SELFHOST_DESKTOP_FEED_SITE_PROFILES pins one profile id to two organizations");
    }
    sites[id] = organizationId;
  }
  return sites;
}
const UPLOAD_ROLE_ARN = /^arn:aws(-[a-z]+)*:iam::\d{12}:role\/[\w+=,.@/-]{1,512}$/;
const UPLOAD_KMS_KEY_ARN = /^arn:aws(-[a-z]+)*:kms:[a-z0-9-]+:\d{12}:key\/[0-9a-f-]{36}$/;
/** With an endpoint the key is opaque: stores such as MinIO name keys rather than use ARNs. */
const UPLOAD_KMS_KEY_ID = /^[A-Za-z0-9:/_.+=,@-]{1,2048}$/;

/** An endpoint origin (optionally with a path) or null when unset; errors name the variable only. */
function uploadEndpoint(env: Env, name: string): string | null {
  const raw = env[name]?.trim();
  if (!raw) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`${name} must be an http(s) URL`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error(`${name} must be an http(s) URL`);
  if (url.username || url.password) throw new Error(`${name} must not contain credentials`);
  // URL drops an empty "?" or "#", so check the raw text as well.
  if (url.search || url.hash || raw.includes("?") || raw.includes("#")) {
    throw new Error(`${name} must not contain a query or fragment`);
  }
  return url.toString().replace(/\/+$/, "");
}

/**
 * SELFHOST_HISTORY_UPLOAD_DIRECT (off | allowlist | on) turns on
 * POST .../relayhistory/upload-credentials (docs/sessions-read-api.md). Unset
 * or off: null, and the route answers 404. Errors name the variable, never
 * its value.
 *
 * Without SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT the store is AWS S3: the
 * role and KMS key ARNs are required and clients get STS credentials or
 * presigned URLs. With it the store is S3-compatible (for example a bundled
 * MinIO): presigned URLs only, signed with the dedicated issuer user's keys
 * from SELFHOST_HISTORY_UPLOAD_ACCESS_KEY_ID/SECRET_ACCESS_KEY (or _FILE,
 * both required), so the role must be unset and the KMS key is an optional
 * key id. Those keys serve only the upload issuer; the process-wide AWS
 * credential chain is untouched. SELFHOST_HISTORY_UPLOAD_INTERNAL_ENDPOINT
 * (default: the public endpoint) is where Control reads privacy journals.
 */
/** SELFHOST_CAPTURE_POLICY_UPLOADS: `report` (default) or `enforce`; anything else refuses startup. */
/**
 * SELFHOST_EVENTS_SHIM_RELAY_ORIGINS: comma list of https origins (no path,
 * query or credentials). Unset or empty: null (use RELAYCAST_PUBLIC_URL).
 */
/**
 * SELFHOST_RELAYGATE_PUBLIC_URL: optional; when set, a public https origin
 * (validated like RELAYCAST_PUBLIC_URL). Unset or blank: null.
 */
export function loadRelaygatePublicUrl(env: Env = process.env): string | null {
  if (!env.SELFHOST_RELAYGATE_PUBLIC_URL?.trim()) return null;
  return publicServiceUrl(env, "SELFHOST_RELAYGATE_PUBLIC_URL");
}

const SPAWN_MEMORY_ENV = {
  mode: "SELFHOST_SPAWN_MEMORY_POLICY",
  floor: "SELFHOST_SPAWN_MEMORY_FLOOR",
  harnessMemory: "SELFHOST_SPAWN_HARNESS_MEMORY",
  agentMemory: "SELFHOST_SPAWN_AGENT_MEMORY",
  densityCapsConfigured: "SELFHOST_SPAWN_DENSITY_CAPS_CONFIGURED",
  freshSeconds: "SELFHOST_SPAWN_MEMORY_FRESH_SECONDS",
} as const;

/**
 * The spawn memory policy settings, parsed by the shared package so they mean
 * what Cloud's do. Any invalid value refuses startup, naming the variable.
 */
export function loadSpawnMemoryPolicy(env: Env = process.env): MemoryPolicy {
  const settings = Object.fromEntries(Object.entries(SPAWN_MEMORY_ENV)
    .flatMap(([setting, name]) => env[name] === undefined ? [] : [[setting, env[name]]]));
  try {
    return parseMemoryPolicy(settings);
  } catch (error) {
    if (error instanceof MemoryPolicyError) throw new Error(`${SPAWN_MEMORY_ENV[error.setting]} is invalid: ${error.message}`);
    throw error;
  }
}

/**
 * SELFHOST_RELAY_NODE_SELF_MINT: unset, blank, `true`, `1` or `on`: true;
 * `false`, `0` or `off`: false; anything else refuses startup.
 */
export function loadRelayNodeSelfMint(env: Env = process.env): boolean {
  const value = env.SELFHOST_RELAY_NODE_SELF_MINT?.trim().toLowerCase();
  if (!value || value === "true" || value === "1" || value === "on") return true;
  if (value === "false" || value === "0" || value === "off") return false;
  throw new Error("SELFHOST_RELAY_NODE_SELF_MINT must be true or false");
}

/**
 * SELFHOST_ENROLLMENT_SELF_RENEWAL: unset, blank, `true`, `1` or `on`: true;
 * `false`, `0` or `off`: false; anything else refuses startup.
 */
export function loadEnrollmentSelfRenewal(env: Env = process.env): boolean {
  const value = env.SELFHOST_ENROLLMENT_SELF_RENEWAL?.trim().toLowerCase();
  if (!value || value === "true" || value === "1" || value === "on") return true;
  if (value === "false" || value === "0" || value === "off") return false;
  throw new Error("SELFHOST_ENROLLMENT_SELF_RENEWAL must be true or false");
}

/**
 * SELFHOST_MESSAGING_POLICY_SYNC: unset, blank or `false`: false (nothing is
 * pushed); `true`: the sync worker runs, and RELAYCAST_INTERNAL_SECRET must be
 * set. Anything else refuses startup.
 */
export function loadMessagingPolicySync(env: Env = process.env): boolean {
  const value = env.SELFHOST_MESSAGING_POLICY_SYNC?.trim();
  if (!value || value === "false") return false;
  if (value !== "true") throw new Error("SELFHOST_MESSAGING_POLICY_SYNC must be true or false");
  if (!readSecret(env, "RELAYCAST_INTERNAL_SECRET")) {
    throw new Error("SELFHOST_MESSAGING_POLICY_SYNC=true needs RELAYCAST_INTERNAL_SECRET");
  }
  return true;
}

/**
 * SELFHOST_TEAM_SYNC_BACKFILL: unset, blank or `false`: false (nothing is
 * backfilled); `true`: the backfill runs. Anything else refuses startup.
 */
export function loadTeamSyncBackfill(env: Env = process.env): boolean {
  const value = env.SELFHOST_TEAM_SYNC_BACKFILL?.trim();
  if (!value || value === "false") return false;
  if (value !== "true") throw new Error("SELFHOST_TEAM_SYNC_BACKFILL must be true or false");
  return true;
}

export function loadEventsShimRelayOrigins(env: Env = process.env): string[] | null {
  return loadHttpsOrigins(env, "SELFHOST_EVENTS_SHIM_RELAY_ORIGINS");
}

/** A comma list of https origins (no credentials, path, query or fragment); null when unset or empty. */
export function loadHttpsOrigins(env: Env, name: string): string[] | null {
  const raw = env[name]?.trim();
  if (!raw) return null;
  const origins = new Set<string>();
  for (const value of raw.split(",").map((part) => part.trim()).filter(Boolean)) {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new Error(`${name} must list absolute https origins`);
    }
    if (
      url.protocol !== "https:" || url.username || url.password || url.search || url.hash ||
      (url.pathname !== "" && url.pathname !== "/") || /[?#]/.test(value)
    ) {
      throw new Error(`${name} must list https origins without credentials, path, query, or fragment`);
    }
    origins.add(url.origin);
  }
  return origins.size > 0 ? [...origins] : null;
}

export function loadCapturePolicyUploads(env: Env = process.env): "report" | "enforce" {
  const mode = env.SELFHOST_CAPTURE_POLICY_UPLOADS?.trim() || "report";
  if (mode !== "report" && mode !== "enforce") {
    throw new Error("SELFHOST_CAPTURE_POLICY_UPLOADS must be report or enforce");
  }
  return mode;
}

/** Set only when the value is defined, so an unset variable adds no key to the config. */
function optionalField<K extends string, V>(key: K, value: V | undefined): { [P in K]?: V } {
  return (value === undefined ? {} : { [key]: value }) as { [P in K]?: V };
}

const SHARING_MODES = ["all", "new", "selected"] as const;
const OVERRIDE_ROLES = ["owner", "admin"] as const;

/** SELFHOST_DEFAULT_SHARING_MODE: unset or empty is no deployment default. */
export function loadDefaultSharingMode(env: Env = process.env): "all" | "new" | "selected" | undefined {
  const mode = env.SELFHOST_DEFAULT_SHARING_MODE?.trim() ?? "";
  if (mode === "") return undefined;
  if (!(SHARING_MODES as readonly string[]).includes(mode)) {
    throw new Error("SELFHOST_DEFAULT_SHARING_MODE must be all, new or selected");
  }
  return mode as "all" | "new" | "selected";
}

/**
 * SELFHOST_SHARING_MODE_OVERRIDE_ROLES: comma-separated `owner` and/or
 * `admin`, trimmed, duplicates collapsed. Unset or empty: no role is exempt.
 */
export function loadSharingModeOverrideRoles(env: Env = process.env): readonly ("owner" | "admin")[] | undefined {
  return loadOverrideRoles(env, "SELFHOST_SHARING_MODE_OVERRIDE_ROLES");
}

/** SELFHOST_UPLOAD_CONTROL_OVERRIDE_ROLES: same format as SELFHOST_SHARING_MODE_OVERRIDE_ROLES. */
export function loadUploadControlOverrideRoles(env: Env = process.env): readonly ("owner" | "admin")[] | undefined {
  return loadOverrideRoles(env, "SELFHOST_UPLOAD_CONTROL_OVERRIDE_ROLES");
}

function loadOverrideRoles(env: Env, name: string): readonly ("owner" | "admin")[] | undefined {
  const entries = (env[name] ?? "").split(",").map((entry) => entry.trim()).filter(Boolean);
  if (entries.length === 0) return undefined;
  const roles = new Set<"owner" | "admin">();
  for (const entry of entries) {
    if (!(OVERRIDE_ROLES as readonly string[]).includes(entry)) {
      throw new Error(`${name} must list only owner and/or admin`);
    }
    roles.add(entry as "owner" | "admin");
  }
  return Object.freeze([...roles]);
}

export function loadHistoryUploadConfig(env: Env = process.env): HistoryUploadConfig | null {
  const mode = env.SELFHOST_HISTORY_UPLOAD_DIRECT?.trim() || "off";
  if (mode === "off") return null;
  if (mode !== "allowlist" && mode !== "on") {
    throw new Error("SELFHOST_HISTORY_UPLOAD_DIRECT must be off, allowlist or on");
  }
  const listed = (env.SELFHOST_HISTORY_UPLOAD_ALLOWLIST ?? "").split(",").map((id) => id.trim()).filter(Boolean);
  if (mode === "allowlist" && listed.length === 0) {
    throw new Error("SELFHOST_HISTORY_UPLOAD_ALLOWLIST must name at least one user id when SELFHOST_HISTORY_UPLOAD_DIRECT is allowlist");
  }
  const bucket = required(env, "SELFHOST_HISTORY_UPLOAD_BUCKET");
  if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket)) {
    throw new Error("SELFHOST_HISTORY_UPLOAD_BUCKET must be a bucket name without dots");
  }
  const region = env.SELFHOST_HISTORY_UPLOAD_REGION?.trim() || env.AWS_REGION?.trim() || "";
  if (!/^[a-z0-9-]+$/.test(region)) {
    throw new Error("SELFHOST_HISTORY_UPLOAD_REGION (or AWS_REGION) is required");
  }
  const keyRoot = env.SELFHOST_HISTORY_UPLOAD_KEY_ROOT?.trim() || "96bulls";
  if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(keyRoot)) {
    throw new Error("SELFHOST_HISTORY_UPLOAD_KEY_ROOT must match ^[a-z0-9][a-z0-9-]{0,62}$");
  }
  const endpoint = uploadEndpoint(env, "SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT");
  const internalOverride = uploadEndpoint(env, "SELFHOST_HISTORY_UPLOAD_INTERNAL_ENDPOINT");
  if (internalOverride && !endpoint) {
    throw new Error("SELFHOST_HISTORY_UPLOAD_INTERNAL_ENDPOINT requires SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT");
  }
  const internalEndpoint = internalOverride ?? endpoint;
  let roleArn: string | null;
  let kmsKeyArn: string | null;
  if (!endpoint) {
    roleArn = required(env, "SELFHOST_HISTORY_UPLOAD_ROLE_ARN");
    if (!UPLOAD_ROLE_ARN.test(roleArn)) throw new Error("SELFHOST_HISTORY_UPLOAD_ROLE_ARN must be an IAM role ARN");
    kmsKeyArn = required(env, "SELFHOST_HISTORY_UPLOAD_KMS_KEY_ARN");
    if (!UPLOAD_KMS_KEY_ARN.test(kmsKeyArn)) throw new Error("SELFHOST_HISTORY_UPLOAD_KMS_KEY_ARN must be a KMS key ARN");
  } else {
    if (env.SELFHOST_HISTORY_UPLOAD_ROLE_ARN?.trim()) {
      throw new Error("SELFHOST_HISTORY_UPLOAD_ROLE_ARN is not supported with SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT (S3-compatible stores issue presigned URLs only)");
    }
    roleArn = null;
    kmsKeyArn = env.SELFHOST_HISTORY_UPLOAD_KMS_KEY_ARN?.trim() || null;
    if (kmsKeyArn !== null && !UPLOAD_KMS_KEY_ID.test(kmsKeyArn)) {
      throw new Error("SELFHOST_HISTORY_UPLOAD_KMS_KEY_ARN must be a key id without whitespace");
    }
  }
  let storeCredentials: HistoryUploadConfig["storeCredentials"] = null;
  if (endpoint) {
    const accessKeyId = readSecret(env, "SELFHOST_HISTORY_UPLOAD_ACCESS_KEY_ID");
    if (!accessKeyId) throw new Error("SELFHOST_HISTORY_UPLOAD_ACCESS_KEY_ID (or _FILE) is required with SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT");
    const secretAccessKey = readSecret(env, "SELFHOST_HISTORY_UPLOAD_SECRET_ACCESS_KEY");
    if (!secretAccessKey) throw new Error("SELFHOST_HISTORY_UPLOAD_SECRET_ACCESS_KEY (or _FILE) is required with SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT");
    storeCredentials = { accessKeyId, secretAccessKey };
  } else if (["SELFHOST_HISTORY_UPLOAD_ACCESS_KEY_ID", "SELFHOST_HISTORY_UPLOAD_SECRET_ACCESS_KEY"]
    .some((name) => env[name]?.trim() || env[`${name}_FILE`]?.trim())) {
    throw new Error("SELFHOST_HISTORY_UPLOAD_ACCESS_KEY_ID and SELFHOST_HISTORY_UPLOAD_SECRET_ACCESS_KEY are only used with SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT");
  }
  const witnessKeyText = readSecret(env, "SELFHOST_HISTORY_UPLOAD_WITNESS_KEY");
  if (!witnessKeyText) throw new Error("SELFHOST_HISTORY_UPLOAD_WITNESS_KEY (or _FILE) is required");
  // base64url of the shared key bytes, unpadded or padded.
  const witnessKey = /^[A-Za-z0-9_-]+={0,2}$/.test(witnessKeyText) ? Buffer.from(witnessKeyText, "base64url") : Buffer.alloc(0);
  if (witnessKey.length < 32) {
    throw new Error("SELFHOST_HISTORY_UPLOAD_WITNESS_KEY (or _FILE) must be base64url of at least 32 bytes");
  }
  const rawMax = env.SELFHOST_HISTORY_UPLOAD_MAX_OBJECT_BYTES?.trim();
  const maxObjectBytes = !rawMax ? 2_097_152 : /^\d+$/.test(rawMax) ? Number(rawMax) : Number.NaN;
  if (!Number.isInteger(maxObjectBytes) || maxObjectBytes < 1024 || maxObjectBytes > 104_857_600) {
    throw new Error("SELFHOST_HISTORY_UPLOAD_MAX_OBJECT_BYTES must be an integer from 1024 to 104857600");
  }
  return {
    mode,
    allowlist: mode === "allowlist" ? listed : [],
    bucket,
    region,
    keyRoot,
    endpoint,
    internalEndpoint,
    roleArn,
    kmsKeyArn,
    storeCredentials,
    witnessKey,
    maxObjectBytes,
  };
}

export function loadDatabaseUrl(env: Env = process.env): string {
  return required(env, "DATABASE_URL", true);
}

export function loadMigrationsDatabaseUrl(env: Env = process.env): string {
  return required(env, "DATABASE_MIGRATIONS_URL", true);
}

export function loadRuntimeDatabaseRole(env: Env = process.env): string {
  const role = required(env, "SELFHOST_RUNTIME_DATABASE_ROLE");
  if (
    !/^[A-Za-z_][A-Za-z0-9_$]{0,62}$/.test(role) ||
    role.toLowerCase() === "public"
  ) {
    throw new Error(
      "SELFHOST_RUNTIME_DATABASE_ROLE must be a valid non-PUBLIC PostgreSQL role name",
    );
  }
  return role;
}

/** Stable, non-secret fingerprint for startup diagnostics. */
export function configFingerprint(config: SelfhostConfig): string {
  return createHash("sha256")
    .update([
      config.publicBaseUrl,
      config.relaycastUrl,
      config.relaycastPublicUrl,
      config.relayhistoryUrl,
      config.relayhistoryPublicUrl,
      config.sessionReadApi.url,
      config.sessionReadApi.publicUrl,
      ...(config.sessionGate ? [config.sessionGate.url, config.sessionGate.publicUrl, ...config.sessionGate.organizationIds,
        ...(config.sessionGate.exceptOrganizationIds ? ["*", ...config.sessionGate.exceptOrganizationIds] : []),
        ...(config.sessionGate.unlistedUnavailable ? ["unlisted-unavailable"] : [])] : []),
      ...(config.sessionErasureApi ? [config.sessionErasureApi.url] : []),
      ...(config.flowsWorkspaceDelete ? [config.flowsWorkspaceDelete.url] : []),
    ].join("\n"))
    .digest("hex")
    .slice(0, 12);
}

export function loadShepherdHistorySecrets(env: Env, general: string | null) {
  const gate = readSecret(env, "RELAYGATE_SHEPHERD_HISTORY_SECRET");
  const ingest = readSecret(env, "RELAYHISTORY_SELFHOST_SHEPHERD_SECRET");
  if (!gate || !ingest || !/^[!-~]{32,}$/.test(gate) || !/^[!-~]{32,}$/.test(ingest) ||
      gate === ingest || gate === general || ingest === general) {
    throw new Error("Shepherd History requires separate gate and ingest credentials distinct from general introspection");
  }
  return { gate, ingest };
}
