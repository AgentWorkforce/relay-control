import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { z } from "zod";
import { MetadataGcpCredentialProvider, metadataOrigin } from "../gcp/credentials.js";
import { CREDENTIAL_LEASE_PROVIDERS, credentialLeaseTarget, type CredentialLeaseProvider } from "../delegation/scope.js";

/**
 * Provider minters for the credential lease broker (docs/credential-leases.md).
 *
 * The broker's configuration names, per lease target, which upstream identity
 * a lease is minted from: references only (a service account email, a
 * Cloudflare permission group id, an Azure client id). Nothing here is a
 * secret. The parent credentials a minter mints with are the control plane's
 * own workload identity (GCP metadata server / Workload Identity, an Azure
 * federated token file) or, where the provider has no federation, a parent
 * token held in this process's environment (Cloudflare, PostHog). They are
 * never stored in the database, logged or written to disk.
 *
 * Errors never carry an upstream response body: a provider may echo the
 * request, and a token request or answer must never reach a log.
 */

export const LEASE_TTL_MIN_SECONDS = 60;
export const LEASE_TTL_MAX_SECONDS = 43_200;
export const LEASE_TTL_DEFAULT_SECONDS = 3_600;
const UPSTREAM_TIMEOUT_MS = 10_000;

type Env = Record<string, string | undefined>;
export type FetchLike = (input: string, init: RequestInit) => Promise<Response>;

const ttl = z.number().int().min(LEASE_TTL_MIN_SECONDS).max(LEASE_TTL_MAX_SECONDS);
const url = z.string().url().refine(value => value.startsWith("https://") || value.startsWith("http://127.0.0.1")
  || value.startsWith("http://localhost"), "must be https");

const gcpConfig = z.object({
  service_account: z.string().regex(/^[A-Za-z0-9._%+-]{1,128}@[A-Za-z0-9.-]{1,253}$/u),
  oauth_scopes: z.array(z.string().min(1).max(256)).min(1).max(20).default(["https://www.googleapis.com/auth/cloud-platform"]),
  delegates: z.array(z.string().min(1).max(300)).max(10).optional(),
}).strict();
const cloudflareConfig = z.object({
  /** Account-owned token when set (POST /accounts/{id}/tokens); otherwise a user token (POST /user/tokens). */
  account_id: z.string().regex(/^[0-9a-f]{32}$/u).optional(),
  /** Cloudflare token policies, passed through: permission group ids and resources, no secrets. */
  policies: z.array(z.object({
    effect: z.enum(["allow", "deny"]),
    resources: z.record(z.string(), z.unknown()),
    permission_groups: z.array(z.object({ id: z.string().min(1).max(64) }).passthrough()).min(1).max(50),
  }).strict()).min(1).max(20),
}).strict();
const azureConfig = z.object({
  tenant_id: z.string().regex(/^[0-9a-fA-F-]{36}$|^[A-Za-z0-9.-]{1,253}$/u),
  client_id: z.string().regex(/^[0-9a-fA-F-]{36}$/u),
  /** The resource scope, e.g. https://management.azure.com/.default. */
  scope: z.string().min(1).max(512),
  /** Where the federated client assertion comes from: a projected token file, or this workload's GCP identity token. */
  assertion: z.enum(["file", "gcp_identity"]).default("file"),
  /** For `file`: default AZURE_FEDERATED_TOKEN_FILE. */
  federated_token_file: z.string().min(1).max(1024).optional(),
  /** For `gcp_identity`: the audience Azure expects, default api://AzureADTokenExchange. */
  audience: z.string().min(1).max(512).optional(),
  authority: url.optional(),
}).strict();
const posthogConfig = z.object({
  host: url.default("https://us.posthog.com"),
  /** PostHog API scopes for the leased key, e.g. ["query:read"]. */
  scopes: z.array(z.string().regex(/^[a-z_]+:(read|write)$/u)).min(1).max(50),
  scoped_organizations: z.array(z.string().min(1).max(64)).max(10).optional(),
  scoped_teams: z.array(z.number().int().positive()).max(50).optional(),
}).strict();

const scopeConfig = z.object({
  /** `read` scopes may be pre-approved by a policy rule; `write` scopes always need a Tier O owner approval. */
  access: z.enum(["read", "write"]),
  max_ttl_seconds: ttl.default(LEASE_TTL_DEFAULT_SECONDS),
  /**
   * Who may lease this target: organization ids and/or workspace ids. Unset on a single-tenant install: every
   * workspace. A multi-tenant install requires one of them, so a target is never shared across organizations by default.
   */
  organizations: z.array(z.string().uuid()).min(1).max(100).optional(),
  workspaces: z.array(z.string().uuid()).min(1).max(500).optional(),
  gcp: gcpConfig.optional(),
  cloudflare: cloudflareConfig.optional(),
  azure: azureConfig.optional(),
  posthog: posthogConfig.optional(),
}).strict();
export type LeaseScopeConfig = z.infer<typeof scopeConfig>;

export const leaseConfigSchema = z.object({
  /** Keyed by exact lease target, `<provider>:<env>:<scope>`. */
  scopes: z.record(z.string(), scopeConfig),
}).strict().superRefine((config, ctx) => {
  for (const [target, entry] of Object.entries(config.scopes)) {
    const parsed = credentialLeaseTarget(target);
    if (!parsed) {
      ctx.addIssue({ code: "custom", path: ["scopes", target], message: "keys are exact <provider>:<env>:<scope> targets" });
      continue;
    }
    const blocks = CREDENTIAL_LEASE_PROVIDERS.filter(provider => entry[provider] !== undefined);
    if (blocks.length !== 1 || blocks[0] !== parsed.provider) {
      ctx.addIssue({ code: "custom", path: ["scopes", target], message: `needs exactly one "${parsed.provider}" block` });
    }
  }
});
export type LeaseConfig = z.infer<typeof leaseConfigSchema>;

/**
 * CREDENTIAL_LEASE_CONFIG (JSON) or CREDENTIAL_LEASE_CONFIG_FILE. Unset: the
 * broker is off and every lease route answers 404 not_enabled. Invalid: a
 * startup error naming the field, never the value.
 */
export function loadLeaseConfig(env: Env = process.env): LeaseConfig | null {
  const raw = env.CREDENTIAL_LEASE_CONFIG?.trim()
    || (env.CREDENTIAL_LEASE_CONFIG_FILE?.trim() ? readFileSync(env.CREDENTIAL_LEASE_CONFIG_FILE.trim(), "utf8") : "");
  if (!raw) return null;
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    throw new Error("CREDENTIAL_LEASE_CONFIG is not valid JSON");
  }
  const parsed = leaseConfigSchema.safeParse(json);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new Error(`CREDENTIAL_LEASE_CONFIG is invalid at ${issue?.path.join(".") ?? "?"}: ${issue?.message ?? "invalid"}`);
  }
  return parsed.data;
}

export type MintInput = {
  target: string;
  config: LeaseScopeConfig;
  ttlSeconds: number;
  leaseId: string;
  workspaceId: string;
  agentId: string;
  machineId: string;
};

export type MintedCredential = {
  kind: "oauth_access_token" | "api_token";
  /** The secret. It goes into the one HTTP answer and nowhere else. */
  token: string;
  /** When the upstream credential itself stops working (may be later than the lease for providers that fix it). */
  expiresAt: Date;
  /** Environment variables a client exports for tools, holding the same secret. */
  env: Record<string, string>;
  /** The provider's non-secret id for this credential (token id, key id, principal), for audit and revocation. */
  upstreamRef: string | null;
  /** Whether revoke() can end the credential before it expires. */
  revocable: boolean;
  /**
   * Non-secret facts revoke() needs (a Cloudflare account id, a PostHog host), stored with the queued revocation so a
   * credential can still be revoked after its target leaves the configuration.
   */
  revokeLocator?: Record<string, string>;
};

export interface ProviderMinter {
  readonly provider: CredentialLeaseProvider;
  mint(input: MintInput): Promise<MintedCredential>;
  /** Ends a revocable credential early; absent when the provider has no revocation. Idempotent: an unknown id is success. */
  revoke?(upstreamRef: string, locator: Record<string, string>): Promise<void>;
}

/** An upstream refusal or outage. `status` is the provider's HTTP status; the message never holds a body. */
export class ProviderUnavailable extends Error {
  constructor(readonly provider: CredentialLeaseProvider, message: string, readonly status?: number) {
    super(`${provider}: ${message}`);
    this.name = "ProviderUnavailable";
  }
}

async function call(provider: CredentialLeaseProvider, fetchImpl: FetchLike, target: string, init: RequestInit,
  what: string): Promise<{ status: number; body: unknown }> {
  let response: Response;
  try {
    response = await fetchImpl(target, { ...init, signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS), redirect: "error" });
  } catch {
    throw new ProviderUnavailable(provider, `${what} is unreachable`);
  }
  const body = await response.json().catch(() => null) as unknown;
  return { status: response.status, body };
}

const record = (value: unknown): Record<string, unknown> =>
  value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};

/**
 * GCP: IAM Credentials generateAccessToken for the configured service
 * account, impersonated by this workload's own identity (metadata server /
 * Workload Identity). Needs roles/iam.serviceAccountTokenCreator on the target
 * service account. Lifetimes above one hour need the
 * constraints/iam.allowServiceAccountCredentialLifetimeExtension org policy;
 * without it Google refuses and the lease fails as provider_unavailable.
 * Google access tokens cannot be revoked early: they expire.
 */
export class GcpMinter implements ProviderMinter {
  readonly provider = "gcp" as const;
  constructor(private readonly options: { source?: { accessToken(): Promise<string> }; fetchImpl?: FetchLike; iamOrigin?: string } = {}) {}

  async mint(input: MintInput): Promise<MintedCredential> {
    const config = input.config.gcp!;
    const fetchImpl = this.options.fetchImpl ?? ((target, init) => fetch(target, init));
    const source = this.options.source ?? new MetadataGcpCredentialProvider({ fetchImpl });
    let parent: string;
    try {
      parent = await source.accessToken();
    } catch {
      throw new ProviderUnavailable("gcp", "the control plane's workload identity is unavailable");
    }
    const origin = (this.options.iamOrigin ?? "https://iamcredentials.googleapis.com").replace(/\/+$/u, "");
    const { status, body } = await call("gcp", fetchImpl,
      `${origin}/v1/projects/-/serviceAccounts/${encodeURIComponent(config.service_account)}:generateAccessToken`, {
        method: "POST",
        headers: { authorization: `Bearer ${parent}`, "content-type": "application/json" },
        body: JSON.stringify({ scope: config.oauth_scopes, lifetime: `${input.ttlSeconds}s`,
          ...(config.delegates?.length ? { delegates: config.delegates } : {}) }),
      }, "IAM Credentials generateAccessToken");
    const answer = record(body);
    const expiresAt = typeof answer.expireTime === "string" ? new Date(answer.expireTime) : null;
    if (status !== 200 || typeof answer.accessToken !== "string" || !answer.accessToken || !expiresAt || Number.isNaN(expiresAt.getTime())) {
      throw new ProviderUnavailable("gcp", `generateAccessToken failed: ${status}`, status);
    }
    return { kind: "oauth_access_token", token: answer.accessToken, expiresAt,
      env: { GOOGLE_OAUTH_ACCESS_TOKEN: answer.accessToken, CLOUDSDK_AUTH_ACCESS_TOKEN: answer.accessToken },
      upstreamRef: config.service_account, revocable: false };
  }
}

/**
 * Cloudflare: a scoped API token created with the configured policies and
 * `expires_on`, by a parent token that may create tokens
 * (CREDENTIAL_LEASE_CLOUDFLARE_PARENT_TOKEN, "API Tokens Write"). Revocable:
 * revoke() deletes the token.
 */
export class CloudflareMinter implements ProviderMinter {
  readonly provider = "cloudflare" as const;
  constructor(private readonly options: { parentToken: () => string | null; fetchImpl?: FetchLike; apiOrigin?: string; now?: () => Date }) {}

  private base(account: string | undefined): string {
    const origin = (this.options.apiOrigin ?? "https://api.cloudflare.com").replace(/\/+$/u, "");
    if (account !== undefined && !/^[0-9a-f]{32}$/u.test(account)) throw new ProviderUnavailable("cloudflare", "invalid account locator");
    return account ? `${origin}/client/v4/accounts/${account}/tokens` : `${origin}/client/v4/user/tokens`;
  }

  private parent(): string {
    const token = this.options.parentToken();
    if (!token) throw new ProviderUnavailable("cloudflare", "no parent token is configured");
    return token;
  }

  async mint(input: MintInput): Promise<MintedCredential> {
    const parent = this.parent();
    const fetchImpl = this.options.fetchImpl ?? ((target, init) => fetch(target, init));
    const now = this.options.now?.() ?? new Date();
    // Cloudflare takes whole seconds and rejects fractional timestamps.
    const expiresOn = new Date(Math.floor(now.getTime() / 1000) * 1000 + input.ttlSeconds * 1000);
    const account = input.config.cloudflare!.account_id;
    const { status, body } = await call("cloudflare", fetchImpl, this.base(account), {
      method: "POST",
      headers: { authorization: `Bearer ${parent}`, "content-type": "application/json" },
      body: JSON.stringify({ name: `relay-lease ${input.leaseId}`, policies: input.config.cloudflare!.policies,
        expires_on: expiresOn.toISOString().replace(/\.\d{3}Z$/u, "Z") }),
    }, "token create");
    const result = record(record(body).result);
    if (status !== 200 || record(body).success !== true || typeof result.value !== "string" || !result.value || typeof result.id !== "string") {
      throw new ProviderUnavailable("cloudflare", `token create failed: ${status}`, status);
    }
    return { kind: "api_token", token: result.value, expiresAt: expiresOn, env: { CLOUDFLARE_API_TOKEN: result.value },
      upstreamRef: result.id, revocable: true, revokeLocator: account ? { account_id: account } : {} };
  }

  async revoke(upstreamRef: string, locator: Record<string, string>): Promise<void> {
    const parent = this.parent();
    const fetchImpl = this.options.fetchImpl ?? ((target, init) => fetch(target, init));
    const { status } = await call("cloudflare", fetchImpl, `${this.base(locator.account_id)}/${encodeURIComponent(upstreamRef)}`, {
      method: "DELETE", headers: { authorization: `Bearer ${parent}` },
    }, "token delete");
    if (status !== 200 && status !== 404) throw new ProviderUnavailable("cloudflare", `token delete failed: ${status}`, status);
  }
}

/**
 * Azure: a client-credentials token for the configured app registration,
 * authenticated with a federated client assertion (workload identity
 * federation), never a client secret. Azure fixes the token's lifetime (about
 * an hour) and has no revocation for it; the lease records its own, possibly
 * shorter, expiry.
 */
export class AzureMinter implements ProviderMinter {
  readonly provider = "azure" as const;
  constructor(private readonly options: { env?: Env; fetchImpl?: FetchLike; readFileImpl?: (path: string) => Promise<string>;
    gcpIdentityToken?: (audience: string) => Promise<string>; now?: () => Date } = {}) {}

  private async assertion(config: NonNullable<LeaseScopeConfig["azure"]>, fetchImpl: FetchLike): Promise<string> {
    try {
      if (config.assertion === "gcp_identity") {
        const audience = config.audience ?? "api://AzureADTokenExchange";
        if (this.options.gcpIdentityToken) return await this.options.gcpIdentityToken(audience);
        const origin = metadataOrigin(this.options.env ?? process.env);
        const response = await fetchImpl(`${origin}/computeMetadata/v1/instance/service-accounts/default/identity?audience=${encodeURIComponent(audience)}&format=full`,
          { headers: { "metadata-flavor": "Google" }, signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS), redirect: "error" });
        if (response.status !== 200) throw new Error("metadata identity");
        return (await response.text()).trim();
      }
      const path = config.federated_token_file ?? (this.options.env ?? process.env).AZURE_FEDERATED_TOKEN_FILE;
      if (!path) throw new Error("no federated token file");
      return (await (this.options.readFileImpl ?? (file => readFile(file, "utf8")))(path)).trim();
    } catch {
      throw new ProviderUnavailable("azure", "the federated client assertion is unavailable");
    }
  }

  async mint(input: MintInput): Promise<MintedCredential> {
    const config = input.config.azure!;
    const fetchImpl = this.options.fetchImpl ?? ((target, init) => fetch(target, init));
    const assertion = await this.assertion(config, fetchImpl);
    if (!assertion) throw new ProviderUnavailable("azure", "the federated client assertion is empty");
    const authority = (config.authority ?? "https://login.microsoftonline.com").replace(/\/+$/u, "");
    const form = new URLSearchParams({ client_id: config.client_id, scope: config.scope, grant_type: "client_credentials",
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion: assertion });
    const { status, body } = await call("azure", fetchImpl, `${authority}/${encodeURIComponent(config.tenant_id)}/oauth2/v2.0/token`, {
      method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form.toString(),
    }, "token endpoint");
    const answer = record(body);
    if (status !== 200 || typeof answer.access_token !== "string" || !answer.access_token || typeof answer.expires_in !== "number") {
      throw new ProviderUnavailable("azure", `token exchange failed: ${status}`, status);
    }
    const now = this.options.now?.() ?? new Date();
    return { kind: "oauth_access_token", token: answer.access_token, expiresAt: new Date(now.getTime() + answer.expires_in * 1000),
      env: { AZURE_ACCESS_TOKEN: answer.access_token }, upstreamRef: config.client_id, revocable: false };
  }
}

/**
 * PostHog: a personal API key limited to the configured scopes (and
 * organizations or projects), created by a parent key
 * (CREDENTIAL_LEASE_POSTHOG_PARENT_KEY) that may manage personal API keys.
 * PostHog keys do not expire by themselves, so the broker deletes the key on
 * revoke and when the lease expires (the expiry sweep).
 */
export class PosthogMinter implements ProviderMinter {
  readonly provider = "posthog" as const;
  constructor(private readonly options: { parentKey: () => string | null; fetchImpl?: FetchLike; now?: () => Date }) {}

  private parent(): string {
    const key = this.options.parentKey();
    if (!key) throw new ProviderUnavailable("posthog", "no parent key is configured");
    return key;
  }

  async mint(input: MintInput): Promise<MintedCredential> {
    const config = input.config.posthog!;
    const parent = this.parent();
    const fetchImpl = this.options.fetchImpl ?? ((target, init) => fetch(target, init));
    const { status, body } = await call("posthog", fetchImpl, `${config.host.replace(/\/+$/u, "")}/api/personal_api_keys/`, {
      method: "POST",
      headers: { authorization: `Bearer ${parent}`, "content-type": "application/json" },
      body: JSON.stringify({ label: `relay-lease ${input.leaseId}`, scopes: config.scopes,
        ...(config.scoped_organizations ? { scoped_organizations: config.scoped_organizations } : {}),
        ...(config.scoped_teams ? { scoped_teams: config.scoped_teams } : {}) }),
    }, "personal API key create");
    const answer = record(body);
    if (status < 200 || status > 201 || typeof answer.value !== "string" || !answer.value
      || (typeof answer.id !== "string" && typeof answer.id !== "number")) {
      throw new ProviderUnavailable("posthog", `personal API key create failed: ${status}`, status);
    }
    const now = this.options.now?.() ?? new Date();
    return { kind: "api_token", token: answer.value, expiresAt: new Date(now.getTime() + input.ttlSeconds * 1000),
      env: { POSTHOG_PERSONAL_API_KEY: answer.value }, upstreamRef: String(answer.id), revocable: true,
      revokeLocator: { host: config.host } };
  }

  async revoke(upstreamRef: string, locator: Record<string, string>): Promise<void> {
    const parent = this.parent();
    const fetchImpl = this.options.fetchImpl ?? ((target, init) => fetch(target, init));
    // The host is stored from this broker's own configuration at issue; only an https (or loopback) origin is used.
    const host = url.safeParse(locator.host);
    if (!host.success) throw new ProviderUnavailable("posthog", "invalid host locator");
    const { status } = await call("posthog", fetchImpl,
      `${host.data.replace(/\/+$/u, "")}/api/personal_api_keys/${encodeURIComponent(upstreamRef)}/`,
      { method: "DELETE", headers: { authorization: `Bearer ${parent}` } }, "personal API key delete");
    if (status !== 204 && status !== 200 && status !== 404) {
      throw new ProviderUnavailable("posthog", `personal API key delete failed: ${status}`, status);
    }
  }
}

export type MinterRegistry = Partial<Record<CredentialLeaseProvider, ProviderMinter>>;

/** The production minters, reading parent credentials from this process's environment at call time. */
export function defaultMinters(env: Env = process.env, fetchImpl?: FetchLike): MinterRegistry {
  const read = (name: string) => () => env[name]?.trim() || null;
  return {
    gcp: new GcpMinter(fetchImpl ? { fetchImpl } : {}),
    cloudflare: new CloudflareMinter({ parentToken: read("CREDENTIAL_LEASE_CLOUDFLARE_PARENT_TOKEN"), ...(fetchImpl ? { fetchImpl } : {}) }),
    azure: new AzureMinter({ env, ...(fetchImpl ? { fetchImpl } : {}) }),
    posthog: new PosthogMinter({ parentKey: read("CREDENTIAL_LEASE_POSTHOG_PARENT_KEY"), ...(fetchImpl ? { fetchImpl } : {}) }),
  };
}
