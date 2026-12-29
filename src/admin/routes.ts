// admin lane HTTP routes: workspace environment variables, provider
// connections (BYO OAuth), workspace API tokens, org settings, audit, and the
// /internal/v1 runtime read contract. Mounted from src/app.ts.
import { configForOrganization } from "../sessions/gated-organizations.js";
import { page } from "../identity/pages.js";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { SelfhostConfig } from "../config.js";
import type { EncryptionKeyring } from "../crypto.js";
import { secureEqual } from "../crypto.js";
import type { Database } from "../database.js";
import type { Principal } from "../store.js";
import {
  API_TOKEN_PREFIX,
  AGENT_IDENTITY_PURPOSE,
  API_TOKEN_PURPOSE_SCOPES,
  ApiTokenError,
  ApiTokenStore,
  DESKTOP_ENROLLMENT_PURPOSE,
  type AgentIdentityRosterCheck,
  type ApiTokenPurpose,
  type MintActor,
} from "./api-tokens.js";
import { acceptedAudiences } from "../auth/introspect.js";
import { listAudit, recordAudit, type AuditActor } from "./audit.js";
import { ConnectionError, ConnectionStore, type FetchLike } from "./connections.js";
import { FlowProviderBroker, FlowProviderError } from "../flow-provider-broker.js";
import { EnvVarStore } from "./env-vars.js";
import { CodingAgentError, CodingAgentStore } from "./coding-agents.js";
import { handleCodingAgentRoute } from "./coding-agent-routes.js";
import { CredentialBlobStore, credentialBackendFromEnv, type CredentialObjectBackend } from "./credential-blobs.js";
import { SubscriptionLoginStore } from "./subscription-logins.js";
import { EnvVarValidationError } from "./env-policy.js";
import { DirectoryError, WorkspaceGroupDirectory } from "../group-directory/store.js";
import { syncedGroupIds } from "../teams/directory-sync.js";
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
import { publishWorkspaceDirectory } from "../sessions/group-share.js";
import {
  catalogEntry,
  DEFAULT_PROVIDERS,
  ProviderRegistry,
  ProviderTokenError,
  type ProviderDefinition,
} from "./providers.js";

type JsonObject = Record<string, unknown>;

export class AdminHttpError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
    this.name = "AdminHttpError";
  }
}

export type WorkspaceAccess = {
  principal: Principal;
  workspace: { id: string; organizationId: string; name: string; role: Principal["role"] };
};

/** Helpers app.ts already has; passed in so auth stays in one place. */
export type AdminRouteHelpers = {
  workspaceAccess(request: IncomingMessage, workspaceId: string, admin: boolean): Promise<WorkspaceAccess>;
  organizationAccess(request: IncomingMessage, organizationId: string, admin: boolean): Promise<unknown>;
  requestObject(request: IncomingMessage): Promise<JsonObject>;
  bearer(request: IncomingMessage): string | null;
  /** True when the request carries an allowed browser Origin (or same-origin fetch metadata). */
  cookieOriginAllowed(request: IncomingMessage): boolean;
  /** app.ts's shared limiter: throws 429 (with retry-after) once `key` passes `rule`. */
  rateLimit(response: ServerResponse, key: string, rule: { limit: number; windowMs: number }): void;
  /** The workspace Relaycast roster check an agent-identity mint runs before its transaction. */
  agentRoster: AgentIdentityRosterCheck;
};

/**
 * Optional hook for the flows lane: map a worker credential to the workspace
 * it may read. Return null when the token is not a worker credential.
 */
export type RuntimeCredentialVerifier = (token: string) => Promise<
  { subject: string; workspaceId: string; scopes?: string[] } | null
>;

export type AdminModule = {
  flowProviders?: FlowProviderBroker;
  handle(
    request: IncomingMessage,
    response: ServerResponse,
    path: string,
    url: URL,
    helpers: AdminRouteHelpers,
  ): Promise<boolean>;
  envVars: EnvVarStore;
  connections: ConnectionStore;
  apiTokens: ApiTokenStore;
  providers: ProviderRegistry;
  codingAgents: CodingAgentStore;
  logins: SubscriptionLoginStore;
  runtimeEnvironment(
    workspaceId: string,
    actor: Parameters<EnvVarStore["readRuntimeEnvironment"]>[1],
    includeIntegrations: boolean,
  ): Promise<{
    workspaceId: string;
    env: Record<string, string>;
    secretEnvNames: string[];
    skipped: unknown[];
    integrationErrors: Array<{ provider: string; error: string }>;
  }>;
};

const RUNTIME_ENV_SCOPE = "runtime:env:read";
const RUNTIME_INTEGRATIONS_SCOPE = "runtime:integrations:read";

function json(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  response.end(JSON.stringify(body));
}

function match(path: string, pattern: RegExp): string[] | null {
  const found = pattern.exec(path);
  if (!found) return null;
  try {
    return found.slice(1).map(decodeURIComponent);
  } catch {
    throw new AdminHttpError(400, "invalid_request", "Malformed path segment");
  }
}

function html(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** Member relay-node self-mint: mints per person per hour. */
const SELF_MINT_RATE = { limit: 10, windowMs: 60 * 60 * 1_000 };

function userActor(access: WorkspaceAccess): AuditActor & { kind: "user" } {
  return { kind: "user", userId: access.principal.userId };
}

function csrfRejected(): AdminHttpError {
  return new AdminHttpError(403, "csrf_rejected", "Cross-origin request refused");
}

/**
 * Cookie-authenticated writes need JSON and an allowed Origin, like the other
 * cookie writes. Runs before authentication, so the origin check applies only
 * to a request that carries cookies and no bearer; one with neither is left
 * to the 401 that authentication returns.
 */
function requireJsonWrite(request: IncomingMessage, helpers: AdminRouteHelpers): void {
  const method = request.method ?? "GET";
  if (method === "GET" || method === "HEAD" || method === "DELETE") return;
  if (helpers.bearer(request)) return;
  const type = request.headers["content-type"]?.split(";")[0]?.trim().toLowerCase();
  if (type !== "application/json") {
    throw new AdminHttpError(415, "unsupported_media_type", "Use application/json");
  }
  if (!helpers.bearer(request) && request.headers.cookie !== undefined && !helpers.cookieOriginAllowed(request)) {
    throw csrfRejected();
  }
}

/** Bodiless cookie writes (DELETE) need an allowed Origin; bearer callers are unaffected. */
function requireCookieOrigin(request: IncomingMessage, helpers: AdminRouteHelpers): void {
  if (!helpers.bearer(request) && !helpers.cookieOriginAllowed(request)) throw csrfRejected();
}

function listEntry(
  provider: ProviderDefinition | null,
  connection: Awaited<ReturnType<ConnectionStore["list"]>>[number],
): JsonObject {
  return {
    ...connection,
    provider: connection.provider,
    providerConfigKey: provider?.configKey ?? connection.provider,
    status: connection.status,
    upstreamConnected: connection.authorizationStatus === undefined
      ? connection.status === "ready" // Existing internal runtime readiness contract.
      : connection.upstreamConnected ?? null,
    authorizationStatus: connection.authorizationStatus ?? "unknown",
    authorizationReason: connection.authorizationReason ?? "not_checked",
    authorizationCheckedAt: connection.authorizationCheckedAt,
    deprecated: false,
    backend: "selfhost",
  };
}

export function createAdminModule(input: {
  config: SelfhostConfig;
  database: Database;
  keyring: EncryptionKeyring;
  providers?: readonly ProviderDefinition[];
  fetchImpl?: FetchLike;
  runtimeCredentialVerifier?: RuntimeCredentialVerifier;
  /** Where subscription-login auth files are stored. Default: from env (Postgres fallback). */
  credentialBackend?: CredentialObjectBackend;
  flowMembership?: (workspaceId: string, userId: string) => Promise<{ organizationId: string; role: "owner" | "admin" | "member" | "guest" } | null>;
}): AdminModule {
  const { config, database } = input;
  const providers = new ProviderRegistry(input.providers ?? DEFAULT_PROVIDERS);
  const envVars = new EnvVarStore(database, input.keyring);
  const connections = new ConnectionStore(
    database,
    input.keyring,
    providers,
    config.oauthRedirectUrl,
    input.fetchImpl,
    config.operatorOAuthApps ?? {},
    config.githubApp ?? null,
  );
  // A broker is enabled only with its required canonical membership resolver.
  const flowProviders = input.flowMembership ? new FlowProviderBroker({ database, keyring: input.keyring, connections,
    githubApp: config.githubApp ?? null, fetchImpl: input.fetchImpl,
    membership: input.flowMembership }) : undefined;

  // The primary dashboard and every extra site's (SELFHOST_EXTRA_SITES).
  const dashboardOrigins = new Set([
    new URL(config.dashboardUrl).origin,
    ...(config.extraSites ?? []).map((site) => site.dashboardOrigin),
  ]);
  /**
   * A configured dashboard URL to return to after the provider callback, or
   * null. Relative values resolve against the primary dashboard.
   */
  function safeReturnTo(value: unknown): string | null {
    if (typeof value !== "string" || !value || value.length > 2_048) return null;
    try {
      const target = new URL(value, config.dashboardUrl);
      return dashboardOrigins.has(target.origin) ? target.toString() : null;
    } catch {
      return null;
    }
  }
  const apiTokens = new ApiTokenStore(database, () => acceptedAudiences(config));
  const blobs = new CredentialBlobStore(
    input.credentialBackend ?? credentialBackendFromEnv(process.env, database),
    input.keyring,
  );
  const codingAgents = new CodingAgentStore(database, input.keyring, input.fetchImpl, blobs);
  const logins = new SubscriptionLoginStore(database, input.keyring, blobs, input.fetchImpl);

  /**
   * The caller of the deployment-api-tokens routes: an owner/admin user
   * session, or a live enrollment-operator token (`sh_wk_`) of the path
   * workspace, which the routes then confine to desktop-enrollment keys it
   * minted. Any other `sh_wk_` bearer stays a 401, as on every admin route.
   */
  async function apiTokenRouteCaller(
    request: IncomingMessage,
    helpers: AdminRouteHelpers,
    workspaceId: string,
  ): Promise<{
    workspace: { id: string; organizationId: string };
    actor: MintActor;
    operatorTokenId: string | null;
  }> {
    const token = helpers.bearer(request);
    if (token?.startsWith(API_TOKEN_PREFIX)) {
      const operator = await apiTokens.authenticateEnrollmentOperator(token, workspaceId);
      if (!operator) throw new AdminHttpError(401, "unauthorized", "Invalid or expired token");
      return {
        workspace: { id: operator.workspaceId, organizationId: operator.organizationId },
        actor: { kind: "token", tokenId: operator.tokenId },
        operatorTokenId: operator.tokenId,
      };
    }
    const access = await helpers.workspaceAccess(request, workspaceId, true);
    return { workspace: access.workspace, actor: userActor(access), operatorTokenId: null };
  }

  const enrollmentOperatorScope = () =>
    new AdminHttpError(
      403,
      "enrollment_operator_scope",
      "An enrollment-operator token manages only desktop-enrollment keys",
    );

  async function workspaceOrganization(workspaceId: string): Promise<string | null> {
    if (!/^[0-9a-f-]{36}$/i.test(workspaceId)) return null;
    const result = await database.query<{ organization_id: string }>(
      "SELECT organization_id FROM workspaces WHERE id = $1",
      [workspaceId],
    );
    return result.rows[0]?.organization_id ?? null;
  }

  /** Runtime consumers: service token, workspace API token, or worker hook. */
  async function runtimeAccess(
    request: IncomingMessage,
    helpers: AdminRouteHelpers,
    workspaceId: string,
    scope: string,
  ): Promise<AuditActor> {
    const token = helpers.bearer(request);
    if (!token) throw new AdminHttpError(401, "unauthorized", "Service credential required");
    let actor: AuditActor | null = null;
    if (config.internalServiceToken && secureEqual(token, config.internalServiceToken)) {
      actor = { kind: "service", subject: "internal-service-token" };
    } else if (token.startsWith("sh_wk_")) {
      const principal = await apiTokens.authenticate(token);
      if (!principal) throw new AdminHttpError(401, "unauthorized", "Invalid or expired token");
      if (principal.workspaceId !== workspaceId) {
        throw new AdminHttpError(404, "workspace_not_found", "Workspace not found");
      }
      if (!principal.scopes.includes(scope)) {
        throw new AdminHttpError(403, "insufficient_scope", `Token lacks ${scope}`);
      }
      actor = { kind: "service", subject: `api-token:${principal.tokenId}` };
    } else if (input.runtimeCredentialVerifier) {
      const worker = await input.runtimeCredentialVerifier(token);
      if (worker) {
        if (worker.workspaceId !== workspaceId) {
          throw new AdminHttpError(404, "workspace_not_found", "Workspace not found");
        }
        if (worker.scopes && !worker.scopes.includes(scope)) {
          throw new AdminHttpError(403, "insufficient_scope", `Credential lacks ${scope}`);
        }
        actor = { kind: "service", subject: worker.subject.slice(0, 200) };
      }
    }
    if (!actor) throw new AdminHttpError(401, "unauthorized", "Service credential required");
    if (!await workspaceOrganization(workspaceId)) {
      throw new AdminHttpError(404, "workspace_not_found", "Workspace not found");
    }
    return actor;
  }

  async function runtimeEnvironment(
    workspaceId: string,
    actor: Parameters<EnvVarStore["readRuntimeEnvironment"]>[1],
    includeIntegrations: boolean,
  ) {
    const environment = await envVars.readRuntimeEnvironment(workspaceId, actor);
    const agentEnvironment = await codingAgents.readRuntimeEnvironment(workspaceId, actor);
    const { env: integrationEnv, failed } = includeIntegrations
      ? await connections.runtimeIntegrationEnv(workspaceId, actor)
      : { env: {} as Record<string, string>, failed: [] as Array<{ provider: string; error: string }> };
    // Run-managed values win over workspace variables in the launcher.
    // Here a selected coding-agent credential (Settings > Connections)
    // wins over a same-named workspace variable, and integration env wins
    // over both.
    const blocked = new Set(agentEnvironment.blockedNames);
    const blockedPrefixes = agentEnvironment.blockedPrefixes;
    const blockedWorkspaceNames: string[] = [];
    const workspaceEnv: Record<string, string> = {};
    for (const [name, value] of Object.entries(environment.env)) {
      if (blocked.has(name) || blockedPrefixes.some((prefix) => name.startsWith(prefix))) {
        blockedWorkspaceNames.push(name);
      } else {
        workspaceEnv[name] = value;
      }
    }
    const skipped = new Map<string, { name: string; reason: string }>();
    for (const name of blockedWorkspaceNames) {
      skipped.set(name, { name, reason: "relay_managed_blocked" });
    }
    for (const entry of [...environment.skipped, ...agentEnvironment.skipped]) {
      if (!skipped.has(entry.name)) skipped.set(entry.name, entry);
    }
    const env = { ...workspaceEnv, ...agentEnvironment.env, ...integrationEnv };
    return {
      workspaceId,
      env,
      secretEnvNames: Object.keys(env).sort(),
      skipped: [...skipped.values()],
      integrationErrors: failed,
    };
  }

  function oauthCallbackPage(
    response: ServerResponse,
    status: number,
    outcome: { ok: boolean; title: string; detail: string; returnTo?: string | null },
  ): void {
    const dashboard = outcome.returnTo ?? config.dashboardUrl;
    response.writeHead(status, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "content-security-policy":
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    });
    response.end(page(
      outcome.title,
      `<h1>${html(outcome.title)}</h1>
<p class="muted">${html(outcome.detail)}</p>
<a class="btn secondary" href="${html(dashboard)}">${outcome.returnTo ? "Return to where you were" : "Return to the dashboard"}</a>`,
      outcome.ok ? "if(window.opener){setTimeout(function(){window.close()},1200)}" : "",
    ));
  }

  async function handle(
    request: IncomingMessage,
    response: ServerResponse,
    path: string,
    url: URL,
    helpers: AdminRouteHelpers,
  ): Promise<boolean> {
    const method = request.method ?? "GET";

    // ---------------------------------------------------------- public
    if (path === "/api/v1/integrations/catalog" && method === "GET") {
      const entries = providers.list().map(catalogEntry);
      json(response, 200, { providers: entries, version: "selfhost-1" });
      return true;
    }

    if (path === "/api/v1/integrations/oauth/callback" && method === "GET") {
      const state = url.searchParams.get("state");
      if (!state || state.length > 512) {
        oauthCallbackPage(response, 400, {
          ok: false,
          title: "Connection failed",
          detail: "This connection link is invalid or has expired. Start again from the dashboard.",
        });
        return true;
      }
      try {
        const { connection, returnTo } = await connections.completeOAuth({
          state,
          code: url.searchParams.get("code"),
          error: url.searchParams.get("error"),
        });
        oauthCallbackPage(response, 200, {
          ok: true,
          returnTo,
          title: `${connection.displayName} connected`,
          detail: connection.accountLabel
            ? `Connected to ${connection.accountLabel}. You can close this window.`
            : "You can close this window.",
        });
      } catch (error) {
        if (error instanceof ConnectionError || error instanceof ProviderTokenError) {
          oauthCallbackPage(response, error instanceof ConnectionError ? error.status : 502, {
            ok: false,
            title: "Connection failed",
            detail: error.message,
          });
          return true;
        }
        throw error;
      }
      return true;
    }

    // -------------------------------------------------------- internal
    const internalEnv = match(path, /^\/internal\/v1\/workspaces\/([^/]+)\/environment$/);
    if (internalEnv && method === "GET") {
      const workspaceId = internalEnv[0]!;
      const actor = await runtimeAccess(request, helpers, workspaceId, RUNTIME_ENV_SCOPE);
      const includeIntegrations = url.searchParams.get("includeIntegrations");
      const integrations = includeIntegrations === "1" || includeIntegrations === "true";
      if (integrations) await runtimeAccess(request, helpers, workspaceId, RUNTIME_INTEGRATIONS_SCOPE);
      json(response, 200, await runtimeEnvironment(workspaceId, actor, integrations));
      return true;
    }

    const internalIntegrations = match(path, /^\/internal\/v1\/workspaces\/([^/]+)\/integrations$/);
    if (internalIntegrations && method === "GET") {
      const workspaceId = internalIntegrations[0]!;
      await runtimeAccess(request, helpers, workspaceId, RUNTIME_INTEGRATIONS_SCOPE);
      json(response, 200, {
        workspaceId,
        integrations: (await connections.list(workspaceId)).map((connection) =>
          listEntry(providers.get(connection.provider), connection)
        ),
      });
      return true;
    }

    const internalToken = match(
      path,
      /^\/internal\/v1\/workspaces\/([^/]+)\/integrations\/([^/]+)\/token$/,
    );
    if (internalToken && method === "POST") {
      const [workspaceId, provider] = internalToken as [string, string];
      const actor = await runtimeAccess(request, helpers, workspaceId, RUNTIME_INTEGRATIONS_SCOPE);
      if (providers.get(provider)?.runtimeTokenPolicy === "broker_only") throw new AdminHttpError(403, "repository_grant_required", "Use a project-scoped Flows provider grant");
      const body = await helpers.requestObject(request);
      const token = await connections.runtimeToken({
        workspaceId,
        provider,
        forceRefresh: body.forceRefresh === true,
        actor,
      });
      json(response, 200, token);
      return true;
    }

    // ---------------------------------------------- organization settings
    const organization = match(path, /^\/api\/v1\/organizations\/([^/]+)$/);
    if (organization && method === "PATCH") {
      requireJsonWrite(request, helpers);
      const organizationId = organization[0]!;
      const auth = await helpers.organizationAccess(request, organizationId, true);
      const body = await helpers.requestObject(request);
      if (typeof body.name !== "string") {
        throw new AdminHttpError(400, "invalid_request", "name must be a string");
      }
      const name = body.name.replace(/[\p{C}]/gu, " ").replace(/\s+/g, " ").trim();
      if (!name || name.length > 80) {
        throw new AdminHttpError(400, "invalid_request", "name must be 1-80 characters");
      }
      const updated = await database.transaction(async (tx) => {
        const result = await tx.query<{ id: string; name: string }>(
          `UPDATE organizations SET name = $2, updated_at = now()
            WHERE id = $1 RETURNING id, name`,
          [organizationId, name],
        );
        const row = result.rows[0];
        if (row) {
          const principal = (auth as { kind: string; principal?: Principal }).principal;
          await recordAudit(tx, {
            organizationId,
            actor: principal ? { kind: "user", userId: principal.userId } : { kind: "bootstrap" },
            action: "organization.rename",
            target: organizationId,
          });
        }
        return row;
      });
      if (!updated) throw new AdminHttpError(404, "organization_not_found", "Organization not found");
      json(response, 200, { organization: updated });
      return true;
    }

    // --------------------------------------------- workspace-scoped routes
    const workspaceRoute = match(path, /^\/api\/v1\/workspaces\/([^/]+)\/(.+)$/);
    if (!workspaceRoute) return false;
    const [workspaceId, rest] = workspaceRoute as [string, string];

    const directoryPath = /^directory\/groups(?:\/([^/]+)(?:\/members(?:\/([^/]+))?)?)?$/.exec(rest);
    if (directoryPath) {
      if (!["GET", "POST", "PATCH", "DELETE"].includes(method)) return false;
      if (method === "DELETE") requireCookieOrigin(request, helpers);
      else if (method !== "GET") requireJsonWrite(request, helpers);
      const access = await helpers.workspaceAccess(request, workspaceId,
        !(method === "GET" && directoryPath[1] === undefined));
      const directory = new WorkspaceGroupDirectory(database, access.workspace.id);
      let groupId: string | undefined;
      let memberId: string | undefined;
      try {
        groupId = directoryPath[1] === undefined ? undefined : decodeURIComponent(directoryPath[1]);
        memberId = directoryPath[2] === undefined ? undefined : decodeURIComponent(directoryPath[2]);
      } catch { throw new AdminHttpError(400, "invalid_request", "Malformed path segment"); }
      const members = rest.endsWith("/members") || memberId !== undefined;
      const only = (body: JsonObject, allowed: readonly string[]) => {
        const unknown = Object.keys(body).find(key => !allowed.includes(key));
        if (unknown) throw new AdminHttpError(400, "invalid_request", `Unknown field: ${unknown}`);
      };
      const publish = async () => {
        const gate = configForOrganization(config, access.workspace.organizationId);
        if (!gate.sessionReadApi?.url || !gate.sessionReadApi.secret) return;
        let result = await publishWorkspaceDirectory(gate, await directory.snapshot(), { leaseOnly: true });
        // Snapshot and write transactions lock the same head, and every authority
        // change advances it. A renewal read before our commit is older; one
        // read after it includes our change. Re-read after a stale PUT so a
        // newer renewal can be acknowledged as unchanged, without replaying the write.
        if (result.outcome === "stale") {
          result = await publishWorkspaceDirectory(gate, await directory.snapshot(), { leaseOnly: true });
        }
        if (result.outcome !== "ok") throw new AdminHttpError(503, "directory_publish_failed",
          "The change was saved but the directory could not be published; retry the read after renewal");
      };
      try {
        if (!groupId && method === "GET") {
          json(response, 200, { groups: await directory.listGroups() });
          return true;
        }
        if (!groupId && method === "POST") {
          const body = await helpers.requestObject(request);
          only(body, ["display_name", "user_ids"]);
          if (body.user_ids !== undefined && (!Array.isArray(body.user_ids) || body.user_ids.some(id => typeof id !== "string"))) {
            throw new AdminHttpError(400, "invalid_request", "user_ids must be a list of user UUIDs");
          }
          const group = await directory.createNamedGroup(body.display_name, body.user_ids as string[] | undefined);
          await publish();
          json(response, 201, { group });
          return true;
        }
        if (!groupId) return false;
        // Groups the team sync manages change only through teams (docs/team-scoped-sessions.md).
        if (method !== "GET" && UUID_PATTERN.test(groupId) && (await syncedGroupIds(database, access.workspace.id)).has(groupId.toLowerCase())) {
          throw new AdminHttpError(409, "group_managed_by_team", "This group follows a team; change the team's members instead");
        }
        if (members && memberId && method === "DELETE") {
          if (!await directory.removeGroupMember(groupId, memberId)) throw new AdminHttpError(404, "group_not_found", "Group not found");
          await publish();
          response.writeHead(204); response.end();
          return true;
        }
        if (members && !memberId && method === "GET") {
          const userIds = await directory.listMembers(groupId);
          if (!userIds) throw new AdminHttpError(404, "group_not_found", "Group not found");
          json(response, 200, { members: userIds.map(user_id => ({ user_id })), user_ids: userIds });
          return true;
        }
        if (members && !memberId && method === "POST") {
          const body = await helpers.requestObject(request);
          only(body, ["user_id", "user_ids"]);
          if ((body.user_id === undefined) === (body.user_ids === undefined)) {
            throw new AdminHttpError(400, "invalid_request", "Send user_id or user_ids");
          }
          const userIds = body.user_id === undefined ? body.user_ids : [body.user_id];
          if (!Array.isArray(userIds) || userIds.some(id => typeof id !== "string")) {
            throw new AdminHttpError(400, "invalid_request", "user_id or user_ids must contain user UUIDs");
          }
          const group = await directory.addMembers(groupId, userIds as string[]);
          if (!group) throw new AdminHttpError(404, "group_not_found", "Group not found");
          await publish();
          json(response, 200, { group });
          return true;
        }
        if (members) return false;
        if (method === "GET") {
          const group = await directory.getGroup(groupId);
          if (!group) throw new AdminHttpError(404, "group_not_found", "Group not found");
          const userIds = await directory.listMembers(groupId);
          json(response, 200, { group: { ...group, members: (userIds ?? []).map(user_id => ({ user_id })) } });
          return true;
        }
        if (method === "PATCH") {
          const body = await helpers.requestObject(request);
          only(body, ["display_name"]);
          const group = await directory.renameGroup(groupId, body.display_name);
          if (!group) throw new AdminHttpError(404, "group_not_found", "Group not found");
          json(response, 200, { group });
          return true;
        }
        if (method === "DELETE") {
          if (!await directory.removeGroup(groupId)) throw new AdminHttpError(404, "group_not_found", "Group not found");
          await publish();
          response.writeHead(204); response.end();
          return true;
        }
      } catch (error) {
        if (error instanceof DirectoryError) throw new AdminHttpError(
          error.code === "invalid_request" ? 400 : error.code === "name_in_use" ? 409 : 404,
          error.code, error.message);
        throw error;
      }
      return false;
    }

    // Coding agents (hosted: Settings > Connections > Coding agents).
    if (await handleCodingAgentRoute({
      request,
      response,
      workspaceId,
      rest,
      helpers,
      store: codingAgents,
      logins,
      json,
      requireJsonWrite: (req) => requireJsonWrite(req, helpers),
      requireCookieOrigin: (req) => requireCookieOrigin(req, helpers),
    })) {
      return true;
    }

    // Environment variables (hosted: /secrets).
    if (rest === "secrets") {
      if (method === "GET") {
        const access = await helpers.workspaceAccess(request, workspaceId, false);
        json(response, 200, { ok: true, data: { items: await envVars.list(access.workspace.id) } });
        return true;
      }
      if (method === "POST") {
        requireJsonWrite(request, helpers);
        const access = await helpers.workspaceAccess(request, workspaceId, true);
        const body = await helpers.requestObject(request);
        if (body.kind !== undefined && body.kind !== "environment") {
          throw new AdminHttpError(400, "invalid_request", "kind must be environment when provided");
        }
        if (body.envVar !== undefined && body.envVar !== body.name) {
          throw new AdminHttpError(400, "invalid_request", "envVar must equal name");
        }
        const { record, created } = await envVars.put({
          workspaceId: access.workspace.id,
          organizationId: access.workspace.organizationId,
          name: body.name,
          value: body.value,
          actor: userActor(access),
        });
        json(response, created ? 201 : 200, record);
        return true;
      }
    }

    const secretItem = match(rest, /^secrets\/([^/]+)$/);
    if (secretItem) {
      const name = secretItem[0]!;
      if (method === "GET") {
        const access = await helpers.workspaceAccess(request, workspaceId, false);
        const record = await envVars.get(access.workspace.id, name);
        if (!record) throw new AdminHttpError(404, "secret_not_found", "Secret not found");
        json(response, 200, record);
        return true;
      }
      if (method === "DELETE") {
        const access = await helpers.workspaceAccess(request, workspaceId, true);
        requireCookieOrigin(request, helpers);
        const record = await envVars.delete({
          workspaceId: access.workspace.id,
          organizationId: access.workspace.organizationId,
          name,
          actor: userActor(access),
        });
        if (!record) throw new AdminHttpError(404, "secret_not_found", "Secret not found");
        json(response, 200, record);
        return true;
      }
    }

    // Provider policy is canonical here, while flow runs live in relayfile-control.
    const flowRepositories = match(rest, /^integrations\/(github|gitlab)\/flow-repositories$/);
    if (flowRepositories && (method === "POST" || method === "DELETE")) {
      requireCookieOrigin(request, helpers);
      requireJsonWrite(request, helpers);
      const access = await helpers.workspaceAccess(request, workspaceId, true);
      const body = await helpers.requestObject(request);
      if (!flowProviders) throw new AdminHttpError(503,"provider_broker_not_configured","Canonical membership is not configured");
      json(response, 200, await flowProviders.allow({ workspaceId: access.workspace.id,
        organizationId: access.workspace.organizationId, userId: access.principal.userId,
        host: flowRepositories[0] as "github" | "gitlab", owner: body.owner as string, repo: body.repo as string,
        ...(body.workflows === undefined ? {} : { workflows: body.workflows as boolean }) }, method === "POST"));
      return true;
    }

    // Provider connections.
    if (rest === "integrations" && method === "GET") {
      const access = await helpers.workspaceAccess(request, workspaceId, false);
      const list = await connections.listHealth(access.workspace.id, userActor(access), {refreshAuthorization:url.searchParams.get("refreshAuthorization") === "true"});
      // Bare array, as hosted (relayfile CLI `integration list` parses this).
      json(response, 200, list.map((connection) =>
        listEntry(providers.get(connection.provider), connection)
      ));
      return true;
    }

    if (rest === "integrations/providers" && method === "GET") {
      const access = await helpers.workspaceAccess(request, workspaceId, false);
      const [apps, list] = await Promise.all([
        connections.listOAuthApps(access.workspace.id),
        connections.listHealth(access.workspace.id, userActor(access), {refreshAuthorization:url.searchParams.get("refreshAuthorization") === "true"}),
      ]);
      json(response, 200, {
        redirectUri: config.oauthRedirectUrl,
        canManage: access.workspace.role === "owner" || access.workspace.role === "admin",
        providers: providers.list().map((provider) => {
          const app = apps.find((item) => item.provider === provider.id) ?? null;
          const operator = connections.operatorConfigured(provider.id);
          const configured = provider.authMode === "api_key" || operator || app !== null;
          return {
            ...catalogEntry(provider),
            ...(provider.id === "github" ? {
              supportedAuthModes: ["OAUTH2", "APP"],
              githubAppConfigured: Boolean(config.githubApp),
              githubAppSetup: "import",
            } : {}),
            configured,
            configuredBy: provider.authMode === "api_key" ? null : operator ? "operator" : app ? "workspace" : null,
            ...(configured
              ? {}
              : { adminMessage: `Your administrator needs to configure the ${provider.displayName} app before it can be connected.` }),
            oauthApp: operator ? null : app,
            connection: list.find((item) => item.provider === provider.id) ?? null,
          };
        }),
      });
      return true;
    }

    if (rest === "integrations/connect-session" && method === "POST") {
      requireJsonWrite(request, helpers);
      // Any member may connect just in time (hosted parity): the CLI, flow
      // onboarding and flow creation start here. The OAuth app itself is
      // operator configuration.
      const access = await helpers.workspaceAccess(request, workspaceId, false);
      const body = await helpers.requestObject(request);
      const allowed = body.allowedIntegrations;
      if (!Array.isArray(allowed) || allowed.length !== 1 || typeof allowed[0] !== "string") {
        throw new AdminHttpError(
          400,
          "invalid_request",
          "allowedIntegrations must name exactly one provider",
        );
      }
      if (body.requestedBackend !== undefined && body.requestedBackend !== "selfhost") {
        throw new AdminHttpError(501, "backend_not_supported", "Self-hosted connections use the selfhost backend");
      }
      const provider = providers.get(allowed[0]);
      if (!provider) {
        json(response, 409, {
          error: "unknown_provider",
          providers: providers.list().map((item) => ({
            id: item.id,
            displayName: item.displayName,
            configKey: item.configKey,
            vfsRoot: item.vfsRoot,
          })),
        });
        return true;
      }
      const session = await connections.startOAuth({
        workspaceId: access.workspace.id,
        provider: provider.id,
        userId: access.principal.userId,
        returnTo: safeReturnTo(body.returnTo),
      });
      const relayWorkspace = await database.query<{ relaycast_workspace_id: string }>(
        "SELECT relaycast_workspace_id FROM workspaces WHERE id = $1",
        [access.workspace.id],
      );
      json(response, 200, {
        connectLink: session.connectLink,
        expiresAt: session.expiresAt,
        workspaceId: access.workspace.id,
        // agent-relay cloud integration connect requires it (hosted shape).
        relayWorkspaceId: relayWorkspace.rows[0]?.relaycast_workspace_id ?? access.workspace.id,
        backend: "selfhost",
        backendIntegrationId: provider.id,
        providers: [{
          id: provider.id,
          displayName: provider.displayName,
          backend: "selfhost",
          configKey: provider.configKey,
          providerConfigKey: provider.configKey,
          vfsRoot: provider.vfsRoot,
        }],
      });
      return true;
    }

    const oauthApp = match(rest, /^integrations\/([^/]+)\/oauth-app$/);
    if (oauthApp) {
      const provider = oauthApp[0]!;
      if (method === "PUT") {
        requireJsonWrite(request, helpers);
        const access = await helpers.workspaceAccess(request, workspaceId, true);
        const body = await helpers.requestObject(request);
        const app = await connections.putOAuthApp({
          workspaceId: access.workspace.id,
          organizationId: access.workspace.organizationId,
          provider,
          clientId: body.clientId,
          clientSecret: body.clientSecret,
          scopes: body.scopes,
          actor: userActor(access),
        });
        json(response, 200, app);
        return true;
      }
      if (method === "DELETE") {
        const access = await helpers.workspaceAccess(request, workspaceId, true);
        requireCookieOrigin(request, helpers);
        const deleted = await connections.deleteOAuthApp({
          workspaceId: access.workspace.id,
          organizationId: access.workspace.organizationId,
          provider,
          actor: userActor(access),
        });
        if (!deleted) throw new AdminHttpError(404, "oauth_app_not_found", "OAuth app not configured");
        json(response, 200, { deleted: true });
        return true;
      }
    }

    const integrationSettings = match(rest, /^integrations\/([^/]+)\/settings$/);
    if (integrationSettings && method === "PATCH") {
      requireJsonWrite(request, helpers);
      const access = await helpers.workspaceAccess(request, workspaceId, true);
      const body = await helpers.requestObject(request);
      if (Object.keys(body).some((key) => !["connectionId", "displayName", "version"].includes(key))) throw new AdminHttpError(400, "invalid_request", "Only the connection display name can be edited here");
      const updated = await connections.updateDisplayName({ workspaceId: access.workspace.id, organizationId: access.workspace.organizationId, provider: integrationSettings[0]!, connectionId: body.connectionId, displayName: body.displayName, version: body.version, actor: userActor(access) });
      json(response, 200, updated);
      return true;
    }

    const integrationStatus = match(rest, /^integrations\/([^/]+)\/status$/);
    const integrationItem = match(rest, /^integrations\/([^/]+)$/);
    const providerId = integrationStatus?.[0] ?? integrationItem?.[0];
    if (providerId && (integrationStatus || integrationItem)) {
      if (method === "GET") {
        const access = await helpers.workspaceAccess(request, workspaceId, false);
        const provider = connections.provider(providerId);
        const connection = await connections.get(access.workspace.id, provider.id);
        if (integrationItem) {
          if (!connection) throw new AdminHttpError(404, "integration_not_found", "Integration not connected");
          json(response, 200, listEntry(provider, connection));
          return true;
        }
        const requested = url.searchParams.get("connectionId");
        json(response, 200, {
          ready: connection?.status === "ready",
          provider: provider.id,
          displayName: provider.displayName,
          backend: "selfhost",
          configKey: provider.configKey,
          vfsRoot: provider.vfsRoot,
          state: connection ? connection.status : "pending",
          connectionId: connection?.connectionId ?? null,
          requestedConnectionId: requested,
          currentConnectionId: connection?.connectionId ?? null,
          connectionMatched: requested ? requested === connection?.connectionId : null,
          oauth: {
            connected: Boolean(connection),
            connectedAt: connection?.connectedAt ?? null,
            lastAuthAt: connection?.lastRefreshedAt ?? connection?.updatedAt ?? null,
          },
        });
        return true;
      }
      if (method === "DELETE") {
        const access = await helpers.workspaceAccess(request, workspaceId, true);
        requireCookieOrigin(request, helpers);
        const deleted = await connections.disconnect({
          workspaceId: access.workspace.id,
          organizationId: access.workspace.organizationId,
          provider: providerId,
          actor: userActor(access),
          ...(url.searchParams.get("connectionId") ? { connectionId: url.searchParams.get("connectionId")! } : {}),
          ...(url.searchParams.has("version") ? { version: url.searchParams.get("version") } : {}),
        });
        json(response, 200, {
          success: true,
          localDeleted: deleted,
          // Self-host keeps no upstream connection object; revoke the grant
          // in the provider's settings if required.
          upstreamDelete: { success: true, backend: "selfhost", skipped: true },
        });
        return true;
      }
      if (method === "POST" && integrationItem) {
        requireJsonWrite(request, helpers);
        const access = await helpers.workspaceAccess(request, workspaceId, true);
        const body = await helpers.requestObject(request);
        if (body.connectionId !== undefined) {
          throw new AdminHttpError(
            400,
            "invalid_request",
            "Self-hosted connections are created by OAuth or credentials, not by connectionId",
          );
        }
        const connection = await connections.putApiKeyConnection({
          workspaceId: access.workspace.id,
          organizationId: access.workspace.organizationId,
          provider: providerId,
          credentials: body.credentials,
          actor: userActor(access),
        });
        json(response, 201, connection);
        return true;
      }
    }

    // Workspace API tokens (hosted: deployment-api-tokens). Owner/admin
    // only, except that an enrollment-operator token may mint, list and
    // revoke its own desktop-enrollment keys here (docs/identity.md,
    // "Desktop enrollment keys").
    if (rest === "deployment-api-tokens") {
      if (method === "GET") {
        const caller = await apiTokenRouteCaller(request, helpers, workspaceId);
        // Optional ?purpose= filter: the list is the newest 100, so a purpose
        // with many tokens (desktop-enrollment) must not hide the others.
        const purpose = url.searchParams.get("purpose");
        if (caller.operatorTokenId !== null && purpose !== DESKTOP_ENROLLMENT_PURPOSE) {
          throw enrollmentOperatorScope();
        }
        if (purpose !== null && !Object.hasOwn(API_TOKEN_PURPOSE_SCOPES, purpose)) {
          throw new ApiTokenError(400, "invalid_request", "purpose is not a workspace API token purpose");
        }
        json(response, 200, {
          tokens: await apiTokens.list(
            caller.workspace.id,
            (purpose ?? undefined) as ApiTokenPurpose | undefined,
            caller.operatorTokenId ?? undefined,
          ),
        });
        return true;
      }
      if (method === "POST") {
        requireJsonWrite(request, helpers);
        const caller = await apiTokenRouteCaller(request, helpers, workspaceId);
        const body = await helpers.requestObject(request);
        if (caller.operatorTokenId !== null && body.purpose !== DESKTOP_ENROLLMENT_PURPOSE) {
          throw enrollmentOperatorScope();
        }
        const token = await apiTokens.create({
          workspaceId: caller.workspace.id,
          organizationId: caller.workspace.organizationId,
          label: body.label,
          purpose: body.purpose,
          expiryDays: body.expiryDays,
          neverExpires: body.neverExpires,
          // agent-identity tokens name their agent as `agentName`; relayfile-agent keeps `agent_name`.
          agentName: body.purpose === AGENT_IDENTITY_PURPOSE && body.agent_name === undefined ? body.agentName : body.agent_name,
          nodeName: body.nodeName,
          aud: body.aud,
          scope: body.scope,
          scopes: body.scopes,
          email: body.email,
          mcpConsent: body.mcpConsent,
          maxUses: body.maxUses,
          policyConsent: body.policyConsent,
          ...(caller.operatorTokenId !== null ? { mintedByTokenId: caller.operatorTokenId } : {}),
          actor: caller.actor,
        }, { agentRoster: helpers.agentRoster });
        json(response, 201, token);
        return true;
      }
    }
    const tokenItem = match(rest, /^deployment-api-tokens\/([^/]+)$/);
    if (tokenItem && method === "DELETE") {
      const caller = await apiTokenRouteCaller(request, helpers, workspaceId);
      requireCookieOrigin(request, helpers);
      const revoked = await apiTokens.revoke({
        workspaceId: caller.workspace.id,
        organizationId: caller.workspace.organizationId,
        tokenId: tokenItem[0]!,
        ...(caller.operatorTokenId !== null ? { mintedByTokenId: caller.operatorTokenId } : {}),
        actor: caller.actor,
      });
      if (!revoked) throw new AdminHttpError(404, "token_not_found", "Token not found");
      response.writeHead(204, { "cache-control": "no-store" });
      response.end();
      return true;
    }

    // Member self-mint of a relay-node token (gate-only installs only;
    // docs/relay-node-credential.md, "Member self-mint"). Any workspace
    // member, but only from a redeemed Agent Relay Desktop session, and only
    // for the caller's own relay-node tokens. Not gate-only: 404 not_found.
    const selfTokens = rest === "relay-node/self-tokens";
    const selfTokenItem = match(rest, /^relay-node\/self-tokens\/([^/]+)$/);
    if (
      (selfTokens && (method === "GET" || method === "POST")) ||
      (selfTokenItem && method === "DELETE")
    ) {
      if (!config.relaygatePublicUrl) return false;
      requireJsonWrite(request, helpers);
      const access = await helpers.workspaceAccess(request, workspaceId, false);
      const desktopHostName = access.principal.handoff ? undefined : access.principal.desktopHostName;
      if (!desktopHostName) {
        throw new AdminHttpError(
          403,
          "desktop_session_required",
          "Relay-node self-mint needs a signed-in Agent Relay Desktop session",
        );
      }
      if (config.relayNodeSelfMint === false) {
        throw new AdminHttpError(
          403,
          "self_mint_disabled",
          "Relay-node self-mint is turned off on this install; ask a workspace admin for a token",
        );
      }
      if (selfTokenItem) {
        requireCookieOrigin(request, helpers);
        const revoked = await apiTokens.revokeSelfMintedRelayNode({
          workspaceId: access.workspace.id,
          organizationId: access.workspace.organizationId,
          tokenId: selfTokenItem[0]!,
          desktopHostName,
          actor: userActor(access),
        });
        if (!revoked) throw new AdminHttpError(404, "token_not_found", "Token not found");
        response.writeHead(204, { "cache-control": "no-store" });
        response.end();
        return true;
      }
      if (method === "GET") {
        json(response, 200, {
          tokens: await apiTokens.listSelfMintedRelayNode({
            workspaceId: access.workspace.id,
            userId: access.principal.userId,
          }),
        });
        return true;
      }
      helpers.rateLimit(response, `relay-node-self-mint:${access.principal.userId}`, SELF_MINT_RATE);
      const body = await helpers.requestObject(request);
      const token = await apiTokens.createSelfMintedRelayNode({
        workspaceId: access.workspace.id,
        organizationId: access.workspace.organizationId,
        nodeName: body.nodeName,
        label: body.label,
        expiryDays: body.expiryDays,
        neverExpires: body.neverExpires,
        desktopHostName,
        actor: userActor(access),
      });
      json(response, 201, token);
      return true;
    }

    if (rest === "admin/audit" && method === "GET") {
      const access = await helpers.workspaceAccess(request, workspaceId, true);
      json(response, 200, { events: await listAudit(database, access.workspace.id) });
      return true;
    }

    return false;
  }

  return { handle, envVars, connections, apiTokens, providers, codingAgents, logins, runtimeEnvironment, flowProviders };
}

/** Maps admin-module errors to HTTP. Returns null for foreign errors. */
export function adminErrorResponse(
  error: unknown,
): { status: number; body: { error: string; message: string }; retryAfterSeconds?: number } | null {
  if (error instanceof ApiTokenError) {
    return {
      status: error.status,
      body: { error: error.code, message: error.message },
      ...(error.retryAfterSeconds !== undefined ? { retryAfterSeconds: error.retryAfterSeconds } : {}),
    };
  }
  if (
    error instanceof FlowProviderError ||
    error instanceof AdminHttpError ||
    error instanceof ConnectionError ||
    error instanceof CodingAgentError
  ) {
    return { status: error.status, body: { error: error.code, message: error.message } };
  }
  if (error instanceof EnvVarValidationError) {
    return { status: 400, body: { error: "invalid_workspace_secret", message: error.message } };
  }
  if (error instanceof ProviderTokenError) {
    return { status: 502, body: { error: "provider_token_error", message: error.message } };
  }
  return null;
}
