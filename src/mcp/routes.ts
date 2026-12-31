import { shepherdHistoryRouting } from "../shepherd/history.js";
import { McpOAuthAccessRefused, McpOAuthActorRefused } from "./oauth/admission.js";
import { prepareClaudeChat } from "./claude-chat.js";
import { shepherdGithub } from "../shepherd/read-app.js";
import { ChatEvents } from "./chatgpt-events/service.js";
import { iosNativeSession } from "../auth/ios-native-proof.js";
import { CHATGPT_EVENTS_PATH } from "./chatgpt-events/protocol.js";
import { handleChatEventsRpc } from "./chatgpt-events/rpc.js";
import type { CursorCloudDeps } from "./cursor-cloud.js";
import type { IncomingMessage, ServerResponse } from "node:http";
import { randomUUID } from "node:crypto";
import { correlateMcpResponse, instrumentMcpTransport, withMcpDiagnosticContext } from "./request-diagnostics.js";
import { logMcpRequestContextKeys, mcpDiagnosticKeysEnabled } from "./request-context-keys.js";
import type { GrokRoutines } from "./grok-routines.js";
import type { AgentRules } from "../agent-rules/service.js";
import type { ConnectStore } from "../connect/store.js";
import { admissionConnectorKind, connectorKind, isGrokRoutineKind, usedRedirectUrisSql } from "./oauth/connector-kind.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { JSONRPCRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { AGENT_IDENTITY_SCOPE, ApiTokenStore } from "../admin/api-tokens.js";
import { STAFF_READ_GRANT_PREFIX, StaffReadGrants } from "../admin/staff-read-grants.js";
import { cookieRequestAllowed } from "../auth/device-approval.js";
import { DesktopMcpCredentials, lockDesktopMcpCredential } from "../auth/desktop-mcp-credentials.js";
import { delegationQuoteSecret, type SelfhostConfig } from "../config.js";
import { mcpOAuthActive } from "./oauth/config.js";
import { hashSecret, secureEqual } from "../crypto.js";
import { DelegationSigner } from "../delegation/jws.js";
import { redeemApproval, type DelegationDeps } from "../delegation/service.js";
import type { AmpDeps } from "../amp/service.js";
import type { ReplicasDeps } from "../replicas/service.js";
import type { AgentLinkDeps } from "../events-shim/agent-link.js";
import type { FactoryMcpDeps } from "../factory/mcp-tools.js";
import { createRelaycastClient } from "../messaging/relaycast.js";
import { relayLaunchCheck } from "./relay-launch-check.js";
import { providerStatuses, type ProviderProbes } from "../providers/registry.js";
import type { ControlPlaneStore, Principal } from "../store.js";
import { workspaceAudienceSettings } from "../teams/directory-sync.js";
import { AGENT_IDENTITY_TOOLS, MCP_FACADE, RELAYFACTS_TOOLS, SHARED_SESSION_READ_TOOLS, STAFF_READ_GRANT_TOOLS, type McpAuthMode } from "./catalog.js";
import { hasProviderManagementProfile, PROVIDER_MANAGEMENT_PROFILE } from "./provider-management-profile.js";
import { readerSessionVisibility } from "./relay-task-visibility.js";
import { historyReadable, historyReader, sessionAccessDeps, type McpContext, type McpMember, type McpWorkspace } from "./context.js";
import { configForOrganization, sessionAccessForOrganization } from "../sessions/gated-organizations.js";
import { ClaudeAttestationError, claudeAttestationFor, postgresClaudeHandoffStore, type ClaudeAttestation } from "./claude-attestation.js";
import { CopilotAttestationError, copilotAttestationFor, postgresAttestationStore, type CopilotAttestation } from "./copilot-attestation.js";
import { desktopCallContext, DesktopCallContextError } from "./desktop-call.js";
import { nativeContextRefusalReason, responseCorrelationId, type NativeContextStage } from "./native-context-refusal.js";
import { auditUnhandledReadCalls } from "./read-audit.js";
import { buildMcpServer } from "./server.js";
import { admitMcpOAuthBearer, type McpOAuthConnection } from "./oauth/admission.js";
import type { McpOAuthSessions } from "./oauth/sessions.js";
import { MCP_EVENTS_SCOPE, MCP_HISTORY_SCOPE, MCP_RELAY_SCOPE, type McpOAuthResourcePath } from "./oauth/protocol.js";
import { sendCustomerSupport } from "./customer-support.js";
import { customerSupportDesktop } from "./customer-support-notice.js";
import { ownerLockFetch } from "./owner-lock-deadline.js";
import { controlSessionToken } from "../auth/session-cookie.js";
import { CLAUDE_WEB_SESSION_ID } from "../auth/web-session-approval.js";
import type { SessionShareService } from "../sessions/share-service.js";
import { sessionShareDashboardUrl, sessionShareLinkOrigins } from "../sessions/share-origins.js";

/**
 * `POST /api/v1/mcp/shared-sessions` (also `/cloud/api/v1/...`, the path
 * Agent Relay Desktop uses), ported from Cloud's
 * `app/api/v1/mcp/shared-sessions/route.ts`: a stateless Streamable HTTP MCP
 * endpoint with JSON responses. Every refusal is a JSON-RPC error envelope.
 */

const MAX_BODY_BYTES = 64 * 1024;
const HISTORY_SCOPE_TOOLS = new Set<string>([
  ...SHARED_SESSION_READ_TOOLS.filter(name => name !== "open_shared_sessions"), ...RELAYFACTS_TOOLS,
]);
/** Copilot calls carry a signed proof of the exact arguments, so their cap is larger (Cloud's limit). */
const COPILOT_MAX_BODY_BYTES = 128 * 1024;
const MCP_SESSION_ID = /^[A-Za-z0-9_-]{1,128}$/;
const SAFE_ERROR_NAMES = new Set([
  "Error", "TypeError", "RangeError", "ReferenceError", "SyntaxError", "URIError", "EvalError", "AggregateError",
  "AbortError", "TimeoutError", "DatabaseError", "PostgresError", "McpError", "UpstreamError", "SessionReadError",
]);

type JsonRpcId = string | number | null;

// A batch may mix tools/list with tools/call. Keep the call schema's actor
// validation intact, and hide actor choices only in the matching list replies.
function hideManagedActorsInBatch(body: unknown[], payload: Buffer): Buffer {
  const listIds = new Set<string>();
  for (const message of body) {
    if (!message || typeof message !== "object" || Array.isArray(message)) continue;
    const { method, id } = message as { method?: unknown; id?: unknown };
    if (method === "tools/list" && (typeof id === "string" || typeof id === "number")) {
      listIds.add(`${typeof id}:${id}`);
    }
  }
  if (listIds.size === 0) return payload;
  try {
    const parsed: unknown = JSON.parse(payload.toString("utf8"));
    const responses = Array.isArray(parsed) ? parsed : [parsed];
    let changed = false;
    for (const response of responses) {
      if (!response || typeof response !== "object" || Array.isArray(response)) continue;
      const { id, result } = response as { id?: unknown; result?: unknown };
      if (!listIds.has(`${typeof id}:${id}`) || !result || typeof result !== "object") continue;
      const tools = (result as { tools?: unknown }).tools;
      if (!Array.isArray(tools)) continue;
      for (const tool of tools) {
        if (!tool || typeof tool !== "object") continue;
        const schema = (tool as { inputSchema?: unknown }).inputSchema;
        if (!schema || typeof schema !== "object") continue;
        const properties = (schema as { properties?: unknown }).properties;
        if (!properties || typeof properties !== "object") continue;
        for (const field of ["as", "as_person", "hosted"]) {
          if (Object.hasOwn(properties, field)) {
            delete (properties as Record<string, unknown>)[field];
            changed = true;
          }
        }
      }
    }
    return changed ? Buffer.from(JSON.stringify(parsed)) : payload;
  } catch {
    return payload;
  }
}

function rpcError(response: ServerResponse, status: number, code: number, message: string,
  id: JsonRpcId = null, headers: Record<string, string> = {}): void {
  const correlationId = response.getHeader("x-correlation-id") as string;
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    ...headers,
  });
  console.error("[mcp] request failed", { endpoint: "shared-sessions", status, correlationId });
  response.end(JSON.stringify({ jsonrpc: "2.0", error: { code,
    message, data: { correlation_id: correlationId } }, id }));
}

/**
 * A staff read grant may send only initialize, ping, tools/list,
 * notifications and tools/call of an allowlisted tool. Every message of a
 * batch must qualify, so an allowed call cannot hide a forbidden one. A
 * message without an id counts as a notification only under `notifications/`.
 */
export function staffReadGrantAllows(body: unknown): boolean {
  return allowlistAllows(body, STAFF_READ_GRANT_TOOLS);
}

/**
 * A workspace agent identity token is fenced the same way as a staff read
 * grant, to the Relay messaging tools and describe_capabilities
 * (AGENT_IDENTITY_TOOLS). Every other tools/call is refused before a server
 * is built, so no unlisted handler runs.
 */
export function agentIdentityAllows(body: unknown): boolean {
  return allowlistAllows(body, AGENT_IDENTITY_TOOLS);
}

function allowlistAllows(body: unknown, tools: readonly string[]): boolean {
  const messages = Array.isArray(body) ? body : [body];
  if (messages.length === 0) return false;
  return messages.every((message) => {
    if (!message || typeof message !== "object" || Array.isArray(message)) return false;
    const { method, params, id } = message as { method?: unknown; params?: unknown; id?: unknown };
    if (typeof method !== "string") return false;
    if (id === undefined) return method.startsWith("notifications/");
    if (method === "initialize" || method === "ping" || method === "tools/list") return true;
    if (method !== "tools/call" || !params || typeof params !== "object") return false;
    const name = (params as { name?: unknown }).name;
    return typeof name === "string" && tools.includes(name);
  });
}

function withoutDesktopMarker(headers: Headers): Headers {
  const copy = new Headers(headers);
  copy.delete("x-agent-relay-desktop");
  return copy;
}

function bearerToken(request: IncomingMessage): string | null {
  const match = /^Bearer\s+(.+)$/i.exec(request.headers.authorization ?? "");
  return match?.[1]?.trim() || null;
}

class BodyTooLarge extends Error {}

/** Reads at most `limit` bytes; a larger body is refused before it is buffered. */
async function boundedBody(request: IncomingMessage, limit: number): Promise<string> {
  const declared = Number(request.headers["content-length"]);
  if (Number.isFinite(declared) && declared > limit) throw new BodyTooLarge();
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > limit) throw new BodyTooLarge();
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function webHeaders(request: IncomingMessage): Headers {
  const headers = new Headers();
  for (const [name, value] of Object.entries(request.headers)) {
    if (value === undefined) continue;
    headers.set(name, Array.isArray(value) ? value.join(", ") : value);
  }
  return headers;
}

function isInitialize(body: unknown): boolean {
  const messages = Array.isArray(body) ? body : [body];
  return messages.some((message) =>
    message !== null && typeof message === "object" && (message as { method?: unknown }).method === "initialize");
}

export function createMcpHandler(input: {
  config: SelfhostConfig;
  store: ControlPlaneStore;
  browserOrigins: readonly string[];
  /** The site origin the request arrived on (public API or dashboard). */
  siteBaseUrl: (request: IncomingMessage) => string;
  /** Relaycast fetch; tests inject it, the server uses global fetch. */
  fetchImpl?: typeof fetch;
  /** Amp control dependencies, only when SELFHOST_AMP_ENABLED is on. */
  amp?: AmpDeps;
  /** Replicas dependencies, only when SELFHOST_REPLICAS_ENABLED is on. */
  replicas?: ReplicasDeps;
  /** Webhook inbox links to bound agents, only when the events_shim feature is selected. */
  webhookInbox?: AgentLinkDeps;
  /** Factory tools and resolver hook, only when SELFHOST_FACTORY_ENABLED is on. */
  factory?: FactoryMcpDeps;
  /** Internal native send resolver, never supplied to OAuth or managed calls. */
  capy?: McpContext["capy"];
  /** Optional exact-grant Capy send permits, supplied only to OAuth contexts. */
  capyPermits?: McpContext["capyPermits"];
  /** Provider runtime probes (src/providers/registry.ts); empty when unset. */
  providerProbes?: ProviderProbes;
  /** SELFHOST_FEATURES launch: register the agent launch tools. */
  launch?: boolean;
  /** PR conditions of redeem_owner_approval; absent, they answer condition_unavailable. */
  delegationGithub?: DelegationDeps["github"];
  /** Relay Tasks PR/CI reads with launch, or scoped evidence for assigned Events chats. */
  taskGithub?: McpContext["taskGithub"];
  sessionShares?: SessionShareService;
  /** SELFHOST_FEATURES connect: isolated room store. */
  connect?: ConnectStore;
  /** Own credential resolver, used only at these MCP routes when the module is enabled. */
  oauthSessions?: McpOAuthSessions;
  grokRoutines?: GrokRoutines;
  cursorCloud?: CursorCloudDeps;
  /** get_agent_rules source; every context but a staff read grant gets it. */
  agentRules?: AgentRules;
  /** Clock for shared-session read audit records; tests inject it. */
  now?: () => Date;
  /** Observe handled unexpected failures without changing their MCP response. */
  onError?: (error: unknown, context: { path: string; status: number }) => void;
}) {
  const { config, store } = input;
  const apiTokens = new ApiTokenStore(store.database);
  const desktopCredentials = new DesktopMcpCredentials(store.database, tx => store.sharePersonalOriginAvailable(tx), store.tenancy);
  const staffReadGrants = new StaffReadGrants(store.database, store.tenancy);
  const attestations = postgresAttestationStore(store.database);
  const claudeHandoffs = postgresClaudeHandoffStore(store.database);
  // Calls made under the hosted-MCP owner lock share one time budget; all others are unchanged.
  const relayFetch = ownerLockFetch(input.fetchImpl);
  const relaycast = createRelaycastClient({ internalOrigin: config.relaycastUrl, fetchImpl: relayFetch });
  const delegationDeps: DelegationDeps = {
    database: store.database, relaycast, signer: config.delegationSigning ? new DelegationSigner(config.delegationSigning) : null,
    gateOnly: Boolean(config.relaygatePublicUrl), quoteKey: delegationQuoteSecret(config), now: input.now ?? (() => new Date()),
    ...(input.delegationGithub ? { github: input.delegationGithub } : {}),
  };
  function reportUnexpected(error: unknown, request: IncomingMessage, response: ServerResponse, path: string): void {
    let errorPath = path;
    try { errorPath = new URL(request.url ?? path, config.publicBaseUrl).pathname; } catch { /* Use the matched route. */ }
    try { input.onError?.(error, { path: errorPath, status: 500 }); } catch { /* Telemetry cannot change the response. */ }
    // Error.name is writable too. Keep only fixed class names, never a message.
    const name = error instanceof Error && SAFE_ERROR_NAMES.has(error.name) ? error.name : error instanceof Error ? "Error" : "unknown";
    console.error("[selfhost-mcp] Request failed", { error: name, correlationId: response.getHeader("x-correlation-id") });
  }
  // Gate-only installs only: desktop identities hold rg_ tokens that only relaygate accepts.
  const gateClient = config.relaygatePublicUrl
    ? createRelaycastClient({ internalOrigin: config.relaygatePublicUrl, fetchImpl: relayFetch })
    : undefined;
  // Gate-only installs only: relaygate checks every agent launch before it is reserved or sent.
  const launchCheck = config.relaygatePublicUrl
    ? relayLaunchCheck({ relaygatePublicUrl: config.relaygatePublicUrl, store, database: store.database,
      ...(input.fetchImpl ? { fetchImpl: input.fetchImpl } : {}) })
    : undefined;
  // Citations open the dashboard's session page.
  const citationOrigin = new URL(config.dashboardUrl).origin;
  const oauthSessions = mcpOAuthActive(config) ? input.oauthSessions : undefined;
  const oauthProtocol = oauthSessions?.options.protocol;
  const chatEvents = oauthProtocol?.mcpOAuthResourceAvailable(CHATGPT_EVENTS_PATH)
    ? new ChatEvents(store.database, config.encryptionKeyring, input.now, Boolean(config.mcpOAuth?.providerEventsToken), input.fetchImpl, config.mcpOAuth?.shepherds, shepherdHistoryRouting(config)) : null;
  const matches = (path: string) => path === MCP_FACADE.path
    || Boolean(oauthSessions && (path === "/mcp" || path === "/cloud/mcp"))
    || Boolean(chatEvents && (path === CHATGPT_EVENTS_PATH || path === "/cloud" + CHATGPT_EVENTS_PATH));
  function resourceFor(path: string): McpOAuthResourcePath | null {
    const clean = path.replace(/\/+$/u,"");
    if (clean === "/mcp" || clean === "/cloud/mcp") return "/mcp";
    if (clean === MCP_FACADE.path || clean === "/cloud"+MCP_FACADE.path) return "/api/v1/mcp/shared-sessions";
    if (clean === CHATGPT_EVENTS_PATH || clean === "/cloud" + CHATGPT_EVENTS_PATH) return CHATGPT_EVENTS_PATH;
    return null;
  }
  function challenge(path: string, invalid: boolean, scopes?: string[]): string {
    const resource = resourceFor(path);
    if (!oauthProtocol || !resource || !oauthProtocol.mcpOAuthResourceAvailable(resource)) {
      return invalid ? 'Bearer error="invalid_token"' : "Bearer";
    }
    return oauthProtocol.mcpOAuthChallenge(oauthProtocol.mcpResourceUrl(resource),{
      ...(invalid ? { error: "invalid_token" as const } : {}),
      ...(scopes ? { error: "insufficient_scope" as const, scopes } : {}),
    });
  }

  /** Returns the context, or null after writing the refusal. */
  async function admit(request: IncomingMessage, response: ServerResponse, rawPath: string) {
    const origin = request.headers.origin;
    if (typeof origin === "string" && origin && !input.browserOrigins.includes(origin)) {
      rpcError(response, 403, -32003, "Cross-origin MCP requests are forbidden.");
      return null;
    }
    const headerToken = bearerToken(request);
    const cookieToken = rawPath.startsWith("/cloud/") ? controlSessionToken(request.headers.cookie) : null;
    const token = headerToken ?? cookieToken;
    if (!token) {
      rpcError(response, 401, -32001, "Unauthorized", null, { "www-authenticate": challenge(rawPath,false) });
      return null;
    }
    const forbidden = () => rpcError(response, 403, -32003, "Forbidden");
    // Workspace agent tokens and the service token are not a person.
    if (headerToken && config.internalServiceToken && secureEqual(headerToken, config.internalServiceToken)) {
      forbidden();
      return null;
    }
    // A workspace agent identity token: header bearer only, only on the
    // shared-sessions facade, live with a non-null expiry, purpose
    // agent-identity and exactly relay:agent. The workspace, organization and
    // agent come only from the token row; it is never a person and holds no
    // membership. Every other sh_wk_ token, and this one on any other path,
    // keeps the 403 below.
    if (headerToken?.startsWith("sh_wk_") && resourceFor(rawPath) === "/api/v1/mcp/shared-sessions") {
      const agent = await apiTokens.authenticateAgentIdentity(headerToken);
      if (agent) {
        const binding = await store.relaycastBinding(agent.workspaceId);
        if (!binding) {
          forbidden();
          return null;
        }
        const principal: Principal = {
          sessionId: agent.tokenId,
          tokenFamilyId: agent.agentIdentityId,
          userId: agent.agentIdentityId,
          email: "",
          name: agent.agentName,
          organizationId: agent.organizationId,
          organizationName: agent.organizationName,
          workspaceId: agent.workspaceId,
          workspaceName: agent.workspaceName,
          // Not a membership: the least role, never read for authorization on this path.
          role: "member",
          scopes: [AGENT_IDENTITY_SCOPE],
        };
        const workspace: McpWorkspace = {
          id: agent.workspaceId,
          organizationId: agent.organizationId,
          name: agent.workspaceName,
          relaycastWorkspaceId: binding.relaycastWorkspaceId,
          relaycastApiKey: binding.relaycastApiKey,
          role: "member",
        };
        return { principal, workspace, authMode: "agent_identity" as McpAuthMode, token: headerToken,
          provider: undefined as string | undefined, oauth: undefined as McpOAuthConnection | undefined,
          agentIdentity: { id: agent.agentIdentityId, name: agent.agentName } };
      }
    }
    if (headerToken?.startsWith("sh_wk_") && await apiTokens.authenticate(headerToken)) {
      forbidden();
      return null;
    }
    // A staff read grant: header bearer only, only on the shared-sessions
    // facade, fenced (revocation, expiry, live staff rule) on every request.
    // The holder and the pinned workspace come only from the grant row; it
    // never falls back to a membership or a person session.
    if (token.startsWith(STAFF_READ_GRANT_PREFIX)) {
      const admission = headerToken && resourceFor(rawPath) === "/api/v1/mcp/shared-sessions"
        ? await staffReadGrants.use(headerToken)
        : null;
      if (!admission) {
        rpcError(response, 401, -32001, "Unauthorized", null, { "www-authenticate": challenge(rawPath, true) });
        return null;
      }
      return { principal: admission.principal, workspace: admission.workspace, authMode: "staff_read_grant" as McpAuthMode,
        token: headerToken!, provider: undefined as string | undefined, oauth: undefined as McpOAuthConnection | undefined };
    }
    if (headerToken?.startsWith("mcp_at_") && oauthSessions) {
      const resourcePath = resourceFor(rawPath);
      const access = resourcePath ? await admitMcpOAuthBearer({sessions:oauthSessions,token:headerToken,resourcePath}) : null;
      if (!access?.ok) {
        const status = access?.status ?? 401;
        rpcError(response,status,status===403?-32003:-32001,status===403?"Forbidden":"Unauthorized",null,{
          "www-authenticate":challenge(rawPath,status!==403,status===403?[resourcePath === CHATGPT_EVENTS_PATH ? MCP_EVENTS_SCOPE : MCP_RELAY_SCOPE]:undefined),
        });
        return null;
      }
      const principal = access.connection.access.principal;
      const workspace = await store.workspaceForUser(principal.workspaceId,principal.userId);
      if (!workspace || workspace.organizationId !== principal.organizationId) {
        rpcError(response,401,-32001,"Unauthorized",null,{"www-authenticate":challenge(rawPath,true)});
        return null;
      }
      return {principal,workspace,authMode:"oauth" as McpAuthMode,token:headerToken,
        provider:undefined as string|undefined,oauth:access.connection};
    }
    const principal = await store.authenticateAccessToken(token, { allowGuest: true });
    if (principal?.role === "guest") {
      forbidden();
      return null;
    }
    // Native credentials are bearer-only, never the browser session cookie.
    if (principal && !headerToken && iosNativeSession(principal.scopes)) {
      forbidden();
      return null;
    }
    // A Desktop provider credential (cld_at_ mcp:desktop child token) is
    // honoured only here, only as a header bearer on the shared-sessions
    // facade, and only while its verified parent and the membership are live
    // (resolve re-checks both on every request).
    const provider = !principal && headerToken && resourceFor(rawPath) === "/api/v1/mcp/shared-sessions"
      ? await desktopCredentials.resolve(headerToken) : null;
    if (provider) {
      const workspace = await store.workspaceForUser(provider.principal.workspaceId, provider.principal.userId);
      if (!workspace) {
        forbidden();
        return null;
      }
      return { principal: provider.principal, workspace, authMode: "cli_login" as McpAuthMode, token: headerToken!,
        provider: provider.provider, oauth:undefined as McpOAuthConnection|undefined };
    }
    if (!principal) {
      rpcError(response, 401, -32001, "Unauthorized", null, {
        "www-authenticate": challenge(rawPath,Boolean(headerToken)),
      });
      return null;
    }
    if (!principal.scopes.includes("cli:auth") || principal.pendingHandoff || principal.handoff) {
      forbidden();
      return null;
    }
    // A browser cookie alone must come from the dashboard itself (CSRF).
    if (!headerToken && !cookieRequestAllowed(request, input.browserOrigins)) {
      rpcError(response, 403, -32003, "Cross-origin MCP requests are forbidden.");
      return null;
    }
    const workspace = await store.workspaceForUser(principal.workspaceId, principal.userId);
    if (!workspace) {
      forbidden();
      return null;
    }
    const authMode: McpAuthMode = headerToken ? "cli_login" : "session";
    // The validated access token is used only for History reads, never exposed.
    return { principal, workspace, authMode, token, provider: undefined as string | undefined,
      oauth:undefined as McpOAuthConnection|undefined };
  }

  async function handleRequest(
    request: IncomingMessage,
    response: ServerResponse,
    path: string,
    method: string,
  ): Promise<boolean> {
    if (!matches(path)) return false;
    if (method !== "POST") {
      rpcError(response, 405, -32000, "Method not allowed", null, { allow: "POST" });
      return true;
    }
    const requestUrl = new URL(request.url ?? "/", "http://localhost");
    const rawPath = requestUrl.pathname;
    const providerManagement = hasProviderManagementProfile(requestUrl);
    const eventsPath = resourceFor(rawPath) === CHATGPT_EVENTS_PATH;
    if (eventsPath && !bearerToken(request)?.startsWith("mcp_at_")) {
      rpcError(response, 401, -32001, "Unauthorized", null, { "www-authenticate": challenge(rawPath, false) });
      return true;
    }
    const admitted = await admit(request, response, rawPath);
    if (!admitted) return true;

    const sessionId = request.headers["mcp-session-id"];
    if (sessionId !== undefined && (typeof sessionId !== "string" || !MCP_SESSION_ID.test(sessionId))) {
      rpcError(response, 400, -32600, "Invalid Mcp-Session-Id.");
      return true;
    }
    let raw: string;
    try {
      // Copilot and Cursor proofs sign the call's arguments, so their requests
      // may be larger. A Cursor proof may also arrive on the app bearer with
      // the Desktop marker, which binds no provider (never an OAuth or staff grant).
      const desktopMarked = admitted.provider === undefined && !admitted.oauth &&
        admitted.authMode !== "staff_read_grant" && admitted.authMode !== "agent_identity" &&
        request.headers["x-agent-relay-desktop"] === "1";
      raw = await boundedBody(request, admitted.provider === "copilot" || admitted.provider === "cursor" || desktopMarked
        ? COPILOT_MAX_BODY_BYTES : MAX_BODY_BYTES);
    } catch (error) {
      if (error instanceof BodyTooLarge) {
        response.setHeader("connection", "close");
        rpcError(response, 413, -32600, "MCP request body is too large.");
        return true;
      }
      throw error;
    }
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      rpcError(response, 400, -32700, "Parse error");
      return true;
    }
    const { principal, workspace, authMode, token, provider, oauth } = admitted;
    // Inspect the original parsed request before attestation strips any fields.
    // Only the opt-in diagnostic queries the client here; ordinary traffic is unchanged.
    if (mcpDiagnosticKeysEnabled()) {
      const client = oauth ? (await store.database.query<{ client_name: string | null; redirect_uris: string[] }>(
        "SELECT client_name,redirect_uris FROM mcp_oauth_clients WHERE client_id=$1", [oauth.access.clientId])).rows[0] : null;
      logMcpRequestContextKeys(request.headers, body, oauth
        ? client ? connectorKind({ clientName: client.client_name, redirectUris: client.redirect_uris }) : "mcp"
        : null);
    }
    const agentIdentity = "agentIdentity" in admitted ? admitted.agentIdentity : undefined;
    // Before any server is built: a staff read grant reaches only its allowlist.
    const staffGrant = authMode === "staff_read_grant";
    if (staffGrant && !staffReadGrantAllows(body)) {
      const parsed = JSONRPCRequestSchema.safeParse(body);
      rpcError(response, 403, -32003, "Forbidden: a staff read grant reaches only the shared-session read tools.",
        parsed.success ? parsed.data.id : null);
      return true;
    }
    // Likewise, a workspace agent identity token reaches only its allowlist.
    const agentToken = authMode === "agent_identity";
    if (agentToken && !agentIdentityAllows(body)) {
      const parsed = JSONRPCRequestSchema.safeParse(body);
      rpcError(response, 403, -32003, "Forbidden: a workspace agent identity token reaches only the Relay messaging tools.",
        parsed.success ? parsed.data.id : null);
      return true;
    }
    // Features a person's connection may reach and a grant or an agent identity never does.
    const personOnly = !staffGrant && !agentToken;
    const headers = webHeaders(request);
    let desktopCall;
    // Set when the take waited for a late Claude Code proof (up to 10 s); the
    // credential is then re-admitted below before anything is dispatched.
    let waitedForProof = false;
    let stage: NativeContextStage = provider === "copilot" ? "copilot_attestation" : "claude_attestation";
    try {
      // Always strips `_agent_relay_attestation` from the arguments; a proof
      // that does not verify refuses the call (no unattested fallback).
      // Copilot credentials carry a Copilot proof; every other call may carry
      // a Claude Code or Cursor proof, which counts only on desktop-managed calls (as Cloud).
      // A Claude Code proof may instead have been handed off ahead of the call
      // (keyed by _meta claudecode/toolUseId), so the hook never rewrites input.
      // The token family binds a handed-off proof to the Desktop session that
      // deposited it (a provider credential shares its parent's family).
      const auth = { workspaceId: workspace.id, userId: principal.userId, desktopMcpProvider: provider,
        tokenFamilyId: principal.tokenFamilyId };
      // An OAuth grant acts only as its approved agent: the Desktop marker
      // never makes it managed, so its proofs are stripped and ignored.
      const callHeaders = oauth || staffGrant || agentToken ? withoutDesktopMarker(headers) : headers;
      const attested: CopilotAttestation | ClaudeAttestation | undefined = provider === "copilot"
        ? await copilotAttestationFor(body, auth, attestations)
        : await claudeAttestationFor(body, callHeaders, auth, attestations, undefined,
          { store: claudeHandoffs, onWait: () => { waitedForProof = true; } });
      stage = "desktop_context";
      desktopCall = desktopCallContext(body, callHeaders, provider, attested);
    } catch (error) {
      // Store failures are server errors, not a refused proof.
      if (!(error instanceof CopilotAttestationError) && !(error instanceof ClaudeAttestationError) &&
          !(error instanceof DesktopCallContextError)) throw error;
      const parsed = JSONRPCRequestSchema.safeParse(body);
      // The response stays generic; the operator log joins it by correlation
      // id and names the stage and a fixed reason code (never the verifier's
      // message, the proof, the token or the arguments).
      const call = body as { method?: unknown; params?: { name?: unknown } } | null;
      console.warn("[selfhost-mcp] native chat context refused", {
        correlation_id: responseCorrelationId(response),
        stage,
        reason: nativeContextRefusalReason(stage, error),
        method: typeof call?.method === "string" ? call.method : null,
        tool: typeof call?.params?.name === "string" ? call.params.name : null,
        provider: provider ?? null,
        auth_mode: authMode,
        workspace_id: workspace.id,
        user_id: principal.userId,
      });
      rpcError(response, 400, -32602, "Invalid native chat context.", parsed.success ? parsed.data.id : null);
      return true;
    }
    // A credential revoked while the call waited for its proof must not act
    // on the earlier admission: admit again, which answers any refusal itself,
    // and require the same person, session family and workspace.
    if (waitedForProof) {
      const readmitted = await admit(request, response, rawPath);
      if (!readmitted) return true;
      if (readmitted.principal.userId !== principal.userId || readmitted.workspace.id !== workspace.id ||
          readmitted.principal.tokenFamilyId !== principal.tokenFamilyId || readmitted.provider !== provider) {
        const parsed = JSONRPCRequestSchema.safeParse(body);
        rpcError(response, 401, -32001, "Unauthorized", parsed.success ? parsed.data.id : null, {
          "www-authenticate": challenge(rawPath, true),
        });
        return true;
      }
    }

    const site = input.siteBaseUrl(request);
    const connectSite = (config.extraSites ?? []).find(extra =>
      new URL(extra.apiOrigin).origin === new URL(site).origin ||
      new URL(extra.dashboardOrigin).origin === new URL(site).origin)?.dashboardOrigin ?? config.dashboardUrl;
    const members = async () => (await store.listMemberships(workspace.organizationId)).map((row): McpMember => ({
      userId: String(row.userId),
      email: String(row.email),
      name: typeof row.name === "string" && row.name.trim() ? row.name : null,
    }));
    // Session access management: a person's own exchanged session only (never
    // OAuth, a Desktop provider credential, a staff grant or an agent
    // identity), on a relaygate read path.
    const sessionAccess = !oauth && personOnly && provider === undefined && sessionAccessForOrganization(config, workspace.organizationId) &&
      token.startsWith("sh_at_") && principal.scopes.includes("rth:read") && !principal.pendingHandoff
      ? sessionAccessDeps(config, principal, workspace, token, members,
        async () => (await workspaceAudienceSettings(store.database, workspace.id)).teamSync, store.database) : undefined;
    // A Claude Code on the web session names itself; anything that is not a
    // session id is ignored, never an error (as Cloud's shared-sessions route).
    const rawWebSession = request.headers["x-agent-relay-web-session"];
    const webSession = typeof rawWebSession === "string" ? rawWebSession.trim() : "";
    const context: McpContext = {
      ...(oauth && CLAUDE_WEB_SESSION_ID.test(webSession) ? { webSessionId: webSession } : {}),
      principal,
      workspace,
      authMode,
      // A grant or an agent identity holds no membership in the workspace.
      role: personOnly ? workspace.role : "none",
      origin: citationOrigin,
      shareLinkOrigins: sessionShareLinkOrigins(config),
      shareDashboardUrl: sessionShareDashboardUrl(config, request.headers.host),
      approvalsPageEnabled: config.approvalsPageEnabled === true,
      endpointUrl: `${site}${rawPath}${providerManagement ? `?${PROVIDER_MANAGEMENT_PROFILE}` : ""}`,
      providerManagement,
      now: input.now,
      ...(chatEvents ? { chatEventsEndpoint: new URL(`/cloud${CHATGPT_EVENTS_PATH}`, config.publicBaseUrl).href } : {}),
      desktopCall,
      verifyRequesterCredential: tx => provider === "codex" || provider === "claude"
        ? lockDesktopMcpCredential(tx,token,principal,provider) : Promise.resolve(false),
      ...((body as { method?: unknown } | null)?.method === "tools/list" ? { listingTools: true } : {}),
      ...(oauth ? { oauth } : {}),
      ...(agentIdentity ? { agentIdentity } : {}),
      readHistory: historyReader(config, principal, workspace, token),
      // Per-session access mode: roster session bindings follow the caller's
      // own read access (list_team_activity).
      ...(configForOrganization(config, workspace.organizationId).sessionReadApi?.mintReaderKind
        ? { sessionBindings: historyReadable(principal, token) ? "probe" as const : "none" as const } : {}),
      agentTokens: config.sessionSearchAgentTokens,
      members,
      providers: async () => (await providerStatuses(input.providerProbes)).map(provider => provider.id === "grok-bot"
        ? { ...provider, mcpGroupsRegistered: Boolean(context.grokRoutines) } : provider),
      relaycast: {
        listAgents: (status, options) => relaycast.listAgents(workspace.relaycastApiKey, status, { signal: options?.signal }),
        listPresence: (options) => relaycast.listPresence(workspace.relaycastApiKey, { signal: options?.signal }),
      },
      relay: {
        database: store.database,
        sharePersonalOriginAvailable: tx => store.sharePersonalOriginAvailable(tx),
        keyring: config.encryptionKeyring,
        client: relaycast,
        sessionId: typeof sessionId === "string" ? sessionId : undefined,
        relaycastPublicUrl: config.relaycastPublicUrl,
        ...(config.relaygatePublicUrl ? { relaygatePublicUrl: config.relaygatePublicUrl } : {}),
        ...(launchCheck ? { launchCheck } : {}),
        ...(gateClient ? { gateClient } : {}),
        ...(config.spawnMemoryPolicy ? { spawnMemoryPolicy: config.spawnMemoryPolicy } : {}),
      },
      redeemOwnerApproval: ({ recipientAgentId, recipientToken, approvalId, action, targetEnvironment }) =>
        redeemApproval(delegationDeps, { workspace: { id: workspace.id, organizationId: workspace.organizationId,
          relaycastWorkspaceId: workspace.relaycastWorkspaceId, relaycastApiKey: workspace.relaycastApiKey },
          callerUserId: principal.userId, recipientAgentId, recipientToken, approvalId, action, targetEnvironment,
          authMethod: "hosted_mcp", stillAuthorized: async (tx) => {
            const query = tx ?? store.database;
            const lock = tx ? " FOR SHARE" : "";
            if (oauth) {
              const live = await query.query(
                `SELECT 1 FROM mcp_oauth_grants g JOIN mcp_oauth_sessions s ON s.grant_id = g.id
                  WHERE g.id = $1 AND g.revoked_at IS NULL AND s.id = $2 AND s.access_token_hash = $3
                    AND s.revoked_at IS NULL AND s.access_token_expires_at > clock_timestamp()
                    AND g.user_id = $4 AND g.workspace_id = $5${lock}`,
                [oauth.access.grantId, principal.sessionId, hashSecret(token), principal.userId, workspace.id]);
              return live.rows.length === 1;
            }
            if (provider) {
              const live = await query.query(
                `SELECT 1 FROM token_sessions s JOIN desktop_mcp_credentials c ON c.token_session_id = s.id
                  JOIN token_sessions p ON p.id = c.parent_session_id
                  WHERE s.access_token_hash = $1 AND s.id = $2 AND s.user_id = $3 AND s.workspace_id = $4
                    AND s.organization_id = $5 AND s.token_family_id = $6
                    AND c.provider = $7 AND 'mcp:desktop' = ANY(s.scopes)
                    AND s.revoked_at IS NULL AND s.access_token_expires_at > clock_timestamp()
                    AND p.user_id = s.user_id AND p.workspace_id = s.workspace_id
                    AND p.organization_id = s.organization_id
                    AND p.revoked_at IS NULL AND p.refresh_token_expires_at > clock_timestamp()
                    AND p.desktop_host_name IS NOT NULL AND p.desktop_verified_at IS NOT NULL${lock}`,
                [hashSecret(token), principal.sessionId, principal.userId, workspace.id,
                  workspace.organizationId, principal.tokenFamilyId, provider]);
              return live.rows.length === 1;
            }
            const live = await query.query(
              `SELECT 1 FROM token_sessions s WHERE s.access_token_hash = $1 AND s.id = $2
                AND s.user_id = $3 AND s.workspace_id = $4 AND s.revoked_at IS NULL
                AND s.access_token_expires_at > clock_timestamp() AND 'cli:auth' = ANY(s.scopes)
                AND s.desktop_exchange_challenge IS NULL${lock}`,
              [hashSecret(token), principal.sessionId, principal.userId, workspace.id]);
            return live.rows.length === 1;
          } }),
      ...(!oauth && personOnly && input.amp ? { amp: input.amp } : {}),
      ...(!oauth && personOnly && input.replicas ? { replicas: input.replicas } : {}),
      ...(!oauth && personOnly && input.webhookInbox ? { webhookInbox: input.webhookInbox } : {}),
      ...(!oauth && personOnly && input.factory ? { factory: input.factory } : {}),
      ...(!oauth && personOnly && !desktopCall.required && desktopCall.provider === undefined && input.capy ? { capy: input.capy } : {}),
      ...(oauth && input.capyPermits ? { capyPermits: input.capyPermits } : {}),
      ...(input.launch && personOnly ? { launch: true } : {}),
      ...(input.launch && personOnly && input.taskGithub ? { taskGithub: input.taskGithub } : {}),
      // Task answers hide agent references whose session this person cannot read (fail closed without rth:read).
      ...(input.launch && personOnly ? { taskVisibility: readerSessionVisibility(config, historyReadable(principal, token) ? {
        userId: principal.userId, organizationId: workspace.organizationId, workspaceId: workspace.id, role: workspace.role,
        callerToken: token, readerKind: "mcp" as const } : null) } : {}),
      ...(input.connect && personOnly ? { connect: { store: input.connect, publicOrigin: connectSite } } : {}),
      ...(sessionAccess ? { sessionAccess } : {}),
      ...(personOnly && input.sessionShares && historyReadable(principal, token)
        ? { sessionShares: input.sessionShares, shareScope: () => historyReadable(principal, token) } : {}),
      readAudit: { database: store.database, handled: new Set<string>(), ...(input.now ? { now: input.now } : {}) },
    };
    // Discovery keeps its baseline grant. An explicit read asks an OAuth
    // client to obtain separate history consent through the standard HTTP
    // insufficient_scope flow, before any tool in this request can execute.
    // The root resource cannot issue history, so never challenge it for it.
    if (oauth && resourceFor(rawPath) === MCP_FACADE.path && !principal.scopes.includes(MCP_HISTORY_SCOPE)) {
      const startedAt = Date.now();
      const messages = Array.isArray(body) ? body : [body];
      for (const message of messages) {
        const parsed = JSONRPCRequestSchema.safeParse(message);
        if (!parsed.success || parsed.data.method !== "tools/call") continue;
        const name = parsed.data.params?.name;
        if (typeof name !== "string" || !HISTORY_SCOPE_TOOLS.has(name)) continue;
        const errorMessage = "Shared session reads need separate relay:history consent.";
        await auditUnhandledReadCalls(context, body, startedAt, {
          errorMessage, correlationId: responseCorrelationId(response),
        });
        rpcError(response, 403, -32003, errorMessage, parsed.data.id, {
          "www-authenticate": challenge(rawPath, false, [MCP_RELAY_SCOPE, MCP_HISTORY_SCOPE]),
        });
        return true;
      }
    }
    if (oauth && input.cursorCloud) context.cursorCloud = input.cursorCloud;
    if (input.agentRules && !staffGrant) context.agentRules = input.agentRules;
    if (oauth && eventsPath && input.grokRoutines) {
      const client = (await store.database.query<{ client_name: string | null; redirect_uris: string[]; used: string[] }>(
        `SELECT c.client_name,c.redirect_uris,${usedRedirectUrisSql("$2::uuid", "c.client_id")} AS used
         FROM mcp_oauth_clients c WHERE c.client_id=$1`, [oauth.access.clientId, oauth.access.grantId])).rows[0];
      if (client && admissionConnectorKind({ clientName: client.client_name, redirectUris: client.redirect_uris }, client.used) === "muse") {
        context.muse = true;
        context.grokRoutines = input.grokRoutines;
      }
    }
    if (oauth && eventsPath && !context.muse) {
      const grant = (await store.database.query<{ chatgpt_events: boolean }>(
        "SELECT chatgpt_events FROM mcp_oauth_grants WHERE id = $1 AND revoked_at IS NULL", [oauth.access.grantId])).rows[0];
      if (!grant?.chatgpt_events || !chatEvents) {
        rpcError(response, 403, -32003, "This endpoint is for ChatGPT connections.");
        return true;
      }
      // Observation does not require launch. The tool resolves the pinned
      // identity under the live grant lock before touching GitHub.
      if (personOnly && chatEvents.shepherds.some(binding =>
        binding.workspaceId === workspace.id && binding.userId === principal.userId && binding.grantId === oauth.access.grantId)) {
        if (config.shepherdReadApp) context.shepherdGithub = shepherdGithub(config.shepherdReadApp, input.taskGithub?.fetchImpl ?? globalThis.fetch);
        else context.taskGithub = input.taskGithub;
      }
      const result = await handleChatEventsRpc(headers, body, context, chatEvents);
      const out: Record<string, string> = {};
      result.headers.forEach((value, name) => { out[name] = value; });
      response.writeHead(result.status, out);
      response.end(Buffer.from(await result.arrayBuffer()));
      return true;
    }
    if (oauth) {
      const client = (await store.database.query<{ client_name: string | null; redirect_uris: string[]; used: string[] }>(
        `SELECT c.client_name, c.redirect_uris, ${usedRedirectUrisSql("$2::uuid", "c.client_id")} AS used
          FROM mcp_oauth_clients c WHERE c.client_id=$1`, [oauth.access.clientId, oauth.access.grantId])).rows[0];
      const kind = client ? connectorKind({ clientName: client.client_name, redirectUris: client.redirect_uris }) : "mcp";
      const admittedKind = client ? admissionConnectorKind({ clientName: client.client_name, redirectUris: client.redirect_uris }, client.used) : "mcp";
      if (admittedKind === "claude-chat" && principal.scopes.includes("relay:mcp")) {
        if (Array.isArray(body)) {
          rpcError(response, 400, -32600, "Claude Chat requires one JSON-RPC request per call.");
          return true;
        }
        try { await prepareClaudeChat(context, body, headers); }
        catch (error) {
          if (!(error instanceof McpOAuthAccessRefused || error instanceof McpOAuthActorRefused)) throw error;
          rpcError(response, 403, -32003, error.message);
          return true;
        }
      }
      if (input.grokRoutines && isGrokRoutineKind(kind)) context.grokRoutines = input.grokRoutines;
      // Slashy's reminder setup and owner-verified inbox senders (docs/slashy.md).
      if (kind === "slashy") context.slashy = true;
    }
    if (config.customerSupport && personOnly) context.customerSupport = {
      origin: new URL(config.publicBaseUrl).origin,
      send: request => sendCustomerSupport(config.customerSupport!, request),
      notifyTarget: () => customerSupportDesktop(context),
      authorize: async () => {
        const current = oauth && oauthSessions
          ? (await admitMcpOAuthBearer({ sessions: oauthSessions, token, resourcePath: resourceFor(rawPath)! }))
          : null;
        const person = oauth ? (current?.ok ? current.connection.access.principal : null)
          : provider ? (await desktopCredentials.resolve(token))?.principal : await store.authenticateAccessToken(token);
        if (!person || person.userId !== principal.userId || person.workspaceId !== workspace.id || person.organizationId !== workspace.organizationId
          || person.pendingHandoff || person.handoff) return false;
        if (!oauth && !provider && !person.scopes.includes("cli:auth")) return false;
        const member = await store.workspaceForUser(workspace.id, principal.userId);
        return member?.organizationId === workspace.organizationId;
      },
    };

    const server = buildMcpServer(context);
    const startedAt = Date.now();
    try {
      const transport = new WebStandardStreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      instrumentMcpTransport(transport, "shared-sessions");
      await server.connect(transport);
      const url = new URL(rawPath, site);
      const webResponse = await correlateMcpResponse(await transport.handleRequest(
        // The proof is gone from `body`; the transport never sees it.
        new Request(url, { method: "POST", headers, body: JSON.stringify(body) }),
        { parsedBody: body },
      ), "shared-sessions");
      const out: Record<string, string> = {};
      webResponse.headers.forEach((value, name) => { out[name] = value; });
      out["cache-control"] = "no-store";
      if (isInitialize(body)) out["mcp-session-id"] = typeof sessionId === "string" ? sessionId : randomUUID();
      let payload: Buffer = Buffer.from(await webResponse.arrayBuffer());
      if (!oauth && (desktopCall.required || desktopCall.provider !== undefined) && Array.isArray(body)) {
        payload = hideManagedActorsInBatch(body, payload);
        if (out["content-length"]) out["content-length"] = String(payload.length);
      }
      // Reads refused by input validation never reach the audited handler.
      await auditUnhandledReadCalls(context, body, startedAt);
      response.writeHead(webResponse.status, out);
      response.end(payload);
    } catch (error) {
      reportUnexpected(error, request, response, path);
      if (!response.headersSent) rpcError(response, 500, -32603, "Internal server error");
      else response.end();
    } finally {
      await server.close().catch(() => {});
    }
    return true;
  }

  return Object.assign(async function handle(request: IncomingMessage, response: ServerResponse, path: string, method: string): Promise<boolean> {
    if (!matches(path)) return false;
    response.setHeader("x-correlation-id", randomUUID());
    try {
      return await withMcpDiagnosticContext(response.getHeader("x-correlation-id") as string,
        () => handleRequest(request, response, path, method));
    } catch (error) {
      // Admission, membership and server construction failures used to escape
      // to the generic HTTP handler, losing the MCP error and its correlation.
      reportUnexpected(error, request, response, path);
      if (!response.headersSent) rpcError(response, 500, -32603, "The MCP service is temporarily unavailable. Please try again.");
      else response.end();
      return true;
    }
  }, {
    taskContext(principal: Principal, workspace: McpWorkspace, taskVisibility?: McpContext["taskVisibility"]): McpContext {
      return {
        ...(taskVisibility ? { taskVisibility } : {}),
        principal, workspace, role: workspace.role, authMode: "cli_login", origin: citationOrigin,
        approvalsPageEnabled: false, endpointUrl: config.publicBaseUrl, desktopCall: { required: false },
        launch: input.launch, members: async () => [], providers: async () => [],
        ...(input.launch && input.taskGithub ? { taskGithub: input.taskGithub } : {}),
        readHistory: async () => { throw new Error("History unavailable"); },
        relaycast: {
          listAgents: status => relaycast.listAgents(workspace.relaycastApiKey, status),
          listPresence: () => relaycast.listPresence(workspace.relaycastApiKey),
        },
        relay: { database: store.database, keyring: config.encryptionKeyring, client: relaycast,
          sessionId: principal.sessionId, relaycastPublicUrl: config.relaycastPublicUrl,
          relaygatePublicUrl: config.relaygatePublicUrl ?? undefined, gateClient, launchCheck, spawnMemoryPolicy: config.spawnMemoryPolicy },
      };
    },
  });
}
