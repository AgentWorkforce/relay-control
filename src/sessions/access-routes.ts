import { configForOrganization } from "./gated-organizations.js";
import { syncedGroupIds, workspaceAudienceSettings } from "../teams/directory-sync.js";
import { parseAudience, setSessionAudience, type AudienceFailure, type AudienceResult } from "./audience.js";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { SelfhostConfig } from "../config.js";
import { readerKindOf } from "../session-read.js";
import type { ControlPlaneStore, Principal } from "../store.js";
import {
  ACCESS_MESSAGES,
  accessAdministratorProbe,
  accessHistory,
  confirmsAccessAdministrator,
  getAccessCard,
  resetAccess,
  sessionAccessConfigured,
  setAccess,
  type AccessDeps,
  type AccessFailure,
  type AccessResult,
} from "./access.js";
import {
  listSessionGroups,
  publishedDirectoryVersion,
  publishWorkspaceDirectory,
  shareSessionWithGroup,
  unshareSessionFromGroup,
  workspaceDirectory,
  type GroupShareResult,
} from "./group-share.js";
import { accessViaDashboardReader, type HistoryIdentity } from "./history.js";
import { fencedTransport } from "./audience-fence.js";

/**
 * Dashboard session access routes (docs/sessions-read-api.md, "Session
 * access"):
 *
 *   GET    /api/v1/workspaces/:ws/sessions/:id/access
 *   PATCH  /api/v1/workspaces/:ws/sessions/:id/access
 *   POST   /api/v1/workspaces/:ws/sessions/:id/access/reset
 *   GET    /api/v1/workspaces/:ws/sessions/:id/access/history
 *   GET    /api/v1/workspaces/:ws/sessions/:id/access/groups
 *   POST   /api/v1/workspaces/:ws/sessions/:id/access/groups
 *   DELETE /api/v1/workspaces/:ws/sessions/:id/access/groups
 *
 * Same authentication as the dashboard session reads (workspace member, user
 * token or the dashboard cookie), plus the same-origin check on a cookie
 * PATCH or POST. relaygate decides who administers access; Control resolves
 * emails to members and forwards with the caller's own read token (reader
 * kind `browser` for the cookie, `device` for a bearer). Nothing is stored.
 */

const ACCESS_PATH = /^\/api\/v1\/workspaces\/([^/]+)\/sessions\/([^/]+)\/access(?:\/(reset|history|groups|audience))?$/;
const CONTROL = /[\u0000-\u001f\u007f]/u;
const COUNTER = /^\d{1,10}$/;

type WorkspaceAccess = (
  request: IncomingMessage,
  workspaceId: string,
) => Promise<{
  principal: Principal;
  workspace: { id: string; organizationId: string; role: Principal["role"] };
  token: string;
}>;

export type AccessRouteContext = {
  method: string;
  path: string;
  url: URL;
  request: IncomingMessage;
  response: ServerResponse;
  config: SelfhostConfig;
  store: ControlPlaneStore;
  workspaceAccess: WorkspaceAccess;
  httpError: (status: number, code: string, message: string) => Error;
  json: (response: ServerResponse, status: number, body: unknown, noStore?: boolean) => void;
  /** The JSON body, with the same size limit as the neighbouring routes. */
  readBody?: () => Promise<Record<string, unknown>>;
  /** The same-origin check for a cookie-carried write. */
  originAllowed?: () => boolean;
  /** True when the request carries a bearer token rather than the cookie. */
  hasBearer?: () => boolean;
};

/** HTTP status and error code for every failure outcome. */
export const ACCESS_HTTP: Record<AccessFailure["outcome"], { status: number; error: string }> = {
  not_found: { status: 404, error: "not_found" },
  not_access_admin: { status: 403, error: "not_access_admin" },
  conflict: { status: 409, error: "conflict" },
  directory_stale: { status: 409, error: "directory_stale" },
  directory_expired: { status: 409, error: "directory_expired" },
  unknown_members: { status: 400, error: "unknown_members" },
  invalid_request: { status: 400, error: "invalid_request" },
  unavailable: { status: 503, error: "session_access_unavailable" },
  // Distinct from 503: the change may have applied. Read the access again.
  outcome_unknown: { status: 504, error: "session_access_outcome_unknown" },
  not_configured: { status: 404, error: "session_access_not_configured" },
};

function failureBody(result: AccessFailure): Record<string, unknown> {
  const body: Record<string, unknown> = { error: ACCESS_HTTP[result.outcome].error, message: result.message };
  if (result.outcome === "conflict") body.currentVersion = result.currentVersion;
  if (result.outcome === "directory_stale" || result.outcome === "directory_expired") body.directoryVersion = result.directoryVersion;
  if (result.outcome === "unknown_members") body.emails = result.emails;
  return body;
}

function replyAudience(ctx: AccessRouteContext, result: AudienceResult | AudienceFailure): void {
  if (result.outcome === "ok") {
    ctx.json(ctx.response, 200, { access: result.value }, true);
    return;
  }
  if (result.outcome === "not_in_team") {
    ctx.json(ctx.response, 403, { error: "not_in_team", message: result.message, teamIds: result.teamIds }, true);
    return;
  }
  if (result.outcome === "unknown_team") {
    ctx.json(ctx.response, 404, { error: "unknown_team", message: result.message, teamIds: result.teamIds }, true);
    return;
  }
  if (result.outcome === "team_sync_off") {
    ctx.json(ctx.response, 409, { error: "team_sync_off", message: result.message }, true);
    return;
  }
  replyGroup(ctx, result);
}

function replyGroup(ctx: AccessRouteContext, result: GroupShareResult): void {
  if (result.outcome === "ok") {
    ctx.json(ctx.response, 200, result.value, true);
    return;
  }
  if (result.outcome === "directory_stale") {
    ctx.json(ctx.response, 409, {
      error: "directory_stale", message: result.message, directoryVersion: result.directoryVersion,
    }, true);
    return;
  }
  if (result.outcome === "unknown_group" || result.outcome === "group_directory_unavailable") {
    ctx.json(ctx.response, 404, { error: result.outcome, message: result.message }, true);
    return;
  }
  if (result.outcome === "directory_unavailable") {
    ctx.json(ctx.response, 503, { error: result.outcome, message: result.message }, true);
    return;
  }
  reply(ctx, result, (value) => value);
}

function reply<T>(ctx: AccessRouteContext, result: AccessResult<T>, render: (value: T) => unknown): void {
  if (result.outcome === "ok") {
    ctx.json(ctx.response, 200, render(result.value), true);
    return;
  }
  ctx.json(ctx.response, ACCESS_HTTP[result.outcome].status, failureBody(result), true);
}

function decoded(ctx: AccessRouteContext, raw: string): string {
  let value: string;
  try {
    value = decodeURIComponent(raw);
  } catch {
    throw ctx.httpError(400, "invalid_request", "Invalid session identity");
  }
  if (!value || value.length > 512 || CONTROL.test(value)) {
    throw ctx.httpError(400, "invalid_request", "Invalid session identity");
  }
  return value;
}

/** `after` and `limit` only, each at most once, as non-negative integers. */
function historyQuery(ctx: AccessRouteContext): { after?: number; limit?: number } {
  const params = ctx.url.searchParams;
  const result: { after?: number; limit?: number } = {};
  for (const name of new Set(params.keys())) {
    const value = params.get(name) ?? "";
    if ((name !== "after" && name !== "limit") || params.getAll(name).length !== 1 || !COUNTER.test(value)) {
      throw ctx.httpError(400, "invalid_request", `Invalid session parameter: ${name}`);
    }
    result[name as "after" | "limit"] = Number(value);
  }
  return result;
}

/** Returns false when the path is not a session access route. */
export async function handleSessionAccessRoutes(ctx: AccessRouteContext): Promise<boolean> {
  const match = ACCESS_PATH.exec(ctx.path);
  if (!match) return false;
  const action = match[3] as "reset" | "history" | "groups" | "audience" | undefined;
  const allowed = action === "reset" ? ["POST"] : action === "history" ? ["GET"] : action === "groups" ? ["GET", "POST", "DELETE"]
    : action === "audience" ? ["PUT"] : ["GET", "PATCH"];
  if (!allowed.includes(ctx.method)) return false;
  let workspaceId: string;
  try {
    workspaceId = decodeURIComponent(match[1]!);
  } catch {
    return false;
  }
  const write = ctx.method !== "GET";
  const access = await ctx.workspaceAccess(ctx.request, workspaceId);
  // A cookie-carried write must come from an allowed origin. Fail closed when
  // the app did not supply the check.
  const bearerCall = ctx.hasBearer?.() ?? false;
  if (write && !bearerCall && !(ctx.originAllowed?.() ?? false)) {
    throw ctx.httpError(403, "csrf_rejected", "Cross-origin request refused");
  }
  if (access.principal.pendingHandoff) {
    throw ctx.httpError(403, "handoff_not_exchanged", "Exchange the sign-in handoff first");
  }
  if (!access.principal.scopes.includes("rth:read")) {
    throw ctx.httpError(403, "forbidden", "Session access requires rth:read");
  }
  const config = configForOrganization(ctx.config, access.workspace.organizationId);
  if (!sessionAccessConfigured(config) || !config.relayhistoryUrl) {
    throw ctx.httpError(404, ACCESS_HTTP.not_configured.error, "Session access management is not configured");
  }
  const sessionId = decoded(ctx, match[2]!);
  const identity: HistoryIdentity = {
    userId: access.principal.userId,
    organizationId: access.workspace.organizationId,
    workspaceId: access.workspace.id,
    role: access.workspace.role,
    callerToken: access.token,
    readerKind: readerKindOf(ctx.request),
  };
  const store = ctx.store;
  const deps: AccessDeps = {
    // With the default-audience ledger on, every write commits its fence first (audience-fence.ts).
    send: config.sessionAudience
      ? fencedTransport({ db: store.database, orgId: access.workspace.organizationId, workspaceId: access.workspace.id, userId: access.principal.userId },
        (request) => accessViaDashboardReader(config, identity, request))
      : (request) => accessViaDashboardReader(config, identity, request),
    members: async () => (await store.listMemberships(access.workspace.organizationId)).flatMap((row) =>
      typeof row.userId === "string" && typeof row.email === "string"
        ? [{
          userId: row.userId,
          email: row.email,
          name: typeof row.name === "string" && row.name.trim() ? row.name : null,
        }]
        : []),
  };

  if (action === "groups") {
    const shareDeps = {
      ...deps,
      snapshot: () => workspaceDirectory(store.database, access.workspace.id).snapshot(),
      publish: (snapshot: Parameters<typeof publishWorkspaceDirectory>[1]) => publishWorkspaceDirectory(config, snapshot),
      groupNames: () => workspaceDirectory(store.database, access.workspace.id).groupNames(),
    };
    if (ctx.method === "GET") {
      replyGroup(ctx, await listSessionGroups(shareDeps, sessionId));
      return true;
    }
    if (!ctx.readBody) throw ctx.httpError(400, "invalid_request", "Body required");
    const body = await ctx.readBody();
    // A team's group is shared through the audience call, which checks the caller is in the team.
    if (ctx.method === "POST" && typeof body.groupId === "string" &&
        (await syncedGroupIds(store.database, access.workspace.id)).has(body.groupId.toLowerCase())) {
      ctx.json(ctx.response, 409, { error: "group_managed_by_team", message: "Share with a team by choosing it as the session audience" }, true);
      return true;
    }
    replyGroup(ctx, ctx.method === "POST"
      ? await shareSessionWithGroup(shareDeps, sessionId, body)
      : await unshareSessionFromGroup(shareDeps, sessionId, body));
    return true;
  }
  if (action === "audience") {
    if (!ctx.readBody) throw ctx.httpError(400, "invalid_request", "Body required");
    const request = parseAudience(await ctx.readBody());
    if ("outcome" in request) {
      replyAudience(ctx, request);
      return true;
    }
    replyAudience(ctx, await setSessionAudience({
      ...deps,
      snapshot: () => workspaceDirectory(store.database, access.workspace.id).snapshot(),
      publish: (snapshot: Parameters<typeof publishWorkspaceDirectory>[1]) => publishWorkspaceDirectory(config, snapshot),
      db: store.database,
      workspaceId: access.workspace.id,
      userId: access.principal.userId,
    }, sessionId, request));
    return true;
  }
  if (action === "history") {
    const input = historyQuery(ctx);
    reply(ctx, await accessHistory(deps, sessionId, input), (value) => value);
    return true;
  }
  if (action === "reset") {
    if (!ctx.readBody) throw ctx.httpError(400, "invalid_request", "Body required");
    const body = await ctx.readBody();
    reply(ctx, await resetAccess({
      ...deps,
      scopedWorkspace: async () => (await workspaceAudienceSettings(store.database, access.workspace.id)).teamSync,
    }, sessionId, {
      reason: body.reason,
      ...("expectedVersion" in body ? { expectedVersion: body.expectedVersion } : {}),
    }), (policy) => ({ access: policy }));
    return true;
  }
  if (ctx.method === "PATCH") {
    if (!ctx.readBody) throw ctx.httpError(400, "invalid_request", "Body required");
    const body = await ctx.readBody();
    const known = new Set(["mode", "members", "groups", "label", "reason", "expectedVersion"]);
    const unknown = Object.keys(body).find((key) => !known.has(key));
    if (unknown !== undefined) throw ctx.httpError(400, "invalid_request", `Unknown field: ${unknown.slice(0, 64)}`);
    // The raw change may only narrow group reads in a team-scoped workspace.
    // For anyone but a confirmed session access administrator it names the
    // caller's authenticated workspace and the directory version just
    // published, never values from the client: relaygate lets the session
    // owner and a workspace owner or admin (a narrower) write only with both.
    // An administrator's change names neither, so it binds the session to no
    // workspace. Like the Private audience, a workspace without a directory
    // gets an empty one.
    const directory = workspaceDirectory(store.database, access.workspace.id);
    reply(ctx, await setAccess({
      ...deps,
      scopedWorkspace: async () => (await workspaceAudienceSettings(store.database, access.workspace.id)).teamSync,
      directory: async (id) => {
        // An answer that is not a confirmation is not an administrator, so the
        // change names the workspace. No answer (lost, not sent, 401 or 5xx)
        // is unavailable: naming it then could bind an administrator's session
        // during an outage, and that binding does not come undone.
        const probe = await deps.send(accessAdministratorProbe(id)).catch(() => ({ kind: "lost" as const }));
        if (probe.kind !== "response" || probe.status === 401 || probe.status >= 500) {
          return { outcome: "unavailable", message: ACCESS_MESSAGES.unavailable };
        }
        if (confirmsAccessAdministrator(probe.status, probe.body, id)) return null;
        return publishedDirectoryVersion({
          snapshot: async () => {
            await directory.enable();
            return directory.snapshot();
          },
          publish: (snapshot) => publishWorkspaceDirectory(config, snapshot),
        }, access.workspace.id);
      },
    }, sessionId, body), (policy) => ({ access: policy }));
    return true;
  }
  // The card says what the caller may do (viewer), so the dashboard offers only that.
  reply(ctx, await getAccessCard(deps, sessionId), (card) => ({ access: card.access, viewer: card.viewer }));
  return true;
}
