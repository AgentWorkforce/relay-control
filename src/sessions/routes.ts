import { READ_INCOMPLETE_HEADER } from "./read-incomplete.js";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { SelfhostConfig } from "../config.js";
import { UpstreamError } from "../relayhistory.js";
import { readerKindOf } from "../session-read.js";
import { briefTitleOf, HARNESS_NAME, recordedSummary } from "./summary.js";
import { handleSessionAccessRoutes } from "./access-routes.js";
import type { ControlPlaneStore, Principal } from "../store.js";
import { AGENT_VALUE, agentPrefixTooShort, MAX_AGENT_LENGTH, selectAgent } from "./agent-query.js";
import {
  HistoryRefused,
  isRecord,
  nonEmptyString,
  openWorkspaceStream,
  readWorkspaceHistory as readHistory,
  UNSUPPORTED_BY_BACKEND,
  type HistoryIdentity,
  type HistoryRead,
} from "./history.js";

/**
 * Dashboard session reads: hosted-parity list, search, activity, output,
 * transcript (events + turns), timing, and subagent catalog. Every route is
 * workspace-scoped: the caller must be a member of the workspace named in the
 * path (checked by `workspaceAccess`), and RelayHistory is queried with that
 * workspace and must attest it (see ./history.ts).
 */

type WorkspaceAccess = (
  request: IncomingMessage,
  workspaceId: string,
) => Promise<{
  principal: Principal;
  workspace: { id: string; organizationId: string; role: Principal["role"] };
  /** The caller's raw access token; a credential, used only to key the read token cache. */
  token: string;
}>;

export type SessionRouteContext = {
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
  now?: () => Date;
  /** Usage page: a first-page search by a member of this organization (counts only). */
  onSearch?: (organizationId: string, userId: string) => void;
  /** Session access writes (./access-routes.ts): the JSON body, size-limited like neighbouring routes. */
  readBody?: () => Promise<Record<string, unknown>>;
  /** Session access writes: the same-origin check for a cookie-carried PATCH or POST. */
  originAllowed?: () => boolean;
  /** True when the request carries a bearer token rather than the dashboard cookie. */
  hasBearer?: () => boolean;
};

const PREFIX = /^\/api\/v1\/workspaces\/([^/]+)\/sessions(?:\/(.*))?$/;
/**
 * Cloud's path for one session's events, which Agent Relay Desktop calls
 * (`GET /api/v1/workspaces/:ws/reflex/sessions/:id/events`). Served here so a
 * self-hosted desktop reads transcripts the same way.
 */
const REFLEX_EVENTS = /^\/api\/v1\/workspaces\/([^/]+)\/reflex\/sessions\/([^/]+)\/events$/;
/** The same session's live stream, for Desktop and iPad. */
const REFLEX_LIVE = /^\/api\/v1\/workspaces\/([^/]+)\/reflex\/sessions\/([^/]+)\/live$/;
/** The same session's stored records, which Desktop continues it from on another computer. */
const REFLEX_RECORDS = /^\/api\/v1\/workspaces\/([^/]+)\/reflex\/sessions\/([^/]+)\/records$/;
const CONTROL = /[\u0000-\u001f\u007f]/u;
const DAY_MS = 86_400_000;
/** Most UTC days RelayHistory serves in one activity or output read. */
export const ACTIVITY_DAYS_PER_READ = 92;
const MAX_ACTIVITY_DAYS = 366;

type Rule = { max?: number; pattern?: RegExp; values?: readonly string[]; trim?: boolean };

/** Strict query validation: unknown or repeated parameters are rejected. */
function query(
  ctx: SessionRouteContext,
  rules: Record<string, Rule>,
  required: string[] = [],
): Record<string, string | undefined> {
  const params = ctx.url.searchParams;
  const result: Record<string, string | undefined> = {};
  for (const name of new Set(params.keys())) {
    const rule = rules[name];
    if (!rule || params.getAll(name).length !== 1) {
      throw ctx.httpError(400, "invalid_request", `Invalid session parameter: ${name}`);
    }
    const raw = params.get(name)!;
    const value = rule.trim === false ? raw : raw.trim();
    if (
      CONTROL.test(value) ||
      value.length > (rule.max ?? 512) ||
      (rule.pattern && value && !rule.pattern.test(value)) ||
      (rule.values && !rule.values.includes(value))
    ) {
      throw ctx.httpError(400, "invalid_request", `Invalid session parameter: ${name}`);
    }
    result[name] = value || undefined;
  }
  for (const name of required) {
    if (!result[name]) {
      throw ctx.httpError(400, "invalid_request", `${name} is required`);
    }
  }
  return result;
}

const ISO_TIME = /^\d{4}-\d{2}-\d{2}(?:T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)?$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

function instant(ctx: SessionRouteContext, value: string | undefined, name: string) {
  if (value === undefined) return undefined;
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) {
    throw ctx.httpError(400, "invalid_request", `${name} must be an ISO date or time`);
  }
  return new Date(parsed).toISOString();
}

function validDay(value: string | undefined): value is string {
  return !!value && DAY.test(value) && Number.isFinite(Date.parse(value)) &&
    new Date(value).toISOString().slice(0, 10) === value;
}

/** Inclusive [first, last] UTC days, at most 366 and never in the future. */
function dayRange(ctx: SessionRouteContext, first?: string, last?: string) {
  const today = (ctx.now?.() ?? new Date()).toISOString().slice(0, 10);
  if (!validDay(first) || !validDay(last) || first > last || last > today) {
    throw ctx.httpError(400, "invalid_request", "first and last must be valid UTC days up to today");
  }
  const length = Math.floor((Date.parse(last) - Date.parse(first)) / DAY_MS) + 1;
  if (length > MAX_ACTIVITY_DAYS) {
    throw ctx.httpError(400, "invalid_request", "Range is limited to 366 days");
  }
  return Array.from({ length }, (_, index) =>
    new Date(Date.parse(first) + index * DAY_MS).toISOString().slice(0, 10));
}

function windows(dates: string[], now: Date) {
  const result: Array<{ dates: string[]; since: string; until: string }> = [];
  for (let offset = 0; offset < dates.length; offset += ACTIVITY_DAYS_PER_READ) {
    const slice = dates.slice(offset, offset + ACTIVITY_DAYS_PER_READ);
    // `until` is inclusive: the last day's final millisecond, or now.
    const until = new Date(Math.min(
      Date.parse(slice[slice.length - 1]!) + DAY_MS - 1,
      now.getTime(),
    ));
    result.push({ dates: slice, since: `${slice[0]}T00:00:00.000Z`, until: until.toISOString() });
  }
  return result;
}

function isCount(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 0;
}

/**
 * The session backend answered 501 for a view (e.g. the self-host read API
 * container does not serve output metrics, or cannot answer a first page
 * exactly). Caught in `handleSessionRoutes` and answered as 501.
 */
class UnsupportedView extends Error {
  constructor(readonly reason: string) {
    super("The configured session backend does not serve this view");
  }
}

/** The backend refused an agent filter, such as a prefix that is too broad. */
class AgentFilterRejected extends Error {
  constructor(readonly code: string) {
    super("This agent filter was refused; try a more specific name");
  }
}

/** `readWorkspaceHistory`, with an upstream 501 turned into `UnsupportedView`. */
async function readWorkspaceHistory(...args: Parameters<typeof readHistory>) {
  const read = await readHistory(...args);
  if (read.status === "unsupported") throw new UnsupportedView(read.reason);
  if (read.status === "agent_rejected") throw new AgentFilterRejected(read.code);
  return read;
}

function upstreamShape(message: string): UpstreamError {
  return new UpstreamError("read", undefined, message);
}

/**
 * The session's cached brief title from a `/v1/sessions/titles` read, for the
 * summary route. A backend that does not serve titles for this workspace (501,
 * including a workspace off the read API's titles allowlist) or at all (404)
 * gives `null`, never a failed summary. A malformed or misattributed page is
 * an upstream failure, as every other read here.
 */
function sessionTitle(read: HistoryRead | null, source: string, sessionId: string): string | null {
  if (!read || read.status === "not_found" || read.status === "unsupported") return null;
  if (read.status !== "ok") throw upstreamShape("Session backend returned invalid brief titles");
  const title = briefTitleOf(read.body, source, sessionId);
  if (title === undefined) throw upstreamShape("Session backend returned invalid brief titles");
  return title;
}

function sessionPathId(ctx: SessionRouteContext, raw: string): string {
  let sessionId: string;
  try {
    sessionId = decodeURIComponent(raw).trim();
  } catch {
    throw ctx.httpError(400, "invalid_request", "Invalid session identity");
  }
  if (!sessionId || sessionId.length > 512 || CONTROL.test(sessionId)) {
    throw ctx.httpError(400, "invalid_request", "Invalid session identity");
  }
  return sessionId;
}

function identityOf(access: Awaited<ReturnType<WorkspaceAccess>>, request: IncomingMessage): HistoryIdentity {
  return {
    userId: access.principal.userId,
    organizationId: access.workspace.organizationId,
    workspaceId: access.workspace.id,
    role: access.workspace.role,
    callerToken: access.token,
    // Dashboard reads are browser (cookie) or device (bearer); MCP reads do
    // not come through these routes, so no marker is consulted here.
    readerKind: readerKindOf(request),
  };
}

function params(entries: Record<string, string | undefined>): URLSearchParams {
  const result = new URLSearchParams();
  for (const [name, value] of Object.entries(entries)) {
    if (value !== undefined && value !== "") result.set(name, value);
  }
  return result;
}

function sessionItem(value: unknown): Record<string, unknown> {
  if (!isRecord(value) || !nonEmptyString(value.sessionId) || !nonEmptyString(value.source)) {
    throw upstreamShape("RelayHistory returned an invalid session");
  }
  return {
    ...value,
    project: typeof value.projectId === "string" && value.projectId.trim()
      ? { name: value.projectId }
      : null,
  };
}

/**
 * relaygate's owning-group label for one session (`relaygate: {gid, label}`,
 * relaygate docs/contract.md "Group labels"), when the read API is relaygate
 * and the session's group has one. Only the two known fields pass; anything
 * else is dropped.
 */
function groupLabelOf(body: Record<string, unknown>): { relaygate?: { gid: number; label: string } } {
  const value = body.relaygate;
  if (!isRecord(value)) return {};
  const { gid, label } = value;
  if (!Number.isSafeInteger(gid) || (gid as number) < 0) return {};
  if (typeof label !== "string" || !/^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,22}[A-Za-z0-9._-])?$/.test(label)) return {};
  return { relaygate: { gid: gid as number, label } };
}

function eventItem(value: unknown): Record<string, unknown> {
  if (
    !isRecord(value) ||
    !nonEmptyString(value.eventId) ||
    typeof value.ts !== "string" ||
    !Number.isFinite(Date.parse(value.ts))
  ) {
    throw upstreamShape("RelayHistory returned an invalid event");
  }
  return value;
}

function cursorOf(body: Record<string, unknown>): string | null {
  return typeof body.nextCursor === "string" && body.nextCursor ? body.nextCursor : null;
}

/** Hosted citation path: `/dashboard/sessions/<id>?source=<source>`. */
export function citationPath(sessionId: string, source: string): string {
  return `/dashboard/sessions/${encodeURIComponent(sessionId)}?${new URLSearchParams({ source })}`;
}

const LIST_RULES: Record<string, Rule> = {
  q: { max: 500 },
  cursor: { max: 4_096 },
  metadata: { values: ["deferred"] },
  includeAgentName: { values: ["recorded"], trim: false },
  source: { max: 64 },
  project: { max: 512 },
  since: { max: 64, pattern: ISO_TIME },
  until: { max: 64, pattern: ISO_TIME },
  ranking: { values: ["hybrid"] },
  limit: { pattern: /^\d{1,2}$/ },
  agent: { max: MAX_AGENT_LENGTH, pattern: AGENT_VALUE },
  owner: { values: ["me"], trim: false },
};

const EVENTS_RULES: Record<string, Rule> = {
  source: { max: 512 },
  cursor: { max: 4_096 },
  order: { values: ["asc", "desc"] },
  limit: { pattern: /^\d{1,4}$/ },
};

const LIVE_RULES: Record<string, Rule> = {
  source: { max: 512 },
  cursor: { max: 8_192 },
};
/** A client that stops reading but stays connected is cut off, so it cannot hold a stream open. */
const LIVE_STALL_MS = 10_000;

/** Resolves true once the socket drained, false when it closed or stalled. */
function drained(response: ServerResponse): Promise<boolean> {
  return new Promise((resolve) => {
    const settle = (ok: boolean) => {
      clearTimeout(timer);
      response.off("drain", onDrain).off("close", onClose);
      resolve(ok);
    };
    const onDrain = () => settle(true);
    const onClose = () => settle(false);
    const timer = setTimeout(() => settle(false), LIVE_STALL_MS);
    response.on("drain", onDrain).on("close", onClose);
  });
}

/**
 * `GET .../sessions/:sessionId/live?source=`: the session's newest events as the
 * read API stores them, as server-sent events. Each connection lasts about 30
 * seconds and every reconnect comes back through `workspaceAccess`, so a removed
 * member stops receiving when the current one ends. A refusal keeps its status
 * and reason: the client then reads pages, as before this route.
 */
async function sessionLive(ctx: SessionRouteContext, workspaceId: string, sessionId: string): Promise<boolean> {
  const url = new URL(ctx.url);
  url.searchParams.delete("workspace");
  const input = query({ ...ctx, url }, LIVE_RULES, ["source"]);
  const access = await ctx.workspaceAccess(ctx.request, workspaceId);
  const { response } = ctx;
  const left = new AbortController();
  const onClose = () => left.abort();
  response.on("close", onClose);
  try {
    const opened = await openWorkspaceStream(
      ctx.config,
      identityOf(access, ctx.request),
      `/v1/sessions/${encodeURIComponent(sessionId)}/live`,
      params({ source: input.source, cursor: input.cursor, maxContent: "100000" }),
      left.signal,
    );
    if (!("body" in opened)) {
      if (opened.retryAfter) response.setHeader("Retry-After", opened.retryAfter);
      ctx.json(response, opened.status, {
        error: opened.status === 501 ? UNSUPPORTED_BY_BACKEND : opened.reason,
        reason: opened.reason,
        message: "The live stream is not available for this session.",
      }, true);
      return true;
    }
    const reader = opened.body.getReader();
    if (response.destroyed) {
      await reader.cancel().catch(() => {});
      return true;
    }
    response.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "private, no-store",
      "x-accel-buffering": "no",
      "x-content-type-options": "nosniff",
    });
    response.flushHeaders();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done || response.destroyed) break;
        if (!response.write(value) && !(await drained(response))) {
          response.destroy();
          break;
        }
      }
    } catch {
      // The upstream broke off mid-stream. The client resumes from its last cursor.
    } finally {
      await reader.cancel().catch(() => {});
      if (!response.writableEnded && !response.destroyed) response.end();
    }
    return true;
  } catch (error) {
    if (left.signal.aborted) return true;
    throw error;
  } finally {
    response.off("close", onClose);
  }
}

/** The read API gives itself 20 seconds for a page of up to 4 MiB of records; Desktop waits 30. */
const RECORDS_TIMEOUT_MS = 25_000;

/**
 * `GET .../reflex/sessions/:sessionId/records?source=`: one page of the session's
 * stored records, for continuing it on another computer. The read API answers only
 * the person who uploaded the session, by the identity this read is made with.
 */
async function reflexSessionRecords(ctx: SessionRouteContext, match: RegExpExecArray): Promise<boolean> {
  let workspaceId: string;
  try {
    workspaceId = decodeURIComponent(match[1]!);
  } catch {
    return false;
  }
  const sessionId = sessionPathId(ctx, match[2]!);
  const url = new URL(ctx.url);
  url.searchParams.delete("workspace");
  const input = query({ ...ctx, url }, LIVE_RULES, ["source"]);
  const access = await ctx.workspaceAccess(ctx.request, workspaceId);
  const read = await readHistory(
    ctx.config,
    identityOf(access, ctx.request),
    `/v1/sessions/${encodeURIComponent(sessionId)}/records`,
    params({ source: input.source, cursor: input.cursor }),
    // 429 passes through with its Retry-After, so Desktop backs off mid-download
    // instead of retrying a hard failure (hosted Cloud does the same, cloud#7175).
    { refusals: [403, 404, 409, 429, 501, 503], timeoutMs: RECORDS_TIMEOUT_MS },
  ).catch((error: unknown) => {
    if (error instanceof HistoryRefused) return error;
    throw error;
  });
  if (read instanceof HistoryRefused) {
    if (read.retryAfter) ctx.response.setHeader("Retry-After", read.retryAfter);
    ctx.json(ctx.response, read.status, {
      error: read.status === 501 ? UNSUPPORTED_BY_BACKEND : read.reason,
      reason: read.reason,
      message: "This session's records are not available.",
    }, true);
    return true;
  }
  const { records, nextCursor } = read.status === "ok" ? read.body : {};
  if (!Array.isArray(records) || !(nextCursor === null || nonEmptyString(nextCursor))) {
    throw new UpstreamError("read", 200, "RelayHistory returned invalid session records");
  }
  ctx.json(ctx.response, 200, { sessionId, records, nextCursor }, true);
  return true;
}

async function reflexSessionLive(ctx: SessionRouteContext, match: RegExpExecArray): Promise<boolean> {
  let workspaceId: string;
  try {
    workspaceId = decodeURIComponent(match[1]!);
  } catch {
    return false;
  }
  return sessionLive(ctx, workspaceId, sessionPathId(ctx, match[2]!));
}

function eventsLimit(ctx: SessionRouteContext, raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  const limit = Number(raw);
  if (limit < 1 || limit > 1_000) {
    throw ctx.httpError(400, "invalid_request", "limit must be between 1 and 1000");
  }
  return limit;
}

/** One page of a session's events, read for the caller's workspace only. */
async function readSessionEvents(
  ctx: SessionRouteContext,
  workspaceId: string,
  sessionId: string,
  upstream: Record<string, string | undefined>,
) {
  const access = await ctx.workspaceAccess(ctx.request, workspaceId);
  const read = await readWorkspaceHistory(
    ctx.config,
    identityOf(access, ctx.request),
    `/v1/sessions/${encodeURIComponent(sessionId)}/events`,
    params(upstream),
  );
  if (read.status !== "ok" || !Array.isArray(read.body.events)) {
    throw upstreamShape("RelayHistory returned invalid events");
  }
  return {
    access,
    events: read.body.events.map(eventItem),
    nextCursor: cursorOf(read.body),
    incomplete: read.body.incomplete as { reason: string } | undefined,
  };
}

/**
 * `GET .../reflex/sessions/:sessionId/events`, answered as Cloud's route does
 * (AgentWorkforce/cloud#6464): RelayHistory's `{sessionId, events, nextCursor}`,
 * events in the order requested, read for exactly the authorized workspace and
 * refused unless the page attests it. A caller's `workspace` selector is
 * discarded, never forwarded. `source` is optional here, as it is upstream,
 * but clients should send it: with it the read is exact for that source
 * rather than resolved from the session's newest copy.
 */
async function reflexSessionEvents(ctx: SessionRouteContext, match: RegExpExecArray): Promise<boolean> {
  let workspaceId: string;
  try {
    workspaceId = decodeURIComponent(match[1]!);
  } catch {
    return false;
  }
  const sessionId = sessionPathId(ctx, match[2]!);
  const url = new URL(ctx.url);
  url.searchParams.delete("workspace");
  const input = query({ ...ctx, url }, EVENTS_RULES);
  const limit = eventsLimit(ctx, input.limit);
  const page = await readSessionEvents(ctx, workspaceId, sessionId, {
    source: input.source,
    order: input.order,
    limit: limit === undefined ? undefined : String(limit),
    cursor: input.cursor,
  });
  ctx.json(ctx.response, 200, { sessionId, events: page.events, nextCursor: page.nextCursor }, true);
  return true;
}

export async function handleSessionRoutes(ctx: SessionRouteContext): Promise<boolean> {
  if (await handleSessionAccessRoutes(ctx)) return true;
  try {
    return await routeSessions(ctx);
  } catch (error) {
    if (error instanceof AgentFilterRejected) {
      ctx.json(ctx.response, 400, { error: error.code, message: error.message }, true);
      return true;
    }
    if (!(error instanceof UnsupportedView)) throw error;
    ctx.json(ctx.response, 501, {
      error: UNSUPPORTED_BY_BACKEND,
      reason: error.reason,
      message: error.message,
    }, true);
    return true;
  }
}

async function routeSessions(ctx: SessionRouteContext): Promise<boolean> {
  const reflex = REFLEX_EVENTS.exec(ctx.path);
  if (reflex && ctx.method === "GET") return reflexSessionEvents(ctx, reflex);
  const reflexLive = REFLEX_LIVE.exec(ctx.path);
  if (reflexLive && ctx.method === "GET") return reflexSessionLive(ctx, reflexLive);
  const reflexRecords = REFLEX_RECORDS.exec(ctx.path);
  if (reflexRecords && ctx.method === "GET") return reflexSessionRecords(ctx, reflexRecords);
  const match = PREFIX.exec(ctx.path);
  if (!match || ctx.method !== "GET") return false;
  let workspaceId: string;
  try {
    workspaceId = decodeURIComponent(match[1]!);
  } catch {
    return false;
  }
  const rest = match[2];
  const segments = rest === undefined ? [] : rest.split("/");
  const send = (body: unknown) => ctx.json(ctx.response, 200, body, true);
  const now = ctx.now?.() ?? new Date();

  // GET .../sessions
  if (segments.length === 0) {
    const input = query(ctx, LIST_RULES);
    if (input.limit !== undefined && input.ranking !== "hybrid") {
      throw ctx.httpError(400, "invalid_request", "limit requires ranking=hybrid");
    }
    const limit = input.limit === undefined ? undefined : Number(input.limit);
    if (limit !== undefined && (limit < 1 || limit > 25)) {
      throw ctx.httpError(400, "invalid_request", "limit must be between 1 and 25");
    }
    if (input.ranking === "hybrid" && (input.q?.length ?? 0) < 2) {
      throw ctx.httpError(400, "invalid_request", "ranking=hybrid requires q");
    }
    const since = instant(ctx, input.since, "since");
    const until = instant(ctx, input.until, "until");
    const access = await ctx.workspaceAccess(ctx.request, workspaceId);
    // The directory has a bounded substring filter, not the dashboard's
    // exact project-id filter. Narrow there first, then retain only exact
    // ids below, preserving the directory cursor even on an empty page.
    if (input.project && input.project.length > 200) throw new UnsupportedView("param_project");
    if (input.includeAgentName && !ctx.config.sessionReadApi) {
      throw new UnsupportedView("param_includeAgentName");
    }
    const { agent, ignored, text } = selectAgent(input.agent, input.q, Boolean(ctx.config.sessionSearchAgentTokens));
    if (agent && agent.length > MAX_AGENT_LENGTH) {
      throw ctx.httpError(400, "invalid_request", "Invalid session parameter: agent");
    }
    if (agent && agentPrefixTooShort(agent)) {
      throw ctx.httpError(400, "agent_prefix_too_short", "An agent prefix needs at least 3 letters or digits");
    }
    // The backend cannot combine these, and narrowing a page here would hide matches.
    if (agent && (text || input.ranking)) throw new UnsupportedView("agent_with_text");
    if (input.q && !input.cursor) ctx.onSearch?.(access.workspace.organizationId, access.principal.userId);
    const read = await readWorkspaceHistory(ctx.config, identityOf(access, ctx.request), "/v1/sessions", params({
      limit: String(limit ?? 50),
      q: agent ? undefined : input.q,
      agent,
      cursor: input.cursor,
      source: input.source,
      projectContains: input.project,
      // The directory filters last activity, unlike event reads, and uses
      // different parameter names. `until` is inclusive on the dashboard;
      // lastTsBefore is exclusive on the reader (timestamps here are ms).
      lastTsAfter: since,
      lastTsBefore: until ? new Date(Date.parse(until) + 1).toISOString() : undefined,
      includeAgentName: input.includeAgentName,
      // Always the signed-in person: a caller cannot name someone else.
      user: input.owner ? access.principal.userId : undefined,
      ...(input.ranking ? { search: "hybrid" } : {}),
    }), { agentFilter: Boolean(agent) });
    // An older backend matches `foo*` literally, so its page is not a prefix result.
    if (read.status === "ok" && agent?.endsWith("*") && read.agentMatch !== "prefix") {
      throw new UnsupportedView("agent_prefix_not_supported");
    }
    if (read.status !== "ok" || !Array.isArray(read.body.sessions)) {
      throw upstreamShape("RelayHistory returned an invalid session page");
    }
    const items = read.body.sessions.map(sessionItem)
      .filter(item => !input.project || item.projectId === input.project)
      .map((item) =>
      input.ranking ? { ...item, sessionURL: citationPath(String(item.sessionId), String(item.source)) } : item);
    const incomplete = read.body.incomplete as { reason: string } | undefined;
    const members = await workspaceMembers(ctx, access.workspace.organizationId);
    if (incomplete) ctx.response.setHeader(READ_INCOMPLETE_HEADER, incomplete.reason);
    send({
      items,
      members,
      nextCursor: cursorOf(read.body),
      error: false,
      now: now.toISOString(),
      ...(input.ranking ? { ranking: "hybrid" } : {}),
      ...(agent ? { agent, ignoredAgents: ignored, agentMatch: read.agentMatch } : {}),
      ...(incomplete ? { incomplete } : {}),
    });
    return true;
  }

  // GET .../sessions/members — member display names without a History read,
  // for a dashboard that lists sessions straight from the read API.
  if (segments.length === 1 && segments[0] === "members") {
    query(ctx, {});
    const access = await ctx.workspaceAccess(ctx.request, workspaceId);
    send({ members: await workspaceMembers(ctx, access.workspace.organizationId) });
    return true;
  }

  // GET .../sessions/activity?first&last[&q]
  if (segments.length === 1 && segments[0] === "activity") {
    const input = query(ctx, { first: {}, last: {}, q: { max: 500 } }, ["first", "last"]);
    const dates = dayRange(ctx, input.first, input.last);
    const access = await ctx.workspaceAccess(ctx.request, workspaceId);
    const days: Array<{ date: string; conversations: number; bySource: Record<string, number> }> = [];
    for (const window of windows(dates, now)) {
      const read = await readWorkspaceHistory(ctx.config, identityOf(access, ctx.request), "/v1/sessions/activity",
        params({ since: window.since, until: window.until, q: input.q }));
      const rows = read.status === "ok" && Array.isArray(read.body.days) ? read.body.days : null;
      if (!rows || rows.length !== window.dates.length) {
        throw upstreamShape("RelayHistory returned an invalid activity window");
      }
      rows.forEach((value, index) => {
        if (
          !isRecord(value) || value.date !== window.dates[index] || !isCount(value.total) ||
          !isRecord(value.bySource)
        ) {
          throw upstreamShape("RelayHistory returned an invalid activity day");
        }
        const bySource: Record<string, number> = {};
        let sum = 0;
        for (const [source, count] of Object.entries(value.bySource)) {
          if (!isCount(count)) throw upstreamShape("RelayHistory returned an invalid activity count");
          if (count === 0) continue;
          bySource[source] = count;
          sum += count;
        }
        if (sum !== value.total) throw upstreamShape("RelayHistory returned inconsistent activity");
        days.push({ date: window.dates[index]!, conversations: value.total, bySource });
      });
    }
    send({ days });
    return true;
  }

  // GET .../sessions/output?first&last (RelayHistory >= session output metrics)
  if (segments.length === 1 && segments[0] === "output") {
    const input = query(ctx, { first: {}, last: {} }, ["first", "last"]);
    const dates = dayRange(ctx, input.first, input.last);
    const access = await ctx.workspaceAccess(ctx.request, workspaceId);
    const totals = {
      agentMessages: 0,
      commits: 0,
      linesAdded: 0,
      linesRemoved: 0,
      commitsWithoutLineCounts: 0,
    };
    for (const window of windows(dates, now)) {
      const read = await readWorkspaceHistory(ctx.config, identityOf(access, ctx.request), "/v1/sessions/output",
        params({ since: window.since, until: window.until }), { allowNotFound: true });
      if (read.status === "not_found") {
        // Older RelayHistory builds do not serve output metrics.
        send({ output: null, unsupported: true });
        return true;
      }
      const output = isRecord(read.body.output) ? read.body.output : read.body;
      for (const key of Object.keys(totals) as Array<keyof typeof totals>) {
        const value = output[key];
        if (value === undefined || value === null) continue;
        if (!isCount(value)) throw upstreamShape("RelayHistory returned invalid output metrics");
        totals[key] += value;
      }
    }
    send({ output: totals });
    return true;
  }

  // GET .../sessions/search?q[&source&project&since&until&cursor&limit]
  if (segments.length === 1 && segments[0] === "search") {
    const input = query(ctx, {
      q: { max: 500 },
      source: { max: 64 },
      project: { max: 512 },
      since: { max: 64, pattern: ISO_TIME },
      until: { max: 64, pattern: ISO_TIME },
      cursor: { max: 4_096 },
      limit: { pattern: /^\d{1,2}$/ },
    }, ["q"]);
    // Transcript search has no agent filter; refuse rather than search for "@name".
    if (selectAgent(undefined, input.q, Boolean(ctx.config.sessionSearchAgentTokens)).agent) {
      throw new UnsupportedView("agent_filter_not_on_search");
    }
    const limit = input.limit === undefined ? 25 : Number(input.limit);
    if (limit < 1 || limit > 50) {
      throw ctx.httpError(400, "invalid_request", "limit must be between 1 and 50");
    }
    const since = instant(ctx, input.since, "since");
    const until = instant(ctx, input.until, "until");
    const access = await ctx.workspaceAccess(ctx.request, workspaceId);
    if (!input.cursor) ctx.onSearch?.(access.workspace.organizationId, access.principal.userId);
    const read = await readWorkspaceHistory(ctx.config, identityOf(access, ctx.request), "/v1/events", params({
      q: input.q,
      limit: String(limit),
      order: "desc",
      maxContent: "600",
      source: input.source,
      project: input.project,
      since,
      until,
      cursor: input.cursor,
    }));
    if (read.status !== "ok" || !Array.isArray(read.body.events)) {
      throw upstreamShape("RelayHistory returned an invalid search page");
    }
    const matches = read.body.events.map(eventItem).map((event) => ({
      ...event,
      citationPath: nonEmptyString(event.sessionId) && nonEmptyString(event.source)
        ? citationPath(event.sessionId, event.source)
        : null,
    }));
    // readWorkspaceHistory validates and redacts coverage before any response shaping.
    const incomplete = read.body.incomplete as { reason: string } | undefined;
    const members = await workspaceMembers(ctx, access.workspace.organizationId);
    if (incomplete) ctx.response.setHeader(READ_INCOMPLETE_HEADER, incomplete.reason);
    send({
      matches,
      members,
      nextCursor: cursorOf(read.body),
      ...(incomplete ? { incomplete } : {}),
    });
    return true;
  }

  // GET .../sessions/:sessionId/{events|live|turns|summary|timing|catalog}?source=
  if (segments.length === 2) {
    const sessionId = sessionPathId(ctx, segments[0]!);
    const resource = segments[1];
    if (resource === "live") return sessionLive(ctx, workspaceId, sessionId);
    if (resource === "summary") {
      const input = query(ctx, { source: { max: 512 }, kind: { values: ["short"] } }, ["source"]);
      const access = await ctx.workspaceAccess(ctx.request, workspaceId);
      const identity = identityOf(access, ctx.request);
      const source = input.source!;
      // The title read runs beside the summary read; the summary's outcome is
      // decided first, so a summary answers exactly as it did without a title.
      const [summaryRead, titleRead] = await Promise.allSettled([
        readWorkspaceHistory(
          ctx.config,
          identity,
          `/v1/sessions/${encodeURIComponent(sessionId)}/summary`,
          params({ source, kind: input.kind ?? "short" }),
          { allowNotFound: true },
        ),
        // A source that is not a harness name has no titles key.
        HARNESS_NAME.test(source)
          ? readHistory(ctx.config, identity, "/v1/sessions/titles", params({ key: `${source}:${sessionId}` }), {
            allowNotFound: true,
          })
          : Promise.resolve(null),
      ]);
      if (summaryRead.status === "rejected") throw summaryRead.reason;
      const read = summaryRead.value;
      const summary = read.status === "not_found"
        ? { status: "empty" as const, kind: "short" as const, state: null }
        : recordedSummary(read.body);
      if (!summary) throw upstreamShape("Session backend returned an invalid recorded summary");
      if (titleRead.status === "rejected") throw titleRead.reason;
      send({ summary, title: sessionTitle(titleRead.value, source, sessionId) });
      return true;
    }
    if (resource === "events") {
      const input = query(ctx, EVENTS_RULES, ["source"]);
      const limit = eventsLimit(ctx, input.limit) ?? 1_000;
      const order = input.order ?? "asc";
      const page = await readSessionEvents(ctx, workspaceId, sessionId, {
        source: input.source,
        order,
        limit: String(limit),
        maxContent: "100000",
        includeMessageId: "true",
        cursor: input.cursor,
      });
      const events = page.events.sort((left, right) => {
        const byTime = Date.parse(String(left.ts)) - Date.parse(String(right.ts));
        return byTime || String(left.eventId).localeCompare(String(right.eventId));
      });
      const members = await workspaceMembers(ctx, page.access.workspace.organizationId);
      if (page.incomplete) ctx.response.setHeader(READ_INCOMPLETE_HEADER, page.incomplete.reason);
      send({
        events,
        ...(page.incomplete ? { incomplete: page.incomplete } : {}),
        members,
        nextCursor: page.nextCursor,
        error: false,
      });
      return true;
    }
    if (resource === "turns") {
      const input = query(ctx, { source: { max: 512 }, cursor: { max: 4_096 } }, ["source"]);
      const access = await ctx.workspaceAccess(ctx.request, workspaceId);
      const read = await readWorkspaceHistory(
        ctx.config,
        identityOf(access, ctx.request),
        `/v1/sessions/${encodeURIComponent(sessionId)}/turns`,
        params({ source: input.source, cursor: input.cursor }),
      );
      if (read.status !== "ok" || !Array.isArray(read.body.turns)) {
        throw upstreamShape("RelayHistory returned invalid turns");
      }
      const turns = read.body.turns.filter((turn) =>
        isRecord(turn) && nonEmptyString(turn.id) && typeof turn.ts === "string" &&
        Number.isFinite(Date.parse(turn.ts)));
      send({ turns, nextCursor: cursorOf(read.body) });
      return true;
    }
    if (resource === "timing") {
      const input = query(ctx, { source: { max: 512 } }, ["source"]);
      const access = await ctx.workspaceAccess(ctx.request, workspaceId);
      const read = await readWorkspaceHistory(
        ctx.config,
        identityOf(access, ctx.request),
        `/v1/sessions/${encodeURIComponent(sessionId)}/timing`,
        params({ source: input.source }),
        { allowNotFound: true },
      );
      if (read.status === "not_found") {
        send({ timing: null });
        return true;
      }
      const body = read.body;
      const timestamp = (value: unknown) =>
        value === null || (typeof value === "string" && Number.isFinite(Date.parse(value)));
      const duration = (value: unknown) =>
        value === null || (typeof value === "number" && Number.isFinite(value) && value >= 0);
      if (
        body.sessionId !== sessionId || body.source !== input.source ||
        !timestamp(body.startedAt) || !timestamp(body.lastActionAt) ||
        !duration(body.workMs) || !duration(body.waitingMs)
      ) {
        throw upstreamShape("RelayHistory returned invalid timing");
      }
      const { correlationId: _correlationId, ...timing } = body;
      void _correlationId;
      send({ timing });
      return true;
    }
    if (resource === "catalog") {
      const input = query(ctx, { source: { max: 512 } }, ["source"]);
      const access = await ctx.workspaceAccess(ctx.request, workspaceId);
      const read = await readWorkspaceHistory(
        ctx.config,
        identityOf(access, ctx.request),
        `/v1/sessions/${encodeURIComponent(sessionId)}/catalog`,
        params({ source: input.source }),
        { allowNotFound: true },
      );
      if (read.status === "not_found") {
        send({ catalog: null, parents: [], children: [], commitLinks: [], truncated: false });
        return true;
      }
      const body = read.body;
      if (body.workspaceId !== undefined && body.workspaceId !== access.workspace.id) {
        throw upstreamShape("RelayHistory catalog belongs to another workspace");
      }
      const list = (value: unknown) => Array.isArray(value) ? value.filter(isRecord) : [];
      send({
        catalog: isRecord(body.catalog) ? body.catalog : null,
        parents: list(body.parents),
        children: list(body.children),
        commitLinks: list(body.commitLinks),
        truncated: body.truncated === true,
        ...groupLabelOf(body),
      });
      return true;
    }
  }
  return false;
}

/** Display names for session attribution; organization members only. */
async function workspaceMembers(ctx: SessionRouteContext, organizationId: string) {
  const rows = await ctx.store.listMemberships(organizationId);
  return rows.flatMap((row) =>
    typeof row.userId === "string"
      ? [{ id: row.userId, name: typeof row.name === "string" ? row.name : null }]
      : []);
}
