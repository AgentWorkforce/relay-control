import { audienceEngineConfig, configForOrganization } from "./gated-organizations.js";
import { normalizeReadIncomplete, READ_INCOMPLETE_HEADER } from "./read-incomplete.js";
import { createHash } from "node:crypto";
import { DEFAULT_SESSION_READ_TIMEOUT_MS, type SelfhostConfig } from "../config.js";
import type { Principal } from "../store.js";
import { ReadCursorExpiredError, UpstreamError } from "../relayhistory.js";
import { HISTORY_UNAVAILABLE, readSessionRefusalCode, requestReadSession, SessionReadError, type ReaderKind } from "../session-read.js";
import type { AccessReply, AccessRequest } from "./access.js";

/**
 * Workspace-scoped History reads for the dashboard sessions views, served by
 * the sessions pipeline read API.
 *
 * Isolation rules (mirroring Cloud's `rejectHistoryResponse`):
 * - every read uses a `rth:read` session minted for exactly one
 *   {user, organization, workspace} triple, after the caller has passed the
 *   control plane's membership check;
 * - every upstream query carries `workspace=<authorized workspace>`, which
 *   the read API requires to equal the token's workspace (403 otherwise);
 * - every accepted response must attest the same workspace through
 *   `X-Relayhistory-Workspace-Id`. A missing or different header is treated
 *   as an upstream failure, so an org-wide read can never reach the browser.
 */
export const WORKSPACE_ATTESTATION_HEADER = "x-relayhistory-workspace-id";

export type HistoryIdentity = {
  userId: string;
  organizationId: string;
  workspaceId: string;
  /** The caller's live organization role, as authorized on this request. */
  role: Principal["role"];
  /**
   * The caller's raw relaycontrol access token. It is a credential and is only
   * ever used as a cache key through its SHA-256, so a read token is kept per
   * caller token session.
   */
  callerToken: string;
  /** How the caller authenticated; named on every read-token mint (see ReaderKind). */
  readerKind: ReaderKind;
};

type CachedToken = { accessToken: string; expiresAt: number; refreshToken?: string; refreshExpiresAt?: number };

const TOKEN_CACHE_LIMIT = 1_000;
const TOKEN_MAX_AGE_MS = 5 * 60_000;
const TOKEN_EXPIRY_MARGIN_MS = 60_000;
const tokenCaches = new WeakMap<SelfhostConfig, Map<string, CachedToken>>();

function cacheFor(config: SelfhostConfig): Map<string, CachedToken> {
  let cache = tokenCaches.get(config);
  if (!cache) {
    cache = new Map();
    tokenCaches.set(config, cache);
  }
  return cache;
}

export { cacheKey as historyReaderCacheKey };

function cacheKey(identity: HistoryIdentity): string {
  // Keyed per token session too, so a History token minted for one access
  // token is never reused for another (revoked, rotated, or other session),
  // nor a pair minted for one reader kind for another.
  const tokenHash = createHash("sha256").update(identity.callerToken).digest("hex");
  return JSON.stringify([identity.userId, identity.organizationId, identity.workspaceId, identity.role, tokenHash, identity.readerKind]);
}

/**
 * The read API issues the token through the Control handoff. Control has authorized this {user, org, workspace} on this
 * request; the pair is kept per token session so a reader's token is renewed
 * on its own refresh lineage instead of creating a new session per page view.
 */
async function nativeReadToken(
  config: SelfhostConfig,
  identity: HistoryIdentity,
  cache: Map<string, CachedToken>,
  key: string,
  now: number,
  previous: CachedToken | undefined,
): Promise<string> {
  const api = config.sessionReadApi;
  const readIdentity = {
    userId: identity.userId, orgId: identity.organizationId, workspaceId: identity.workspaceId,
    role: identity.role, readerKind: identity.readerKind,
  };
  const options = { includeRole: config.sessionReadMintIncludeRole };
  let session;
  try {
    session = previous?.refreshToken && (previous.refreshExpiresAt ?? 0) > now + TOKEN_EXPIRY_MARGIN_MS
      ? await requestReadSession(api, readIdentity, { refreshToken: previous.refreshToken }, options)
        .catch((error: unknown) => {
          if (error instanceof SessionReadError && error.status === 401) return null;
          throw error;
        })
      : null;
    session ??= await requestReadSession(api, readIdentity, { label: "relay-dashboard" }, options);
  } catch (error) {
    // Not an outage: the caller is told so, instead of being asked to try again.
    if (error instanceof SessionReadError && error.code === HISTORY_UNAVAILABLE) throw error;
    if (error instanceof SessionReadError) throw new UpstreamError("exchange", error.status, undefined, error.status === 503);
    throw error;
  }
  const expiresAt = Math.min(now + TOKEN_MAX_AGE_MS, Date.parse(session.accessTokenExpiresAt) - TOKEN_EXPIRY_MARGIN_MS);
  if (expiresAt > now) {
    if (cache.size >= TOKEN_CACHE_LIMIT) {
      const oldest = cache.keys().next().value;
      if (oldest !== undefined) cache.delete(oldest);
    }
    cache.set(key, {
      accessToken: session.accessToken,
      expiresAt,
      refreshToken: session.refreshToken,
      refreshExpiresAt: Date.parse(session.refreshTokenExpiresAt),
    });
  }
  return session.accessToken;
}

/**
 * A short-lived read token per identity. Membership is re-checked by the
 * caller on every request before this is used, so caching only saves read API
 * handoff round trips (and avoids creating a read session per page view).
 */
async function readToken(
  config: SelfhostConfig,
  identity: HistoryIdentity,
  now = Date.now(),
): Promise<string> {
  const cache = cacheFor(config);
  const key = cacheKey(identity);
  const cached = cache.get(key);
  if (cached && cached.expiresAt > now) return cached.accessToken;
  // Concurrent reads for one identity (the summary route reads a summary and
  // a title together) share one handoff instead of minting a session each.
  const pending = inflightFor(config);
  const running = pending.get(key);
  if (running) return running;
  // The expired pair is kept for its refresh token.
  const minting = nativeReadToken(config, identity, cache, key, now, cached)
    .finally(() => {
      if (pending.get(key) === minting) pending.delete(key);
    });
  pending.set(key, minting);
  return minting;
}

const inflightMints = new WeakMap<SelfhostConfig, Map<string, Promise<string>>>();

function inflightFor(config: SelfhostConfig): Map<string, Promise<string>> {
  let pending = inflightMints.get(config);
  if (!pending) {
    pending = new Map();
    inflightMints.set(config, pending);
  }
  return pending;
}

/** Mints (or reuses) this person's read token now, so concurrent reads that follow share one mint. */
export async function warmReadToken(config: SelfhostConfig, identity: HistoryIdentity): Promise<void> {
  await readToken(configForOrganization(config, identity.organizationId), identity);
}

/** The deadline for one proxied session read (SELFHOST_SESSION_READ_TIMEOUT_MS). Not for token mints or live streams. */
function sessionReadTimeoutMs(config: SelfhostConfig): number {
  return config.sessionReadTimeoutMs ?? DEFAULT_SESSION_READ_TIMEOUT_MS;
}

export function forgetHistoryTokens(config: SelfhostConfig): void {
  // Both readers' tokens, when some organizations are gated.
  for (const each of [config, audienceEngineConfig(config)]) {
    tokenCaches.delete(each);
    inflightMints.delete(each);
  }
}

/** Which agent matching the backend applied; absent on a backend without prefix support. */
export const AGENT_MATCH_HEADER = "x-sessions-read-agent-match";

export type HistoryRead =
  | { status: "ok"; body: Record<string, unknown>; agentMatch?: string | null }
  | { status: "not_found" }
  /** The backend refused this agent filter (400 with an `agent_*` code). */
  | { status: "agent_rejected"; code: string }
  /**
   * The backend answered 501: it does not serve this view (or cannot answer
   * this first page exactly). No workspace data is returned, so no
   * attestation is required.
   */
  | { status: "unsupported"; reason: string };

/** A refusal the caller asked to pass on (`options.refusals`): its status and code, nothing else. */
export class HistoryRefused extends Error {
  constructor(readonly status: number, readonly reason: string, readonly retryAfter: string | null) {
    super("RelayHistory refused the read");
  }
}

export const UNSUPPORTED_BY_BACKEND = "unsupported_by_backend";

const FAILURE_CODE = /^[a-z][a-z0-9_]{0,63}$/u;
const RETRY_SECONDS = /^\d{1,6}$/u;

/**
 * relaygate's one answer for a session this person may not read and for one that does not exist, so
 * neither can be told from the other. The read API's own 404 (`not_found`) is not this: it also means
 * a session with nothing to show yet.
 */
export const SESSION_NOT_READABLE = "session_not_readable";
export const SESSION_NOT_READABLE_MESSAGE = "This session doesn't exist, or it isn't shared with you.";
export function sessionNotReadable(error: unknown): boolean {
  return error instanceof UpstreamError && error.stage === "read" && error.status === 404 && error.reason === SESSION_NOT_READABLE;
}

/**
 * The error for a read API answer that is not ok (and not 401/404/410/501,
 * which callers handle first). A 503 keeps its code and Retry-After, so a
 * session that is still indexing (`session_partial`) reaches clients as a
 * bounded retry rather than a plain outage. Only a code token and whole
 * seconds are kept; nothing else from the body leaves here. A 404 only says
 * whether relaygate refused the session (SESSION_NOT_READABLE). Any other status
 * releases the body and carries only its status.
 */
export async function upstreamReadFailure(response: Response, signal?: AbortSignal): Promise<UpstreamError> {
  if (response.status === 404) {
    const refused = await readSessionRefusalCode(response) === "relaygate_not_found";
    return new UpstreamError("read", 404, undefined, false, refused ? SESSION_NOT_READABLE : null);
  }
  if (response.status !== 503) {
    await response.body?.cancel().catch(() => {});
    return new UpstreamError("read", response.status);
  }
  const code = await unsupportedReason(response, signal);
  const retryAfter = response.headers.get("retry-after")?.trim() ?? "";
  return new UpstreamError(
    "read",
    503,
    undefined,
    true,
    code !== UNSUPPORTED_BY_BACKEND && FAILURE_CODE.test(code) ? code : null,
    RETRY_SECONDS.test(retryAfter) ? retryAfter : null,
  );
}

export async function unsupportedReason(response: Response, signal?: AbortSignal, requireNestedContractReason = false): Promise<string> {
  const body: unknown = await response.json().catch((error: unknown) => {
    if (signal && readTimedOut(error, signal)) throw new UpstreamError("read", undefined, undefined, true);
    return null;
  });
  const reason = readErrorReason(body, response.status);
  if (!requireNestedContractReason || response.status !== 501) return reason;
  if (isRecord(body) && isRecord(body.error) &&
    body.error.code === UNSUPPORTED_BY_BACKEND && body.error.reason === "param_contract") {
    return "param_contract";
  }
  // Generic reason extraction also accepts top-level strings and codes.
  // Those shapes cannot signal a contract downgrade.
  return reason === "param_contract" ? UNSUPPORTED_BY_BACKEND : reason;
}

function readErrorReason(body: unknown, status: number): string {
  if (isRecord(body)) {
    if (nonEmptyString(body.reason)) return body.reason;
    // The native read API uses { error: { code, reason, message } }.
    if (isRecord(body.error)) {
      // Agent-filter 400s are classified by code, not by explanatory reason.
      if (status === 400 && nonEmptyString(body.error.code)) return body.error.code;
      if (nonEmptyString(body.error.reason)) return body.error.reason;
      if (nonEmptyString(body.error.code)) return body.error.code;
    }
    if (nonEmptyString(body.error)) return body.error;
  }
  return UNSUPPORTED_BY_BACKEND;
}

// Fetch can resolve before the body arrives. During body consumption
// Node may surface an AbortError instead of the timeout signal's reason.
function readTimedOut(error: unknown, signal: AbortSignal): boolean {
  return error instanceof Error && (error.name === "TimeoutError" ||
    (error.name === "AbortError" && signal.aborted && signal.reason?.name === "TimeoutError"));
}

/**
 * GET a read API path for one authorized workspace. The caller
 * supplies only the path and non-tenant parameters; `workspace` is always
 * set here and cannot be overridden.
 */
export async function readWorkspaceHistory(
  config: SelfhostConfig,
  identity: HistoryIdentity,
  path: string,
  params: URLSearchParams,
  options: { allowNotFound?: boolean; agentFilter?: boolean; requireNestedContractReason?: boolean; refusals?: readonly number[]; timeoutMs?: number } = {},
): Promise<HistoryRead> {
  const query = new URLSearchParams(params);
  query.delete("workspace");
  query.set("workspace", identity.workspaceId);
  config = configForOrganization(config, identity.organizationId);
  const origin = config.relayhistoryUrl;
  const url = new URL(`${path}?${query}`, `${origin}/`);
  if (url.origin !== new URL(origin).origin || !url.pathname.startsWith("/v1/")) {
    throw new UpstreamError("read", undefined, "RelayHistory read origin mismatch");
  }

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const accessToken = await readToken(config, identity);
    let response: Response;
    const signal = AbortSignal.timeout(options.timeoutMs ?? sessionReadTimeoutMs(config));
    try {
      response = await globalThis.fetch(url, {
        method: "GET",
        redirect: "error",
        signal,
        headers: {
          accept: "application/json",
          authorization: `Bearer ${accessToken}`,
        },
      });
    } catch (error) {
      throw new UpstreamError("read", undefined, error instanceof Error ? error.message : undefined, readTimedOut(error, signal));
    }
    if (response.status === 401 && attempt === 0) {
      // A revoked or rotated read session: mint a fresh one once.
      await response.body?.cancel().catch(() => {});
      // A sibling read may have already replaced the rejected token.
      const cache = cacheFor(config);
      const key = cacheKey(identity);
      if (cache.get(key)?.accessToken === accessToken) cache.delete(key);
      continue;
    }
    if (options.refusals?.includes(response.status)) {
      const { reason, retryAfter } = await refusal(response);
      throw new HistoryRefused(response.status, reason, retryAfter);
    }
    if (response.status === 404 && options.allowNotFound) {
      await response.body?.cancel().catch(() => {});
      return { status: "not_found" };
    }
    if (response.status === 501) {
      // json() consumes the body (or fails, which releases it).
      return { status: "unsupported", reason: await unsupportedReason(response, signal, options.requireNestedContractReason) };
    }
    if (response.status === 400 && options.agentFilter) {
      const code = await unsupportedReason(response, signal);
      if (code.startsWith("agent_")) return { status: "agent_rejected", code };
      throw new UpstreamError("read", response.status);
    }
    if (!response.ok) {
      // Includes a dormant read-API container (503 not_configured) and a
      // session still indexing (503 session_partial). The cached read token
      // is kept: only a 401 evicts it.
      if (response.status === 410) {
        await response.body?.cancel().catch(() => {});
        throw new ReadCursorExpiredError();
      }
      throw await upstreamReadFailure(response, signal);
    }
    if (response.headers.get(WORKSPACE_ATTESTATION_HEADER) !== identity.workspaceId) {
      await response.body?.cancel().catch(() => {});
      throw new UpstreamError("read", response.status, "RelayHistory did not attest the workspace");
    }
    const body: unknown = await response.json().catch((error: unknown) => {
      if (readTimedOut(error, signal)) throw new UpstreamError("read", undefined, undefined, true);
      return null;
    });
    if (!isRecord(body)) {
      throw new UpstreamError("read", response.status, "RelayHistory returned invalid JSON");
    }
    return { status: "ok", body: normalizeReadIncomplete(body, response.headers.get(READ_INCOMPLETE_HEADER)), agentMatch: response.headers.get(AGENT_MATCH_HEADER) };
  }
  throw new UpstreamError("read", 401);
}

/** An upstream refusal's code token and retry delay: nothing else of it reaches the caller. */
async function refusal(response: Response): Promise<{ reason: string; retryAfter: string | null }> {
  const retryAfter = response.headers.get("retry-after");
  const reason = await unsupportedReason(response);
  return {
    reason: /^[a-z][a-z0-9_]{0,63}$/.test(reason) ? reason : "unavailable",
    retryAfter: retryAfter && /^\d{1,4}$/.test(retryAfter) ? retryAfter : null,
  };
}

/** Longest a relayed live stream may stay open; the read API ends each one itself after 30 seconds. */
const LIVE_STREAM_MAX_MS = 60_000;
/** The read API refused to open a stream: the caller keeps reading pages instead. */
export type LiveRefusal = { status: 404 | 409 | 429 | 501 | 503; reason: string; retryAfter: string | null };

/**
 * Opens a session's live stream for one authorized workspace. Same token, origin and
 * attestation rules as readWorkspaceHistory, except that the body is returned unread.
 * `signal` ends the upstream read when the caller leaves.
 */
export async function openWorkspaceStream(
  config: SelfhostConfig,
  identity: HistoryIdentity,
  path: string,
  params: URLSearchParams,
  signal: AbortSignal,
): Promise<{ body: ReadableStream<Uint8Array> } | LiveRefusal> {
  const query = new URLSearchParams(params);
  query.set("workspace", identity.workspaceId);
  config = configForOrganization(config, identity.organizationId);
  const origin = config.relayhistoryUrl;
  const url = new URL(`${path}?${query}`, `${origin}/`);
  if (url.origin !== new URL(origin).origin || !url.pathname.startsWith("/v1/")) {
    throw new UpstreamError("read", undefined, "RelayHistory read origin mismatch");
  }
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const accessToken = await readToken(config, identity);
    // The opening answer is bounded like any read; after it, only the stream's own limit applies.
    const opening = new AbortController();
    const timer = setTimeout(() => opening.abort(), 15_000);
    let response: Response;
    try {
      response = await globalThis.fetch(url, {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.any([signal, opening.signal, AbortSignal.timeout(LIVE_STREAM_MAX_MS)]),
        headers: { accept: "text/event-stream", authorization: `Bearer ${accessToken}` },
      });
    } catch (error) {
      throw new UpstreamError("read", undefined, error instanceof Error ? error.message : undefined);
    } finally {
      clearTimeout(timer);
    }
    if (response.status === 401 && attempt === 0) {
      await response.body?.cancel().catch(() => {});
      cacheFor(config).delete(cacheKey(identity));
      continue;
    }
    if ([404, 409, 429, 501, 503].includes(response.status)) {
      return { status: response.status as LiveRefusal["status"], ...await refusal(response) };
    }
    if (!response.ok || !response.body || !(response.headers.get("content-type") ?? "").startsWith("text/event-stream")) {
      await response.body?.cancel().catch(() => {});
      throw new UpstreamError("read", response.status);
    }
    if (response.headers.get(WORKSPACE_ATTESTATION_HEADER) !== identity.workspaceId) {
      await response.body.cancel().catch(() => {});
      throw new UpstreamError("read", response.status, "RelayHistory did not attest the workspace");
    }
    return { body: response.body };
  }
  throw new UpstreamError("read", 401);
}

/**
 * POST a JSON body to a read API path as the person in `identity` (the same
 * person-bound read token as readWorkspaceHistory, minted for exactly this
 * {user, organization, workspace}; never the caller's bearer). Used only for
 * batched read checks such as POST /v1/sessions/visibility. A 401 mints a
 * fresh read token once. A workspace attestation header, when the Reader sends
 * one, must name this workspace. Every other non-200 answer throws.
 */
export async function postWorkspaceHistory(
  config: SelfhostConfig,
  identity: HistoryIdentity,
  path: string,
  body: Record<string, unknown>,
  options: { timeoutMs?: number } = {},
): Promise<Record<string, unknown>> {
  config = configForOrganization(config, identity.organizationId);
  const origin = config.relayhistoryUrl;
  const url = new URL(path, `${origin}/`);
  if (url.origin !== new URL(origin).origin || !url.pathname.startsWith("/v1/") || url.search) {
    throw new UpstreamError("read", undefined, "RelayHistory read origin mismatch");
  }
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const accessToken = await readToken(config, identity);
    let response: Response;
    try {
      response = await globalThis.fetch(url, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(options.timeoutMs ?? sessionReadTimeoutMs(config)),
        headers: { accept: "application/json", "content-type": "application/json", authorization: `Bearer ${accessToken}` },
        body: JSON.stringify({ ...body, workspace: identity.workspaceId }),
      });
    } catch (error) {
      throw new UpstreamError("read", undefined, error instanceof Error ? error.message : undefined);
    }
    if (response.status === 401 && attempt === 0) {
      await response.body?.cancel().catch(() => {});
      cacheFor(config).delete(cacheKey(identity));
      continue;
    }
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => {});
      throw new UpstreamError("read", response.status);
    }
    const attested = response.headers.get(WORKSPACE_ATTESTATION_HEADER);
    if (attested !== null && attested !== identity.workspaceId) {
      await response.body?.cancel().catch(() => {});
      throw new UpstreamError("read", response.status, "RelayHistory did not attest the workspace");
    }
    const parsed: unknown = await response.json().catch(() => null);
    if (!isRecord(parsed)) throw new UpstreamError("read", response.status, "RelayHistory returned invalid JSON");
    return parsed;
  }
  throw new UpstreamError("read", 401);
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

export function nonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/** relaygate's session access routes (./access.ts); nothing else is reachable through accessViaDashboardReader. */
const ACCESS_ROUTES = /^\/v1\/sessions\/[^/]+\/access(?:\/reset|\/history)?$/;

/**
 * Session access calls for the dashboard with the acting person's own read
 * token (the same per-person cache as readWorkspaceHistory, minted for this
 * {user, organization, workspace} and this request's reader kind). Never a
 * workspace or service credential.
 *
 * PATCH and POST carry a JSON body. A 401 is retried once with a fresh token
 * on GET only; a write is never repeated. relaygate's access routes are per
 * session, so no `workspace=` parameter is sent and no workspace attestation
 * is required. Every status is returned for ./access.ts to map.
 */
export async function accessViaDashboardReader(
  config: SelfhostConfig,
  identity: HistoryIdentity,
  request: AccessRequest,
): Promise<AccessReply> {
  if (!ACCESS_ROUTES.test(request.path)) throw new UpstreamError("read", undefined, "Not a session access route");
  config = configForOrganization(config, identity.organizationId);
  const origin = config.relayhistoryUrl;
  if (!origin) return { kind: "not_configured" };
  const query = request.query?.toString();
  const url = new URL(query ? `${request.path}?${query}` : request.path, `${origin}/`);
  if (url.origin !== new URL(origin).origin) return { kind: "not_sent" };
  const write = request.method !== "GET";
  for (let attempt = 0; attempt < 2; attempt += 1) {
    let accessToken: string;
    try {
      accessToken = await readToken(config, identity);
    } catch {
      return { kind: "not_sent" };
    }
    let response: Response;
    try {
      response = await globalThis.fetch(url, {
        method: request.method,
        redirect: "error",
        signal: AbortSignal.timeout(sessionReadTimeoutMs(config)),
        headers: {
          accept: "application/json",
          authorization: `Bearer ${accessToken}`,
          ...(write ? { "content-type": "application/json" } : {}),
        },
        ...(write ? { body: JSON.stringify(request.body ?? {}) } : {}),
      });
    } catch {
      return { kind: "lost" };
    }
    if (response.status === 401 && attempt === 0 && !write) {
      await response.body?.cancel().catch(() => {});
      cacheFor(config).delete(cacheKey(identity));
      continue;
    }
    if (response.status === 401) cacheFor(config).delete(cacheKey(identity));
    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }
    return { kind: "response", status: response.status, body };
  }
  return { kind: "response", status: 401, body: null };
}
