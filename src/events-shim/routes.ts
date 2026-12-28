import { timingRequested } from "../messaging/delivery-timing.js";
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  EVENTS_SHIM_LIMITS,
  MCP_EVENTS_ERRORS,
  handleEventsShimRequest,
  sha256Hex,
  type EventsShimHttpOptions,
  type ShimUrls,
} from "@agent-relay/events-shim";
import type { EncryptionKeyring } from "../crypto.js";
import type { Database } from "../database.js";
import { agentDmFetch, type AgentLinkDeps } from "./agent-link.js";
import { PostgresEventsShimStore, type EventsShimCreator } from "./store.js";
import { inboxTempWorkspace, keepTempWorkspaceAlive, TempWorkspaceError, type TempWorkspaceDeps } from "./temp-workspace.js";

/** Every events-shim route lives under this normalized (/cloud-stripped) prefix. */
export const EVENTS_SHIM_PREFIX = "/api/v1/events-shim";
/** Largest request body read: the package's webhook and MCP limit. */
const MAX_BODY_BYTES = EVENTS_SHIM_LIMITS.maxBodyBytes;

/**
 * MCP Events (SEP-3415) receiver document, served at the origin root while the
 * feature is on: it lists the path prefix of this install's `/h/<token>/mcp`
 * webhook URLs so an MCP Events server can deliver without a challenge round trip.
 */
export const MCP_WEBHOOK_RECEIVER_DOCUMENT = "/.well-known/mcp-webhook-receiver.json";
/**
 * How often an open `events/stream` re-reads Postgres. The package default is
 * 1s; 2s halves the reads per open stream and matches hosted Cloud.
 */
export const EVENTS_SHIM_STREAM_POLL_MS = 2_000;
/**
 * Most `events/stream` requests one inbox may hold open on this process at once. Each open
 * stream re-reads Postgres every 2 s for up to 5 minutes, so an MCP URL holder cannot pin an
 * unbounded number of them; a client needs one stream per subscription.
 */
export const EVENTS_SHIM_MAX_OPEN_STREAMS_PER_INBOX = 4;

export function isEventsShimPath(path: string): boolean {
  return path === EVENTS_SHIM_PREFIX || path.startsWith(`${EVENTS_SHIM_PREFIX}/`)
    || path === MCP_WEBHOOK_RECEIVER_DOCUMENT;
}

/** Origin-relative prefixes of the webhook URLs, for `mcpWebhookReceivers`. */
export function eventsShimMcpWebhookReceivers(publicBaseUrl: string): string[] {
  const basePath = new URL(publicBaseUrl).pathname.replace(/\/+$/, "");
  return [`${basePath}${EVENTS_SHIM_PREFIX}/h/`];
}

export type EventsShimRoutesInput = {
  database: Database;
  keyring: EncryptionKeyring;
  /** The configured public origin; every MCP and webhook URL is built on it. */
  publicBaseUrl: string;
  /** Relaycast origins a wake link may name. */
  relayOrigins: readonly string[];
  /** Relaycast's internal origin and admin secret, for each inbox's temporary workspace. */
  relaycast?: { url: string; internalSecret: string | null };
  /**
   * Gate-only install (SELFHOST_RELAYGATE_PUBLIC_URL set): no temporary
   * workspace is minted or handed out, because a laptop holding any Relaycast
   * workspace key talks to Relaycast directly, around relaygate.
   */
  gateOnly?: boolean;
  fetchImpl?: typeof fetch;
  /** Inbox links to bound agents: when set, wake forwards to an agent link become relay DMs (agent-link.ts). */
  agentLinks?: AgentLinkDeps;
  now?: () => Date;
  /**
   * Admits `POST /shims`: authenticates a signed-in person, applies the
   * per-user limit and names the creator. Throws the host's HTTP error to refuse.
   */
  authorizeCreate(request: IncomingMessage, response: ServerResponse): Promise<EventsShimCreator>;
  pollIntervalMs?: number;
};

export function eventsShimUrls(publicBaseUrl: string): ShimUrls {
  const base = `${publicBaseUrl.replace(/\/+$/, "")}${EVENTS_SHIM_PREFIX}`;
  return {
    mcpUrl: (token) => `${base}/t/${token}/mcp`,
    hookUrl: (token, mode) => `${base}/h/${token}${mode === "open" ? "" : `/${mode}`}`,
  };
}

/**
 * The events-shim routes (docs/events-shim.md), mounted by the app only
 * while the `events_shim` feature is selected. Adapts node:http to the
 * package's Web `Request` handler. Returns false for a path it does not own.
 */
export function createEventsShimRoutes(input: EventsShimRoutesInput) {
  const urls = eventsShimUrls(input.publicBaseUrl);
  /** Open `events/stream` requests per inbox MCP token hash, on this process. */
  const openStreams = new Map<string, number>();
  const clock = input.now ?? (() => new Date());

  return async function handle(
    request: IncomingMessage,
    response: ServerResponse,
    path: string,
    method: string,
  ): Promise<boolean> {
    if (!isEventsShimPath(path)) return false;
    const relative = path === MCP_WEBHOOK_RECEIVER_DOCUMENT
      ? path
      : path.slice(EVENTS_SHIM_PREFIX.length) || "/";
    const temp: TempWorkspaceDeps | null = input.relaycast && !input.gateOnly
      ? {
        database: input.database,
        keyring: input.keyring,
        relaycastUrl: input.relaycast.url,
        internalSecret: input.relaycast.internalSecret,
        ...(input.fetchImpl ? { fetchImpl: input.fetchImpl } : {}),
        now: clock,
      }
      : null;
    const parts = relative.split("/").filter(Boolean);
    // POST /t/<mcp token>/workspace: the inbox's temporary Agent Relay workspace.
    if (method === "POST" && parts.length === 3 && parts[0] === "t" && parts[2] === "workspace") {
      await send(response, input.gateOnly
        ? gateOnlyTempWorkspace(input.publicBaseUrl)
        : await tempWorkspaceResponse(temp, parts[1]!, input.publicBaseUrl));
      return true;
    }
    // Activity keeps that workspace alive: posts (/h/<token>…) and agent calls (/t/<token>/mcp).
    if (temp && (parts[0] === "h" || parts[0] === "t") && parts[1]) {
      const hash = await sha256Hex(parts[1]);
      void keepTempWorkspaceAlive(temp, parts[0] === "h" ? { hookTokenHash: hash } : { mcpTokenHash: hash });
    }

    const declared = Number(request.headers["content-length"] ?? "0");
    if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
      await send(response, tooLarge());
      return true;
    }
    const body = method === "GET" || method === "HEAD" ? null : await readBounded(request, MAX_BODY_BYTES);
    if (body === undefined) {
      await send(response, tooLarge());
      return true;
    }

    // Ends a long-poll (wait_for_webhook) when the client goes away.
    const aborted = new AbortController();
    response.once("close", () => {
      if (!response.writableEnded) aborted.abort();
    });
    const headers = new Headers();
    for (const [name, value] of Object.entries(request.headers)) {
      if (value === undefined || name.startsWith(":")) continue;
      headers.set(name, Array.isArray(value) ? value.join(", ") : value);
    }
    const webRequest = new Request(new URL(request.url ?? "/", input.publicBaseUrl), {
      method,
      headers,
      ...(body !== null ? { body } : {}),
      signal: aborted.signal,
    });

    // The creator is set by beforeCreate and read by the store's insert in the same request.
    let creator: EventsShimCreator | undefined;
    const store = new PostgresEventsShimStore(input.database, input.keyring, () => creator);
    const options: EventsShimHttpOptions = {
      deps: {
        store,
        now: clock,
        ...(input.agentLinks
          ? { fetchImpl: agentDmFetch(input.agentLinks, input.fetchImpl) }
          : input.fetchImpl ? { fetchImpl: input.fetchImpl } : {}),
      },
      urls,
      relayOrigins: input.relayOrigins,
      mcpWebhookReceivers: eventsShimMcpWebhookReceivers(input.publicBaseUrl),
      eventsStream: { pollMs: EVENTS_SHIM_STREAM_POLL_MS },
      ...(input.pollIntervalMs ? { pollIntervalMs: input.pollIntervalMs } : {}),
      beforeCreate: async () => {
        creator = await input.authorizeCreate(request, response);
        // Opportunistic cleanup: expired inboxes and stale feeds of idle ones.
        const now = clock().getTime();
        await store.prune({
          idleBefore: new Date(now - EVENTS_SHIM_LIMITS.idleExpiryMs).toISOString(),
          feedBefore: new Date(now - EVENTS_SHIM_LIMITS.feedRetentionMs).toISOString(),
        }).catch(() => undefined);
        return undefined;
      },
    };
    // A bounded number of open event streams per inbox (EVENTS_SHIM_MAX_OPEN_STREAMS_PER_INBOX).
    const mcpBody = method === "POST" && parts.length === 3 && parts[0] === "t" && parts[2] === "mcp" && body !== null
      ? new TextDecoder().decode(body)
      : null;
    // The shim SDK predates server/discover. Keep authentication, token expiry
    // and the tool inventory in the same handler as ordinary MCP requests.
    if (mcpBody !== null && body && body.byteLength <= 64 * 1024) {
      const modern = await modernShimRequest(webRequest, relative, options, mcpBody);
      if (modern) {
        await send(response, modern);
        return true;
      }
    }
    const streamKey = mcpBody !== null && isEventsStreamRequest(mcpBody) ? await sha256Hex(parts[1]!) : null;
    if (streamKey) {
      const open = openStreams.get(streamKey) ?? 0;
      if (open >= EVENTS_SHIM_MAX_OPEN_STREAMS_PER_INBOX) {
        await send(response, tooManyStreams(mcpBody!));
        return true;
      }
      openStreams.set(streamKey, open + 1);
    }
    try {
      const answer = await handleEventsShimRequest(webRequest, relative, options);
      if (method === "GET" && /^\/shims\/current\/?$/.test(relative) && answer?.ok && timingRequested(request.url)) {
        const feed = await answer.json() as { shim_id: string; events: { id: string }[] };
        const times = await store.feedTiming(feed.shim_id, feed.events.map(event => event.id));
        for (const event of feed.events) Object.assign(event, times.get(event.id));
        await send(response, Response.json(feed, { headers: answer.headers }));
        return true;
      }
      await send(response, answer ?? new Response(JSON.stringify({ error: "Not found" }), {
        status: 404,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      }));
    } finally {
      if (streamKey) {
        const left = (openStreams.get(streamKey) ?? 1) - 1;
        if (left > 0) openStreams.set(streamKey, left);
        else openStreams.delete(streamKey);
      }
    }
    return true;
  };
}

const NO_STORE = { "content-type": "application/json", "cache-control": "no-store" };

/** Whether a JSON-RPC body is an `events/stream` request (the package never streams a batch). */
function isEventsStreamRequest(body: string): boolean {
  try {
    const parsed = JSON.parse(body) as { method?: unknown } | null;
    return !Array.isArray(parsed) && parsed?.method === "events/stream";
  } catch {
    return false;
  }
}

/** The refusal for one stream too many: MCP Events' resource-exhausted error, as JSON-RPC. */
function tooManyStreams(body: string): Response {
  let id: unknown = null;
  try {
    const parsed = JSON.parse(body) as { id?: unknown };
    if (!Array.isArray(parsed) && (typeof parsed.id === "string" || typeof parsed.id === "number")) id = parsed.id;
  } catch {
    /* isEventsStreamRequest parsed it already. */
  }
  return new Response(JSON.stringify({
    jsonrpc: "2.0",
    id,
    error: {
      code: MCP_EVENTS_ERRORS.RESOURCE_EXHAUSTED,
      message: `At most ${EVENTS_SHIM_MAX_OPEN_STREAMS_PER_INBOX} event streams may be open for one inbox. Close one, or use events/poll.`,
    },
  }), { status: 429, headers: { ...NO_STORE, "retry-after": "30" } });
}

/** How long a stream waits for a full socket to drain before cutting the client off. */
export const EVENTS_SHIM_STREAM_DRAIN_TIMEOUT_MS = 30_000;

/**
 * Resolves true once the response can take more; false if it closed first or did not drain
 * within `timeoutMs` (the caller then destroys the connection).
 */
export function drained(response: ServerResponse, timeoutMs = EVENTS_SHIM_STREAM_DRAIN_TIMEOUT_MS): Promise<boolean> {
  if (response.destroyed) return Promise.resolve(false);
  return new Promise((resolve) => {
    const done = (ok: boolean) => {
      clearTimeout(timer);
      response.off("drain", onDrain);
      response.off("close", onClose);
      resolve(ok);
    };
    const onDrain = () => done(true);
    const onClose = () => done(false);
    const timer = setTimeout(() => done(false), timeoutMs);
    response.once("drain", onDrain);
    response.once("close", onClose);
  });
}

/** The 404 a control plane that issues no temporary workspaces answers, with the gate-only reason. */
function gateOnlyTempWorkspace(publicBaseUrl: string): Response {
  return new Response(JSON.stringify({
    error: "not_found",
    message: `This control plane is gate-only and issues no temporary workspaces. Sign this machine's Agent Relay in to ${publicBaseUrl}.`,
  }), { status: 404, headers: NO_STORE });
}

async function tempWorkspaceResponse(temp: TempWorkspaceDeps | null, mcpToken: string, publicBaseUrl: string): Promise<Response> {
  if (!temp) {
    return new Response(JSON.stringify({ error: "not_found", message: "This control plane issues no temporary workspaces." }), { status: 404, headers: NO_STORE });
  }
  try {
    const workspace = await inboxTempWorkspace(temp, mcpToken);
    if (!workspace) {
      return new Response(JSON.stringify({ error: "not_found", message: "No webhook inbox has that MCP URL." }), { status: 404, headers: NO_STORE });
    }
    return new Response(JSON.stringify({
      workspace_id: workspace.workspaceId,
      workspace_key: workspace.workspaceKey,
      workspace_expires_at: workspace.expiresAt,
      temporary: true,
      message: `A temporary Agent Relay workspace for this inbox. It is deleted ${workspace.expiresAt.slice(0, 10)} unless the inbox is used. To use your own workspace, sign this machine's Agent Relay in to ${publicBaseUrl}.`,
    }), { status: 200, headers: NO_STORE });
  } catch (error) {
    if (error instanceof TempWorkspaceError) {
      return error.configured
        ? new Response(JSON.stringify({ error: "unavailable", message: "Try again in a minute." }), { status: 503, headers: { ...NO_STORE, "retry-after": "60" } })
        : new Response(JSON.stringify({ error: "not_configured", message: "Temporary workspaces need RELAYCAST_INTERNAL_SECRET on this control plane." }), { status: 503, headers: NO_STORE });
    }
    throw error;
  }
}

function tooLarge(): Response {
  return new Response(JSON.stringify({
    error: "payload_too_large",
    message: `Bodies are limited to ${MAX_BODY_BYTES / 1024} KB.`,
  }), { status: 413, headers: { "content-type": "application/json", "cache-control": "no-store" } });
}

/** The body as bytes, or undefined once it passes `limit`. */
async function readBounded(request: IncomingMessage, limit: number): Promise<Uint8Array<ArrayBuffer> | undefined> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > limit) return undefined;
    chunks.push(buffer);
  }
  return new Uint8Array(Buffer.concat(chunks));
}

async function send(response: ServerResponse, answer: Response): Promise<void> {
  const headers: Record<string, string> = {};
  answer.headers.forEach((value, name) => {
    headers[name] = value;
  });
  // `events/stream` answers Server-Sent Events: write each chunk as it comes,
  // or the client sees nothing until the stream closes minutes later.
  if (answer.body && (headers["content-type"] ?? "").startsWith("text/event-stream")) {
    if (response.writableEnded || response.destroyed) {
      await answer.body.cancel().catch(() => undefined);
      return;
    }
    // A proxy that buffers (nginx's default) would hold the frames back as the old send() did.
    response.writeHead(answer.status, { ...headers, "x-accel-buffering": "no" });
    response.flushHeaders();
    const reader = answer.body.getReader();
    let stalled = false;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done || response.destroyed) break;
        // A full socket: wait (bounded) for it to drain. A client that stops reading but keeps
        // the connection open is cut off, so it cannot hold the handler and a stream slot.
        if (!response.write(value) && !(await drained(response))) {
          stalled = true;
          break;
        }
      }
    } finally {
      await reader.cancel().catch(() => undefined);
      if (stalled) response.destroy();
      else if (!response.writableEnded) response.end();
    }
    return;
  }
  const body = Buffer.from(await answer.arrayBuffer());
  if (response.writableEnded || response.destroyed) return;
  response.writeHead(answer.status, headers);
  response.end(body);
}

async function modernShimRequest(request: Request, path: string, options: EventsShimHttpOptions, raw: string) {
  let rpc;
  try { rpc = JSON.parse(raw); } catch { return; }
  const discover = rpc?.method === "server/discover";
  const version = "2026-07-28";
  if (!discover && !(rpc?.method === "tools/list" && request.headers.get("mcp-protocol-version") === version)) return;
  if (rpc.jsonrpc !== "2.0" || !["string", "number"].includes(typeof rpc.id)) return;
  const headers = new Headers(request.headers);
  headers.delete("mcp-protocol-version");
  headers.delete("content-length");
  const body = discover ? JSON.stringify({
    jsonrpc: "2.0", id: rpc.id, method: "initialize",
    params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "control-discovery", version: "1" } },
  }) : raw;
  const answer = await handleEventsShimRequest(new Request(request.url, {
    method: "POST", headers, body, signal: request.signal,
  }), path, options);
  if (!answer?.ok || answer.status !== 200) return answer;
  const envelope = await answer.json();
  if (envelope.result) {
    const { capabilities, serverInfo } = envelope.result;
    envelope.result = {
      ...(discover ? {
        supportedVersions: [version],
        capabilities: { ...capabilities, events: {} },
        _meta: { "io.modelcontextprotocol/serverInfo": serverInfo },
      } : envelope.result),
      resultType: "complete", ttlMs: 0, cacheScope: "private",
    };
  }
  return Response.json(envelope, { headers: NO_STORE });
}
