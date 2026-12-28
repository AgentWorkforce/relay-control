import { timingRequested } from "../messaging/delivery-timing.js";
import type { IncomingMessage, ServerResponse } from "node:http";
import { cookieRequestAllowed } from "../auth/device-approval.js";
import type { Principal } from "../store.js";
import {
  AgentWakeError,
  createAgentWakeWebhook,
  deleteAgentWakeWebhook,
  listAgentWakeWebhooks,
  receiveRelayEvent,
  type AgentWakeActor,
  type AgentWakeDeps,
} from "./service.js";

type Json = (response: ServerResponse, status: number, body: unknown, noStore?: boolean) => void;
export type AgentWakeHelpers = {
  workspaceAccess(request: IncomingMessage, workspaceId: string, admin?: boolean): Promise<{
    principal: Principal;
    workspace: { id: string; organizationId: string };
  }>;
  bearer(request: IncomingMessage): string | null;
  json: Json;
};

const BODY_MAX_BYTES = 16 * 1024;
const RELAY_EVENT_MAX_BYTES = 256 * 1024;
const WORKSPACE = /^\/api\/v1\/workspaces\/([^/]+)\/agent-wake-webhooks(?:\/([^/]+))?$/;
const RELAY_EVENTS = /^\/api\/v1\/agent-wake\/relay-events\/([^/]+)$/;

/** Every route this module owns, on the normalized (/cloud-stripped) path. */
export function isAgentWakePath(path: string): boolean {
  return WORKSPACE.test(path) || RELAY_EVENTS.test(path);
}

class BodyTooLarge extends Error {}

async function readBody(request: IncomingMessage, limit: number): Promise<string> {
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

/** A bodiless cookie DELETE needs an allowed Origin, or same-origin fetch metadata (as app.ts). */
export function cookieDeleteAllowed(request: IncomingMessage, browserOrigins: readonly string[]): boolean {
  const origin = request.headers.origin;
  return typeof origin === "string" && origin && origin !== "null"
    ? browserOrigins.includes(origin)
    : request.headers["sec-fetch-site"] === "same-origin";
}

function decode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return "";
  }
}

/**
 * Agent wake webhook routes (docs/agent-wake-webhooks.md). Off (no callback
 * origins configured): every path answers 404 before authentication.
 */
export function createAgentWakeHandler(input: { deps: AgentWakeDeps | null; browserOrigins: string[] }) {
  const { deps } = input;

  async function actor(request: IncomingMessage, workspaceId: string, method: string, helpers: AgentWakeHelpers): Promise<AgentWakeActor> {
    let access: Awaited<ReturnType<AgentWakeHelpers["workspaceAccess"]>>;
    try {
      access = await helpers.workspaceAccess(request, workspaceId, true);
    } catch (error) {
      const status = (error as { status?: unknown }).status;
      if (status === 401) throw new AgentWakeError(401, "unauthorized", "Authentication required.");
      if (status === 404) throw new AgentWakeError(404, "workspace_not_found", "Workspace not found.");
      if (status === 403) throw new AgentWakeError(403, "forbidden", "Only current owners and admins can manage agent wake webhooks.");
      throw error;
    }
    // An unexchanged handoff, or the original handoff bearer after its exchange, never manages webhooks:
    // only the PKCE-proven session issued by the exchange does (as /mcp and the account routes).
    if (access.principal.pendingHandoff || access.principal.handoff) {
      throw new AgentWakeError(403, "handoff_not_exchanged", "Use the session issued by the sign-in handoff exchange.");
    }
    // A person's own sign-in only: narrower read or service tokens never manage webhooks.
    if (!access.principal.scopes.includes("cli:auth")) {
      throw new AgentWakeError(403, "forbidden", "Only current owners and admins can manage agent wake webhooks.");
    }
    const cookieWriteAllowed = method === "DELETE" ? cookieDeleteAllowed(request, input.browserOrigins)
      : cookieRequestAllowed(request, input.browserOrigins);
    if (method !== "GET" && !helpers.bearer(request) && !cookieWriteAllowed) {
      throw new AgentWakeError(403, "csrf_rejected", "Cross-origin request refused.");
    }
    return { userId: access.principal.userId, workspaceId: access.workspace.id, organizationId: access.workspace.organizationId };
  }

  return async function handle(
    request: IncomingMessage,
    response: ServerResponse,
    path: string,
    method: string,
    helpers: AgentWakeHelpers,
  ): Promise<boolean> {
    if (!isAgentWakePath(path)) return false;
    const send = (status: number, body: unknown) => helpers.json(response, status, body, true);
    if (!deps) return send(404, { error: "Not found" }), true;
    const events = RELAY_EVENTS.exec(path);
    if (events) {
      if (method !== "POST") return send(405, { ok: false }), true;
      const header = (name: string) => {
        const value = request.headers[name];
        return typeof value === "string" ? value : null;
      };
      if (!header("webhook-signature")) return send(401, { ok: false }), true;
      let body: string;
      try {
        body = await readBody(request, RELAY_EVENT_MAX_BYTES);
      } catch (error) {
        if (error instanceof BodyTooLarge) return send(413, { ok: false }), true;
        throw error;
      }
      const result = await receiveRelayEvent(deps, decode(events[1]!), {
        id: header("webhook-id"), timestamp: header("webhook-timestamp"), signature: header("webhook-signature"),
      }, body);
      return send(result.status, result.body), true;
    }
    const match = WORKSPACE.exec(path)!;
    const workspaceId = decode(match[1]!);
    const hookId = match[2] === undefined ? null : decode(match[2]);
    try {
      const known = hookId === null ? method === "GET" || method === "POST" : method === "DELETE";
      if (!known) throw new AgentWakeError(405, "method_not_allowed", "Method not allowed.");
      const who = await actor(request, workspaceId, method, helpers);
      if (method === "GET") return send(200, await listAgentWakeWebhooks(deps, who, timingRequested(request.url))), true;
      if (method === "DELETE") return send(200, await deleteAgentWakeWebhook(deps, who, hookId!)), true;
      let raw: string;
      try {
        raw = await readBody(request, BODY_MAX_BYTES);
      } catch (error) {
        if (error instanceof BodyTooLarge) throw new AgentWakeError(413, "body_too_large", "Request body too large.");
        throw error;
      }
      let body: unknown;
      try {
        body = raw.trim() ? JSON.parse(raw) as unknown : {};
      } catch {
        throw new AgentWakeError(400, "invalid_json", "Request body must be JSON.");
      }
      return send(201, await createAgentWakeWebhook(deps, who, body)), true;
    } catch (error) {
      if (error instanceof AgentWakeError) return send(error.status, { error: error.code, message: error.message }), true;
      throw error;
    }
  };
}
