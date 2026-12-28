import { timingRequested } from "../messaging/delivery-timing.js";
import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import { cookieRequestAllowed } from "../auth/device-approval.js";
import { cookieDeleteAllowed } from "../agent-wake/routes.js";
import type { Principal } from "../store.js";
import { AssistantHostError } from "./errors.js";
import type { HostedAssistants } from "./hosted.js";
import { assistantApi, type Access } from "./http.js";
import type { Database } from "../database.js";
import type { Owner } from "./inbox.js";
import { noticeSetting, setNotice } from "./notices.js";

export type AssistantHelpers = {
  /** The signed-in person, or null for any other credential. */
  person(request: IncomingMessage): Promise<Principal | null>;
  bearer(request: IncomingMessage): string | null;
  json(response: ServerResponse, status: number, body: unknown, noStore?: boolean): void;
  /** Throws the installation's own 429 when the key is over its limit. */
  limit(response: ServerResponse, key: string, perMinute: number): void;
  clientKey(request: IncomingMessage): string;
};

const MAX_BODY = 65_536;
const ID = "([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})";
const EXTERNAL = "([A-Za-z0-9_-]{1,128})";
const APPS = new RegExp(`^/api/v1/workspaces/${ID}/assistant-apps(?:/${ID}(/activity)?)?$`);
const PARTNER = new RegExp(`^/api/v1/assistants/organizations/${EXTERNAL}(/.*)$`);
const SETUP = new RegExp(`^/users/${EXTERNAL}/connect-sessions(?:/${ID})?$`);
const REVOKE = new RegExp(`^/users/${EXTERNAL}/connections/${ID}$`);
const CLAIM = new RegExp(`^/api/v1/assistant-connect/${ID}/claim$`);
const OWNER = new RegExp(`^/api/v1/assistant-(connect|links)/${ID}(/v1/me(?:/.*)?)$`);
const LINKS = "/api/v1/assistant-links";
const NOTICES = "/api/v1/assistant-notices";

/** Every route this module owns, on the normalized (/cloud-stripped) path. */
export function isAssistantPath(path: string): boolean {
  return path === LINKS || path === NOTICES || path.startsWith("/api/v1/assistants/") || path.startsWith("/api/v1/assistant-connect/") ||
    path.startsWith(LINKS + "/") || /^\/api\/v1\/workspaces\/[^/]+\/assistant-apps(?:\/|$)/.test(path);
}

async function readBody(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > MAX_BODY) throw new AssistantHostError(413, "request_too_large");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}
function parseJson(text: string): unknown {
  try { return JSON.parse(text); } catch { throw new AssistantHostError(400, "invalid_request"); }
}

/** Hosted personal assistant API routes (docs/assistant-partner-api.md). */
export function createAssistantRoutes(input: { hosted: HostedAssistants; browserOrigins: string[]; database: Database; email: boolean }) {
  const { hosted } = input;

  /** A person's own full sign-in. Partner keys, agents and handoffs never act as the customer. */
  async function owner(request: IncomingMessage, method: string, helpers: AssistantHelpers): Promise<Owner> {
    const principal = await helpers.person(request);
    if (!principal) throw new AssistantHostError(401, "unauthorized");
    if (principal.pendingHandoff || principal.handoff || principal.provisionedByTokenId || !principal.scopes.includes("account")) {
      throw new AssistantHostError(403, "personal_sign_in_required");
    }
    if (method !== "GET" && !helpers.bearer(request) && !(method === "DELETE"
      ? cookieDeleteAllowed(request, input.browserOrigins) : cookieRequestAllowed(request, input.browserOrigins))) {
      throw new AssistantHostError(403, "csrf_rejected");
    }
    return { userId: principal.userId, organizationId: principal.organizationId, workspaceId: principal.workspaceId };
  }

  /** Runs the shared request contract (http.ts) for a caller this module already authenticated. */
  async function shared(relay: Parameters<typeof assistantApi>[0], access: Access, method: string, path: string, body: string | undefined) {
    const answer = await assistantApi(relay, async () => access)(new Request(new URL(path, "http://control.internal"), {
      method, headers: { authorization: "Bearer authenticated", "content-type": "application/json" }, ...(body ? { body } : {}) }));
    return { status: answer.status, body: await answer.json() as unknown };
  }

  async function route(request: IncomingMessage, response: ServerResponse, path: string, method: string, helpers: AssistantHelpers):
    Promise<{ status: number; body: unknown }> {
    const body = async () => method === "POST" ? readBody(request) : undefined;
    const apps = APPS.exec(path);
    if (apps) {
      const actor = await owner(request, method, helpers);
      if (apps[1] !== actor.workspaceId) throw new AssistantHostError(404, "not_found");
      if (apps[3]) {
        if (method !== "GET") throw new AssistantHostError(405, "method_not_allowed");
        return { status: 200, body: await hosted.activity(actor, apps[2]!, timingRequested(request.url)) };
      }
      if (!apps[2] && method === "GET") return { status: 200, body: await hosted.listApps(actor) };
      if (!apps[2] && method === "POST") return { status: 201, body: await hosted.createApp(actor, parseJson((await body())!)) };
      if (apps[2] && method === "DELETE") return { status: 200, body: await hosted.disableApp(actor, apps[2]) };
      throw new AssistantHostError(405, "method_not_allowed");
    }
    const partner = PARTNER.exec(path);
    if (partner) {
      const key = helpers.bearer(request);
      helpers.limit(response, `assistant-key-ip:${helpers.clientKey(request)}`, 600);
      const app = key ? await hosted.appForKey(key) : null;
      if (!app) throw new AssistantHostError(401, "unauthorized");
      helpers.limit(response, `assistant-app:${app.id}`, 300);
      const organizationId = partner[1]!, rest = partner[2]!;
      const setup = SETUP.exec(rest);
      if (setup) {
        const actor = { organizationId, userId: setup[1]! };
        if (!setup[2] && method === "POST") return { status: 201, body: await hosted.createSession(app, actor, parseJson((await body())!)) };
        if (setup[2] && method === "GET") return { status: 200, body: await hosted.session(app, actor, setup[2]) };
        throw new AssistantHostError(405, "method_not_allowed");
      }
      const relay = hosted.relay(app);
      const revoke = REVOKE.exec(rest);
      if (revoke && method === "DELETE") {
        await relay.owner({ organizationId, userId: revoke[1]! }).revoke(revoke[2]!);
        return { status: 200, body: { revoked: true } };
      }
      return shared(relay, { role: "partner", organizationId }, method, "/v1" + rest, await body());
    }
    const claim = CLAIM.exec(path);
    if (claim) {
      if (method !== "POST") throw new AssistantHostError(405, "method_not_allowed");
      helpers.limit(response, `assistant-claim:${helpers.clientKey(request)}`, 30);
      const actor = await owner(request, method, helpers);
      const parsed = z.object({ secret: z.string() }).strict().safeParse(parseJson((await body())!));
      if (!parsed.success) throw new AssistantHostError(400, "invalid_request");
      return { status: 200, body: await hosted.claim(actor, claim[1]!, parsed.data.secret) };
    }
    if (path === LINKS && method === "GET") return { status: 200, body: await hosted.links(await owner(request, method, helpers)) };
    if (path === NOTICES && (method === "GET" || method === "POST")) {
      const actor = await owner(request, method, helpers);
      if (method === "POST") {
        const parsed = z.object({ email: z.boolean() }).strict().safeParse(parseJson((await body())!));
        if (!parsed.success) throw new AssistantHostError(400, "invalid_request");
        await setNotice(input.database, actor, parsed.data.email);
      }
      return { status: 200, body: { available: input.email, email: await noticeSetting(input.database, actor) } };
    }
    const mine = OWNER.exec(path);
    if (mine) {
      const actor = await owner(request, method, helpers);
      helpers.limit(response, `assistant-owner:${actor.userId}`, 120);
      const found = await hosted.ownerRelay(actor, mine[1] === "connect" ? { sessionId: mine[2]! } : { linkId: mine[2]! });
      const choosing = found.canConnect && (mine[3] === "/v1/me" || mine[3] === "/v1/me/connections") && method !== "DELETE";
      const offered = choosing ? await hosted.choices(actor) : { choices: [], unavailable: [] };
      return shared(found.relay, { role: "owner", ...found.actor, ...offered }, method, mine[3]!, await body());
    }
    throw new AssistantHostError(404, "not_found");
  }

  return async function handle(request: IncomingMessage, response: ServerResponse, path: string, method: string, helpers: AssistantHelpers): Promise<void> {
    try {
      const answer = await route(request, response, path, method, helpers);
      helpers.json(response, answer.status, answer.body, true);
    } catch (error) {
      if (!(error instanceof AssistantHostError)) throw error;
      helpers.json(response, error.status, { error: error.code }, true);
    }
  };
}
