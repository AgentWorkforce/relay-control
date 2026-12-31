import { z } from "zod";
import type { AssistantRelay, Binding } from "./client.js";
import { AssistantHostError } from "./errors.js";

// One service per application/environment. The host authenticates on every call.
// Owner grants must be independently authenticated and bound to the partner user.
export type Access =
  | { role: "partner"; organizationId: string }
  | { role: "owner"; organizationId: string; userId: string; choices: Binding[];
    /** Accounts the host found but cannot link right now. */
    unavailable?: Array<{ provider: Binding["provider"]; bindingId: string; error: string }> };

const question = z.object({
  text: z.string().trim().min(1).max(8000),
  idempotencyKey: z.string().trim().min(1).max(512),
  expiresAt: z.iso.datetime({ offset: true }),
}).strict();
const id = z.uuid();
const reply = (body: unknown, status = 200) => Response.json(body, {
  status, headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
});
const fail = (status: number, error: string) => reply({ error }, status);

async function body(request: Request) {
  if (request.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw new SyntaxError();
  const reader = request.body?.getReader();
  if (!reader) throw new SyntaxError();
  const decoder = new TextDecoder();
  let size = 0;
  let json = "";
  for (;;) {
    const chunk = await reader.read();
    if (chunk.done) break;
    size += chunk.value.length;
    if (size > 65536) { await reader.cancel(); throw new SyntaxError(); }
    json += decoder.decode(chunk.value, { stream: true });
  }
  return JSON.parse(json + decoder.decode());
}

export function assistantApi(relay: AssistantRelay, authenticate: (token: string) => Promise<Access | null>) {
  return async (request: Request): Promise<Response> => {
    const token = /^Bearer ([^\s]+)$/i.exec(request.headers.get("authorization") ?? "")?.[1];
    if (!token) return fail(401, "unauthorized");
    const access = await authenticate(token).catch(() => null);
    if (!access) return fail(401, "unauthorized");
    const get = request.method === "GET";
    const post = request.method === "POST";
    const path = new URL(request.url).pathname;
    const missing = () => fail(404, "not_found");
    try {
      if (access.role === "owner") {
        const actor = { organizationId: access.organizationId, userId: access.userId };
        const owner = relay.owner(actor);
        const app = relay.user(actor);
        if (get && path === "/v1/me") return reply({
          userId: access.userId, choices: access.choices, unavailable: access.unavailable ?? [], connections: await app.connections.list(), requests: await app.history(),
        });
        if (post && path === "/v1/me/connections") {
          const choice = z.object({ bindingId: z.string(), provider: z.enum(["dot","grok-bot","muse"]), address: z.string() }).strict().parse(await body(request));
          const binding = access.choices.find(b => b.provider === choice.provider && b.bindingId === choice.bindingId && b.address === choice.address);
          if (!binding) return missing();
          return reply(await owner.connect(binding), 201);
        }
        const remove = /^\/v1\/me\/connections\/([^/]+)$/.exec(path);
        if (remove && request.method === "DELETE") {
          await owner.revoke(id.parse(remove[1]));
          return reply({ revoked: true });
        }
        const review = /^\/v1\/me\/requests\/([^/]+)\/(preview|approve)$/.exec(path);
        if (!review) return missing();
        const key = id.parse(review[1]);
        if (get && review[2] === "preview") return reply({ draft: await owner.preview(key) });
        if (post && review[2] === "approve") {
          const shown = z.object({ messageId: z.string(), text: z.string().min(1).max(8000) }).strict().parse(await body(request));
          return reply(await owner.approve(key, shown));
        }
        return missing();
      }
      if (access.role !== "partner") return missing();
      if (get && path === "/v1/connections") return reply({ connections: await relay.directory(access.organizationId) });
      const route = /^\/v1\/users\/([a-zA-Z0-9_-]{1,128})\/(connections|requests|threads)(?:\/([^/]+)(?:\/(requests|cancel))?)?$/.exec(path);
      if (!route) return missing();
      const [, userId, kind, resource, action] = route;
      const app = relay.user({ organizationId: access.organizationId, userId: userId! });
      if (get && !resource && kind === "connections") return reply({ connections: await app.connections.list() });
      if (get && !resource && kind === "requests") return reply({ requests: await app.history() });
      if (!resource) return missing();
      const key = id.parse(resource);
      if (kind === "requests") {
        if (get && !action) return reply(await app.requests.get(key));
        if (post && action === "cancel") return reply(await app.requests.cancel(key));
      }
      if (post && action === "requests" && (kind === "connections" || kind === "threads")) {
        const q = question.parse(await body(request));
        return reply(await (kind === "threads" ? app.threads.ask(key, q) : app.ask(key, q)));
      }
      return missing();
    } catch (error) {
      if (error instanceof AssistantHostError) return fail(error.status, error.code);
      if (error instanceof SyntaxError) return fail(400, "invalid_request");
      if (error instanceof Error) {
        switch (error.message) {
          case "Assistant resource unavailable": case "Thread unavailable": return missing();
          case "Review the current draft": return fail(409, "draft_changed");
          case "Idempotency key reused for a different question": return fail(409, "key_reused");
          case "Question exceeds the Relay message limit": return fail(400, "invalid_request");
        }
      }
      if (error instanceof z.ZodError) return fail(400, "invalid_request");
      return fail(503, "unavailable");
    }
  };
}
