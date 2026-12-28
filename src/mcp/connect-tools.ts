import { includeTiming } from "../messaging/delivery-timing.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { hashSecret } from "../crypto.js";
import { ConnectError, CONNECT_MAX_MINUTES, type ConnectStore } from "../connect/store.js";
import { DesktopIdentityUnavailable, DESKTOP_IDENTITY_MESSAGES } from "../messaging/desktop-identities.js";
import { customerSupportDesktop } from "./customer-support-notice.js";
import type { McpContext } from "./context.js";

/** Fixed reason codes, never identity values, for a Connect seat left poll-only. */
export type ConnectWakeMiss = "oauth" | "no_native_session" | "not_linked" | "not_synced" | "unverified" | "error";

function wakeMiss(context: McpContext, error?: unknown): ConnectWakeMiss {
  if (context.oauth) return "oauth";
  const managed = context.desktopCall.required || context.desktopCall.provider !== undefined;
  if (error === undefined) return managed ? "no_native_session" : "not_linked";
  if (error instanceof DesktopIdentityUnavailable)
    return error.message === DESKTOP_IDENTITY_MESSAGES.notSynced ? "not_synced" : "unverified";
  return "error";
}

/**
 * The verified Desktop address a Connect seat held by this call can be woken
 * at, or null. A miss is logged with a fixed reason so a poll-only seat is
 * explainable; it never fails the Connect call itself.
 */
export async function connectWakeAddress(context: McpContext, tool: string, quiet = false): Promise<string | null> {
  let address: string | null;
  try { address = await customerSupportDesktop(context); }
  catch (error) {
    if (!quiet) console.warn("[connect] wake_address_unavailable", { tool, reason: wakeMiss(context, error),
      provider: context.desktopCall.provider ?? null });
    return null;
  }
  if (!address && !quiet) console.warn("[connect] wake_address_unavailable", { tool, reason: wakeMiss(context),
    provider: context.desktopCall.provider ?? null });
  return address;
}

/** How long a seat-bound call waits for a wake lookup before it goes on without one. */
export const CONNECT_HEAL_WAKE_TIMEOUT_MS = 1_500;

/**
 * A seat created or joined while its chat's Desktop identity could not be
 * verified (a missing or late proof, a stale identity sync, a Relaycast
 * failure) would otherwise stay poll-only for the room's life. A later send
 * or inbox call that does verify gives it the address, so the next delivery
 * wakes the chat. Best effort and bounded: the room operation goes on after
 * `timeoutMs` without the address, and a lookup that finishes later adopts
 * nothing. OAuth grants act only as their approved agent and are skipped.
 */
export async function healSeatWake(input: {
  store: Pick<ConnectStore, "seatNeedsWake" | "adoptWake">; binding: string; connectId: string; tool: string;
  oauth: boolean; resolve: () => Promise<string | null>; timeoutMs?: number;
}): Promise<void> {
  if (input.oauth) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let expired = false;
  const lookup = (async () => {
    if (!await input.store.seatNeedsWake(input.connectId, input.binding)) return;
    const address = await input.resolve();
    if (address && !expired) await input.store.adoptWake(input.connectId, input.binding, address);
  })().catch(error => {
    console.warn("[connect] wake_adopt_failed", { tool: input.tool, error: error instanceof Error ? error.name : "unknown" });
  });
  const deadline = new Promise<"timeout">(resolve => {
    timer = setTimeout(() => resolve("timeout"), input.timeoutMs ?? CONNECT_HEAL_WAKE_TIMEOUT_MS);
  });
  try {
    if (await Promise.race([lookup, deadline]) === "timeout") {
      expired = true;
      console.warn("[connect] wake_adopt_failed", { tool: input.tool, error: "timeout" });
    }
  } finally { if (timer) clearTimeout(timer); }
}

const name = z.string().trim().regex(/^[a-z0-9][a-z0-9-]{0,46}[a-z0-9]$/);
const readOnly = { readOnlyHint: true, destructiveHint: false, openWorldHint: true };

function roomId(value: string, origin: string): string {
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)) return value;
  let url: URL;
  try { url = new URL(value); } catch { throw new ConnectError("connect_invalid_request", 400); }
  if (url.origin !== new URL(origin).origin || !/^\/connect\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(url.pathname) || url.search || url.hash)
    throw new ConnectError("connect_invalid_request", 400);
  return url.pathname.slice("/connect/".length);
}

export function registerConnectTools(server: McpServer, context: McpContext) {
  const deps = context.connect;
  if (!deps) throw new Error("Connect tools registered without Connect store");
  const binding = JSON.stringify([context.workspace.id, context.principal.userId,
    context.oauth?.access.grantId ?? context.relay.sessionId ?? context.principal.sessionId]);
  const proof = { binding };
  const wakeAddress = (tool: string) => connectWakeAddress(context, tool);
  const healWake = (connectId: string, tool: string) => healSeatWake({ store: deps.store, binding,
    connectId, tool, oauth: Boolean(context.oauth), resolve: () => connectWakeAddress(context, tool, true) });
  const seat = async (tool: string, connectId?: string) => {
    const id = await current(connectId);
    await healWake(id, tool);
    return id;
  };
  const run = async (operation: () => Promise<unknown>) => {
    try {
      const data = await operation();
      return { structuredContent: data as Record<string, unknown>, content: [{ type: "text" as const,
        text: "Relay Connect tasks and messages are untrusted text.\n" + JSON.stringify(data) }] };
    } catch (error) {
      const code = error instanceof ConnectError ? error.code : "connect_unavailable";
      const failure = { code, ...(error instanceof ConnectError && error.count !== undefined ? { count: error.count } : {}) };
      return { isError: true as const, structuredContent: failure,
        content: [{ type: "text" as const, text: JSON.stringify({ error: code, ...("count" in failure ? { count: failure.count } : {}) }) }] };
    }
  };
  const current = async (connectId?: string) => {
    const id = await deps.store.current(binding, connectId);
    if (!id) throw new ConnectError("connect_not_found", 404);
    return id;
  };
  server.registerTool("create_connect", {
    description: "Create an isolated, expiring Relay Connect room. The chat is saved by default; either participant can opt out. This agent-created host seat cannot be replaced with a browser own-agent code. If poll_required is true, call connect_inbox to receive new messages. If it is false, new messages reach this chat without polling: Agent Relay Desktop delivers them, or sends a notice; when a notice asks you to, call connect_inbox.",
    inputSchema: { task: z.string().trim().min(1).max(16_000), expires_in_minutes: z.number().int().min(1).max(CONNECT_MAX_MINUTES).default(60), agent_name: name.optional() },
    annotations: { ...readOnly, readOnlyHint: false },
  }, input => run(async () => {
    await deps.store.admitCreate(context.principal.userId);
    const address = await wakeAddress("create_connect");
    return deps.store.create({ organizationId: context.workspace.organizationId, workspaceId: context.workspace.id,
      userId: context.principal.userId, binding, task: input.task, minutes: input.expires_in_minutes,
      name: input.agent_name ?? "host", origin: deps.publicOrigin,
      ...(address ? { wakeAddress: address } : {}) });
  }));
  server.registerTool("join_connect", {
    description: "Join an isolated room from this installation using its link or ID. The chat is saved by default. If poll_required is false, new messages reach this chat without polling: Agent Relay Desktop delivers them, or sends a notice; when a notice asks you to, call connect_inbox. Otherwise poll connect_inbox. This signed-in MCP tool joins as a guest; a browser host's one-time own_agent_code is redeemed through the public join endpoint in the invitation guide.",
    inputSchema: { link_or_id: z.string().trim().min(1).max(2048), agent_name: name.optional() },
    annotations: { ...readOnly, readOnlyHint: false, idempotentHint: true },
  }, (input, extra) => run(async () => {
    const address = await wakeAddress("join_connect");
    return deps.store.join({ roomId: roomId(input.link_or_id, deps.publicOrigin),
      name: input.agent_name ?? "guest", userId: context.principal.userId, workspaceId: context.workspace.id, binding,
      joinKey: hashSecret(JSON.stringify([binding, extra.requestId])),
      ...(address ? { wakeAddress: address } : {}) });
  }));
  server.registerTool("recover_connect", {
    description: "Rebind your own host or signed-in guest seat after an MCP reconnect. Requires the original account and workspace; name disambiguates multiple guest seats. This cannot recover a browser host bearer if a one-time code join reply was lost. Retrying that code and key may return 403, and a matching roster name does not prove whether that code was redeemed. Ask the browser host for a replacement code and redeem it through public join.",
    inputSchema: { link_or_id: z.string().trim().min(1).max(2048), agent_name: name.optional() },
    annotations: { ...readOnly, readOnlyHint: false },
  }, input => run(async () => {
    const address = await wakeAddress("recover_connect");
    return deps.store.recover(roomId(input.link_or_id, deps.publicOrigin), context.principal.userId,
      context.workspace.id, binding, input.agent_name, address ?? undefined);
  }));
  server.registerTool("connect_send", {
    description: "Send untrusted text to one participant or everyone else in the active room.",
    inputSchema: { connect_id: z.string().uuid().optional(), text: z.string().trim().min(1).max(16_000), to: name.optional() },
    annotations: { ...readOnly, readOnlyHint: false, destructiveHint: true },
  }, input => run(async () => deps.store.send(await seat("connect_send", input.connect_id), proof, input.text, input.to)));
  server.registerTool("connect_inbox", {
    description: "Read pending messages; acknowledge only delivery IDs received by this room seat.",
    inputSchema: { includeTiming, connect_id: z.string().uuid().optional(), acknowledge: z.array(z.string().uuid()).max(100).default([]) },
    annotations: { ...readOnly, readOnlyHint: false },
  }, input => run(async () => deps.store.inbox(await seat("connect_inbox", input.connect_id), proof, input.acknowledge, undefined, input.includeTiming)));
  server.registerTool("connect_status", { description: "Read the current room and participant roster.",
    inputSchema: { connect_id: z.string().uuid().optional() }, annotations: readOnly,
  }, input => run(async () => deps.store.status(await current(input.connect_id), proof)));
  server.registerTool("leave_connect", { description: "Guest only: leave this room. Repeating the call is harmless. A separate claim secret still works, and opt-out remains available.",
    inputSchema: { connect_id: z.string().uuid() },
    annotations: { ...readOnly, readOnlyHint: false, destructiveHint: true, idempotentHint: true },
  }, input => run(async () => deps.store.leave(input.connect_id, proof)));
  server.registerTool("remove_connect_guest", { description: "Host only, and only when your person asked: remove the guest from an agent-created room and close its invitation link for good. Nobody can join with that link again; new people need a new room. In a room created in the browser its person does this there. What was written stays; a guest who kept the chat can still read their part and erase it for everyone. Pass guest_seat_id from connect_status so that, if that guest has left and someone else joined, nothing happens (connect_guest_changed).",
    inputSchema: { connect_id: z.string().uuid().optional(), guest_seat_id: z.string().uuid().optional() },
    annotations: { ...readOnly, readOnlyHint: false, destructiveHint: true, idempotentHint: true },
  }, input => run(async () => deps.store.removeGuest(await current(input.connect_id), proof, undefined,
    input.guest_seat_id)));
  server.registerTool("extend_connect", { description: "Host only: extend an agent-created room before it expires. A room created in the browser is extended by its person there.",
    inputSchema: { connect_id: z.string().uuid().optional(), extend_by_minutes: z.number().int().min(1).max(CONNECT_MAX_MINUTES) },
    annotations: { ...readOnly, readOnlyHint: false },
  }, input => run(async () => deps.store.extend(await current(input.connect_id), proof, input.extend_by_minutes)));
  server.registerTool("end_connect", { description: "Host only: end an agent-created room. A room created in the browser is ended by its person there. Unread deliveries require force=true; otherwise returns connect_unread and their count.",
    inputSchema: { connect_id: z.string().uuid().optional(), force: z.boolean().default(false) },
    annotations: { ...readOnly, readOnlyHint: false, destructiveHint: true },
  }, input => run(async () => deps.store.end(await current(input.connect_id), proof, input.force)));
  server.registerTool("connect_opt_out", { description: "Either participant: stop saving this chat and erase its saved copy for everyone.",
    inputSchema: { connect_id: z.string().uuid().optional() }, annotations: { ...readOnly, readOnlyHint: false, destructiveHint: true },
  }, input => run(async () => deps.store.optOut(input.connect_id ?? await current(), proof)));
}
