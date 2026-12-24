import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import { decryptSecret, hashSecret, type EncryptionKeyring } from "../crypto.js";
import type { Database } from "../database.js";
import type { Principal } from "../store.js";
import { ClaudeChatDeliveryAttempts } from "./claude-chat-delivery-attempts.js";
import { ClaudeChatRoutes, claudeRouteScope, type ClaudeChatRoute } from "./claude-chat-routes.js";
import { MessagingHttpError } from "./http.js";
import { createRelaycastClient, type HostedDelivery } from "./relaycast.js";

type Access = { principal: Principal; workspace: { id: string } };
const source = z.string().min(1).max(200);
const claimBody = z.object({ source_id: source }).strict();
const beginBody = claimBody.extend({ attempt_id: z.uuid() }).strict();
const settleBody = beginBody.extend({ outcome: z.enum(["delivered", "uncertain", "refused"]) }).strict();
const bindBody = z.object({ identity_id: z.uuid(), native_organization_id: z.uuid(),
  native_session_id: z.string().regex(/^cse_[A-Za-z0-9]{10,128}$/), confirmed: z.literal(true) }).strict();

/** Delivery only: personal Desktop bearer, never hosted MCP or native sender proof. */
export async function handleClaudeChatDeliveryRoutes(request: IncomingMessage, response: ServerResponse, path: string, method: string,
  deps: { database: Database; keyring: EncryptionKeyring; relaycastUrl: string; relaygatePublicUrl?: string | null;
    fetchImpl?: typeof fetch;
    workspaceAccess(request: IncomingMessage, workspaceId: string): Promise<Access>;
    requestObject(request: IncomingMessage): Promise<Record<string, unknown>>;
    json(response: ServerResponse, status: number, body: unknown, privateResponse?: boolean): void;
    bearer(request: IncomingMessage): string | null;
  }): Promise<boolean> {
  const match = /^\/api\/v1\/workspaces\/([^/]+)\/messaging\/claude-chat-routes(?:\/([0-9a-f-]{36})(?:\/deliveries(?:\/([1-9][0-9]{0,29})\/(claim|begin|settle))?)?)?$/.exec(path);
  if (!match) return false;
  let workspaceId: string;
  try { workspaceId = decodeURIComponent(match[1]!); } catch { throw new MessagingHttpError(404, "workspace_not_found", "Workspace not found"); }
  const personal = async () => {
    const access = await deps.workspaceAccess(request, workspaceId);
    const p = access.principal;
    if (!deps.bearer(request) || !p.scopes.includes("cli:auth") || p.pendingHandoff || p.handoff
      || p.nonPersonalSignIn || p.provisionedByTokenId) {
      throw new MessagingHttpError(403, "personal_desktop_required", "Claude Chat delivery requires your own exchanged Desktop sign-in.");
    }
    return access;
  };
  const access = await personal(), owner = { userId: access.principal.userId, workspaceId: access.workspace.id };
  const tokenHash = hashSecret(deps.bearer(request)!);
  const routes = new ClaudeChatRoutes({ database: deps.database, authorizePerson: async (tx, scope) => {
    // Use the current transaction's executor, including on single-connection
    // databases. Re-entering workspaceAccess here can deadlock that connection.
    const live = await tx.query(`SELECT 1 FROM token_sessions s
      JOIN workspaces w ON w.id=s.workspace_id AND w.organization_id=s.organization_id
      JOIN organization_memberships m ON m.organization_id=w.organization_id AND m.user_id=s.user_id
      WHERE s.id=$1 AND s.access_token_hash=$2 AND s.user_id=$3 AND s.workspace_id=$4
        AND s.revoked_at IS NULL AND s.access_token_expires_at>clock_timestamp()
        AND 'cli:auth'=ANY(s.scopes) AND NOT ('mcp:desktop'=ANY(s.scopes))
        AND s.desktop_exchange_challenge IS NULL AND s.provisioned_by_token_id IS NULL
        AND NOT s.non_personal_sign_in AND m.role<>'guest'`,
    [access.principal.sessionId, tokenHash, scope.userId, scope.workspaceId]);
    if (!live.rows.length) {
      throw new MessagingHttpError(403, "claude_route_unavailable", "This Claude Chat delivery route is unavailable.");
    }
  } });
  const attempts = new ClaudeChatDeliveryAttempts({ database: deps.database, authorize: (tx, scope) => routes.authorize(tx, scope) });
  const body = async <T>(schema: z.ZodType<T>): Promise<T> => {
    const parsed = schema.safeParse(await deps.requestObject(request));
    if (!parsed.success) throw new MessagingHttpError(400, "invalid_request", "Invalid Claude Chat delivery request.");
    return parsed.data;
  };
  const routeId = match[2], messageId = match[3], action = match[4];
  const deliveriesPath = Boolean(routeId && path.endsWith("/deliveries"));
  if (!routeId) {
    if (method === "GET") deps.json(response, 200, { targets: await routes.targets(owner), routes: await routes.list(owner) }, true);
    else if (method === "PUT") {
      const input = await body(bindBody);
      const route = await routes.bind(owner, { identityId: input.identity_id, nativeOrganizationId: input.native_organization_id, nativeSessionId: input.native_session_id });
      deps.json(response, 201, { route }, true);
    } else throw new MessagingHttpError(405, "method_not_allowed", "Use GET or PUT.");
    return true;
  }
  if (!deliveriesPath && !action) {
    if (method !== "DELETE") throw new MessagingHttpError(405, "method_not_allowed", "Use DELETE.");
    await routes.unbind(owner, routeId);
    deps.json(response, 200, { unlinked: true }, true);
    return true;
  }
  if (deliveriesPath ? method !== "GET" : method !== "POST") throw new MessagingHttpError(405, "method_not_allowed", deliveriesPath ? "Use GET." : "Use POST.");
  const route = await routes.read(owner, routeId);
  const client = createRelaycastClient({ internalOrigin: deps.relaygatePublicUrl ?? deps.relaycastUrl, fetchImpl: deps.fetchImpl });
  const credential = async (r: ClaudeChatRoute) => {
    const row = (await deps.database.query<{ token_ciphertext: string }>(`SELECT token_ciphertext FROM hosted_relay_participants
      WHERE id=$1 AND user_id=$2 AND workspace_id=$3 AND chat_grant_id=$4 AND relaycast_workspace_id=$5 AND agent_remote_id=$6`,
    [r.participant_id, owner.userId, owner.workspaceId, r.grant_id, r.relay_workspace_id, r.relay_agent_id])).rows[0];
    if (!row) throw new MessagingHttpError(403, "claude_route_unavailable", "This Claude Chat delivery route is unavailable.");
    return decryptSecret(row.token_ciphertext, deps.keyring);
  };
  const token = await credential(route);
  const pending = async (): Promise<HostedDelivery[]> => {
    const messages = await client.readHostedInbox(token, AbortSignal.timeout(10_000));
    await routes.read(owner, routeId); // Recheck after the upstream read, before returning content.
    return messages;
  };
  if (deliveriesPath) {
    deps.json(response, 200, { route, deliveries: await pending() }, true);
    return true;
  }
  const scope = claudeRouteScope(route, messageId!);
  if (action === "settle") {
    const input = await body(settleBody);
    const settled = await attempts.settle(scope, input.source_id, input.attempt_id, input.outcome);
    if (settled && input.outcome === "delivered") {
      const delivery = (await pending()).find(item => item.message_id === messageId);
      if (delivery) await client.acknowledgeDelivery(token, delivery.delivery_id);
    }
    deps.json(response, 200, { settled }, true);
    return true;
  }
  const delivery = (await pending()).find(item => item.message_id === messageId);
  if (!delivery) throw new MessagingHttpError(409, "claude_delivery_not_pending", "This message is no longer pending for this Claude identity.");
  if (action === "claim") {
    const input = await body(claimBody);
    const claim = await attempts.claim(scope, input.source_id);
    const existing = claim ? null : await attempts.status(scope);
    // A lost acknowledgement can be recovered by another opted-in Desktop,
    // using the durable success proof; it never authorizes another injection.
    if (existing?.state === "delivered") await client.acknowledgeDelivery(token, delivery.delivery_id);
    deps.json(response, 200, { claim, existing_state: existing?.state ?? null }, true);
  } else {
    const input = await body(beginBody);
    deps.json(response, 200, { dispatch: await attempts.begin(scope, input.source_id, input.attempt_id) }, true);
  }
  return true;
}
