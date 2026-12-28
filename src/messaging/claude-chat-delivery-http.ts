import { hostedDeliveryKey, recordHostedPickup, includeTiming, timingFields, timingRequested } from "./delivery-timing.js";
import { acknowledgeClaudeDelivery, CLAUDE_ACK_INLINE_TIMEOUT_MS, repairClaudeAcknowledgements } from "./claude-chat-acknowledgements.js";
import { serveClaudeChatPush } from "./claude-chat-push.js";
import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import { decryptSecret, encryptSecret, hashSecret, type EncryptionKeyring } from "../crypto.js";
import type { Database } from "../database.js";
import type { Principal } from "../store.js";
import { ClaudeChatDeliveryAttempts } from "./claude-chat-delivery-attempts.js";
import { ClaudeChatInbox, ClaudeChatInboxPageError } from "./claude-chat-inbox.js";
import { observeClaudeChat, observeClaudeChatBacklog } from "./claude-chat-observation.js";
import { ClaudeChatRoutes, claudeRouteScope, type ClaudeChatRoute } from "./claude-chat-routes.js";
import { MessagingHttpError } from "./http.js";
import { createRelaycastClient, RelaycastCallError, type HostedDelivery } from "./relaycast.js";
import { enrolHostedAtGate, freshAtGate } from "../mcp/hosted-gate.js";
import { HOSTED_SOURCE, ownerHash } from "../mcp/relay-participants.js";
import { claudeChatDeliveryEnabled } from "../mcp/claude-chat-policy.js";

type Access = { principal: Principal; workspace: { id: string } };
type Credential = { client: ReturnType<typeof createRelaycastClient>; token: string };
const renewing = new WeakMap<Database, Map<string, Promise<Credential>>>();
const source = z.string().min(1).max(200);
const cursor = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER)
  .describe("Page-start after_seq used to read the page containing this message; use 0 for its first page, never that page's next_after_seq.");
const claimBody = z.object({ includeTiming, source_id: source, after_seq: cursor.optional() }).strict();
const beginBody = claimBody.extend({ attempt_id: z.uuid() }).strict();
const settleBody = beginBody.extend({ outcome: z.enum(["delivered", "uncertain", "refused", "deferred"]) }).strict();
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
  const eventsPath = /\/claude-chat-routes\/[0-9a-f-]{36}\/events$/.test(path);
  const routePath = eventsPath ? path.slice(0, -"/events".length) : path;
  const match = /^\/api\/v1\/workspaces\/([^/]+)\/messaging\/claude-chat-routes(?:\/([0-9a-f-]{36})(?:\/deliveries(?:\/([1-9][0-9]{0,29})\/(claim|begin|settle))?)?)?$/.exec(routePath);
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
  const unlinkOnly=method==="DELETE" && Boolean(match[2]) && !eventsPath && !path.includes("/deliveries");
  if (!unlinkOnly && !claudeChatDeliveryEnabled()) throw new MessagingHttpError(503, "claude_chat_delivery_disabled", "Claude Chat delivery is not enabled for this deployment.");
  const tokenHash = hashSecret(deps.bearer(request)!);
  const routes = new ClaudeChatRoutes({ database: deps.database, authorizePerson: async (tx, scope) => {
    if (!unlinkOnly && !claudeChatDeliveryEnabled()) throw new MessagingHttpError(503, "claude_chat_delivery_disabled", "Claude Chat delivery is not enabled for this deployment.");
    // Use the current transaction's executor, including on single-connection
    // databases. Re-entering workspaceAccess here can deadlock that connection.
    const live = await tx.query(`SELECT 1 FROM token_sessions s
      JOIN workspaces w ON w.id=s.workspace_id AND w.organization_id=s.organization_id
      JOIN organization_memberships m ON m.organization_id=w.organization_id AND m.user_id=s.user_id
      WHERE s.id=$1 AND s.access_token_hash=$2 AND s.user_id=$3 AND s.workspace_id=$4
        AND s.revoked_at IS NULL AND s.access_token_expires_at>clock_timestamp()
        AND 'cli:auth'=ANY(s.scopes) AND NOT ('mcp:desktop'=ANY(s.scopes))
        AND s.desktop_exchange_challenge IS NULL AND s.provisioned_by_token_id IS NULL
        AND NOT s.non_personal_sign_in AND m.role<>'guest' FOR SHARE OF s`,
    [access.principal.sessionId, tokenHash, scope.userId, scope.workspaceId]);
    if (!live.rows.length) {
      throw new MessagingHttpError(403, "claude_route_unavailable", "This Claude Chat delivery route is unavailable.");
    }
  } });
  const attempts = new ClaudeChatDeliveryAttempts({ database: deps.database, authorize: (tx, scope) => routes.authorize(tx, scope) });
  const inboxPages = new ClaudeChatInbox({ database: deps.database, authorize: (tx, scope) => routes.authorize(tx, scope) });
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
  if (!deliveriesPath && !action && !eventsPath) {
    if (method !== "DELETE") throw new MessagingHttpError(405, "method_not_allowed", "Use DELETE.");
    await routes.unbind(owner, routeId);
    deps.json(response, 200, { unlinked: true }, true);
    return true;
  }
  if ((deliveriesPath || eventsPath) ? method !== "GET" : method !== "POST") throw new MessagingHttpError(405, "method_not_allowed", (deliveriesPath || eventsPath) ? "Use GET." : "Use POST.");
  const route = await routes.read(owner, routeId);
  const upstream = createRelaycastClient({ internalOrigin: deps.relaycastUrl, fetchImpl: deps.fetchImpl });
  const gate = deps.relaygatePublicUrl ? createRelaycastClient({ internalOrigin: deps.relaygatePublicUrl, fetchImpl: deps.fetchImpl }) : null;
  const loadCredential = async (r: ClaudeChatRoute): Promise<Credential> => {
    const row = (await deps.database.query<{ token_ciphertext: string; relaygate_agent_id: string | null; agent_name: string;
      organization_id: string; relaycast_api_key_ciphertext: string; admitted_clients: string[] }>(`SELECT p.token_ciphertext,p.relaygate_agent_id,p.agent_name,
      w.organization_id,w.relaycast_api_key_ciphertext,p.admitted_clients FROM hosted_relay_participants p JOIN workspaces w ON w.id=p.workspace_id
      WHERE p.id=$1 AND p.user_id=$2 AND p.workspace_id=$3 AND p.chat_grant_id=$4 AND p.relaycast_workspace_id=$5 AND p.agent_remote_id=$6`,
    [r.participant_id, owner.userId, owner.workspaceId, r.grant_id, r.relay_workspace_id, r.relay_agent_id])).rows[0];
    if (!row) throw new MessagingHttpError(403, "claude_route_unavailable", "This Claude Chat delivery route is unavailable.");
    const unavailable = () => new MessagingHttpError(403, "claude_route_unavailable", "This Claude Chat delivery identity is unavailable. Reconnect it before retrying.");
    const oldToken = decryptSecret(row.token_ciphertext, deps.keyring);
    if (!row.relaygate_agent_id && !gate) return { client: upstream, token: oldToken };
    if (!gate) throw unavailable(); // Never send an rg_ credential to Relaycast.
    let expired = row.relaygate_agent_id === null;
    if (row.relaygate_agent_id) try {
      const who = await gate.whoami(oldToken, AbortSignal.timeout(10_000));
      if (who.agentId !== row.relaygate_agent_id || (who.userId !== null && who.userId !== owner.userId)) throw unavailable();
      const remote = await gate.authenticatedAgent(oldToken, AbortSignal.timeout(10_000));
      if (remote.id !== r.relay_agent_id || remote.name !== row.agent_name || remote.status === "released") throw unavailable();
      if (row.admitted_clients.includes("mcp")) return { client: gate, token: oldToken };
    } catch (error) {
      if (!(error instanceof RelaycastCallError) || error.status !== 401) throw error;
      expired = true;
    }
    // The established hosted enrolment path renews the same immutable actor;
    // Claude Chat retains the generic MCP policy ceiling. No transaction is
    // open during gate introspection/registration.
    await routes.read(owner, routeId);
    const remote = await upstream.getRosterAgent(decryptSecret(row.relaycast_api_key_ciphertext, deps.keyring), row.agent_name);
    if (!remote || remote.id !== r.relay_agent_id || remote.status === "released") throw unavailable();
    if (!row.relaygate_agent_id && (remote.metadata.source !== HOSTED_SOURCE || remote.metadata.owner_hash !== ownerHash(owner.userId)
      || remote.metadata.cloud_workspace_id !== owner.workspaceId || remote.metadata.chat_grant_id !== r.grant_id)) throw unavailable();
    const enrolled = await enrolHostedAtGate({ database: deps.database, gate }, { workspaceId: owner.workspaceId,
      organizationId: row.organization_id, userId: owner.userId, agentName: row.agent_name, client: "mcp" });
    if (enrolled.relaycastAgentId !== r.relay_agent_id) {
      if (freshAtGate(enrolled)) await gate.releaseOwnAgent(enrolled.token).catch(() => {});
      throw unavailable();
    }
    const saved = await deps.database.transaction(async tx => {
      // Keep grant -> participant lock order. Acquire an exclusive participant
      // lock before authorize's shared locks, avoiding two concurrent upgrades.
      await tx.query("SELECT id FROM mcp_oauth_grants WHERE id=$1 FOR SHARE", [r.grant_id]);
      const current = (await tx.query<{ token_ciphertext: string; relaygate_agent_id: string | null; admitted_clients: string[] }>(
        "SELECT token_ciphertext,relaygate_agent_id,admitted_clients FROM hosted_relay_participants WHERE id=$1 FOR UPDATE", [r.participant_id])).rows[0];
      await routes.authorize(tx, claudeRouteScope(r, "1"));
      if (!current) throw unavailable();
      if (current.token_ciphertext !== row.token_ciphertext || current.relaygate_agent_id !== row.relaygate_agent_id) {
        if (!current.relaygate_agent_id || !current.admitted_clients.includes("mcp")) throw unavailable();
        return decryptSecret(current.token_ciphertext, deps.keyring);
      }
      await tx.query(`UPDATE hosted_relay_participants SET token_ciphertext=$2,relaygate_agent_id=$3,admitted_clients=$4,updated_at=now()
        WHERE id=$1 AND token_ciphertext=$5 AND relaygate_agent_id IS NOT DISTINCT FROM $6 AND agent_remote_id=$7 AND chat_grant_id=$8`,
      [r.participant_id, encryptSecret(enrolled.token, deps.keyring.active), enrolled.relaygateAgentId,
        expired ? ["mcp"] : [...new Set([...row.admitted_clients, "mcp"])], row.token_ciphertext, row.relaygate_agent_id, r.relay_agent_id, r.grant_id]);
      return enrolled.token;
    });
    return { client: gate, token: saved };
  };
  const resolveCredential = async (): Promise<Credential> => {
    let map = renewing.get(deps.database);
    if (!map) { map = new Map(); renewing.set(deps.database, map); }
    let work = map.get(route.id);
    if (!work) { work = loadCredential(route); map.set(route.id, work); }
    try {
      const result = await work;
      await routes.read(owner, routeId);
      return result;
    } finally { if (map.get(route.id) === work) map.delete(route.id); }
  };
  let credentialForRequest:Promise<Credential>|undefined;
  const credential=async():Promise<Credential>=>{
    const current=await (eventsPath?resolveCredential():credentialForRequest??=resolveCredential());
    await routes.read(owner,routeId);
    return current;
  };
  if (eventsPath) {
    await serveClaudeChatPush({ request, response, route, database: deps.database, keyring: deps.keyring,
      authorize: (tx, scope) => routes.authorize(tx, scope), credential: async () => {
        const current = await credential();
        return { ...current, baseUrl: current.client === gate ? deps.relaygatePublicUrl! : deps.relaycastUrl };
      } });
    return true;
  }
  const pending = async (afterSeq = 0, reauthorize = true): Promise<Credential & { messages: HostedDelivery[] }> => {
    const { client, token } = await credential();
    let messages: HostedDelivery[];
    try { messages = await client.readHostedInbox(token, AbortSignal.timeout(10_000), afterSeq); }
    catch (error) {
      if (error instanceof RelaycastCallError && error.status === 200) throw new MessagingHttpError(503, "claude_inbox_unavailable", "Claude Chat inbox is unavailable.");
      throw error;
    }
    if (reauthorize) await routes.read(owner, routeId);
    return { client, token, messages };
  };
  if (deliveriesPath) {
    const params = new URL(request.url ?? path, "http://relay.invalid").searchParams;
    const parsed = cursor.safeParse(params.has("after_seq") ? Number(params.get("after_seq")) : 0);
    if (!parsed.success || params.getAll("after_seq").length > 1 || (params.has("after_seq") && !/^\d+$/.test(params.get("after_seq")!))) throw new MessagingHttpError(400, "invalid_request", "Invalid Claude inbox cursor.");
    const routeScope = claudeRouteScope(route, "1");
    const after = parsed.data;
    const current = await pending(after, false);
    let page;
    try { page = await inboxPages.page(routeScope, after, current.messages.map(item => ({ ...item, seq: item.seq ?? NaN }))); }
    catch (error) {
      if (error instanceof ClaudeChatInboxPageError) throw new MessagingHttpError(503, "claude_inbox_unavailable", "Claude Chat inbox is unavailable.");
      throw error;
    }
    const keys = page.deliveries.map(item => hostedDeliveryKey(routeScope.relayWorkspaceId, routeScope.relayAgentId, item.delivery_id));
    const timed = timingRequested(request.url);
    const times = await recordHostedPickup(deps.database, routeScope.participantId, keys, timed);
    if (timed) page.deliveries = page.deliveries.map((item, i) => ({ ...item, ...times.get(keys[i]!) }));
    // One bounded repair per pushed scan, rather than once on every page.
    if (after === 0) await repairClaudeAcknowledgements({ scope: routeScope, attempts,
      send: (id, signal) => current.client.acknowledgeDelivery(current.token, id, signal) });
    // page() reauthorized after the upstream read. The first-page summary
    // reauthorizes after repair; continuations do not scan the ACK backlog.
    const acknowledgements=after===0?await attempts.acknowledgementSummary(routeScope):undefined;
    if(acknowledgements)observeClaudeChatBacklog(acknowledgements);
    deps.json(response, 200, { route, ...page, ...(acknowledgements?{acknowledgements}:{}) }, true);
    return true;
  }
  const scope = claudeRouteScope(route, messageId!);
  const acknowledge = async (afterSeq?: number): Promise<"acknowledged"|"unavailable"|"pending"> => {
    const stored = await attempts.acknowledgement(scope);
      if(stored?.outcome==="acknowledged")return "acknowledged";
      if(stored?.outcome==="unavailable")return "unavailable";
      let id = stored?.deliveryId??null;
    let current: Credential;
    try {
      if (id) current = await credential();
      else {
        const page = await pending(afterSeq);
        current = page;
        id = page.messages.find(item => item.message_id === messageId)?.delivery_id ?? null;
      }
      if (!id) throw new Error("ACK unavailable");
    } catch {
      observeClaudeChat("ack_inline_failed");
      return "pending";
    }
    // Resolve credentials, authorization and legacy lookup before starting the
    // network-only deadline. Never leave setup work racing an ACK timeout.
    const deliveryId = id;
    const outcome = await acknowledgeClaudeDelivery({
      timeoutMs: CLAUDE_ACK_INLINE_TIMEOUT_MS,
      send: signal => current.client.acknowledgeDelivery(current.token, deliveryId, signal),
      mark: result => attempts[result==="acknowledged"?"acknowledged":"unavailable"](scope, deliveryId),
    });
    if(outcome==="unchanged")return (await attempts.acknowledgement(scope))?.outcome??"pending";
      if (outcome==="pending") observeClaudeChat("ack_inline_failed");
    else if(outcome==="unavailable") observeClaudeChat("ack_unavailable");
    return outcome;
  };
  if (action === "settle") {
    const input = await body(settleBody);
    if (input.outcome === "deferred") {
      const retry = await attempts.defer(scope, input.source_id, input.attempt_id);
      // Deferral rotates the attempt. Its replacement has not begun.
      deps.json(response, 200, { settled: retry !== null, acknowledged: false, acknowledgement: "not_attempted",
        retry_at: retry?.toISOString() ?? null, ...timingFields(input.includeTiming && retry !== null, "desktop") }, true);
      return true;
    }
    const settled = await attempts.settle(scope, input.source_id, input.attempt_id, input.outcome);
    const acknowledgement = settled && (input.outcome === "delivered" || input.outcome === "refused") ? await acknowledge(input.after_seq) : "not_attempted";
    const timing = input.includeTiming && settled ? await attempts.timing(scope, input.attempt_id) : {};
    deps.json(response, 200, { ...timing, settled, acknowledged:acknowledgement==="acknowledged", acknowledgement }, true);
    return true;
  }
  const input = await body(action === "claim" ? claimBody : beginBody);
  if (action === "begin") {
    // The durable claim and opaque attempt prove membership; no inbox read.
    const attemptId = (input as z.infer<typeof beginBody>).attempt_id;
    const dispatch = await attempts.begin(scope, input.source_id, attemptId);
    deps.json(response, 200, { dispatch, ...(dispatch && input.includeTiming ? await attempts.timing(scope, attemptId) : {}) }, true);
    return true;
  }
  const previous = await attempts.status(scope);
  if (previous && ["delivered", "refused", "uncertain"].includes(previous.state)) {
    if (previous.state !== "uncertain") await acknowledge(input.after_seq);
    const timing = input.includeTiming ? await attempts.timing(scope, previous.attemptId) : {};
    deps.json(response, 200, { ...timing, claim: null, existing_state: previous.state, retry_at: null }, true);
    return true;
  }
  const inbox = await pending(input.after_seq ?? 0);
  const delivery = inbox.messages.find(item => item.message_id === messageId);
  if (!delivery) throw new MessagingHttpError(409, "claude_delivery_not_pending", "This message is not in the supplied page. Use the page-start after_seq that returned it, or rescan from zero.");
  const claim = await attempts.claim(scope, input.source_id, delivery.delivery_id);
  const existing = claim ? null : await attempts.status(scope);
  // A lost acknowledgement can be recovered by another opted-in Desktop,
  // using the durable success proof; it never authorizes another injection.
  if (existing?.state === "delivered" || existing?.state === "refused") await acknowledge(input.after_seq);
  const attemptId = claim?.attemptId ?? existing?.attemptId;
  const timing = input.includeTiming && attemptId ? await attempts.timing(scope, attemptId) : {};
  deps.json(response, 200, { ...timing, claim, existing_state: existing?.state ?? null,
    retry_at: existing?.state === "claimed" ? existing.expiresAt.toISOString() : null }, true);
  return true;
}
