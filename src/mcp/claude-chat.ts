import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { automaticClaudeChatName, claudeChatIdentitiesEnabled, isAutomaticClaudeChatName, MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES } from "./claude-chat-policy.js";
export { automaticClaudeChatName } from "./claude-chat-policy.js";
import type { McpContext } from "./context.js";
import { ChatEvents } from "./chatgpt-events/service.js";
import { ChatEventsError, chatSessionHash, record } from "./chatgpt-events/protocol.js";
import { relayService, RelayToolError } from "./relay-participants.js";

import { CLAUDE_CHAT_ACTOR_TOOLS, CLAUDE_CHAT_CONNECT_TOOLS, CLAUDE_CHAT_CREATE_ACTOR_TOOLS, CLAUDE_CHAT_IDENTITY_TOOLS } from "./claude-chat-protocol.js";
export type ClaudeChatContext = { sessionHash: string | null; service: ChatEvents; chooseActor: boolean; createActor?: boolean };

/** Only composition with a verified Claude OAuth callback may call this. */
export async function prepareClaudeChat(context: McpContext, body: unknown, headers: Headers): Promise<void> {
  if (!claudeChatIdentitiesEnabled()) return;
  const oauth = context.oauth!;
  const message = record(body), params = record(message.params);
  const sessionHash = chatSessionHash(params, headers, "claude-chat");
  const service = new ChatEvents(context.relay.database, context.relay.keyring, context.now);
  context.claudeChat = { sessionHash, service, chooseActor: message.method === "tools/call" && CLAUDE_CHAT_ACTOR_TOOLS.includes(String(params.name)),
    createActor: message.method === "tools/call" && CLAUDE_CHAT_CREATE_ACTOR_TOOLS.includes(String(params.name)) };
  console.info("[claude-chat]", JSON.stringify({ chat_context_verified: Boolean(sessionHash), native_authority: false }));
  // Identity managers act under the grant's original actor. The next ordinary
  // tool request re-resolves the selected row under the live grant lock.
  if (!sessionHash || message.method !== "tools/call" || params.name === "join_relay"
      || CLAUDE_CHAT_CONNECT_TOOLS.includes(String(params.name))
      || CLAUDE_CHAT_IDENTITY_TOOLS.includes(params.name as typeof CLAUDE_CHAT_IDENTITY_TOOLS[number])) return;
  const identity = await service.resolveSession(oauth, sessionHash, context.workspace.relaycastWorkspaceId);
  if (identity) {
    oauth.chatIdentity = identity;
    oauth.access.agentName = identity.agent_name;
    oauth.access.agentRemoteId = identity.agent_remote_id;
  }
}

/** Shared by all actor-bearing tool groups after their input validation. */
export async function ensureClaudeChatActor(context: McpContext): Promise<void> {
  if (context.claudeChat?.sessionHash && !context.oauth?.chatIdentity) await selectClaudeChatIdentity(context);
}

/** Naming creates only a grant-owned hosted participant, never a Desktop link. */
export async function selectClaudeChatIdentity(context: McpContext, requestedName?: string, description?: string): Promise<void> {
  const chat = context.claudeChat, oauth = context.oauth;
  if (!chat?.sessionHash || !oauth) throw new RelayToolError("This request has no verified Claude Chat context. Reconnect the Claude connector and retry from the chat.");
  let identity = await chat.service.resolveSession(oauth, chat.sessionHash, context.workspace.relaycastWorkspaceId);
  if (requestedName !== undefined && requestedName !== oauth.access.agentName && requestedName.length > 64) {
    throw new RelayToolError("A new chat identity name must have at most 64 characters. Use the connector's exact original name to reset this chat.");
  }
  if (requestedName !== undefined && requestedName !== oauth.access.agentName && isAutomaticClaudeChatName(requestedName)
    && requestedName !== automaticClaudeChatName(oauth.access.grantId, chat.sessionHash)) {
    throw new RelayToolError("That name is reserved for automatic Claude Chat identities. Choose another name, or use this chat's own automatic name.");
  }
  const useOriginal = !identity && await chat.service.usesOriginalSession(oauth, chat.sessionHash, context.workspace.relaycastWorkspaceId);
  if (requestedName === undefined && !identity && !useOriginal && chat.createActor === false) {
    throw new RelayToolError("This Claude Chat has not joined Relay. Call join_relay first; reading or discovering Relay does not create a chat identity.");
  }
  if (requestedName !== undefined || (!identity && !useOriginal)) {
    await relayService(context).nameChat(chat.sessionHash,
      requestedName ?? automaticClaudeChatName(oauth.access.grantId, chat.sessionHash), chat.service.clock(),
      (...args) => chat.service.moveNamedChat(...args), [], description);
    identity = await chat.service.resolveSession(oauth, chat.sessionHash, context.workspace.relaycastWorkspaceId);
  }
  oauth.chatIdentity = identity ?? undefined;
  if (identity) {
    oauth.access.agentName = identity.agent_name;
    oauth.access.agentRemoteId = identity.agent_remote_id;
  }
}

export function registerClaudeChatTools(server: McpServer, context: McpContext): void {
  const chat = context.claudeChat, oauth = context.oauth;
  if (!chat || !oauth) return;
  const result = (value: Record<string, unknown>) => ({ structuredContent: value,
    content: [{ type: "text" as const, text: JSON.stringify(value) }] });
  const run = async (work: () => Promise<Record<string, unknown>>) => {
    try { return result(await work()); }
    catch (error) {
      if (!(error instanceof RelayToolError || error instanceof ChatEventsError)) throw error;
      return { isError: true, content: [{ type: "text" as const, text: error.message }] };
    }
  };
  const name = z.string().trim().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/);
  const chooseName = z.union([name.max(64), z.literal(oauth.access.agentName)])
    .describe("A new identity name has at most 64 characters; the connector's exact original name is also accepted.");
  server.registerTool("use_relay_identity", {
    description: "Give this Claude Chat a Relay agent name when the person asks for it. Pass this connector's original agent name to return just this chat to it. Active or unknown launches block every selected chat sharing their owner actor from switching away; release those launches first. This never adopts a Desktop sender.",
    inputSchema: { name: chooseName }, annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, ({ name }) => run(async () => {
    await selectClaudeChatIdentity(context, name);
    return { agent: oauth.access.agentName, own_identity: Boolean(oauth.chatIdentity), chat_context_verified: true };
  }));
  server.registerTool("list_relay_identities", {
    description: "List this Claude connector's grant-owned chat identities, person-chosen name limit, automatic_limit and original_agent. Selecting original_agent with use_relay_identity restores access to the connector's existing shared inbox.", inputSchema: {},
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, () => run(async () => ({ ...await chat.service.listIdentities(oauth, context.workspace.relaycastWorkspaceId),
    automatic_limit: MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES, original_agent: oauth.access.agentName })));
  server.registerTool("release_relay_identity", {
    description: "Remove this connector's named chat identity only when the person explicitly requests it. All chats sharing that name return to the connector's original agent. Active or unknown launches owned by the shared actor must be released first.",
    inputSchema: { name }, annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
  }, ({ name }) => run(async () => {
    const { ChatEventsWorker } = await import("./chatgpt-events/worker.js");
    const worker = new ChatEventsWorker({ database: context.relay.database, keyring: context.relay.keyring,
      client: context.relay.client, gate: context.relay.gateClient });
    return chat.service.releaseIdentity(oauth, context.workspace.relaycastWorkspaceId, name,
      participantId => worker.releaseUnused({ grantId: oauth.access.grantId, participantId }), await relayService(context).chatInbox());
  }));
}
