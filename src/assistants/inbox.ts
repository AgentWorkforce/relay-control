import { createHash } from "node:crypto";
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { decryptSecret, encryptSecret, type EncryptionKeyring } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { GATE_ONLY_PERSON_IDENTITY_NAME_PREFIX } from "../messaging/identity.js";
import { RelaycastCallError, type RelaycastClient } from "../messaging/relaycast.js";

export type Owner = { organizationId: string; workspaceId: string; userId: string };
export type InboxDeps = {
  database: Database; keyring: EncryptionKeyring; gateOnly: boolean;
  relaycast: Pick<RelaycastClient, "getAgent" | "getRosterAgent" | "registerHosted" | "takeOver" | "sendDirectMessage"
    | "replyToMessage" | "listConversations" | "listMessages" | "getMessage">;
  binding(workspaceId: string): Promise<{ relaycastWorkspaceId: string; relaycastApiKey: string } | null>;
};
const SOURCE = "control-assistant-inbox";
type Row = { relaycast_workspace_id: string; agent_name: string; agent_remote_id: string; token_ciphertext: string };

/** The stable sender name an owner allows in a Grok routine's sender filter. */
export function inboxName(owner: Owner, gateOnly: boolean): string {
  const digest = createHash("sha256").update(JSON.stringify([SOURCE, owner.workspaceId, owner.userId])).digest("hex");
  return `${gateOnly ? GATE_ONLY_PERSON_IDENTITY_NAME_PREFIX : ""}assistant-inbox-${digest.slice(0, 16)}`;
}

/** One private Relay identity per owner and workspace, held by Control only. */
export class AssistantInboxes {
  constructor(private readonly deps: InboxDeps) {}

  name(owner: Owner) { return inboxName(owner, this.deps.gateOnly); }

  private async workspace(owner: Owner) {
    const found = await this.deps.binding(owner.workspaceId);
    if (!found) throw new Error("Assistant unavailable");
    return found;
  }

  /** `stale` is a token Relay refused: replace it, unless another caller already did. */
  private async identity(owner: Owner, stale?: string): Promise<{ name: string; token: string }> {
    const { database, relaycast, keyring } = this.deps;
    const workspace = await this.workspace(owner);
    const read = async (executor: SqlExecutor) => {
      const row = (await executor.query<Row>("SELECT * FROM assistant_inboxes WHERE workspace_id=$1 AND user_id=$2",
        [owner.workspaceId, owner.userId])).rows[0];
      return row?.relaycast_workspace_id === workspace.relaycastWorkspaceId
        ? { name: row.agent_name, token: decryptSecret(row.token_ciphertext, keyring) } : null;
    };
    const current = await read(database);
    if (current && current.token !== stale) return current;
    const name = this.name(owner);
    const metadata = { source: SOURCE, workspace_id: owner.workspaceId, owner_user_id: owner.userId };
    const owned = (agent: Awaited<ReturnType<typeof relaycast.getAgent>>) => agent && agent.metadata.source === SOURCE &&
      agent.metadata.workspace_id === owner.workspaceId && agent.metadata.owner_user_id === owner.userId;
    // Issuing a token revokes the previous one, so only one replica may do it at a time.
    return database.transaction(async tx => {
      await tx.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [`${SOURCE}:${owner.workspaceId}:${owner.userId}`]);
      const raced = await read(tx);
      if (raced && raced.token !== stale) return raced;
      const existing = await relaycast.getAgent(workspace.relaycastApiKey, name);
      if (existing && !owned(existing)) throw new Error("Assistant unavailable");
      const agent = existing
        ? { id: existing.id, token: await relaycast.takeOver(workspace.relaycastApiKey, name, existing.id, `selfhost-assistant-inbox:${owner.workspaceId}`) }
        : await relaycast.registerHosted(workspace.relaycastApiKey, name, metadata);
      await tx.query(`INSERT INTO assistant_inboxes(workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,token_ciphertext)
        VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (workspace_id,user_id) DO UPDATE SET relaycast_workspace_id=EXCLUDED.relaycast_workspace_id,
          agent_name=EXCLUDED.agent_name,agent_remote_id=EXCLUDED.agent_remote_id,token_ciphertext=EXCLUDED.token_ciphertext`,
      [owner.workspaceId, owner.userId, workspace.relaycastWorkspaceId, name, agent.id, encryptSecret(agent.token, keyring.active)]);
      return { name, token: agent.token };
    });
  }

  /** The exact current address of an immutable agent id, or null when it has none. */
  async address(owner: Owner, agentName: string, remoteId: string): Promise<string | null> {
    const agent = await this.deps.relaycast.getRosterAgent((await this.workspace(owner)).relaycastApiKey, agentName);
    return agent?.id === remoteId && agent.address?.includes("@") ? agent.address : null;
  }

  async open(owner: Owner, remoteId: string): Promise<{ senderName: string; address: string; client: Pick<Client, "callTool"> }> {
    const { database, relaycast } = this.deps;
    const peers = (await database.query<{ agent_name: string }>(`SELECT DISTINCT agent_name FROM hosted_relay_participants
      WHERE workspace_id=$1 AND user_id=$2 AND agent_remote_id=$3`, [owner.workspaceId, owner.userId, remoteId])).rows;
    const peer = peers.length === 1 ? peers[0]!.agent_name : null;
    const address = peer ? await this.address(owner, peer, remoteId) : null;
    if (!peer || !address) throw new Error("Assistant unavailable");
    const acting = async <T>(run: (me: { name: string; token: string }) => Promise<T>): Promise<T> => {
      const me = await this.identity(owner);
      try { return await run(me); }
      catch (error) {
        if (!(error instanceof RelaycastCallError) || error.status !== 401) throw error;
        return run(await this.identity(owner, me.token));
      }
    };
    const send = (args: Record<string, unknown>) => acting(async me => {
      if (args.to !== address) throw new Error("Assistant address changed");
      const input = { token: me.token, text: String(args.text), idempotencyKey: String(args.idempotency_key) };
      if (args.reply_to === undefined) {
        const sent = await relaycast.sendDirectMessage({ ...input, to: peer, address });
        return { from: me.name, to: peer, to_address: address, conversation_id: sent.conversationId, message_id: sent.message.id };
      }
      // A reply is addressed by its parent, so prove the parent belongs to this exact DM first.
      const parentId = String(args.reply_to);
      const conversation = (await relaycast.listConversations(me.token)).find(item =>
        item.participants.length === 2 && item.participants.includes(me.name) && item.participants.includes(peer));
      const page = conversation && await relaycast.listMessages(me.token, conversation.id,
        { limit: 1, before: String(BigInt(parentId) + 1n) });
      if (!page?.messages.some(message => message.id === parentId)) throw new Error("Thread unavailable");
      const sent = await relaycast.replyToMessage({ ...input, parentId });
      return { from: me.name, to: peer, to_address: address, conversation_id: sent.conversationId, message_id: sent.message.id };
    });
    const read = (args: Record<string, unknown>) => acting(async me => {
      const conversationId = String(args.conversation_id);
      const page = await relaycast.listMessages(me.token, conversationId, {
        limit: Number(args.limit), ...(args.before ? { before: String(args.before) } : {}) });
      const messages = await Promise.all(page.messages.map(async message => ({
        message_id: message.id, sender: message.sender, mine: message.sender === me.name, text: message.text,
        // Only a possible draft needs its thread looked up.
        thread_id: message.sender === peer && message.text.startsWith("[draft ")
          ? (await relaycast.getMessage(me.token, message.id))?.threadId ?? null : null,
      })));
      return { conversation_id: conversationId, you: me.name, messages, earlier: page.hasEarlier ? page.messages[0]?.id ?? null : null };
    });
    const client = { callTool: async (call: { name: string; arguments?: Record<string, unknown> }) => {
      const args = call.arguments ?? {};
      if (call.name === "send_relay_message") return { content: [], structuredContent: await send(args) };
      if (call.name === "read_relay_conversation") return { content: [], structuredContent: await read(args) };
      throw new Error("Unsupported inbox operation");
    } } as unknown as Pick<Client, "callTool">;
    return { senderName: this.name(owner), address, client };
  }
}
