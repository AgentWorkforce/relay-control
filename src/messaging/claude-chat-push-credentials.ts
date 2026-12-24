import { createHash, randomUUID } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import type { ClaudeDeliveryScope } from "./claude-chat-delivery-attempts.js";
export type DirectNodeCredential = { nodeId: string; nodeName: string; token: string };
type Row = Record<string, unknown> & { relay_workspace_id: string; relay_agent_id: string; agent_credential_hash: string;
  node_id: string; node_name: string; credential_ciphertext: string };
export function credentialHash(value: string): string { return createHash("sha256").update("claude-chat-push:v1:").update(value).digest("hex"); }
/** Server-only cache: minting a direct node token rotates it, so never mint per stream. */
export class ClaudeChatPushCredentials {
  constructor(readonly options: { database: Database; authorize(tx: SqlExecutor, scope: ClaudeDeliveryScope): Promise<void>;
    encrypt(token: string): Promise<string>; decrypt(ciphertext: string): Promise<string> }) {}
  async get(scope: ClaudeDeliveryScope, agentCredential: string, mint: () => Promise<DirectNodeCredential>, refusedToken?: string): Promise<DirectNodeCredential> {
    return this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      await tx.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`claude-chat-push:${scope.participantId}`]);
      const row = (await tx.query<Row>("SELECT * FROM claude_chat_push_credentials WHERE participant_id=$1", [scope.participantId])).rows[0];
      const hash = credentialHash(agentCredential);
      if (row && row.relay_workspace_id === scope.relayWorkspaceId && row.relay_agent_id === scope.relayAgentId && row.agent_credential_hash === hash) {
        const token = await this.options.decrypt(row.credential_ciphertext);
        if (refusedToken === undefined || credentialHash(token) !== credentialHash(refusedToken)) {
          return { nodeId: row.node_id, nodeName: row.node_name, token };
        }
      }
      const next = await mint();
      if (next.nodeId !== `node_direct_${scope.relayAgentId}` || !next.nodeName || next.nodeName.length > 200
        || !next.token || next.token.length > 4096) throw new Error("Claude Chat push credential unavailable");
      await this.options.authorize(tx, scope);
      await tx.query(`INSERT INTO claude_chat_push_credentials
        (participant_id,relay_workspace_id,relay_agent_id,agent_credential_hash,node_id,node_name,credential_ciphertext,updated_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,now()) ON CONFLICT (participant_id) DO UPDATE SET
        relay_workspace_id=EXCLUDED.relay_workspace_id,relay_agent_id=EXCLUDED.relay_agent_id,
        agent_credential_hash=EXCLUDED.agent_credential_hash,node_id=EXCLUDED.node_id,node_name=EXCLUDED.node_name,
        credential_ciphertext=EXCLUDED.credential_ciphertext,updated_at=EXCLUDED.updated_at`,
      [scope.participantId,scope.relayWorkspaceId,scope.relayAgentId,hash,next.nodeId,next.nodeName,await this.options.encrypt(next.token)]);
      return next;
    });
  }
  async acquire(scope: ClaudeDeliveryScope): Promise<string | null> {
    return this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      const id = randomUUID();
      const held = await tx.query(`UPDATE claude_chat_push_credentials SET stream_id=$2,stream_until=clock_timestamp()+interval '60 seconds'
        WHERE participant_id=$1 AND relay_workspace_id=$3 AND relay_agent_id=$4
          AND (stream_until IS NULL OR stream_until<=clock_timestamp()) RETURNING stream_id`,
      [scope.participantId,id,scope.relayWorkspaceId,scope.relayAgentId]);
      return held.rows.length ? id : null;
    });
  }
  async renew(scope: ClaudeDeliveryScope, id: string): Promise<boolean> {
    return this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      return (await tx.query(`UPDATE claude_chat_push_credentials SET stream_until=clock_timestamp()+interval '60 seconds'
        WHERE participant_id=$1 AND stream_id=$2 AND stream_until>clock_timestamp() RETURNING stream_id`, [scope.participantId,id])).rows.length===1;
    });
  }
  async release(scope: ClaudeDeliveryScope, id: string): Promise<void> {
    // Cleanup can only relinquish its own opaque lease; it grants no read access.
    await this.options.database.query("UPDATE claude_chat_push_credentials SET stream_id=NULL,stream_until=NULL WHERE participant_id=$1 AND stream_id=$2",[scope.participantId,id]);
  }

}
