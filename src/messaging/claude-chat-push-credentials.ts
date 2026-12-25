import { createHash, randomUUID } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import type { ClaudeDeliveryScope } from "./claude-chat-delivery-attempts.js";
export type DirectNodeCredential = { nodeId: string; nodeName: string; token: string };
type Row = Record<string, unknown> & { relay_workspace_id: string; relay_agent_id: string; agent_credential_hash: string;
  node_id: string; node_name: string; credential_ciphertext: string | null };
export function credentialHash(value: string): string { return createHash("sha256").update("claude-chat-push:v1:").update(value).digest("hex"); }
/** Acquire the exclusive stream/mint lease before loading credentials. Network
 * minting and encryption never hold authorization row locks. Only the same
 * still-authorized, unexpired lease can publish the resulting ciphertext. */
export class ClaudeChatPushCredentials {
  constructor(readonly options: { database: Database; authorize(tx: SqlExecutor, scope: ClaudeDeliveryScope): Promise<void>;
    encrypt(token: string): Promise<string>; decrypt(ciphertext: string): Promise<string> }) {}
  async get(scope: ClaudeDeliveryScope, lease: string, agentCredential: string,
    mint: () => Promise<DirectNodeCredential>, refusedToken?: string): Promise<DirectNodeCredential> {
    const row = await this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      const row = (await tx.query<Row>(`SELECT * FROM claude_chat_push_credentials
        WHERE participant_id=$1 AND stream_id=$2 AND stream_until>clock_timestamp()
          AND relay_workspace_id=$3 AND relay_agent_id=$4`,
      [scope.participantId,lease,scope.relayWorkspaceId,scope.relayAgentId])).rows[0];
      if (!row) throw new Error("Claude Chat push lease changed");
      return row;
    });
    const hash = credentialHash(agentCredential);
    if (row.credential_ciphertext && row.agent_credential_hash === hash) {
      const token = await this.options.decrypt(row.credential_ciphertext);
      if (refusedToken === undefined || credentialHash(token) !== credentialHash(refusedToken))
        return { nodeId: row.node_id, nodeName: row.node_name, token };
    }
    // The opaque stream lease serializes every server's mint, including retries.
    // A losing connection never gets here and cannot rotate the upstream token.
    const next = await mint();
    if (next.nodeId !== `node_direct_${scope.relayAgentId}` || !next.nodeName || next.nodeName.length > 200
      || !next.token || next.token.length > 4096) throw new Error("Claude Chat push credential unavailable");
    const ciphertext = await this.options.encrypt(next.token);
    await this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      const saved = await tx.query(`UPDATE claude_chat_push_credentials SET agent_credential_hash=$5,
        node_id=$6,node_name=$7,credential_ciphertext=$8,updated_at=now()
        WHERE participant_id=$1 AND stream_id=$2 AND stream_until>clock_timestamp()
          AND relay_workspace_id=$3 AND relay_agent_id=$4 RETURNING participant_id`,
      [scope.participantId,lease,scope.relayWorkspaceId,scope.relayAgentId,hash,next.nodeId,next.nodeName,ciphertext]);
      if (!saved.rows.length) throw new Error("Claude Chat push lease changed");
    });
    return next;
  }
  async acquire(scope: ClaudeDeliveryScope): Promise<string | null> {
    return this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      await tx.query(`INSERT INTO claude_chat_push_credentials
        (participant_id,relay_workspace_id,relay_agent_id,agent_credential_hash,node_id,node_name,credential_ciphertext,updated_at)
        VALUES ($1,$2,$3,'',$4,'direct',NULL,now()) ON CONFLICT (participant_id) DO NOTHING`,
      [scope.participantId,scope.relayWorkspaceId,scope.relayAgentId,`node_direct_${scope.relayAgentId}`]);
      const id = randomUUID();
      const held = await tx.query(`UPDATE claude_chat_push_credentials SET stream_id=$5,
        stream_until=clock_timestamp()+interval '60 seconds',
        credential_ciphertext=CASE WHEN relay_workspace_id=$2 AND relay_agent_id=$3 THEN credential_ciphertext ELSE NULL END,
        agent_credential_hash=CASE WHEN relay_workspace_id=$2 AND relay_agent_id=$3 THEN agent_credential_hash ELSE '' END,
        relay_workspace_id=$2,relay_agent_id=$3,node_id=$4
        WHERE participant_id=$1 AND (stream_until IS NULL OR stream_until<=clock_timestamp()) RETURNING stream_id`,
      [scope.participantId,scope.relayWorkspaceId,scope.relayAgentId,`node_direct_${scope.relayAgentId}`,id]);
      return held.rows.length ? id : null;
    });
  }
  async renew(scope: ClaudeDeliveryScope, id: string): Promise<boolean> {
    return this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      return (await tx.query(`UPDATE claude_chat_push_credentials SET stream_until=clock_timestamp()+interval '60 seconds'
        WHERE participant_id=$1 AND stream_id=$2 AND stream_until>clock_timestamp()
          AND relay_workspace_id=$3 AND relay_agent_id=$4 RETURNING stream_id`,
      [scope.participantId,id,scope.relayWorkspaceId,scope.relayAgentId])).rows.length===1;
    });
  }
  async release(scope: ClaudeDeliveryScope, id: string): Promise<void> {
    // Cleanup only relinquishes its own opaque lease; it grants no read access.
    await this.options.database.query("UPDATE claude_chat_push_credentials SET stream_id=NULL,stream_until=NULL WHERE participant_id=$1 AND stream_id=$2",[scope.participantId,id]);
  }
}
