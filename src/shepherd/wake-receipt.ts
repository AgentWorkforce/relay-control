// Operator-only positive settlement for an already admitted DM. No MCP tool,
// runtime permissions, callback redemption or transport writes.
import { z } from "zod";
import { decryptSecret, hashSecret } from "../crypto.js";
import type { Database } from "../database.js";
import { HOSTED_SOURCE, ownerHash } from "../mcp/relay-participants.js";
import type { ShepherdBinding } from "./bindings.js";
import { fenceWakeReply } from "./effect-fence.js";
import type { FollowUpTransport } from "./follow-up.js";

const message = z.string().regex(/^[1-9][0-9]{0,19}$/);
const evidence = z.strictObject({
  event: z.string().regex(/^evt_[a-f0-9]{32}$/),
  subscription: z.string().regex(/^sub_[a-f0-9]{32}$/),
  conversation: z.string().min(1).max(256),
  peerId: z.string().min(1).max(256),
  peerName: z.string().min(1).max(256),
  parent: message,
  receipt: message,
});

export function wakeReplyDigest(event: string, subscription: string, relay: string, agent: string,
  conversation: unknown, sender: unknown, parent: string, text: string) {
  return hashSecret(JSON.stringify(["wake-reply:v1",event,subscription,relay,agent,conversation,sender,parent,text]));
}

// Use only with independent evidence linking this receipt to this exact
// send. A text match by itself (for example, a manual reply) cannot do that.
export async function recoverWakeReceipt(db: Database, transport: FollowUpTransport, b: ShepherdBinding,
  input: z.input<typeof evidence>) {
  const v = evidence.parse(input);
  const denied = () => Error("wake_receipt_unverified");
  if (!b.writerEpoch || !b.stagingWriterReplies || b.mode !== "lead" ||
      !b.wakeSubscriptionIds?.includes(v.subscription) || v.peerId === b.agentId || v.parent === v.receipt) throw denied();
  // Restrict network lookup to a pending reservation on this frozen lane.
  // This check requires operator table access. Recheck under lock at commit.
  const pending = await db.query(`SELECT 1 FROM shepherd_dispatch.wake_replies r
    JOIN shepherd_writers w USING(workspace_id,repo_id,epoch)
    WHERE r.workspace_id=$1 AND r.repo_id=$2 AND r.epoch=$3 AND r.user_id=$4 AND r.agent_id=$5
      AND r.event_id=$6 AND r.receipt_id IS NULL AND w.frozen`,
    [b.workspaceId,b.repoId,b.writerEpoch,b.userId,b.agentId,v.event]);
  if (pending.rows.length !== 1) throw denied();
  const where = `FROM hosted_relay_participants p JOIN workspaces w
    ON w.id=p.workspace_id AND w.relaycast_workspace_id=p.relaycast_workspace_id
    WHERE p.id=$1 AND p.workspace_id=$2 AND p.user_id=$3 AND p.chat_grant_id=$4
      AND p.agent_name=$5 AND p.agent_remote_id=$6`;
  const scope = [b.participantId,b.workspaceId,b.userId,b.grantId,b.agentName,b.agentId];
  const [row] = (await db.query<{token_ciphertext:string;relaygate_agent_id:string|null;relaycast_workspace_id:string}>(
    `SELECT p.token_ciphertext,p.relaygate_agent_id,p.relaycast_workspace_id ${where}`, scope)).rows;
  if (!row) throw denied();
  const via = row.relaygate_agent_id ? transport.gate : transport.client;
  if (!via) throw denied();
  const token = decryptSecret(row.token_ciphertext,transport.keyring);
  const signal = AbortSignal.timeout(5000);
  const self = await via.authenticatedAgent(token,signal);
  if (self.id !== b.agentId || self.name !== b.agentName || self.workspaceId !== row.relaycast_workspace_id ||
      self.status === "released" || self.metadata.source !== HOSTED_SOURCE ||
      self.metadata.owner_hash !== ownerHash(b.userId) || self.metadata.cloud_workspace_id !== b.workspaceId ||
      self.metadata.chat_grant_id !== b.grantId) throw denied();
  const pair = await via.listConversations(token,[{id:b.agentId,name:b.agentName},{id:v.peerId,name:v.peerName}],signal);
  if (pair.length !== 1 || pair[0]?.id !== v.conversation) throw denied();
  async function read(id:string, sender:string, name:string, thread:string|null) {
    const item = await via!.getMessage(token,id,signal);
    if (item?.id !== id || item.agentId !== sender || item.threadId !== thread) throw denied();
    const page = await via!.listMessages(token,v.conversation,{signal,limit:1,before:String(BigInt(id)+1n)});
    const m = page.messages[0];
    if (page.messages.length !== 1 || m?.id !== id || m.sender !== name) throw denied();
    return m.text;
  }
  await read(v.parent,v.peerId,v.peerName,null);
  const text = await read(v.receipt,b.agentId,b.agentName,v.parent);
  const digest = wakeReplyDigest(v.event,v.subscription,row.relaycast_workspace_id,b.agentId,
    v.conversation,v.peerId,v.parent,text);
  return db.transaction(async tx => {
    const live = await tx.query(`SELECT 1 ${where} AND p.token_ciphertext=$7
      AND p.relaygate_agent_id IS NOT DISTINCT FROM $8 AND p.relaycast_workspace_id=$9 FOR SHARE OF p,w`,
      [...scope,row.token_ciphertext,row.relaygate_agent_id,row.relaycast_workspace_id]);
    if (live.rows.length !== 1) throw denied();
    const journal = await tx.query("SELECT id FROM mcp_chat_events WHERE id=$1 FOR UPDATE",[v.event]);
    if (journal.rows.length) {
      const saved = await tx.query(`UPDATE mcp_chat_events SET wake_reply_message_id=$1
        WHERE id=$2 AND grant_id=$3 AND participant_id=$4 AND agent_name=$5 AND relay_workspace_id=$6
          AND wake_reply_reserved_at IS NOT NULL AND wake_reply_message_id IS NULL RETURNING id`,
        [v.receipt,v.event,b.grantId,b.participantId,b.agentName,row.relaycast_workspace_id]);
      if (saved.rows.length !== 1) throw denied();
    }
    const frozen = await tx.query(`SELECT 1 FROM shepherd_writers WHERE workspace_id=$1 AND repo_id=$2
      AND epoch=$3 AND frozen FOR UPDATE`,[b.workspaceId,b.repoId,b.writerEpoch]);
    if (frozen.rows.length !== 1) throw denied();
    // Checks the original writer hash, event, lane, epoch and exact intent.
    // Refusal or reuse rolls back the journal update too.
    await fenceWakeReply(tx,b,v.event,digest,v.receipt);
    return {journal:journal.rows.length ? "recorded" : "expired"};
  },signal);
}
