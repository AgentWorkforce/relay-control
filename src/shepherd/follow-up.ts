import { pilotOpen, requirePilotWorker } from "./worker-pilot.js";
import { decryptSecret } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import type { ChatEventsWorker } from "../mcp/chatgpt-events/worker.js";
import { replyPreference, verifiedMember } from "../mcp/chatgpt-events/replies.js";
import { HOSTED_SOURCE, ownerHash } from "../mcp/relay-participants.js";
import type { ShepherdBinding } from "./bindings.js";
import { completeFollowUp, reserveFollowUp, type FollowUp } from "./ledger.js";

export type FollowUpTransport = Pick<ChatEventsWorker["options"], "client" | "gate" | "keyring">;

async function authorize(tx: SqlExecutor, b: ShepherdBinding, item: FollowUp, at:Date) {
  if (item.pilotRoot) await requirePilotWorker(tx,b,at,item.recipient,item.name);
  else if (b.mode!=="lead") return;
  if (!b.wakeSubscriptionIds?.length || b.agentId === item.recipient ||
      b.agentName === item.name || await replyPreference(tx, b.grantId, b.participantId) !== "workspace") return;
  const row = (await tx.query<{token_ciphertext:string; relaygate_agent_id:string|null; relaycast_workspace_id:string}>(
    `SELECT p.token_ciphertext,p.relaygate_agent_id,p.relaycast_workspace_id
     FROM hosted_relay_participants p
     WHERE p.id=$1 AND p.workspace_id=$2 AND p.user_id=$3 AND p.chat_grant_id=$4
       AND p.agent_name=$5 AND p.agent_remote_id=$6
       AND NOT EXISTS (SELECT 1 FROM person_identities h WHERE h.workspace_id=p.workspace_id
         AND h.relaycast_workspace_id=p.relaycast_workspace_id AND h.agent_remote_id=$7)`,
    [b.participantId,b.workspaceId,b.userId,b.grantId,b.agentName,b.agentId,item.recipient])).rows[0];
  if (row && await verifiedMember(tx, b.workspaceId, row.relaycast_workspace_id, item.recipient)) return row;
}

// Internal only. The worker cannot select a recipient, supply text or mint
// approval, and has no workspace credential or fallback sender.
async function dispatchRoot(db: Database, transport: FollowUpTransport, b: ShepherdBinding, item: FollowUp,
  signal: AbortSignal, now?: Date) {
  const row = await authorize(db, b, item, now ?? new Date());
  if (!row) return;
  const via = row.relaygate_agent_id ? transport.gate : transport.client;
  if (!via) return;
  const token = decryptSecret(row.token_ciphertext, transport.keyring);
  const sender = await via.authenticatedAgent(token, signal);
  if (sender.id !== b.agentId || sender.name !== b.agentName || sender.workspaceId !== row.relaycast_workspace_id ||
      sender.status === "released" || sender.metadata.source !== HOSTED_SOURCE ||
      sender.metadata.owner_hash !== ownerHash(b.userId) || sender.metadata.cloud_workspace_id !== b.workspaceId ||
      sender.metadata.chat_grant_id !== b.grantId) return;

  // DMs have backing channels. Verify the exact conversation and its
  // immutable participants, then prove the receipt is a root inside it.
  const parent = await via.getMessage(token, item.parent, signal);
  if (!parent || parent.agentId !== b.agentId || parent.threadId) return;
  const conversations = await via.listConversations(token, [
    {id:b.agentId, name:b.agentName}, {id:item.recipient, name:item.name},
  ], signal);
  const conversation = conversations[0];
  if (!conversation || conversations.length !== 1) return;
  const page = await via.listMessages(token, conversation.id, {signal, limit:1, before:String(BigInt(item.parent)+1n)});
  if (!page.messages.some(m => m.id === item.parent && m.sender === b.agentName &&
    (!item.pilotRoot || m.text===item.pilotRoot))) return;
  return {row,via,token,conversation};
}

export async function verifiedPilotReceipt(db: Database, transport: FollowUpTransport, b: ShepherdBinding, item: FollowUp) {
  return !!item.pilotRoot && !!await dispatchRoot(db,transport,b,item,AbortSignal.timeout(5000));
}

export async function deliverFollowUp(db: Database, transport: FollowUpTransport, b: ShepherdBinding, item: FollowUp,
  pinnedSubscription: (tx:SqlExecutor,b:ShepherdBinding,now:Date) => Promise<string | undefined>,
  signal: AbortSignal, now?: Date) {
  const root=await dispatchRoot(db,transport,b,item,signal,now);
  if (!root) return;
  const {row,via,token,conversation}=root;
  const attempt = await db.transaction(async tx => {
    const at = now ?? new Date();
    if (!await pinnedSubscription(tx, b, at)) return;
    const current = await authorize(tx, b, item, at);
    if (!current || current.token_ciphertext !== row.token_ciphertext || current.relaygate_agent_id !== row.relaygate_agent_id ||
        current.relaycast_workspace_id !== row.relaycast_workspace_id) return;
    return reserveFollowUp(tx, b, item, at);
  }, signal);
  if (!attempt) return;
  if (item.pilotRoot && b.workerPilot) {
    if (!pilotOpen(b,new Date())) return;
    signal=AbortSignal.any([signal,AbortSignal.timeout(Math.max(0,Date.parse(b.workerPilot.expiresAt)-Date.now()))]);
  }
  signal.throwIfAborted();
  const sent = await via.replyToMessage({token, signal, parentId:item.parent, idempotencyKey:"shepherd-follow-up:"+attempt.id,
    text:`Please report progress or blockers on task ${item.taskId}, generation ${attempt.generation}. Reply with the next status report (sequence ${attempt.sequence} or later). Omit private details.`});
  if (sent.conversationId !== conversation.id || !/^[1-9]\d{0,19}$/.test(sent.message.id))
    throw new Error("Unverified follow-up receipt");
  await db.transaction(tx => completeFollowUp(tx, b, item.taskId, attempt, sent.message.id, now ?? new Date()));
}
