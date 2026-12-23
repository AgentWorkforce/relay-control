import { pilotOpen, requirePilotWorker } from "./worker-pilot.js";
import { admitFollowUp, recordVerifiedFollowUp, type Effect } from "./effect-fence.js";
import { decryptSecret, hashSecret } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import type { ChatEventsWorker } from "../mcp/chatgpt-events/worker.js";
import { replyPreference, verifiedMember } from "../mcp/chatgpt-events/replies.js";
import { HOSTED_SOURCE, ownerHash } from "../mcp/relay-participants.js";
import type { ShepherdBinding } from "./bindings.js";
import { completeFollowUp, manualStamp, reserveFollowUp, type FollowUp } from "./ledger.js";

export type FollowUpTransport = Pick<ChatEventsWorker["options"], "client" | "gate" | "keyring">;

type Purpose = "assignment-recovery" | "assignment" | "manual-receipt" | "follow-up" | "pilot-receipt";

export async function authorize(tx: SqlExecutor, b: ShepherdBinding, item: FollowUp, at:Date, purpose: Purpose) {
  if (b.agentId === item.recipient || b.agentName === item.name) return;
  if (purpose === "manual-receipt") {
    // Interactive read-only reconciliation also works after returning to
    // observation. Never use this path for a pilot or outbound reminder.
    if (item.pilotRoot || !item.manualRoot || b.workerPilot) return;
  } else {
    if (purpose === "assignment" || purpose === "assignment-recovery" || item.assignmentReceipt) {
      if (!b.writerEpoch || b.mode !== "lead" || item.pilotRoot || b.workerPilot ||
          !b.assignmentWorkers?.some(w => w.id === item.recipient && w.name === item.name)) return;
    } else if (item.pilotRoot) await requirePilotWorker(tx,b,at,item.recipient,item.name);
    else if (b.mode!=="lead" || !item.manualProof) return;
    // Only a prior fenced reminder or assignment can be verified after send consent
    // is withdrawn. Recovery never reserves or sends another message.
    const recovering = (purpose === "assignment-recovery" || (purpose === "follow-up" && item.recovery)) &&
      b.writerEpoch && b.stagingWriterReplies &&
      b.mode === "lead" && !b.workerPilot && !item.pilotRoot;
    if (!b.wakeSubscriptionIds?.length || (!recovering && await replyPreference(tx, b.grantId, b.participantId) !== "workspace")) return;
  }
  const row = (await tx.query<{token_ciphertext:string; relaygate_agent_id:string|null; relaycast_workspace_id:string}>(
    `SELECT p.token_ciphertext,p.relaygate_agent_id,p.relaycast_workspace_id
     FROM hosted_relay_participants p
     JOIN workspaces w ON w.id=p.workspace_id AND w.relaycast_workspace_id=p.relaycast_workspace_id
     WHERE p.id=$1 AND p.workspace_id=$2 AND p.user_id=$3 AND p.chat_grant_id=$4
       AND p.agent_name=$5 AND p.agent_remote_id=$6
       AND NOT EXISTS (SELECT 1 FROM person_identities h WHERE h.workspace_id=p.workspace_id
         AND h.relaycast_workspace_id=p.relaycast_workspace_id AND h.agent_remote_id=$7)`,
    [b.participantId,b.workspaceId,b.userId,b.grantId,b.agentName,b.agentId,item.recipient])).rows[0];
  // Receipt reconciliation proves a historical DM, even if the original
  // worker has since left. Reminders and pilot receipts require live membership.
  if (row && (purpose === "manual-receipt" ||
      await verifiedMember(tx, b.workspaceId, row.relaycast_workspace_id, item.recipient))) return row;
}

// Internal only. The worker cannot select a recipient, supply text or mint
// approval, and has no workspace credential or fallback sender.
export async function dispatchRoot(db: Database, transport: FollowUpTransport, b: ShepherdBinding, item: FollowUp,
  signal: AbortSignal, purpose: Purpose, now?: Date) {
  const check = (tx: SqlExecutor) => authorize(tx, b, item, now ?? new Date(), purpose);
  const row = b.writerEpoch === undefined ? await check(db) : await db.transaction(check, signal);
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
  const workerRoot = purpose === "assignment" || purpose === "assignment-recovery" || !!item.assignmentReceipt;
  if (!parent || parent.id !== item.parent || parent.agentId !== (workerRoot ? item.recipient : b.agentId) || parent.threadId) return;
  const conversations = await via.listConversations(token, [
    {id:b.agentId, name:b.agentName}, {id:item.recipient, name:item.name},
  ], signal);
  const conversation = conversations[0];
  if (!conversation || conversations.length !== 1) return;
  const page = await via.listMessages(token, conversation.id, {signal, limit:1, before:String(BigInt(item.parent)+1n)});
  if (workerRoot) {
    if (!page.messages.some(m => m.id === item.parent && m.sender === item.name)) return;
    if (item.assignmentReceipt) {
      const sent = await via.getMessage(token,item.assignmentReceipt,signal);
      if (sent?.id !== item.assignmentReceipt || sent.agentId !== b.agentId || sent.threadId !== item.parent) return;
    }
  } else if (!page.messages.some(m => m.id === item.parent && m.sender === b.agentName &&
    (item.pilotRoot ? m.text === item.pilotRoot : !!item.manualRoot && m.text.split("\n", 1)[0] === item.manualRoot))) return;
  if (!item.pilotRoot && item.manualProof !== undefined &&
      item.manualProof !== manualStamp(b, item, row.relaycast_workspace_id, conversation.id)) return;
  return {row,via,token,conversation};
}

export async function verifiedPilotReceipt(db: Database, transport: FollowUpTransport, b: ShepherdBinding, item: FollowUp) {
  return !!item.pilotRoot && !!await dispatchRoot(db,transport,b,item,AbortSignal.timeout(5000),"pilot-receipt");
}

// Verify the immutable root outside the grant lock. Recheck the actual
// sender credential and assignment under the grant before settlement.
export async function verifyManualReceipt(db: Database, transport: FollowUpTransport, b: ShepherdBinding, item: FollowUp,
  relay: string) {
  if (!item.manualRoot || item.pilotRoot || item.manualProof) return;
  const root = await dispatchRoot(db, transport, b, item, AbortSignal.timeout(5000), "manual-receipt");
  if (!root || root.row.relaycast_workspace_id !== relay) return;
  const manualProof = manualStamp(b, item, relay, root.conversation.id);
  return async (tx: SqlExecutor, scope: ShepherdBinding, now: Date): Promise<FollowUp | undefined> => {
    if (manualProof !== manualStamp(scope, item, relay, root.conversation.id)) return;
    const current = await authorize(tx, scope, item, now, "manual-receipt");
    if (current?.relaycast_workspace_id !== relay || current.token_ciphertext !== root.row.token_ciphertext ||
        current.relaygate_agent_id !== root.row.relaygate_agent_id) return;
    return { ...item, manualProof };
  };
}

export async function deliverFollowUp(db: Database, transport: FollowUpTransport, b: ShepherdBinding, item: FollowUp,
  pinnedSubscription: (tx:SqlExecutor,b:ShepherdBinding,now:Date) => Promise<string | undefined>,
  signal: AbortSignal, now?: Date) {
  // Keep the authorized target, epoch and request immutable across awaits.
  b = { ...b, wakeSubscriptionIds: b.wakeSubscriptionIds?.slice() };
  item = { ...item, recovery: item.recovery && {...item.recovery} };
  const root=await dispatchRoot(db,transport,b,item,signal,"follow-up",now);
  if (!root) return;
  const {row,via,token,conversation}=root;
  const authorized = async (tx: SqlExecutor, at: Date) => {
    if (!await pinnedSubscription(tx, b, at)) return false;
    const current = await authorize(tx, b, item, at, "follow-up");
    return current?.token_ciphertext === row.token_ciphertext &&
      current.relaygate_agent_id === row.relaygate_agent_id && current.relaycast_workspace_id === row.relaycast_workspace_id;
  };
  const prepared = await db.transaction(async tx => {
    const at = now ?? new Date();
    if (!await authorized(tx, at)) return;
    if (item.recovery && b.writerEpoch === undefined) return;
    const attempt = item.recovery ?? await reserveFollowUp(tx, b, item, at);
    if (!attempt) return;
    const request = {
      parentId: item.parent, idempotencyKey: "shepherd-follow-up:" + attempt.id,
      text: `Please report progress or blockers on task ${item.taskId}, generation ${attempt.generation}. Reply with the next status report (sequence ${attempt.sequence} or later). Omit private details.`,
    };
    if (b.writerEpoch === undefined) return {attempt, request};
    // A per-operation reference distinguishes otherwise identical reminders
    // across the same assignment. It grants no authority or access.
    request.text += " Reminder reference " + hashSecret("reminder-v1:" + attempt.id).slice(0,32) + ".";
    const writer = {binding:b, epoch:b.writerEpoch};
    const effect: Effect = {
      id: attempt.id, taskId: item.taskId, generation: attempt.generation, kind: "follow_up",
      target: item.recipient,
      payloadHash: hashSecret(JSON.stringify(["follow-up-v1", row.relaycast_workspace_id, row.relaygate_agent_id,
        conversation.id, item.name, item.revision, request])),
    };
    if (!item.recovery) await admitFollowUp(tx, writer, effect);
    return {attempt, request, fence:{writer, effect}};
  }, signal);
  if (!prepared) return;
  const {attempt, request, fence} = prepared;
  if (item.pilotRoot && b.workerPilot) {
    if (!pilotOpen(b,new Date())) return;
    signal=AbortSignal.any([signal,AbortSignal.timeout(Math.max(0,Date.parse(b.workerPilot.expiresAt)-Date.now()))]);
  }
  signal.throwIfAborted();
  let id: string;
  if (item.recovery) {
    // Never replay a write, infer failure from absence, or accept an ID from
    // an agent. Search one bounded page. Ambiguity keeps the original hold.
    if (!fence) return;
    const page = await via.listMessages(token, conversation.id, {signal, limit:50});
    const matches = page.messages.filter(m => m.sender === b.agentName && m.text === request.text);
    if (matches.length !== 1) return;
    id = matches[0]!.id;
  } else {
    const sent = await via.replyToMessage({token, signal, ...request});
    if (sent.conversationId !== conversation.id) throw new Error("Unverified follow-up conversation");
    id = sent.message.id;
  }
  if (!/^[1-9]\d{0,19}$/.test(id)) throw new Error("Unverified follow-up receipt");
  if (fence) {
    // An HTTP response alone never clears the writer hold. Independently
    // prove this exact reply in the already verified DM thread.
    const reply = await via.getMessage(token, id, signal);
    if (reply?.id !== id || reply.agentId !== b.agentId || reply.threadId !== request.parentId)
      throw new Error("Unverified follow-up sender or thread");
    const page = await via.listMessages(token, conversation.id, {signal, limit:1, before:String(BigInt(id)+1n)});
    if (!page.messages.some(m => m.id === id && m.sender === b.agentName && m.text === request.text))
      throw new Error("Unverified follow-up content");
  }
  await db.transaction(async tx => {
    const at = now ?? new Date();
    if (item.recovery && !await authorized(tx, at)) return;
    await completeFollowUp(tx, b, item.taskId, attempt, id, at, item.revision + 1);
    if (fence) await recordVerifiedFollowUp(tx, fence.writer, fence.effect, id);
  }, fence ? signal : undefined);
}
