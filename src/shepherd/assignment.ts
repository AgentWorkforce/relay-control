import { z } from "zod";
import { hashSecret } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { RelayTaskError } from "../mcp/relay-task-input.js";
import type { ShepherdBinding } from "./bindings.js";
import { admitAssignment, recordVerifiedAssignment, type Effect } from "./effect-fence.js";
import { authorize, dispatchRoot, type FollowUpTransport } from "./follow-up.js";
import { assignmentTarget, finishAssignment, manualStamp, prepareAssignment, type AssignmentRequest } from "./ledger.js";
import { pinnedSubscription } from "./subscription.js";

const receipt = /^[1-9][0-9]{0,19}$/;
export const assignmentInput = z.strictObject({
  action:z.enum(["send","recover"]), taskId:z.string().uuid().toLowerCase(),
  revision:z.number().int().nonnegative(), parentId:z.string().regex(receipt),
});

export type AssignmentTransaction = <T>(work:(tx:SqlExecutor,now:Date)=>Promise<T>)=>Promise<T>;

export async function assignWorker(db:Database, transport:FollowUpTransport, binding:ShepherdBinding,
  input:AssignmentRequest, transaction:AssignmentTransaction, signal:AbortSignal = AbortSignal.timeout(15_000)) {
  if (!binding.writerEpoch || !binding.assignmentWorkers?.length || binding.mode !== "lead")
    throw new RelayTaskError(403,"assignment_disabled");
  const b = structuredClone(binding);
  const writer = {binding:b,epoch:binding.writerEpoch};
  input = {...input};
  const purpose = input.action === "recover" ? "assignment-recovery" : "assignment";
  const target = await transaction(tx=>assignmentTarget(tx,b,input));
  // Always address an existing worker-authored 1:1 DM. A rename or a
  // different registration bearing the same name must never redirect work.
  const root = await dispatchRoot(db,transport,b,target,signal,purpose);
  if (!root) throw new RelayTaskError(403,"assignment_thread_unverified");
  const {conversation,via,token,row} = root;
  async function recheck(tx:SqlExecutor,now:Date) {
    signal.throwIfAborted();
    const sub = await pinnedSubscription(tx,b,now);
    const current = sub && await authorize(tx,b,target,now,purpose);
    if (!current || current.token_ciphertext !== row.token_ciphertext ||
        current.relaycast_workspace_id !== row.relaycast_workspace_id || current.relaygate_agent_id !== row.relaygate_agent_id)
      throw new RelayTaskError(403,"assignment_unavailable");
  }
  const {assignment,effect} = await transaction(async (tx,now)=>{
    await recheck(tx,now);
    // Relay Events deliberately terminates threaded exchanges. A worker
    // relying on that automation cannot acknowledge an assignment reply.
    // Include callbacks that ChatEvents.selectNewest can restore before delivery.
    // Check only at admission so a new subscription never blocks settlement.
    if (input.action === "send" && (await tx.query(`
      SELECT 1 FROM hosted_relay_participants p
      JOIN mcp_chat_event_subscriptions s ON s.participant_id=p.id
      WHERE p.workspace_id=$1 AND p.relaycast_workspace_id=$2 AND p.agent_remote_id=$3
        AND s.event_name='relay.message' AND s.status IN ('active','superseded') AND NOT s.retired
        AND s.refresh_before>$4 AND (s.chat_identity_id IS NULL OR EXISTS (
          SELECT 1 FROM mcp_chat_identities i WHERE i.id=s.chat_identity_id
            AND i.grant_id=s.grant_id AND i.participant_id=s.participant_id))
      LIMIT 1`,
      [b.workspaceId,row.relaycast_workspace_id,target.recipient,now])).rows.length)
      throw new RelayTaskError(409,"worker_threaded_reports_unsupported");
    const assignment = await prepareAssignment(tx,b,input,target,now);
    const effect:Effect = {kind:"assignment",id:assignment.id,generation:assignment.generation,
      taskId:target.taskId,target:target.recipient,
      payloadHash:hashSecret(JSON.stringify(["assignment-v1",row.relaycast_workspace_id,row.relaygate_agent_id,
        conversation.id,target.name,target.parent,assignment.revision,assignment.text]))};
    if (input.action === "send") await admitAssignment(tx,writer,effect);
    return {assignment,effect};
  });
  // This is the sole network write. A failed call or interrupted settlement
  // leaves a sending row. Recovery has no path back to the write.
  try {
    let messageId:string;
    signal.throwIfAborted();
    if (input.action === "send") {
      const sent = await via.replyToMessage({token,signal,parentId:target.parent,text:assignment.text,
        idempotencyKey:"shepherd-assignment:"+assignment.id});
      if (sent.conversationId !== conversation.id) throw Error();
      messageId = sent.message.id;
    } else {
      const page = await via.listMessages(token,conversation.id,{signal,limit:50});
      const matches = page.messages.filter(m=>m.sender===b.agentName && m.text===assignment.text);
      if (matches.length !== 1) throw Error();
      messageId = matches[0]!.id;
    }
    if (!receipt.test(messageId)) throw Error();
    const sent = await via.getMessage(token,messageId,signal);
    if (sent?.id !== messageId || sent.agentId !== b.agentId || sent.threadId !== target.parent) throw Error();
    const page = await via.listMessages(token,conversation.id,{signal,limit:1,before:String(BigInt(messageId)+1n)});
    if (!page.messages.some(m=>m.id===messageId && m.sender===b.agentName && m.text===assignment.text)) throw Error();
    const verified = {...target,revision:assignment.revision,manualRoot:assignment.manualRoot,assignmentReceipt:messageId};
    const manualProof = manualStamp(b,verified,row.relaycast_workspace_id,conversation.id);
    return await transaction(async(tx,now)=>{
      await recheck(tx,now);
      const revision = await finishAssignment(tx,b,{...verified,manualProof},assignment.id,now);
      await recordVerifiedAssignment(tx,writer,effect,messageId);
      return {state:"sent",messageId,taskId:target.taskId,revision};
    });
  } catch {
    return {error:"assignment_uncertain",taskId:target.taskId,revision:assignment.revision,
      guidance:"Read the task. For a sending assignment use recover with its current revision and original parentId. Never resend."};
  }
}
