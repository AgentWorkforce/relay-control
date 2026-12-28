import { RelaycastCallError } from "./relaycast.js";
import { type ClaudeChatDeliveryAttempts, type ClaudeDeliveryScope } from "./claude-chat-delivery-attempts.js";
import { observeClaudeChat, type ClaudeChatObserver } from "./claude-chat-observation.js";

export const CLAUDE_ACK_TIMEOUT_MS = 500;
export const CLAUDE_ACK_INLINE_TIMEOUT_MS = 2_000;
export const CLAUDE_ACK_REPAIR_BUDGET_MS = 600;

export type ClaudeAcknowledgementOutcome = "acknowledged" | "unavailable";
export type ClaudeAcknowledgementResult = ClaudeAcknowledgementOutcome | "pending" | "unchanged";
/** An exact scoped lookup miss is unavailable, not a confirmed ACK. This can
 * include a prior successful ACK whose local mark was lost. Never infer that
 * the message was not previously ACKed or that its dispatch may be retried. */
export async function acknowledgeClaudeDelivery(input: {
  send(signal: AbortSignal): Promise<void>; mark(outcome: ClaudeAcknowledgementOutcome): Promise<boolean>;
  signal?: AbortSignal; timeoutMs?: number;
}): Promise<ClaudeAcknowledgementResult> {
  const abort = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stop!: () => void;
  const stopped = new Promise<ClaudeAcknowledgementOutcome|"pending">(resolve => { stop = () => { abort.abort(); resolve("pending"); }; });
  input.signal?.addEventListener("abort", stop, { once: true });
  let accepted:ClaudeAcknowledgementOutcome|"pending" = "pending";
  try {
    if (input.signal?.aborted) return "pending";
    timer = setTimeout(stop, input.timeoutMs ?? CLAUDE_ACK_TIMEOUT_MS);
    const work = (async ():Promise<ClaudeAcknowledgementOutcome|"pending"> => {
      let outcome:ClaudeAcknowledgementOutcome="acknowledged";
      try { await input.send(abort.signal); }
      catch (error) {
        // A proxy or a missing endpoint can also return 404. Keep those receipts pending.
        if (!(error instanceof RelaycastCallError) || error.operation !== "ack_delivery" ||
            error.status !== 404 || error.code !== "delivery_not_found" || error.outcomeUnknown) return "pending";
        outcome="unavailable";
      }
      if (abort.signal.aborted) return "pending";
      return outcome;
    })().catch(() => "pending" as const);
    accepted = await Promise.race([work, stopped]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    abort.abort();
    input.signal?.removeEventListener("abort", stop);
  }
  // The network deadline must not include a second authorization transaction.
  // Repair still has its independent total budget around this whole helper.
  if (accepted==="pending" || input.signal?.aborted) return "pending";
  try { const changed=await input.mark(accepted); return input.signal?.aborted?"pending":changed===false?"unchanged":accepted; }
  catch { return "pending"; }
}

/** At most four sends per catch-up, one reservation at a time. A reservation
 * charges no retry until send is invoked; an expired budget cannot exhaust
 * an unsent row. Each send starts only with a full network timeout remaining. */
export async function repairClaudeAcknowledgements(input: {
  scope: ClaudeDeliveryScope;
  attempts: Pick<ClaudeChatDeliveryAttempts, "pendingAcknowledgements" | "acknowledgementAttempted" | "acknowledged" | "unavailable">;
  send(id: string, signal: AbortSignal): Promise<void>;
  observe?: ClaudeChatObserver;
}): Promise<void> {
  const abort = new AbortController();
  const deadline=performance.now()+CLAUDE_ACK_REPAIR_BUDGET_MS;
  const canSend=()=>!abort.signal.aborted&&performance.now()+CLAUDE_ACK_TIMEOUT_MS<=deadline;
  let failed = 0, repaired = 0, unavailable = 0, reported = false, inFlight=false, timer: ReturnType<typeof setTimeout> | undefined;
  const report = () => {
    if (reported) return;
    reported = true;
    try {
      const observe = input.observe ?? observeClaudeChat;
      if (failed) observe("ack_repair_failed", failed);
      if (repaired) observe("ack_repaired", repaired);
      if (unavailable) observe("ack_unavailable", unavailable);
    } catch { /* Diagnostic only. */ }
  };
  const budget = new Promise<void>(resolve => {
    // A stalled reservation is not an upstream ACK failure. In-flight marks
    // remain request-bounded; a late outcome is not added to this report.
    timer = setTimeout(() => { if(inFlight)failed++; abort.abort(); report(); resolve(); }, CLAUDE_ACK_REPAIR_BUDGET_MS);
  });
  const work = (async () => {
    for (let index=0;index<4&&canSend();index++) {
      const row=(await input.attempts.pendingAcknowledgements(input.scope))[0];
      if (!row||!canSend()) break;
      const outcome=await acknowledgeClaudeDelivery({ signal: abort.signal,
        send: async signal => {
          inFlight=true;
          // Invoke send before charging; both promises are observed even when
          // the upstream rejects synchronously or accounting later fails.
          const sending=(async()=>input.send(row.delivery_id,signal))();
          const accounting=input.attempts.acknowledgementAttempted({...input.scope,messageId:row.message_id},row);
          const [sent,recorded]=await Promise.allSettled([sending,accounting]);
          if(recorded.status==="rejected")throw recorded.reason;
          if(!recorded.value)throw new Error("ACK reservation changed");
          if(sent.status==="rejected")throw sent.reason;
        },
        mark: result => input.attempts[result==="acknowledged"?"acknowledged":"unavailable"]({ ...input.scope, messageId: row.message_id }, row.delivery_id),
      });
      inFlight=false;
      if(outcome==="pending")failed++;
      else if(outcome==="unavailable")unavailable++;
      else if(outcome==="acknowledged")repaired++;
    }
  })().catch(() => { failed++; }).finally(report);
  try { await Promise.race([work, budget]); }
  finally { if (timer !== undefined) clearTimeout(timer); abort.abort(); }
}
