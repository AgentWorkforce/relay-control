import { RelaycastCallError } from "./relaycast.js";
import { type ClaudeChatDeliveryAttempts, type ClaudeDeliveryScope } from "./claude-chat-delivery-attempts.js";
import { observeClaudeChat, type ClaudeChatObserver } from "./claude-chat-observation.js";

export const CLAUDE_ACK_TIMEOUT_MS = 500;
export const CLAUDE_ACK_INLINE_TIMEOUT_MS = 2_000;
export const CLAUDE_ACK_REPAIR_BUDGET_MS = 600;

/** A missing delivery cannot become pending again. The exact owned actor and
 * receipt are checked separately; no uncertain receipt can reach this helper. */
export async function acknowledgeClaudeDelivery(input: {
  send(signal: AbortSignal): Promise<void>; mark(): Promise<void>;
  signal?: AbortSignal; timeoutMs?: number;
}): Promise<boolean> {
  const abort = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stop!: () => void;
  const stopped = new Promise<boolean>(resolve => { stop = () => { abort.abort(); resolve(false); }; });
  input.signal?.addEventListener("abort", stop, { once: true });
  let accepted = false;
  try {
    if (input.signal?.aborted) return false;
    timer = setTimeout(stop, input.timeoutMs ?? CLAUDE_ACK_TIMEOUT_MS);
    const work = (async () => {
      try { await input.send(abort.signal); }
      catch (error) {
        // A proxy or a missing endpoint can also return 404. Keep those receipts pending.
        if (!(error instanceof RelaycastCallError) || error.operation !== "ack_delivery" ||
            error.status !== 404 || error.code !== "delivery_not_found" || error.outcomeUnknown) return false;
      }
      if (abort.signal.aborted) return false;
      return true;
    })().catch(() => false);
    accepted = await Promise.race([work, stopped]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    abort.abort();
    input.signal?.removeEventListener("abort", stop);
  }
  // The network deadline must not include a second authorization transaction.
  // Repair still has its independent total budget around this whole helper.
  if (!accepted || input.signal?.aborted) return false;
  try { await input.mark(); return !input.signal?.aborted; }
  catch { return false; }
}

/** Four reserved rows, a hard total budget, no idle retries. Reservation moves
 * failures into durable backoff so later rows get a turn on the next catch-up. */
export async function repairClaudeAcknowledgements(input: {
  scope: ClaudeDeliveryScope;
  attempts: Pick<ClaudeChatDeliveryAttempts, "pendingAcknowledgements" | "acknowledged">;
  send(id: string, signal: AbortSignal): Promise<void>;
  observe?: ClaudeChatObserver;
}): Promise<void> {
  const abort = new AbortController();
  let failed = 0, repaired = 0, reported = false, timer: ReturnType<typeof setTimeout> | undefined;
  const report = () => {
    if (reported) return;
    reported = true;
    try {
      const observe = input.observe ?? observeClaudeChat;
      if (failed) observe("ack_repair_failed", failed);
      if (repaired) observe("ack_repaired", repaired);
    } catch { /* Diagnostic only. */ }
  };
  const budget = new Promise<void>(resolve => {
    timer = setTimeout(() => { failed++; abort.abort(); report(); resolve(); }, CLAUDE_ACK_REPAIR_BUDGET_MS);
  });
  const work = (async () => {
    const rows = await input.attempts.pendingAcknowledgements(input.scope);
    for (const row of rows.slice(0, 4)) {
      if (abort.signal.aborted) break;
      if (!await acknowledgeClaudeDelivery({ signal: abort.signal,
        send: signal => input.send(row.delivery_id, signal),
        mark: () => input.attempts.acknowledged({ ...input.scope, messageId: row.message_id }, row.delivery_id),
      })) failed++;
      else repaired++;
    }
  })().catch(() => { failed++; }).finally(report);
  try { await Promise.race([work, budget]); }
  finally { if (timer !== undefined) clearTimeout(timer); abort.abort(); }
}
