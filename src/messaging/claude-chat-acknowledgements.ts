import { type ClaudeChatDeliveryAttempts, type ClaudeDeliveryScope } from "./claude-chat-delivery-attempts.js";
import { observeClaudeChat, type ClaudeChatObserver } from "./claude-chat-observation.js";

export const CLAUDE_ACK_TIMEOUT_MS = 150;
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
  try {
    if (input.signal?.aborted) return false;
    timer = setTimeout(stop, input.timeoutMs ?? CLAUDE_ACK_TIMEOUT_MS);
    const work = (async () => {
      try { await input.send(abort.signal); }
      catch (error) {
        const status = error && typeof error === "object" && "status" in error ? error.status : null;
        if (status !== 404 && status !== 410) return false;
      }
      if (abort.signal.aborted) return false;
      await input.mark();
      return true;
    })().catch(() => false);
    return await Promise.race([work, stopped]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    abort.abort();
    input.signal?.removeEventListener("abort", stop);
  }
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
  let failed = 0, reported = false, timer: ReturnType<typeof setTimeout> | undefined;
  const report = () => {
    if (!reported && failed) { reported = true; try { (input.observe ?? observeClaudeChat)("ack_failed", failed); } catch { /* Diagnostic only. */ } }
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
    }
  })().catch(() => { failed++; }).finally(report);
  try { await Promise.race([work, budget]); }
  finally { if (timer !== undefined) clearTimeout(timer); abort.abort(); }
}
