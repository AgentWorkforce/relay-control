const reasons = ["ready", "closed", "stalled", "lifetime", "lease_contended", "lease_release_failed",
  "mint_started", "mint_succeeded", "credential_refused", "credential_renewed", "upstream_timeout",
  "push_unavailable", "uncertain", "ack_failed", "ack_inline_failed", "ack_repair_failed", "ack_repaired", "ack_unavailable"] as const;
export type ClaudeChatReason = typeof reasons[number];
export type ClaudeChatObserver = (reason: ClaudeChatReason, count?: number) => void;

/** Fixed aggregate labels only; never accepts an identity, URL, token or body.
 * No idle timer, and diagnostics cannot fail a delivery transition. */
export function createClaudeChatObserver(sink: (event: unknown) => void): ClaudeChatObserver {
  return (reason, count = 1) => {
    if (!reasons.includes(reason) || !Number.isSafeInteger(count) || count < 1) return;
    // Lifecycle events must survive short-lived Worker isolates; no idle flush.
    try { sink({ event: "claude_chat_delivery", counts: { [reason]: Math.min(1_000_000, count) } }); }
    catch { /* Observation is never delivery authority. */ }
  };
}
export const observeClaudeChat = createClaudeChatObserver(event => console.info(JSON.stringify(event)));

/** Snapshot samples, not additive counters. No actor, route or message labels. */
export function observeClaudeChatBacklog(summary:{pending:number;retry_exhausted:number;oldest_pending_seconds:number}):void {
  try { console.info(JSON.stringify({event:"claude_chat_ack_backlog",...summary})); }
  catch { /* Diagnostic only. */ }
}
