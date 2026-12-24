const reasons = ["ready", "closed", "stalled", "lifetime", "lease_contended", "lease_release_failed",
  "mint_started", "mint_succeeded", "credential_refused", "credential_renewed", "upstream_timeout",
  "push_unavailable", "uncertain", "ack_failed"] as const;
export type ClaudeChatReason = typeof reasons[number];
export type ClaudeChatObserver = (reason: ClaudeChatReason, count?: number) => void;

/** Fixed aggregate labels only; never accepts an identity, URL, token or body.
 * No idle timer, and diagnostics cannot fail a delivery transition. */
export function createClaudeChatObserver(sink: (event: unknown) => void, now = Date.now): ClaudeChatObserver {
  const counts: Partial<Record<ClaudeChatReason, number>> = {};
  let total = 0, last = now();
  return (reason, count = 1) => {
    if (!reasons.includes(reason) || !Number.isSafeInteger(count) || count < 1) return;
    counts[reason] = Math.min(1_000_000, (counts[reason] ?? 0) + count); total += count;
    if (total < 64 && now() - last < 60_000 && !["uncertain", "ack_failed", "credential_refused", "upstream_timeout", "push_unavailable", "stalled", "lease_release_failed"].includes(reason)) return;
    const event = { event: "claude_chat_delivery", counts: { ...counts } };
    for (const key of reasons) delete counts[key];
    total = 0; last = now();
    try { sink(event); } catch { /* Observation is never delivery authority. */ }
  };
}
export const observeClaudeChat = createClaudeChatObserver(event => console.info(JSON.stringify(event)));
