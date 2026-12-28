/**
 * The decision notifier's wake-up (approval-decision-notice.ts), kept free of
 * imports so the deciding paths (delegation routes, the owner inbox engine)
 * can signal it without an import cycle.
 */
let listener: (() => void) | null = null;

/** Call after an approval decision commits: the running notifier sends its notices now instead of at its next tick. */
export function signalApprovalDecision(): void {
  listener?.();
}

/** The notifier's own registration; returns the unregister. */
export function onApprovalDecision(wake: () => void): () => void {
  listener = wake;
  return () => { if (listener === wake) listener = null; };
}
