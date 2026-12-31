// Muse has scheduled OAuth-capable workers, but no verified incoming webhook.
// These keys are server-owned subscription arguments, never client input.
export const MUSE_POLL_INTERVAL = "__musePollingIntervalMinutes";
export const MUSE_LAST_POLL = "__museLastPolledAt";

export function musePollingEvidence(arguments_: Record<string, unknown>, now: Date) {
  const interval = arguments_[MUSE_POLL_INTERVAL];
  const intervalMinutes = typeof interval === "number" && Number.isInteger(interval) && interval >= 1 && interval <= 1440 ? interval : null;
  const raw = arguments_[MUSE_LAST_POLL];
  const at = typeof raw === "string" ? Date.parse(raw) : NaN;
  const lastCheckedAt = Number.isFinite(at) ? new Date(at).toISOString() : null;
  // Allow one missed scheduled check plus a minute of scheduling jitter.
  // This proves a recent scheduled read, not that a future worker will run.
  const active = intervalMinutes !== null && Number.isFinite(at) && at <= now.getTime()
    && now.getTime() - at <= (2 * intervalMinutes + 1) * 60_000;
  return { intervalMinutes, lastCheckedAt, active };
}
