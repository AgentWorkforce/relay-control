import type { createInboxAlertJob } from "./alert-job.js";
import { registerInboxAlertWake } from "./alert-wake.js";
import type { OwnerInbox } from "./engine.js";

export function createInboxMaintenance(
  inbox: Pick<OwnerInbox, "sweep">,
  alerts: ReturnType<typeof createInboxAlertJob>,
  closeDatabase: () => Promise<void>,
) {
  const lifetime = new AbortController();
  let alertTimer: ReturnType<typeof setInterval> | undefined;
  let sweepTimer: ReturnType<typeof setInterval> | undefined;
  let removeWake: (() => void) | undefined;
  let activeSweep: Promise<unknown> | undefined;
  let stopped: Promise<void> | undefined;
  let closed: Promise<void> | undefined;

  const wake = () => {
    if (lifetime.signal.aborted) return;
    void alerts.run().then(result => {
      if (result.unavailable && !lifetime.signal.aborted) {
        console.warn("[owner-inbox] notification dispatch unavailable");
      }
    });
  };

  const sweep = () => {
    if (activeSweep || lifetime.signal.aborted) return;
    const signal = AbortSignal.any([lifetime.signal, AbortSignal.timeout(20_000)]);
    activeSweep = inbox.sweep(undefined, signal).catch(() => {
      if (!lifetime.signal.aborted) console.error("[owner-inbox] expiry sweep unavailable");
    }).finally(() => { activeSweep = undefined; });
  };

  const stop = () => {
    if (stopped) return stopped;
    lifetime.abort();
    clearInterval(alertTimer);
    clearInterval(sweepTimer);
    removeWake?.();
    return stopped = Promise.all([alerts.stop(), activeSweep]).then(() => {});
  };

  return {
    start() {
      if (alertTimer || lifetime.signal.aborted) return;
      removeWake = registerInboxAlertWake(wake);
      alertTimer = setInterval(wake, 10_000).unref();
      sweepTimer = setInterval(sweep, 60_000).unref();
      wake();
    },
    stop,
    close() {
      return closed ??= stop().then(closeDatabase);
    },
  };
}
