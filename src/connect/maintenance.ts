type Sweeps = { expire(): Promise<unknown>; prune(): Promise<unknown>; retryWakes(): Promise<unknown> };

/** Keep a slow cleanup sweep from delaying unrelated wake retries. */
export function connectMaintenanceTasks(store: Sweeps, report: (kind: "expiry" | "prune" | "wake") => void) {
  let cleanupRunning = false;
  let wakeRunning = false;
  return {
    cleanup() {
      if (cleanupRunning) return;
      cleanupRunning = true;
      void (async () => {
        try { await store.expire(); } catch { report("expiry"); }
        try { await store.prune(); } catch { report("prune"); }
      })()
        .finally(() => { cleanupRunning = false; });
    },
    wake() {
      if (wakeRunning) return;
      wakeRunning = true;
      void store.retryWakes()
        .catch(() => report("wake"))
        .finally(() => { wakeRunning = false; });
    },
  };
}
