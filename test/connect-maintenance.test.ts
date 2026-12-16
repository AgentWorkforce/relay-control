import assert from "node:assert/strict";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import { connectMaintenanceTasks } from "../src/connect/maintenance.js";

test("a stalled Connect cleanup does not block wake retries", async () => {
  let releaseExpiry: (() => void) | undefined;
  const stalledExpiry = new Promise<void>(resolve => { releaseExpiry = resolve; });
  let expired = 0, pruned = 0, woken = 0;
  const failures: string[] = [];
  const tasks = connectMaintenanceTasks({
    expire: async () => { expired++; await stalledExpiry; },
    prune: async () => { pruned++; },
    retryWakes: async () => { woken++; },
  }, kind => failures.push(kind));
  tasks.cleanup();
  tasks.cleanup();
  tasks.wake();
  assert.equal(expired, 1, "cleanup has one in-flight sweep");
  assert.equal(woken, 1, "wake retry runs while cleanup is stuck");
  assert.equal(pruned, 0);
  releaseExpiry?.();
  await setImmediate();
  assert.equal(pruned, 1);
  assert.deepEqual(failures, []);
});

test("pruning still runs and reports separately when expiry fails", async () => {
  const failures: string[] = [];
  let pruned = 0;
  const tasks = connectMaintenanceTasks({
    expire: async () => { throw new Error("expiry unavailable"); },
    prune: async () => { pruned++; },
    retryWakes: async () => undefined,
  }, kind => failures.push(kind));
  tasks.cleanup();
  await setImmediate();
  assert.equal(pruned, 1);
  assert.deepEqual(failures, ["expiry"]);
});
