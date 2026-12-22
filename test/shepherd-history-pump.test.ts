import assert from "node:assert/strict";
import { setImmediate } from "node:timers/promises";
import { test } from "node:test";
import type { SelfhostConfig } from "../src/config.js";
import type { Database } from "../src/database.js";
import { HistoryPump } from "../src/shepherd/history.js";

test("History prioritizes expiring rows during startup and resumes normal polling once", async t => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const pump = new HistoryPump({} as Database, {} as SelfhostConfig);
  const calls: boolean[] = [];
  pump.runOnce = async (urgent = false) => {
    calls.push(urgent);
    return calls.length === 6;
  };
  pump.start();
  pump.start();
  await setImmediate();
  for (let i=0; i<5; i++) {
    t.mock.timers.tick(3_000);
    await setImmediate();
  }
  assert.deepEqual(calls, [true, true, true, true, true, false]);
  t.mock.timers.tick(100);
  await setImmediate();
  assert.equal(calls.length, 7);
  assert.equal(calls[6], false);
  await pump.stop();
  t.mock.timers.tick(30_000);
  assert.equal(calls.length, 7);
});

test("History shutdown during startup cancels further polling", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const pump = new HistoryPump({} as Database, {} as SelfhostConfig);
  const poll = t.mock.method(pump, "runOnce", async () => false);
  pump.start();
  await setImmediate();
  await pump.stop();
  pump.start();
  t.mock.timers.tick(30_000);
  assert.equal(poll.mock.callCount(), 1);
});
