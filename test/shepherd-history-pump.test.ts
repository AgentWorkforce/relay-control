import assert from "node:assert/strict";
import { setImmediate } from "node:timers/promises";
import { test } from "node:test";
import type { SelfhostConfig } from "../src/config.js";
import type { Database } from "../src/database.js";
import { HistoryPump } from "../src/shepherd/history.js";

test("History waits on startup once, then keeps busy and idle polling intervals", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const pump = new HistoryPump({} as Database, {} as SelfhostConfig);
  let calls = 0;
  pump.runOnce = async () => ++calls === 1;
  pump.start();
  t.mock.timers.tick(5_000);
  pump.start();
  t.mock.timers.tick(9_999);
  assert.equal(calls, 0);
  t.mock.timers.tick(1);
  pump.start();
  await setImmediate();
  assert.equal(calls, 1);
  t.mock.timers.tick(99);
  assert.equal(calls, 1);
  t.mock.timers.tick(1);
  await setImmediate();
  assert.equal(calls, 2);
  t.mock.timers.tick(2_999);
  assert.equal(calls, 2);
  t.mock.timers.tick(1);
  await setImmediate();
  assert.equal(calls, 3);
  t.mock.timers.tick(1_900); // A duplicate startup timer would fire here.
  assert.equal(calls, 3);
  await pump.stop();
  t.mock.timers.tick(30_000);
  assert.equal(calls, 3);
});

test("History shutdown during startup cancels the first upload", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const pump = new HistoryPump({} as Database, {} as SelfhostConfig);
  const poll = t.mock.method(pump, "runOnce", async () => false);
  pump.start();
  t.mock.timers.tick(14_999);
  await pump.stop();
  pump.start();
  t.mock.timers.tick(30_000);
  assert.equal(poll.mock.callCount(), 0);
});
