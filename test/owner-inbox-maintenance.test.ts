import assert from "node:assert/strict";
import test from "node:test";
import { signalInboxAlerts } from "../src/human-inbox/alert-wake.js";
import { OwnerInbox } from "../src/human-inbox/engine.js";
import { createInboxMaintenance } from "../src/human-inbox/maintenance.js";

test("shutdown disarms maintenance and waits for a held expiry transaction before closing the pool", async t => {
  t.mock.timers.enable({ apis: ["setInterval"] });
  const events: string[] = [];
  const statements: string[] = [];
  let enterDelete!: () => void;
  let releaseDelete!: () => void;
  const deleting = new Promise<void>(resolve => { enterDelete = resolve; });
  const held = new Promise<void>(resolve => { releaseDelete = resolve; });
  const tx = {
    async query(sql: string) {
      statements.push(sql);
      if (sql.startsWith("DELETE FROM human_inbox_confirmations")) {
        enterDelete();
        await held;
      }
      return { rows: [] };
    },
  };
  const inbox = new OwnerInbox({
    origin: "https://inbox.example.test",
    clock: () => new Date(),
    database: {
      query: tx.query,
      async transaction(run, signal) {
        signal!.addEventListener("abort", () => events.push("sweep cancelled"), { once: true });
        try {
          const result = await run(tx);
          signal!.throwIfAborted();
          return result;
        } finally {
          events.push("sweep drained");
        }
      },
    },
    member: async () => true,
    audit: async () => {},
    validateApproval: async () => {},
    approve: async () => { throw new Error("unexpected approval"); },
  });
  let wakes = 0;
  const maintenance = createInboxMaintenance(inbox, {
    run: async () => { wakes++; return { delivered: 0, deferred: 0, unavailable: false }; },
    stop: async () => { events.push("dispatch stopped"); },
  }, async () => { events.push("pool closed"); });
  t.after(async () => { releaseDelete(); await maintenance.stop(); });
  assert.equal(wakes, 0);
  maintenance.start();
  t.mock.timers.tick(60_000);
  await deleting;
  assert.match(statements[0]!, /lock_timeout.*250ms.*statement_timeout.*1s/);
  const closing = maintenance.close();
  assert.deepEqual(events, ["sweep cancelled", "dispatch stopped"]);
  const wakesAfterStop = wakes;
  signalInboxAlerts();
  t.mock.timers.tick(60_000);
  assert.equal(wakes, wakesAfterStop);
  releaseDelete();
  await closing;
  assert.deepEqual(events, ["sweep cancelled", "dispatch stopped", "sweep drained", "pool closed"]);
  assert.equal(maintenance.close(), closing);
});

test("startup failure after wake registration stops maintenance before closing the pool", async t => {
  t.mock.timers.enable({ apis: ["setInterval"] });
  const events: string[] = [];
  const maintenance = createInboxMaintenance({
    sweep: async () => { events.push("sweep"); return { expired: 0 }; },
  }, {
    run: async () => { events.push("dispatch"); return { delivered: 0, deferred: 0, unavailable: false }; },
    stop: async () => { events.push("dispatch stopped"); },
  }, async () => { events.push("pool closed"); });
  const startupError = new Error("fixture startup failure");
  await assert.rejects(async () => {
    try {
      maintenance.start();
      signalInboxAlerts();
      throw startupError;
    } finally {
      await maintenance.close();
    }
  }, startupError);

  signalInboxAlerts();
  t.mock.timers.tick(60_000);
  assert.deepEqual(events, ["dispatch", "dispatch", "dispatch stopped", "pool closed"]);
});
