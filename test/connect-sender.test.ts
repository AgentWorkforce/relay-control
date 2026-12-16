import assert from "node:assert/strict";
import test from "node:test";
import type { Database, SqlExecutor } from "../src/database.js";
import { sendAsConnect } from "../src/connect/sender.js";
import { createConnectWake } from "../src/connect/wake.js";
import { createRelaycastClient } from "../src/messaging/relaycast.js";
import { isListedRelayAgent } from "../src/mcp/team-activity.js";
import { createRelaycastWorld } from "./support/relaycast-world.js";

function wakeDatabase(state?: { inTransaction: boolean; transactions: number }): Database {
  const tx = { query: async () => ({ rows: [] }) };
  return { transaction: async (run: (tx: SqlExecutor) => Promise<unknown>) => {
    if (state) { state.inTransaction = true; state.transactions++; }
    try { return await run(tx as unknown as SqlExecutor); } finally { if (state) state.inTransaction = false; }
  }, query: tx.query } as unknown as Database;
}

test("Connect wakes use their own sender and an exact Desktop address", async () => {
  const world = createRelaycastWorld([]);
  const desktop = world.addAgent("desktop-owner", { source: "relay-desktop" });
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const headers = new Headers(init?.headers);
    const result = await world.handle(init?.method ?? "GET", url.pathname, url.searchParams,
      (headers.get("authorization") ?? "").replace(/^Bearer /, ""),
      init?.body ? JSON.parse(String(init.body)) : null, headers.get("idempotency-key"));
    return Response.json(result?.body ?? { ok: false }, { status: result?.status ?? 404 });
  };
  const state = { inTransaction: false, transactions: 0 };
  const database = wakeDatabase(state);
  const relaycast = createRelaycastClient({ internalOrigin: "http://relaycast.test", fetchImpl });
  const workspace = { id: "22222222-2222-4222-8222-222222222222", relaycastApiKey: "rk_live_connect_test" };
  const input = { to: desktop.name, address: `${desktop.name}@cloud-${desktop.id}`,
    text: "New Relay Connect message in room 11111111-1111-4111-8111-111111111111. Call connect_inbox.",
    idempotencyKey: "connect-wake-test" };
  const result = await sendAsConnect({ database, relaycast, gateOnly: false }, workspace, input, async () => true);
  assert.deepEqual(result, { from: "agent-relay-connect" });
  assert.equal(state.transactions, 2);
  const agent = world.agents.get("agent-relay-connect")!;
  assert.equal(agent.metadata.source, "control-connect-notice");
  assert.equal(isListedRelayAgent(agent), false);
  const register = world.bodies.find(call => call.method === "POST" && call.path === "/v1/agents")!;
  assert.equal(register.body!.persona, "Relay Connect");
  const dm = world.bodies.find(call => call.path === "/v1/dm")!;
  assert.equal(dm.body!.address, input.address);
  assert.equal(dm.body!.to, undefined);
  assert.equal([...world.messages.values()][0]?.agent_name, "agent-relay-connect");
});

test("concurrent Connect wakes serialize token rotation without holding a transaction", async () => {
  const world = createRelaycastWorld([]);
  const desktop = world.addAgent("desktop-owner", { source: "relay-desktop" });
  const state = { inTransaction: false, transactions: 0 };
  let inFlight = 0, peakInFlight = 0;
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const headers = new Headers(init?.headers);
    assert.equal(state.inTransaction, false, "Relaycast request held a database transaction");
    if (url.pathname === "/v1/dm") {
      inFlight++;
      peakInFlight = Math.max(peakInFlight, inFlight);
      await new Promise(resolve => setTimeout(resolve, 50));
      inFlight--;
    }
    const result = await world.handle(init?.method ?? "GET", url.pathname, url.searchParams,
      (headers.get("authorization") ?? "").replace(/^Bearer /, ""),
      init?.body ? JSON.parse(String(init.body)) : null, headers.get("idempotency-key"));
    return Response.json(result?.body ?? { ok: false }, { status: result?.status ?? 404 });
  };
  const database = wakeDatabase(state);
  const relaycast = createRelaycastClient({ internalOrigin: "http://relaycast.test", fetchImpl });
  const workspace = { id: "33333333-3333-4333-8333-333333333333", relaycastApiKey: "rk_live_connect_test" };
  const input = { to: desktop.name, address: `${desktop.name}@cloud-${desktop.id}`,
    text: "New Relay Connect message. Call connect_inbox.", idempotencyKey: "parallel-" };
  const sent = await Promise.all(Array.from({ length: 4 }, (_, i) => sendAsConnect(
    { database, relaycast, gateOnly: false }, workspace,
    { ...input, idempotencyKey: `${input.idempotencyKey}${i}` }, async () => true)));
  assert.equal(sent.length, 4);
  assert.ok(sent.every(row => row?.from === "agent-relay-connect"));
  assert.equal([...world.messages.values()].length, 4);
  assert.equal(peakInFlight, 1, "a slow successful send keeps the next notice queued");
});

test("Connect wake reacquires its sender after a rotated token is rejected", async () => {
  const world = createRelaycastWorld([]);
  const desktop = world.addAgent("desktop-owner", { source: "relay-desktop" });
  let rejected = false;
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.pathname === "/v1/dm" && !rejected) {
      rejected = true;
      return Response.json({ error: "unauthorized" }, { status: 401 });
    }
    const headers = new Headers(init?.headers);
    const result = await world.handle(init?.method ?? "GET", url.pathname, url.searchParams,
      (headers.get("authorization") ?? "").replace(/^Bearer /, ""),
      init?.body ? JSON.parse(String(init.body)) : null, headers.get("idempotency-key"));
    return Response.json(result?.body ?? { ok: false }, { status: result?.status ?? 404 });
  };
  const relaycast = createRelaycastClient({ internalOrigin: "http://relaycast.test", fetchImpl });
  const database = wakeDatabase();
  const workspace = { id: "44444444-4444-4444-8444-444444444444", relaycastApiKey: "rk_live_connect_test" };
  const sent = await sendAsConnect({ database, relaycast, gateOnly: false }, workspace,
    { to: desktop.name, address: `${desktop.name}@cloud-${desktop.id}`, text: "Notice",
      idempotencyKey: "rotated-token" }, async () => true);
  assert.equal(rejected, true);
  assert.equal(sent?.from, "agent-relay-connect");
  assert.equal([...world.messages.values()].length, 1);
});

test("Connect wake has a five-second bound without a checked-out database transaction", async () => {
  const store = { workspaceForUser: async () => new Promise(() => undefined) } as unknown as
    Parameters<typeof createConnectWake>[0];
  const deps = { relaycastUrl: "http://relaycast.test", fetchImpl: fetch } as unknown as
    Parameters<typeof createConnectWake>[1];
  const wake = createConnectWake(store, deps);
  const started = Date.now();
  await assert.rejects(wake({ roomId: "room", seatId: "seat", userId: "user",
    workspaceId: "workspace", address: "address", generation: 1 }), /connect_wake_timeout/);
  assert.ok(Date.now() - started < 6_000);
});

test("an aborted queued wake does not consume its workspace sender turn", async () => {
  const world = createRelaycastWorld([]);
  const desktop = world.addAgent("desktop-owner", { source: "relay-desktop" });
  let releaseFirst: (() => void) | undefined;
  const firstHeld = new Promise<void>(resolve => { releaseFirst = resolve; });
  let firstEntered = false;
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const headers = new Headers(init?.headers);
    if (url.pathname === "/v1/dm" && headers.get("idempotency-key") === "queued-first") {
      firstEntered = true;
      await firstHeld;
    }
    const result = await world.handle(init?.method ?? "GET", url.pathname, url.searchParams,
      (headers.get("authorization") ?? "").replace(/^Bearer /, ""),
      init?.body ? JSON.parse(String(init.body)) : null, headers.get("idempotency-key"));
    return Response.json(result?.body ?? { ok: false }, { status: result?.status ?? 404 });
  };
  const relaycast = createRelaycastClient({ internalOrigin: "http://relaycast.test", fetchImpl });
  const database = wakeDatabase();
  const deps = { database, relaycast, gateOnly: false };
  const workspace = { id: "55555555-5555-4555-8555-555555555555", relaycastApiKey: "rk_live_connect_test" };
  const base = { to: desktop.name, address: `${desktop.name}@cloud-${desktop.id}`, text: "Notice" };
  const first = sendAsConnect(deps, workspace, { ...base, idempotencyKey: "queued-first" }, async () => true);
  for (let i = 0; !firstEntered && i < 100; i++) await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(firstEntered, true);
  const controller = new AbortController();
  let queuedStarted = false;
  const second = sendAsConnect(deps, workspace, { ...base, idempotencyKey: "queued-second" },
    async () => true, controller.signal, () => { queuedStarted = true; });
  controller.abort(new Error("queue timeout"));
  await assert.rejects(second, /queue timeout/);
  assert.equal(queuedStarted, false, "the aborted call never reached the sender before timeout");
  releaseFirst?.();
  await first;
  const third = await sendAsConnect(deps, workspace, { ...base, idempotencyKey: "queued-third" },
    async () => true);
  assert.equal(third?.from, "agent-relay-connect");
  assert.equal([...world.messages.values()].length, 2);
});

test("an aborted queued wake does not release a healthy slow send ahead of it", async () => {
  const world = createRelaycastWorld([]);
  const desktop = world.addAgent("desktop-owner", { source: "relay-desktop" });
  let active = 0, peak = 0;
  let firstEntered!: () => void;
  const insideFirst = new Promise<void>(resolve => { firstEntered = resolve; });
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const headers = new Headers(init?.headers);
    if (url.pathname === "/v1/dm") {
      active++;
      peak = Math.max(peak, active);
      if (headers.get("idempotency-key") === "slow-first") {
        firstEntered();
        await new Promise(resolve => setTimeout(resolve, 3_500));
      }
    }
    try {
      const result = await world.handle(init?.method ?? "GET", url.pathname, url.searchParams,
        (headers.get("authorization") ?? "").replace(/^Bearer /, ""),
        init?.body ? JSON.parse(String(init.body)) : null, headers.get("idempotency-key"));
      return Response.json(result?.body ?? { ok: false }, { status: result?.status ?? 404 });
    } finally {
      if (url.pathname === "/v1/dm") active--;
    }
  };
  const deps = { database: wakeDatabase(), relaycast: createRelaycastClient({
    internalOrigin: "http://relaycast.test", fetchImpl }), gateOnly: false };
  const workspace = { id: "77777777-7777-4777-8777-777777777777", relaycastApiKey: "rk_live_connect_test" };
  const base = { to: desktop.name, address: `${desktop.name}@cloud-${desktop.id}`, text: "Notice" };
  const first = sendAsConnect(deps, workspace, { ...base, idempotencyKey: "slow-first" }, async () => true);
  await insideFirst;
  const controller = new AbortController();
  const queued = sendAsConnect(deps, workspace, { ...base, idempotencyKey: "slow-aborted" },
    async () => true, controller.signal);
  await new Promise(resolve => setTimeout(resolve, 200));
  controller.abort(new Error("queue timeout"));
  await assert.rejects(queued, /queue timeout/);
  const third = sendAsConnect(deps, workspace, { ...base, idempotencyKey: "slow-third" }, async () => true);
  await Promise.all([first, third]);
  assert.equal(peak, 1, "the third notice waits for the healthy slow send");
  assert.deepEqual([...world.messages.values()].map(message => message.text), ["Notice", "Notice"]);
});

test("a stuck authorized check releases its workspace sender queue after abort", async t => {
  // The sender intentionally unrefs its escape timer; keep this isolated test
  // alive until the queued successor has observed that timer.
  const keepAlive = setInterval(() => undefined, 1_000);
  t.after(() => clearInterval(keepAlive));
  const world = createRelaycastWorld([]);
  const desktop = world.addAgent("desktop-owner", { source: "relay-desktop" });
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const headers = new Headers(init?.headers);
    const result = await world.handle(init?.method ?? "GET", url.pathname, url.searchParams,
      (headers.get("authorization") ?? "").replace(/^Bearer /, ""),
      init?.body ? JSON.parse(String(init.body)) : null, headers.get("idempotency-key"));
    return Response.json(result?.body ?? { ok: false }, { status: result?.status ?? 404 });
  };
  const relaycast = createRelaycastClient({ internalOrigin: "http://relaycast.test", fetchImpl });
  const deps = { database: wakeDatabase(), relaycast, gateOnly: false };
  const workspace = { id: "66666666-6666-4666-8666-666666666666", relaycastApiKey: "rk_live_connect_test" };
  const base = { to: desktop.name, address: `${desktop.name}@cloud-${desktop.id}`, text: "Notice" };
  const controller = new AbortController();
  let entered!: () => void;
  const inside = new Promise<void>(resolve => { entered = resolve; });
  const first = sendAsConnect(deps, workspace, { ...base, idempotencyKey: "stuck-first" },
    async () => { entered(); return new Promise<boolean>(() => undefined); }, controller.signal);
  await inside;
  controller.abort(new Error("authorized aborted"));
  await assert.rejects(first, /authorized aborted/);
  const started = Date.now();
  const second = await sendAsConnect(deps, workspace, { ...base, idempotencyKey: "stuck-second" },
    async () => true);
  assert.equal(second?.from, "agent-relay-connect");
  assert.ok(Date.now() - started >= 1_900 && Date.now() - started < 3_500);
  assert.equal([...world.messages.values()].length, 1);
});
