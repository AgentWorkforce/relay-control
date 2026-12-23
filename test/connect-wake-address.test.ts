import assert from "node:assert/strict";
import test from "node:test";
import { connectWakeAddress, healSeatWake } from "../src/mcp/connect-tools.js";
import type { McpContext } from "../src/mcp/context.js";

function capture(t: test.TestContext) {
  const lines: unknown[][] = [];
  t.mock.method(console, "warn", (...args: unknown[]) => { lines.push(args); });
  return lines;
}

const base = { workspace: { id: "w", relaycastApiKey: "k", relaycastWorkspaceId: "rw" }, principal: { userId: "u" } };

test("an OAuth call has no wake address and logs only a fixed reason", async t => {
  const lines = capture(t);
  const context = { ...base, oauth: { access: { grantId: "g" } }, desktopCall: { required: false } } as unknown as McpContext;
  assert.equal(await connectWakeAddress(context, "create_connect"), null);
  assert.deepEqual(lines, [["[connect] wake_address_unavailable", { tool: "create_connect", reason: "oauth", provider: null }]]);
});

test("a managed call without a verified native chat is poll-only with reason no_native_session", async t => {
  const lines = capture(t);
  const context = { ...base, relay: {}, desktopCall: { required: true, provider: "claude" } } as unknown as McpContext;
  assert.equal(await connectWakeAddress(context, "join_connect"), null);
  assert.deepEqual(lines, [["[connect] wake_address_unavailable", { tool: "join_connect", reason: "no_native_session", provider: "claude" }]]);
});

test("an unmanaged call with no linked session is poll-only with reason not_linked; quiet logs nothing", async t => {
  const lines = capture(t);
  const context = { ...base, relay: {}, desktopCall: { required: false } } as unknown as McpContext;
  assert.equal(await connectWakeAddress(context, "create_connect"), null);
  assert.equal(await connectWakeAddress(context, "connect_inbox", true), null);
  assert.deepEqual(lines, [["[connect] wake_address_unavailable", { tool: "create_connect", reason: "not_linked", provider: null }]]);
});

function fakeStore(needs = true) {
  const adopted: string[] = [];
  return { adopted, store: {
    seatNeedsWake: async () => needs,
    adoptWake: async (_room: string, _binding: string, address: string) => { adopted.push(address); return true; },
  } };
}

test("a verified lookup heals a poll-only seat", async () => {
  const { adopted, store } = fakeStore();
  await healSeatWake({ store, binding: "b", connectId: "r", tool: "connect_inbox", oauth: false,
    resolve: async () => "chat@machine" });
  assert.deepEqual(adopted, ["chat@machine"]);
});

test("heal skips OAuth grants and seats that already have an address", async () => {
  let resolved = 0;
  const resolve = async () => { resolved++; return "chat@machine"; };
  const oauth = fakeStore();
  await healSeatWake({ store: oauth.store, binding: "b", connectId: "r", tool: "connect_send", oauth: true, resolve });
  const known = fakeStore(false);
  await healSeatWake({ store: known.store, binding: "b", connectId: "r", tool: "connect_send", oauth: false, resolve });
  assert.equal(resolved, 0);
  assert.deepEqual([...oauth.adopted, ...known.adopted], []);
});

test("a stalled lookup cannot delay the room call, and its late answer adopts nothing", async t => {
  const lines = capture(t);
  const { adopted, store } = fakeStore();
  let finish!: (address: string) => void;
  const started = Date.now();
  await healSeatWake({ store, binding: "b", connectId: "r", tool: "connect_inbox", oauth: false, timeoutMs: 20,
    resolve: () => new Promise<string>(resolve => { finish = resolve; }) });
  assert.ok(Date.now() - started < 1_000);
  finish("chat@machine");
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(adopted, []);
  assert.deepEqual(lines, [["[connect] wake_adopt_failed", { tool: "connect_inbox", error: "timeout" }]]);
});

test("a failing lookup is logged by name and never thrown", async t => {
  const lines = capture(t);
  const { store } = fakeStore();
  await healSeatWake({ store, binding: "b", connectId: "r", tool: "connect_send", oauth: false,
    resolve: async () => { throw new TypeError("secret detail"); } });
  assert.deepEqual(lines, [["[connect] wake_adopt_failed", { tool: "connect_send", error: "TypeError" }]]);
});
