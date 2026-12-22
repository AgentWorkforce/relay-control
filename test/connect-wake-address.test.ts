import assert from "node:assert/strict";
import test from "node:test";
import { connectWakeAddress } from "../src/mcp/connect-tools.js";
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
