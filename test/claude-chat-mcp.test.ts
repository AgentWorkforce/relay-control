import assert from "node:assert/strict";
import test from "node:test";
import { fixture, DEFAULT_AGENT, ORIGIN } from "./chatgpt-events.fixture.js";

test("ordinary Claude MCP separates chats, preserves reconnect identity, and never adopts a native sender", async t => {
  const f = await fixture(t);
  const connector = await f.anotherConnection();
  await f.database.query(`UPDATE mcp_oauth_clients SET redirect_uris=$2
    WHERE client_id=(SELECT client_id FROM mcp_oauth_grants WHERE id=$1)`,
  [connector.grantId, ["https://claude.ai/api/mcp/auth_callback"]]);
  await f.database.query("UPDATE mcp_oauth_grants SET resource=$2, chatgpt_events=false WHERE id=$1", [connector.grantId, ORIGIN + "/mcp"]);
  let requestId = 0;
  const rpc = async (method: string, name: string, args: Record<string, unknown>, session?: string, transport = "transport-one") => {
    const response = await fetch(f.base + "/mcp", { method: "POST", headers: {
      authorization: `Bearer ${connector.token}`, "content-type": "application/json", accept: "application/json, text/event-stream",
      "mcp-session-id": transport,
    }, body: JSON.stringify({ jsonrpc: "2.0", id: ++requestId, method, params: {
      name, arguments: args, ...(session === undefined ? {} : { _meta: { "com.anthropic/session": session } }),
    } }) });
    const payload = await response.json();
    return { response, payload, result: payload.result };
  };
  const call = async (name: string, args: Record<string, unknown>, session?: string, transport?: string) => {
    const out = await rpc("tools/call", name, args, session, transport);
    assert.equal(out.response.status, 200, JSON.stringify(out.payload));
    assert.equal(out.payload.error, undefined, JSON.stringify(out.payload));
    return out.result;
  };
  const first = await call("join_relay", {}, "chat-one");
  assert.equal(first.isError, undefined, JSON.stringify(first));
  const a = first.structuredContent;
  assert.match(a.name, /^claude-chat-[a-f0-9]{16}$/);
  assert.equal((await call("relay_status", {}, "chat-one", "new-transport")).structuredContent.name, a.name);
  const b = (await call("join_relay", {}, "chat-two")).structuredContent;
  assert.notEqual(a.name, b.name);
  assert.equal((await call("join_relay", {}, "chat-one")).structuredContent.name, a.name);
  const impersonation = await call("send_relay_message", { to: "peer", text: "cannot send as sibling", as: a.name }, "chat-two");
  assert.equal(impersonation.isError, true);
  const native = await call("send_relay_message", { to: "peer", text: "requires native proof", expected_sender_mode: "verified_native" }, "chat-one");
  assert.equal(native.isError, true);
  const desktop = await call("join_relay", { desktop_address: "desktop@machine" }, "chat-one");
  assert.equal(desktop.isError, true);
  const renamed = await call("use_relay_identity", { name: "claude-chat-proof" }, "chat-one");
  assert.equal(renamed.isError, undefined, JSON.stringify(renamed));
  assert.equal((await call("relay_status", {}, "chat-one")).structuredContent.name, "claude-chat-proof");
  assert.equal((await call("join_relay", {})).structuredContent.name, DEFAULT_AGENT);
  const released = await call("release_relay_identity", { name: "claude-chat-proof" }, "chat-one");
  assert.equal(released.isError, undefined, JSON.stringify(released));
  assert.equal((await call("relay_status", {}, "chat-one")).structuredContent.name, DEFAULT_AGENT);
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=now() WHERE id=$1", [connector.grantId]);
  assert.equal((await rpc("tools/call", "relay_status", {}, "chat-two")).response.status, 401);
});
