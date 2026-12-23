import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test from "node:test";
import { desktopCallContext } from "../src/mcp/desktop-call.js";
import { request } from "./support/harness.js";
import { copilotDesktopSetup, desktopSecret, identitiesPath, installationId, MCP_PATH, tokensPath } from "./support/copilot-desktop.js";

const ownerHash = (userId: string) => createHash("sha256").update(userId).digest("hex");
const call = (name: string, args: Record<string, unknown>, meta?: Record<string, unknown>) => ({
  jsonrpc: "2.0", id: 7, method: "tools/call", params: { name, arguments: args, ...(meta ? { _meta: meta } : {}) },
});
async function rpc(origin: string, token: string, body: unknown, path = MCP_PATH, headers: Record<string, string> = {}) {
  const response = await fetch(`${origin}${path}`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, accept: "application/json, text/event-stream",
      "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) as Record<string, any> : {} };
}

test("Antigravity's provider-bound MCP call joins and sends as its synced native chat", async (t) => {
  const env = await copilotDesktopSetup(t);
  const parent = await env.desktopSignIn({ hostName: "sf-mini" });
  const sourceId = "desktop-source-antigravity";
  const sid = randomUUID();
  const chat = env.world.addAgent("antigravity-chat", { source: "relay-desktop", owner_hash: ownerHash(env.ownerId) });
  env.world.addAgent("peer");
  const secret = desktopSecret();
  const credential = await request(env.origin, tokensPath(env.workspaceId), { method: "POST", token: parent.accessToken,
    body: { provider: "antigravity", installationId: installationId(), accessToken: secret } });
  assert.equal(credential.status, 201, credential.raw);
  const meta = { "antigravity.google/conversation_id": sid.toUpperCase() };
  const unsynced = await rpc(env.origin, secret, call("join_relay", {}, meta));
  assert.equal(unsynced.status, 200);
  assert.equal(unsynced.body.result.isError, true);
  assert.match(unsynced.body.result.content[0].text, /not synced/);

  const listed = await request(env.origin, `/cloud${identitiesPath(env.workspaceId)}?source_id=${sourceId}`, { token: parent.accessToken });
  assert.equal(listed.status, 200);
  assert.equal(listed.body.capabilities.antigravity_session_identity, 1);
  const synced = await request(env.origin, identitiesPath(env.workspaceId), { method: "PUT", token: parent.accessToken,
    body: { source_id: sourceId, identities: [{ name: "antigravity-chat", address: `antigravity-chat@cloud-${chat.id}`,
      agent_id: chat.id, token: chat.token, native_session: { kind: "antigravity", id: sid.toUpperCase() } }] } });
  assert.equal(synced.status, 200, synced.raw);
  const stored = await env.database.query<{ native_session_kind: string; native_session_id: string }>(
    "SELECT native_session_kind, native_session_id FROM desktop_relay_identities WHERE agent_remote_id = $1", [chat.id]);
  assert.deepEqual(stored.rows[0], { native_session_kind: "antigravity", native_session_id: sid });

  const joined = await rpc(env.origin, secret, call("join_relay", {}, meta));
  assert.equal(joined.status, 200, JSON.stringify(joined.body));
  assert.notEqual(joined.body.result.isError, true, JSON.stringify(joined.body.result));
  assert.equal(joined.body.result.structuredContent.linked, "desktop");
  assert.equal(joined.body.result.structuredContent.address, `antigravity-chat@cloud-${chat.id}`);
  const roster = await rpc(env.origin, secret, call("list_relay_agents", { status: "all" }, meta));
  assert.equal(roster.status, 200, JSON.stringify(roster.body));
  const listedChat = roster.body.result.structuredContent.agents.find((row: { name: string }) => row.name === "antigravity-chat");
  assert.deepEqual([listedChat.session_id, listedChat.session_kind, listedChat.session_attribution],
    [sid, "antigravity", "synced"]);
  const sent = await rpc(env.origin, secret, call("send_relay_message", { to: "peer", text: "hello from antigravity" }, meta), `/cloud${MCP_PATH}`);
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.notEqual(sent.body.result.isError, true, JSON.stringify(sent.body.result));
  assert.deepEqual(env.world.conversations.find(row => row.participants.includes("peer"))?.participants.slice().sort(),
    ["antigravity-chat", "peer"]);
  assert.equal((await env.database.query("SELECT 1 FROM hosted_relay_participants")).rows.length, 0);
});

test("Antigravity's native metadata fails closed without its grant or a synced chat", async (t) => {
  const env = await copilotDesktopSetup(t);
  const parent = await env.desktopSignIn({ hostName: "sf-mini" });
  const secret = desktopSecret();
  const credential = await request(env.origin, tokensPath(env.workspaceId), { method: "POST", token: parent.accessToken,
    body: { provider: "antigravity", installationId: installationId(), accessToken: secret } });
  assert.equal(credential.status, 201, credential.raw);
  const sid = randomUUID();
  const meta = { "antigravity.google/conversation_id": sid };
  const unbound = await rpc(env.origin, parent.accessToken, call("join_relay", {}, meta), MCP_PATH,
    { "x-agent-relay-desktop": "1" });
  assert.equal(unbound.status, 200);
  assert.equal(unbound.body.result.isError, true);
  assert.match(unbound.body.result.content[0].text, /native chat|not synced|Desktop/i);
  for (const body of [call("join_relay", {}), call("join_relay", {}, meta)]) {
    const refused = await rpc(env.origin, secret, body);
    assert.equal(refused.status, 200);
    assert.equal(refused.body.result.isError, true);
  }
  for (const value of ["spoof", 1, {}]) {
    const refused = await rpc(env.origin, secret, call("join_relay", {}, { "antigravity.google/conversation_id": value }));
    assert.equal(refused.status, 400);
    assert.equal(refused.body.error.message, "Invalid native chat context.");
  }
  const header = await rpc(env.origin, secret, call("join_relay", {}, meta), MCP_PATH,
    { "x-agent-relay-native-session-id": sid });
  assert.equal(header.status, 400);
  assert.equal(header.body.error.message, "Invalid native chat context.");
  assert.deepEqual(desktopCallContext(call("join_relay", {}, meta), new Headers(), "codex"),
    { required: true, provider: "codex" });
  assert.throws(() => desktopCallContext(call("join_relay", {}, meta), new Headers({ "x-agent-relay-desktop": "1" }),
    undefined, { nativeSession: { kind: "claude", id: sid }, sourceId: "source" }), /Conflicting native chat context/);
  assert.equal(env.world.bodies.some(row => row.path === "/v1/dm"), false);
});
