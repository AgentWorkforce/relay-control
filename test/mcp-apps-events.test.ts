import assert from "node:assert/strict";
import test from "node:test";
import { fixture, rotatingWakeFixture, NAMED, DEFAULT_AGENT, PATH } from "./chatgpt-events.fixture.js";

const inboxUri = "ui://agent-relay/inbox-v1";

test("events exposes the Cloud inbox resource and app tools without provisioning during discovery", async t => {
  const f = await fixture(t);
  const count = async () => Number((await f.database.query<{ count: string }>("SELECT count(*) FROM hosted_relay_participants")).rows[0]!.count);
  assert.equal(await count(), 0);
  const list = await f.rpc("resources/list");
  assert.deepEqual(list.resources.map((row: { uri: string }) => row.uri), [inboxUri]);
  const read = await f.rpc("resources/read", { uri: inboxUri });
  assert.equal(read.contents[0].uri, inboxUri);
  assert.equal(read.contents[0].mimeType, "text/html;profile=mcp-app");
  assert.ok(Buffer.byteLength(read.contents[0].text) < 64 * 1024);
  assert.deepEqual(read.contents[0]._meta.ui.csp, { connectDomains: [], resourceDomains: [] });
  assert.match(read.contents[0].text, /textContent/);
  assert.doesNotMatch(read.contents[0].text, /<script[^>]+src=/i);
  const tools = (await f.rpc("tools/list")).tools;
  for (const name of ["relay_inbox", "relay_inbox_tab"]) {
    const tool = tools.find((row: { name: string }) => row.name === name);
    assert.equal(tool._meta.ui.resourceUri, inboxUri);
    assert.equal(tool.annotations.readOnlyHint, false, "first use may provision a participant");
  }
  for (const name of ["relay_inbox_refresh", "relay_inbox_conversation"]) {
    assert.deepEqual(tools.find((row: { name: string }) => row.name === name)._meta.ui.visibility, ["app"]);
  }
  assert.equal(await count(), 0);
  const denied = await fetch(f.base + "/cloud" + PATH, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri: inboxUri } }) });
  assert.equal(denied.status, 401);
  assert.ok((await f.requestRpc("resources/read", { uri: "ui://agent-relay/shared-sessions-v3.html" })).error);
});

test("events inbox keeps named identities separate and refuses forged recipients before returning messages", async t => {
  const f = await fixture(t);
  await f.name("named", NAMED);
  await f.tool("relay_inbox", {}, "default");
  await f.dm(NAMED, '<img src=x onerror="window.injected=true"> named evidence', "sender");
  await f.dm(DEFAULT_AGENT, "default-only evidence", "other");
  const named = await f.tool("relay_inbox", {}, "named");
  assert.equal(named.agent, NAMED);
  assert.deepEqual(named.conversations.map((row: { peer: string; agent: string }) => [row.peer, row.agent]), [["sender", NAMED]]);
  assert.equal(named.conversations[0].received, 1);
  assert.ok(!JSON.stringify(named).includes("default-only"));
  const conversation = await f.tool("relay_inbox_conversation", { agent: "sender", as: NAMED }, "named");
  assert.equal(conversation.agent, NAMED);
  assert.ok(conversation.messages.some((row: { text: string }) => row.text.includes("<img")));
  const forged = await f.rpc("tools/call", { name: "relay_inbox_conversation", arguments: { agent: "other", as: DEFAULT_AGENT } }, "named");
  assert.equal(forged.isError, true);
  assert.ok(!JSON.stringify(forged).includes("default-only"));
  const own = await f.tool("relay_inbox_refresh", {}, "default");
  assert.deepEqual(own.conversations.map((row: { peer: string }) => row.peer), ["other"]);
  f.messaging.fail = true;
  const saved = await f.tool("relay_inbox_refresh", {}, "named");
  assert.equal(saved.refresh.status, "failed");
  assert.equal(saved.conversations[0].peer, "sender");
});

test("events history scope lists and reads both shared-session versions and advertises only v3", async t => {
  const f = await fixture(t, ["relay:events", "relay:mcp", "relay:history"]);
  const list = await f.rpc("resources/list");
  assert.deepEqual(list.resources.map((row: { uri: string }) => row.uri), [
    "ui://agent-relay/shared-sessions-v3.html", "ui://agent-relay/shared-sessions-v2.html", inboxUri,
  ]);
  for (const version of [3, 2]) {
    const uri = `ui://agent-relay/shared-sessions-v${version}.html`;
    assert.equal((await f.rpc("resources/read", { uri })).contents[0].uri, uri);
  }
  const entrypoint = (await f.rpc("tools/list")).tools.find((row: { name: string }) => row.name === "open_shared_sessions");
  assert.equal(entrypoint._meta.ui.resourceUri, "ui://agent-relay/shared-sessions-v3.html");
  const foreign = await f.rpc("tools/call", { name: "search_shared_sessions", arguments: { query: "evidence", workspace_id: "foreign" } });
  assert.equal(foreign.isError, true);
  assert.match(foreign.content[0].text, /requested workspace is not available/);
});


test("events-only grants read their named inbox without gaining Relay reply access", async t => {
  const f = await fixture(t, ["relay:events"]);
  await f.name("named", NAMED);
  await f.dm(NAMED, "earlier quiet sender", "quiet");
  for (let i = 0; i < 51; i++) await f.dm(NAMED, `noisy message ${i}`, "sender");
  const view = await f.tool("relay_inbox", {}, "named");
  assert.equal(view.canReadReplies, false);
  assert.equal(view.conversations.length, 2, "one noisy sender must not crowd out older conversation heads");
  assert.equal(view.conversations.find((row: { peer: string }) => row.peer === "sender").received, 51);
  assert.equal(view.conversations.find((row: { peer: string }) => row.peer === "quiet").received, 1);
  const conversation = await f.tool("relay_inbox_conversation", { agent: "sender", as: NAMED }, "named");
  assert.equal(conversation.messages.length, 30);
  assert.equal(conversation.messages[0].text, "noisy message 21");
  assert.equal(conversation.includesReplies, false);
  const forged = await f.rpc("tools/call", { name: "relay_inbox_conversation", arguments: { agent: "sender", as: DEFAULT_AGENT } }, "named");
  assert.equal(forged.isError, true);
  const conn = await f.connection();
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id = 'new-workspace' WHERE id = $1", [f.owner.workspaceId]);
  const { ChatEvents } = await import("../src/mcp/chatgpt-events/service.js");
  const service = new ChatEvents(f.database, f.worker.options.keyring, f.clock);
  assert.deepEqual(await service.inboxEvents(conn, null, "fake-workspace", { agent: DEFAULT_AGENT, limit: 50 }), []);
});


test("redeemed wake transports remain fenced from app history and inbox tools even with explicit history consent", async t => {
  const f = await rotatingWakeFixture(t);
  await f.database.query("UPDATE mcp_oauth_grants SET scopes = array_append(scopes, 'relay:history') WHERE id = $1", [f.owner.grantId]);
  await f.database.query("UPDATE mcp_oauth_sessions SET scopes = array_append(scopes, 'relay:history') WHERE grant_id = $1", [f.owner.grantId]);
  const { alias } = await f.deliver("wake-only evidence");
  await f.get(alias, "fresh-wake");
  for (const [name, args] of [
    ["open_shared_sessions", {}], ["search_shared_sessions", { query: "evidence" }],
    ["relay_inbox", {}], ["relay_inbox_refresh", {}], ["relay_inbox_conversation", { agent: "test-peer" }],
  ] as const) await f.deny("fresh-wake", name, args);
  // Static HTML discovery contains no tenant evidence; only tool calls read it.
  const resource = await f.rpc("resources/read", { uri: "ui://agent-relay/shared-sessions-v3.html" }, "fresh-wake");
  for (const privateValue of ["wake-only evidence", f.owner.workspaceId, f.owner.userId]) {
    assert.ok(!resource.contents[0].text.includes(privateValue));
  }
});
