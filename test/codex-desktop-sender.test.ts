import assert from "node:assert/strict";
import { enableWorkspaceLeaderSelf } from "./support/workspace-leader-rollout.js";
import { createHash, randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { desktopCallContext } from "../src/mcp/desktop-call.js";
import { bindDesktopSession } from "../src/messaging/desktop-identities.js";
import { copilotDesktopSetup, desktopSecret, identitiesPath, installationId, MCP_PATH, tokensPath } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";

async function fixture(t: TestContext, provider = false, withSender = true, spawnedName?: string) {
  const env = await copilotDesktopSetup(t);
  const parent = await env.desktopSignIn({ hostName: spawnedName ? "mac-desktop" : "sf-mini" });
  const sourceId = randomUUID();
  const sid = randomUUID();
  const owned = { source: "relay-desktop", owner_hash: createHash("sha256").update(env.ownerId).digest("hex") };
  const original = env.world.addAgent("codex-original", { ...owned });
  const current = env.world.addAgent(spawnedName ?? "codex-current", { ...owned, alias_of: original.name });
  original.metadata.renamed_to = current.name;
  env.world.addAgent("peer");
  env.world.addAgent("other-peer");
  const identity = (agent: typeof original, kind: "codex" | "codex_sender" | "copilot", id = sid) => ({
    name: agent.name, address: `${agent.name}@cloud-${agent.id}`, agent_id: agent.id, token: agent.token,
    native_session: { kind, id },
  });
  const sync = (identities = [identity(original, "codex"), identity(current, "codex_sender")]) =>
    request(env.origin, identitiesPath(env.workspaceId), {
      method: "PUT", token: parent.accessToken, body: { source_id: sourceId, identities },
    });
  const synced = await sync(withSender ? undefined : [identity(original, "codex")]);
  assert.equal(synced.status, 200, synced.raw);
  assert.equal(synced.body.synced, withSender ? 2 : 1);
  let bearer = parent.accessToken;
  if (provider) {
    bearer = desktopSecret();
    const registered = await request(env.origin, tokensPath(env.workspaceId), {
      method: "POST", token: parent.accessToken,
      body: { provider: "codex", installationId: installationId(), accessToken: bearer },
    });
    assert.equal(registered.status, 201, registered.raw);
  }
  const call = async (name: string, args: Record<string, unknown> = {}, threadId: string | null = sid, token = bearer) => {
    const response = await fetch(`${env.origin}${MCP_PATH}`, {
      method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json",
        accept: "application/json, text/event-stream", ...(provider ? {} : { "X-Agent-Relay-Desktop": "1" }) },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name, arguments: args, ...(threadId === null ? {} : { _meta: { threadId } }) } }),
    });
    const body = await response.json() as Record<string, any>;
    assert.equal(response.status, 200, JSON.stringify(body));
    return body.result as Record<string, any>;
  };
  return { env, parent, sourceId, sid, original, current, identity, sync, call, owned };
}

function value(result: Record<string, any>): Record<string, any> {
  assert.notEqual(result.isError, true, JSON.stringify(result));
  return result.structuredContent;
}
function error(result: Record<string, any>): string {
  assert.equal(result.isError, true, JSON.stringify(result));
  return result.content[0].text;
}

async function ordinaryClient(t: TestContext, f: Awaited<ReturnType<typeof fixture>>) {
  const accessToken = await f.env.deviceLogin();
  const client = new Client({ name: "codex-sender-role-test", version: "1.0.0" });
  const transport = new StreamableHTTPClientTransport(new URL(`${f.env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${accessToken}` } } });
  await client.connect(transport);
  t.after(() => client.close());
  return { client, transport };
}

test("Skip contradiction: an unsynced address never recommends the same-name sender; its synced address binds the original", async t => {
  const f = await fixture(t);
  const { client } = await ordinaryClient(t, f);
  // A stale same-name address used to recommend this sender, then reject it.
  const missed = error(await client.callTool({ name: "join_relay", arguments: {
    desktop_address: `${f.current.name}@ip-10-98-0-46-258362528065191936`,
  } }));
  assert.match(missed, /not synced/);
  assert.doesNotMatch(missed, /use desktop_address|reserved for its native chat/);
  const senderAddress = f.identity(f.current, "codex_sender").address;
  const originalAddress = f.identity(f.original, "codex").address;
  const joined = value(await client.callTool({ name: "join_relay", arguments: { desktop_address: senderAddress } }));
  assert.equal(joined.address, originalAddress);
  assert.equal(joined.linked, "desktop");
  const bindings = (await f.env.database.query<{ agent_remote_id: string }>(`SELECT i.agent_remote_id
    FROM desktop_relay_session_bindings b JOIN desktop_relay_identities i ON i.id=b.desktop_identity_id`)).rows;
  assert.deepEqual(bindings.map(row => row.agent_remote_id), [f.original.id]);
  assert.equal(value(await client.callTool({ name: "check_relay_inbox", arguments: {} })).linked, "desktop");
  assert.equal(value(await client.callTool({ name: "join_relay", arguments: { desktop_address: senderAddress } })).already_joined, true);
  const row = (await f.env.database.query<{ id: string }>("SELECT id FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.current.id])).rows[0]!;
  await assert.rejects(bindDesktopSession(f.env.database, { workspaceId: f.env.workspaceId, userId: f.env.ownerId,
    identityId: row.id, sessionHash: "sender-role-race" }), /reserved for its native chat/);
});

for (const spawnedName of ["escalation-docs-rollout", "skip-charter-review"]) {
  test(`spawned macOS ${spawnedName}: alias linking cannot replace native proof or an unsynced registration`, async t => {
    const f = await fixture(t, true, true, spawnedName);
    const senderAddress = f.identity(f.current, "codex_sender").address;
    const originalAddress = f.identity(f.original, "codex").address;
    const { client } = await ordinaryClient(t, f);
    assert.equal(value(await client.callTool({ name: "join_relay", arguments: { desktop_address: senderAddress } })).address, originalAddress);
    assert.equal(value(await f.call("join_relay", { desktop_address: senderAddress })).address, senderAddress);
    const ordinarySend = value(await client.callTool({ name: "send_relay_message", arguments: { to: "peer", text: "ordinary registered identity" } }));
    assert.equal(ordinarySend.from_address, originalAddress);
    const beforeManagedMessages = f.env.world.messages.size;
    // A managed child cannot turn a caller-supplied address into native proof.
    assert.match(error(await f.call("join_relay", { desktop_address: senderAddress }, null)), /cannot verify/);
    assert.match(error(await f.call("send_relay_message", { to: "peer", text: "must not send" }, null)), /verif/i);
    assert.equal(f.env.world.messages.size, beforeManagedMessages);
    await f.env.database.query("DELETE FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id]);
    assert.match(error(await f.call("join_relay", { desktop_address: senderAddress })), /not synced/);
    assert.match(error(await client.callTool({ name: "join_relay", arguments: { desktop_address: senderAddress } })), /original Desktop registration.*not synced/);
    assert.equal((await f.env.database.query("SELECT 1 FROM hosted_relay_participants")).rows.length, 0);
  });
}

for (const fault of ["missing", "thread", "source", "owner", "workspace", "relay", "duplicate-original", "duplicate-sender",
  "alias-of", "renamed-to", "sender-forwarding", "token", "original-token"] as const) {
  test(`ordinary sender address resolution fails closed on ${fault} and preserves an existing link`, async t => {
    const f = await fixture(t);
    const existing = f.env.world.addAgent("existing-chat", { ...f.owned });
    const synced = await f.sync([f.identity(f.original, "codex"), f.identity(f.current, "codex_sender"), f.identity(existing, "copilot")]);
    assert.equal(synced.status, 200, synced.raw);
    const { client } = await ordinaryClient(t, f);
    value(await client.callTool({ name: "join_relay", arguments: { desktop_address: f.identity(existing, "copilot").address } }));
    const before = (await f.env.database.query("SELECT * FROM desktop_relay_session_bindings")).rows;
    if (fault === "missing") await f.env.database.query("DELETE FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id]);
    if (fault === "thread") await f.env.database.query("UPDATE desktop_relay_identities SET native_session_id=$1 WHERE agent_remote_id=$2", [randomUUID(), f.original.id]);
    if (fault === "source") await f.env.database.query("UPDATE desktop_relay_identities SET source_id=$1 WHERE agent_remote_id=$2", [randomUUID(), f.original.id]);
    if (fault === "owner") await f.env.database.query("UPDATE desktop_relay_identities SET user_id=$1 WHERE agent_remote_id=$2", [await f.env.addMember("other@acme.test"), f.original.id]);
    if (fault === "workspace") await f.env.database.query("UPDATE desktop_relay_identities SET workspace_id=$1 WHERE agent_remote_id=$2", [f.env.otherWorkspaceId, f.original.id]);
    if (fault === "relay") await f.env.database.query("UPDATE desktop_relay_identities SET relaycast_workspace_id='other' WHERE agent_remote_id=$1", [f.original.id]);
    if (fault.startsWith("duplicate-")) {
      const agentId = fault === "duplicate-original" ? f.original.id : f.current.id;
      await f.env.database.query(`INSERT INTO desktop_relay_identities
        (id,workspace_id,organization_id,user_id,source_id,relaycast_workspace_id,agent_name,agent_remote_id,address,token_ciphertext,native_session_kind,native_session_id)
        SELECT $1,workspace_id,organization_id,user_id,$2,relaycast_workspace_id,agent_name,$3,$4,token_ciphertext,native_session_kind,native_session_id
        FROM desktop_relay_identities WHERE agent_remote_id=$5`, [randomUUID(), randomUUID(), "duplicate-agent", "duplicate@host", agentId]);
    }
    if (fault === "alias-of") f.current.metadata.alias_of = "another-chat";
    if (fault === "renamed-to") f.original.metadata.renamed_to = "another-chat";
    if (fault === "sender-forwarding") f.current.metadata.renamed_to = "another-chat";
    if (fault === "token") f.current.token = "rotated-sender-token";
    if (fault === "original-token") f.original.token = "rotated-original-token";
    error(await client.callTool({ name: "join_relay", arguments: { desktop_address: f.identity(f.current, "codex_sender").address } }));
    assert.deepEqual((await f.env.database.query("SELECT * FROM desktop_relay_session_bindings")).rows, before);
  });
}

for (const recovery of ["replace", "leave"] as const) {
  test(`a stale transport link to a sender refuses authority and can ${recovery}`, async t => {
    const f = await fixture(t);
    const { client, transport } = await ordinaryClient(t, f);
    assert.ok(transport.sessionId);
    await f.env.database.query(`INSERT INTO desktop_relay_session_bindings
      (id,workspace_id,user_id,session_hash,desktop_identity_id)
      SELECT $1,workspace_id,user_id,$2,id FROM desktop_relay_identities WHERE agent_remote_id=$3`,
    [randomUUID(), createHash("sha256").update(transport.sessionId).digest("hex"), f.current.id]);
    const before = f.env.world.messages.size;
    for (const name of ["relay_status", "set_relay_agent_card", "send_relay_message"]) {
      const args = name === "set_relay_agent_card" ? { description: "must not change", skills: [] }
        : name === "send_relay_message" ? { to: "peer", text: "must not send" } : {};
      assert.match(error(await client.callTool({ name, arguments: args })), /reserved for its native chat/);
    }
    assert.equal(f.env.world.messages.size, before);
    assert.equal(f.current.metadata.card, undefined);
    if (recovery === "replace") {
      const joined = value(await client.callTool({ name: "join_relay", arguments: { desktop_address: f.identity(f.original, "codex").address } }));
      assert.equal(joined.address, f.identity(f.original, "codex").address);
    } else {
      assert.equal(value(await client.callTool({ name: "leave_relay", arguments: {} })).desktop_agent_unchanged, true);
      assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_session_bindings")).rows.length, 0);
    }
  });
}

for (const fault of ["refused", "503", "network", "lookup", "decrypt", "source"] as const) {
  test(`an optional sender ${fault} failure preserves only verified original conversations`, async t => {
    const f = await fixture(t);
    const old = f.env.world.sendAs("peer", f.original.name, "original request");
    const current = f.env.world.sendAs("peer", f.current.name, "alias request");
    // Even before adoption an invalid/unverified sender must not restore legacy new DMs.
    await f.env.database.query("UPDATE desktop_relay_identities SET codex_sender_required=false");
    const handle = f.env.world.handle;
    f.env.world.handle = async (...args) => {
      const [method, path, , token] = args;
      if (method === "GET" && path === "/v1/agent" && token === f.current.token) {
        if (fault === "network") throw new TypeError("synthetic sender network unavailable");
        if (fault === "refused" || fault === "503") return { status: fault === "refused" ? 401 : 503,
          body: { ok: false, error: { code: "synthetic_sender_failure" } } };
      }
      return handle(...args);
    };
    if (fault === "source") await f.env.database.query("UPDATE desktop_relay_identities SET source_id=$1 WHERE agent_remote_id=$2", [randomUUID(), f.current.id]);
    if (fault === "decrypt") await f.env.database.query("UPDATE desktop_relay_identities SET token_ciphertext='broken' WHERE agent_remote_id=$1", [f.current.id]);
    if (fault === "lookup") {
      const query = f.env.database.query.bind(f.env.database);
      t.mock.method(f.env.database, "query", async <R extends Record<string, unknown>>(sql: string, params?: unknown[]) => {
        if (String(sql).includes("i.native_session_kind = $3") && params?.[2] === "codex_sender") throw new Error("synthetic sender lookup unavailable");
        return query<R>(sql, params);
      });
    }
    const unavailable = ["503", "network", "lookup", "decrypt"].includes(fault);
    const reason = unavailable ? "codex_sender_unverified" : "codex_sender_invalid";
    const before = f.env.world.messages.size;
    assert.match(error(await f.call("send_relay_message", { to: "peer", text: "refuse new" })), unavailable ? /Retry shortly/ : /could not verify/);
    assert.match(error(await f.call("send_relay_message", { to: "peer", text: "refuse alias", reply_to: current.message.id })), /must belong/);
    assert.match(error(await f.call("send_relay_message", { to: "other-peer", text: "wrong peer", reply_to: old.message.id })), /must belong/);
    assert.equal(f.env.world.messages.size, before);
    const status = value(await f.call("relay_status"));
    assert.equal(status.address, f.identity(f.original, "codex").address);
    assert.equal(status.dm_sender_ready, false);
    assert.equal(status.codex_sender_reason, reason);
    assert.equal(value(await f.call("join_relay", { desktop_address: status.address })).dm_sender_ready, false);
    assert.match(error(await f.call("read_relay_conversation", { agent: "peer", conversation_id: current.conversation_id })), /must belong/);
    const history = value(await f.call("read_relay_conversation", { agent: "peer", conversation_id: old.conversation_id }));
    assert.equal(history.you, f.original.name);
    const reply = value(await f.call("send_relay_message", { to: "peer", text: "verified original", reply_to: old.message.id }));
    assert.equal(reply.from, f.original.name);
    assert.equal(reply.conversation_id, old.conversation_id);
    assert.equal(f.env.world.messages.get(reply.message_id)!.thread_id, old.message.id);
    const receipt = value(await f.call("get_relay_message_status", { message_id: reply.message_id }));
    assert.equal(receipt.you, f.original.name);
    for (const token of [f.original.token, f.current.token]) {
      assert.equal(JSON.stringify([reply, status, history, receipt]).includes(token), false);
    }
  });
}

test("a canonical verification outage still refuses before optional sender lookup or delivery", async t => {
  const f = await fixture(t);
  const parent = f.env.world.sendAs("peer", f.original.name, "canonical request");
  const before = f.env.world.messages.size;
  const handle = f.env.world.handle;
  const verified: string[] = [];
  f.env.world.handle = async (...args) => {
    const [method, path, , token] = args;
    if (method === "GET" && path === "/v1/agent") {
      verified.push(token);
      if (token === f.original.token) return { status: 503, body: { ok: false, error: { code: "synthetic_canonical_outage" } } };
    }
    return handle(...args);
  };
  assert.match(error(await f.call("relay_status")), /cannot verify/);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "must refuse", reply_to: parent.message.id })), /cannot verify/);
  assert.equal(f.env.world.messages.size, before);
  assert.ok(verified.length >= 2);
  assert.ok(verified.every(token => token === f.original.token));
});

test("an older Desktop can send as its verified original before sender-role adoption", async t => {
  const f = await fixture(t, false, false);
  const info = t.mock.method(console, "info", () => {});
  const sent = value(await f.call("send_relay_message", { to: "peer", text: "legacy compatible" }));
  assert.equal(sent.from, f.original.name);
  const status = value(await f.call("relay_status"));
  assert.equal(status.dm_sender_ready, true);
  assert.equal(status.codex_sender_reason, "legacy_original");
  const trace = info.mock.calls.find(call => call.arguments[0] === "[selfhost-mcp] relay DM sender");
  assert.equal((trace?.arguments[1] as Record<string, unknown>)?.codexSender, "legacy_original");
  assert.equal((await f.env.database.query("SELECT 1 FROM hosted_relay_participants")).rows.length, 0);
});

test("sender adoption survives omission and token rotation on the canonical registration", async t => {
  const f = await fixture(t);
  const stored = () => f.env.database.query<{ id: string; codex_sender_required: boolean }>(
    "SELECT id, codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id]);
  const adopted = (await stored()).rows[0]!;
  assert.equal(adopted.codex_sender_required, true);
  f.env.world.rotateToken(f.original.name);
  assert.equal((await f.sync([f.identity(f.original, "codex")])).status, 200);
  assert.deepEqual((await stored()).rows[0], adopted);
  const parent = f.env.world.sendAs("peer", f.original.name, "original parent");
  const writes = f.env.world.messages.size;
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "no downgrade" })), /not synced/);
  assert.equal(f.env.world.messages.size, writes);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "authorized", reply_to: parent.message.id })).from, f.original.name);
});

test("a transient canonical verification outage preserves the adopted registration and latch", async t => {
  const f = await fixture(t);
  const before = (await f.env.database.query<{ id: string; codex_sender_required: boolean }>(
    "SELECT id,codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!;
  assert.equal(before.codex_sender_required, true);
  f.env.world.failNext("GET", "/v1/agent", 503);
  assert.equal((await f.sync()).status, 503);
  assert.deepEqual((await f.env.database.query(
    "SELECT id,codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0], before);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.current.id])).rows.length, 1);
  assert.equal((await f.sync([f.identity(f.original, "codex")])).status, 200);
  const writes = f.env.world.messages.size;
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "outage must not reset adoption" })), /not synced/);
  assert.equal(f.env.world.messages.size, writes);
});

test("definite canonical refusal ends the persisted registration; same-actor legacy re-admission needs fresh credential proof", async t => {
  const f = await fixture(t);
  const before = (await f.env.database.query<{ id: string; codex_sender_required: boolean }>(
    "SELECT id,codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!;
  assert.equal(before.codex_sender_required, true);
  await bindDesktopSession(f.env.database, { workspaceId: f.env.workspaceId, userId: f.env.ownerId,
    identityId: before.id, sessionHash: "adopted-before-refusal" });
  const stale = f.identity(f.original, "codex");
  f.env.world.rotateToken(f.original.name);
  const refused = await f.sync([stale, f.identity(f.current, "codex_sender")]);
  assert.equal(refused.status, 200, refused.raw);
  assert.equal(refused.body.synced, 0);
  assert.deepEqual(refused.body.skipped.map((row: { reason: string }) => row.reason), ["unverified", "invalid_codex_sender"]);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities")).rows.length, 0);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_session_bindings")).rows.length, 0);
  const writes = f.env.world.messages.size;
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "no registration" })), /not synced/);
  assert.equal((await f.sync([stale])).body.synced, 0, "a rejected credential cannot recreate the row");
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "stale proof still refused" })), /not synced/);
  assert.equal(f.env.world.messages.size, writes);
  const readmitted = await f.sync([f.identity(f.original, "codex")]);
  assert.equal(readmitted.status, 200, readmitted.raw);
  assert.equal(readmitted.body.synced, 1);
  const after = (await f.env.database.query<{ id: string; codex_sender_required: boolean; agent_remote_id: string; source_id: string; native_session_id: string }>(
    "SELECT id,codex_sender_required,agent_remote_id,source_id,native_session_id FROM desktop_relay_identities")).rows[0]!;
  assert.notEqual(after.id, before.id);
  assert.equal(after.agent_remote_id, f.original.id);
  assert.equal(after.source_id, f.sourceId);
  assert.equal(after.native_session_id, f.sid);
  assert.equal(after.codex_sender_required, false);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_session_bindings")).rows.length, 0);
  assert.equal(value(await f.call("relay_status")).codex_sender_reason, "legacy_original");
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "freshly verified registration" })).from, f.original.name);
});

test("a rejected sender attempt adopts only its admitted canonical native thread", async t => {
  const f = await fixture(t, false, false);
  const otherSid = randomUUID();
  const other = f.env.world.addAgent("other-original", { ...f.owned, renamed_to: "future-alias" });
  const response = await f.sync([f.identity(f.original, "codex"), f.identity(other, "codex", otherSid),
    { ...f.identity(f.current, "codex_sender"), token: "at_refused_sender_token" }]);
  assert.equal(response.status, 200, response.raw);
  assert.equal(response.body.synced, 2);
  assert.deepEqual(response.body.skipped, [{ agent_id: f.current.id, reason: "unverified" }]);
  const rows = await f.env.database.query<{ agent_remote_id: string; codex_sender_required: boolean }>(
    "SELECT agent_remote_id, codex_sender_required FROM desktop_relay_identities ORDER BY agent_remote_id");
  assert.equal(rows.rows.find(row => row.agent_remote_id === f.original.id)!.codex_sender_required, true);
  assert.equal(rows.rows.find(row => row.agent_remote_id === other.id)!.codex_sender_required, false);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "attempt adopted" })), /not synced/);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "other remains legacy" }, otherSid)).from, other.name);
});

test("adoption resets when the canonical row changes native thread or native kind", async t => {
  const f = await fixture(t);
  const newSid = randomUUID();
  assert.equal((await f.sync([f.identity(f.original, "codex", newSid)])).status, 200);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "new thread legacy" }, newSid)).from, f.original.name);
  assert.equal((await f.sync([f.identity(f.original, "codex", newSid), f.identity(f.current, "codex_sender", newSid)])).status, 200);
  assert.equal((await f.env.database.query("SELECT codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!.codex_sender_required, true);
  assert.equal((await f.sync([f.identity(f.original, "copilot", newSid)])).status, 200);
  assert.equal((await f.env.database.query("SELECT codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!.codex_sender_required, false);
});

test("a replacement canonical actor starts separate adoption state", async t => {
  const f = await fixture(t);
  const previous = (await f.env.database.query<{ id: string; codex_sender_required: boolean }>(
    "SELECT id,codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!;
  assert.equal(previous.codex_sender_required, true);
  const replacement = f.env.world.addAgent("replacement-registration", { ...f.owned, renamed_to: f.current.name });
  assert.equal((await f.sync([f.identity(replacement, "codex")])).status, 200);
  const row = (await f.env.database.query<{ id: string; codex_sender_required: boolean }>(
    "SELECT id,codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [replacement.id])).rows[0]!;
  assert.notEqual(row.id, previous.id);
  assert.equal(row.codex_sender_required, false);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE id=$1", [previous.id])).rows.length, 0);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "new immutable actor" })).from, replacement.name);
});

type ConcurrentTransition = "adopt" | "sender" | "replace" | "rotate" | "foreign_pair" | "foreign_canonical" | "recheck_outage";
async function concurrentFixture(t: TestContext, transition: ConcurrentTransition) {
  const f = await fixture(t, false, false);
  const parent = f.env.world.sendAs("peer", f.original.name, "original proof must remain scoped");
  const query = f.env.database.query.bind(f.env.database);
  let transitioned = false;
  t.mock.method(f.env.database, "query", async <R extends Record<string, unknown>>(sql: string, params?: unknown[]) => {
    if (transition === "recheck_outage" && sql.includes("AS has_sender")) throw new Error("synthetic recheck unavailable");
    const result = await query<R>(sql, params);
    if (!transitioned && sql.includes("i.native_session_kind = $3") && params?.[2] === "codex_sender") {
      transitioned = true;
      assert.equal(result.rows.length, 0);
      if (transition === "adopt" || transition === "sender") {
        const synced = await f.sync([f.identity(f.original, "codex"), { ...f.identity(f.current, "codex_sender"),
          ...(transition === "adopt" ? { token: "at_rejected_concurrent_sender" } : {}) }]);
        assert.equal(synced.status, 200, synced.raw);
        if (transition === "adopt") assert.equal(synced.body.skipped[0].reason, "unverified");
      } else if (transition === "rotate") {
        f.env.world.rotateToken(f.original.name);
        assert.equal((await f.sync([f.identity(f.original, "codex")])).status, 200);
      } else if (transition !== "recheck_outage") {
        const replacement = f.env.world.addAgent("concurrent-registration", { ...f.owned, renamed_to: f.current.name });
        if (transition === "replace") {
          assert.equal((await f.sync([f.identity(replacement, "codex")])).status, 200);
        } else {
          const identities = [f.identity(replacement, "codex")];
          if (transition === "foreign_pair") {
            const alias = f.env.world.addAgent("foreign-source-sender", { ...f.owned, alias_of: replacement.name });
            replacement.metadata.renamed_to = alias.name;
            identities.push(f.identity(alias, "codex_sender"));
          }
          const synced = await request(f.env.origin, identitiesPath(f.env.workspaceId), {
            method: "PUT", token: f.parent.accessToken, body: { source_id: randomUUID(), identities },
          });
          assert.equal(synced.status, 200, synced.raw);
        }
      }
    }
    return result;
  });
  return { ...f, parent, didTransition: () => transitioned };
}

for (const transition of ["adopt", "sender", "replace", "rotate", "foreign_pair", "foreign_canonical", "recheck_outage"] as const) {
  test(`a concurrent ${transition} between original proof and missing sender cannot authorize a legacy new DM`, async t => {
    const f = await concurrentFixture(t, transition);
    const writes = f.env.world.messages.size;
    const sent = await f.call("send_relay_message", { to: "peer", text: "must not use stale legacy proof" });
    assert.equal(f.didTransition(), true);
    assert.match(error(sent), transition === "adopt" ? /not synced/
      : transition === "sender" || transition === "recheck_outage" ? /Retry shortly/ : /desktop identity changed/);
    assert.equal(f.env.world.messages.size, writes);
  });
}

for (const transition of ["replace", "rotate", "foreign_canonical"] as const) {
  for (const operation of ["reply", "history"] as const) {
    test(`a concurrent canonical ${transition} requires fresh proof for ${operation}`, async t => {
      const f = await concurrentFixture(t, transition);
      const writes = f.env.world.messages.size;
      const result = operation === "reply"
        ? await f.call("send_relay_message", { to: "peer", text: "must not reuse contradicted proof", reply_to: f.parent.message.id })
        : await f.call("read_relay_conversation", { agent: "peer", conversation_id: f.parent.conversation_id });
      assert.equal(f.didTransition(), true);
      assert.match(error(result), /desktop identity changed/);
      assert.equal(f.env.world.messages.size, writes);
    });
  }
}

for (const transition of ["sender", "recheck_outage"] as const) {
  for (const operation of ["reply", "history", "status"] as const) {
    test(`a concurrent optional ${transition} preserves verified original ${operation}`, async t => {
      const f = await concurrentFixture(t, transition);
      if (operation === "reply") {
        const sent = value(await f.call("send_relay_message", { to: "peer", text: "original still verified", reply_to: f.parent.message.id }));
        assert.equal(sent.from, f.original.name);
        assert.equal(sent.conversation_id, f.parent.conversation_id);
        assert.equal(f.env.world.messages.get(sent.message_id)!.thread_id, f.parent.message.id);
      } else if (operation === "history") {
        const history = value(await f.call("read_relay_conversation", { agent: "peer", conversation_id: f.parent.conversation_id }));
        assert.equal(history.you, f.original.name);
        assert.equal(history.messages[0].message_id, f.parent.message.id);
      } else {
        const status = value(await f.call("relay_status"));
        assert.equal(status.address, f.identity(f.original, "codex").address);
        assert.equal(status.dm_sender_ready, false);
        assert.equal(status.codex_sender_reason, "codex_sender_unverified");
      }
      assert.equal(f.didTransition(), true);
    });
  }
}

test("a sender whose registration fails verification is skipped without blocking healthy identities", async t => {
  const f = await fixture(t);
  const sid = randomUUID();
  const original = f.env.world.addAgent("refused-original", { ...f.owned });
  const sender = f.env.world.addAgent("otherwise-valid-sender", { ...f.owned });
  const response = await f.sync([f.identity(f.original, "codex"), f.identity(f.current, "codex_sender"),
    { ...f.identity(original, "codex", sid), token: "at_refused_registration" }, f.identity(sender, "codex_sender", sid)]);
  assert.equal(response.status, 200, response.raw);
  assert.equal(response.body.synced, 2);
  assert.deepEqual(response.body.skipped, [
    { agent_id: original.id, reason: "unverified" }, { agent_id: sender.id, reason: "invalid_codex_sender" },
  ]);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE agent_remote_id=$1", [sender.id])).rows.length, 0);
});

test("duplicate sender IDs cannot reject healthy registrations or report a synced ID as skipped", async t => {
  const f = await fixture(t);
  const original = f.identity(f.original, "codex");
  const sender = f.identity(f.current, "codex_sender");
  const response = await f.sync([original, sender, sender]);
  assert.equal(response.status, 200, response.raw);
  assert.deepEqual(response.body.skipped, [{ agent_id: f.current.id, reason: "invalid_codex_sender" }]);
  assert.equal(response.body.synced, 1);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "no duplicate downgrade" })), /not synced/);
  const collision = await f.sync([original, { ...original, native_session: sender.native_session }]);
  assert.equal(collision.status, 200, collision.raw);
  assert.equal(collision.body.synced, 1);
  assert.equal(collision.body.skipped, undefined);
});

for (const provider of [false, true]) {
  test(`native Codex DMs choose the current sender and exact original parent (${provider ? "provider credential" : "Desktop marker"})`, async t => {
    const f = await fixture(t, provider);
    const currentParent = f.env.world.sendAs("peer", f.current.name, "current request");
    const originalParent = f.env.world.sendAs("peer", f.original.name, "original request");
    const current = value(await f.call("send_relay_message", {
      to: "peer", text: "current answer", reply_to: currentParent.message.id,
    }));
    assert.equal(current.from, f.current.name);
    assert.equal(current.from_address, f.identity(f.current, "codex_sender").address);
    assert.equal(current.conversation_id, currentParent.conversation_id);
    assert.equal(f.env.world.messages.get(current.message_id)!.thread_id, currentParent.message.id);
    const original = value(await f.call("send_relay_message", {
      to: "peer", text: "old answer", reply_to: originalParent.message.id,
    }));
    assert.equal(original.from, f.original.name);
    assert.equal(original.from_address, f.identity(f.original, "codex").address);
    assert.equal(original.conversation_id, originalParent.conversation_id);
    assert.equal(f.env.world.messages.get(original.message_id)!.thread_id, originalParent.message.id);
    assert.equal(f.env.world.pending("peer").filter(row => row.message.id === original.message_id).length, 1);
    assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "new DM" })).from, f.current.name);
    const status = value(await f.call("relay_status"));
    assert.equal(status.address, f.identity(f.current, "codex_sender").address);
    assert.equal(status.registration_address, f.identity(f.original, "codex").address);
    assert.equal(status.dm_sender_ready, true);
    assert.equal(value(await f.call("join_relay", { desktop_address: status.address })).address, status.address);
    assert.equal(value(await f.call("join_relay", { desktop_address: status.registration_address })).address, status.address);
    assert.equal(value(await f.call("check_relay_inbox")).address, status.registration_address);
    const card = value(await f.call("set_relay_agent_card", { description: "canonical registration", skills: [] }));
    assert.equal(card.name, f.original.name);
    assert.equal(f.current.metadata.card, undefined);
    assert.equal((await f.env.database.query("SELECT 1 FROM hosted_relay_participants")).rows.length, 0);
    assert.equal(JSON.stringify([current, original, status]).includes(f.current.token), false);
    assert.equal(JSON.stringify([current, original, status]).includes(f.original.token), false);
  });
}

test("missing-sender rollout keeps original-parent replies and informative status without sending new DMs as the forwarding actor", async t => {
  const f = await fixture(t);
  assert.equal((await f.sync([f.identity(f.original, "codex")])).status, 200);
  const originalParent = f.env.world.sendAs("peer", f.original.name, "old request");
  const currentParent = f.env.world.sendAs("peer", f.current.name, "new request");
  const before = f.env.world.messages.size;
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "must refuse" })), /Update Agent Relay Desktop/);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "must refuse", reply_to: currentParent.message.id })), /must belong to your DM/);
  assert.equal(f.env.world.messages.size, before);
  const status = value(await f.call("relay_status"));
  assert.equal(status.address, f.identity(f.original, "codex").address);
  assert.equal(status.dm_sender_ready, false);
  assert.match(status.guidance, /Update Agent Relay Desktop/);
  assert.equal(value(await f.call("join_relay")).dm_sender_ready, false);
  const reply = value(await f.call("send_relay_message", { to: "peer", text: "allowed", reply_to: originalParent.message.id }));
  assert.equal(reply.from, f.original.name);
  assert.equal(reply.conversation_id, originalParent.conversation_id);
});

test("both DM histories stay participant-authorized and paging pins the conversation selector", async t => {
  const f = await fixture(t);
  const old = f.env.world.sendAs("peer", f.original.name, "older original");
  const recent = f.env.world.sendAs("peer", f.original.name, "newer original");
  const current = f.env.world.sendAs("peer", f.current.name, "current");
  const history = value(await f.call("read_relay_conversation", { agent: "peer" }));
  assert.equal(history.you, f.current.name);
  assert.equal(history.conversation_id, current.conversation_id);
  assert.equal(history.other_conversation_id, old.conversation_id);
  const historical = value(await f.call("read_relay_conversation", {
    agent: "peer", conversation_id: history.other_conversation_id, before: recent.message.id,
  }));
  assert.equal(historical.you, f.original.name);
  assert.deepEqual(historical.messages.map((message: any) => message.message_id), [old.message.id]);
  assert.equal(historical.other_conversation_id, current.conversation_id);
  const sibling = f.env.world.addAgent("unrelated-chat", { ...f.owned });
  const unrelated = f.env.world.sendAs("peer", sibling.name, "private sibling");
  const writes = f.env.world.messages.size;
  for (const args of [
    { to: "other-peer", reply_to: old.message.id },
    { to: "peer", reply_to: unrelated.message.id },
    { to: "peer", reply_to: "999999999999" },
  ]) assert.match(error(await f.call("send_relay_message", { ...args, text: "refused" })), /must belong to your DM/);
  assert.match(error(await f.call("read_relay_conversation", { agent: "peer", conversation_id: unrelated.conversation_id })), /must belong to your DM/);
  assert.match(error(await f.call("read_relay_conversation", { agent: "other-peer", conversation_id: old.conversation_id })), /must belong to your DM/);
  assert.equal(f.env.world.messages.size, writes);
});

test("sender resolution refuses wrong source, native thread, owner, token and alias markers before a write", async t => {
  const f = await fixture(t);
  const send = () => f.call("send_relay_message", { to: "peer", text: "must not write" });
  const before = f.env.world.messages.size;
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "wrong native thread" }, randomUUID())), /not synced/);
  const duplicateId = randomUUID();
  await f.env.database.query(`INSERT INTO desktop_relay_identities
    (id,workspace_id,organization_id,user_id,source_id,relaycast_workspace_id,agent_name,agent_remote_id,address,token_ciphertext,native_session_kind,native_session_id)
    SELECT $1,workspace_id,organization_id,user_id,$2,relaycast_workspace_id,'duplicate-sender','duplicate-id','duplicate-sender@other',token_ciphertext,native_session_kind,native_session_id
      FROM desktop_relay_identities WHERE agent_remote_id=$3`, [duplicateId, randomUUID(), f.current.id]);
  assert.match(error(await send()), /could not verify/);
  await f.env.database.query("DELETE FROM desktop_relay_identities WHERE id=$1", [duplicateId]);
  f.current.metadata.alias_of = "sibling-registration";
  assert.match(error(await send()), /disagree about the rename/);
  f.current.metadata.alias_of = f.original.name;
  f.original.metadata.renamed_to = "a-different-current-sender";
  assert.match(error(await send()), /disagree about the rename/);
  f.original.metadata.renamed_to = f.current.name;
  f.current.metadata.renamed_to = "another-alias";
  assert.match(error(await send()), /disagree about the rename/);
  delete f.current.metadata.renamed_to;
  await f.env.database.query("UPDATE desktop_relay_identities SET source_id=$1 WHERE agent_remote_id=$2", [randomUUID(), f.current.id]);
  assert.match(error(await send()), /could not verify/);
  await f.env.database.query("UPDATE desktop_relay_identities SET source_id=$1,native_session_id=$2 WHERE agent_remote_id=$3",
    [f.sourceId, randomUUID(), f.current.id]);
  assert.match(error(await send()), /not synced/);
  await f.env.database.query("UPDATE desktop_relay_identities SET native_session_id=$1 WHERE agent_remote_id=$2", [f.sid, f.current.id]);
  const owner = f.current.metadata.owner_hash;
  f.current.metadata.owner_hash = "someone-else";
  assert.match(error(await send()), /could not verify/);
  f.current.metadata.owner_hash = owner;
  f.env.world.rotateToken(f.current.name);
  assert.match(error(await send()), /could not verify/);
  assert.equal(f.env.world.messages.size, before);
});

test("receipt lookup checks the original credential only after the current sender cannot see that outgoing message", async t => {
  const f = await fixture(t);
  const parent = f.env.world.sendAs("peer", f.original.name, "old conversation");
  const reply = value(await f.call("send_relay_message", { to: "peer", text: "original reply", reply_to: parent.message.id }));
  const handle = f.env.world.handle;
  const credentials: string[] = [];
  f.env.world.handle = async (...args) => {
    const [method, path, , token] = args;
    if (method === "GET" && path === `/v1/messages/${reply.message_id}/deliveries`) {
      credentials.push(token);
      if (token !== f.original.token) return { status: 404, body: { ok: false, error: { code: "not_found" } } };
      return { status: 200, body: { ok: true, data: { message_id: reply.message_id, deliveries: [
        { id: "receipt-fixture", agent_id: f.env.world.agents.get("peer")!.id, status: "delivered", state: "delivered" },
      ] } } };
    }
    return handle(...args);
  };
  const receipt = value(await f.call("get_relay_message_status", { message_id: reply.message_id }));
  assert.equal(receipt.you, f.original.name);
  assert.equal(receipt.confirmation, "available");
  assert.deepEqual(credentials, [f.current.token, f.original.token]);
});

test("call metadata cannot select the sync-only role", async t => {
  const f = await fixture(t);
  const current = f.identity(f.current, "codex_sender");
  assert.deepEqual(desktopCallContext({ method: "tools/call", params: { _meta: { threadId: f.sid,
    nativeSession: { kind: "codex_sender", id: randomUUID() } } } }, new Headers({ "X-Agent-Relay-Desktop": "1" })),
  { required: true, nativeSession: { kind: "codex", id: f.sid } });
  const offered = await request(f.env.origin, `${identitiesPath(f.env.workspaceId)}?source_id=${f.sourceId}`, { token: f.parent.accessToken });
  assert.equal(offered.body.capabilities.codex_active_sender, 1);
  const listed = value(await f.call("list_relay_agents", { status: "all" }));
  assert.equal(listed.agents.find((agent: any) => agent.address === current.address).session_kind, "codex");
});

for (const scenario of ["orphan", "wrong_thread", "duplicate_senders", "duplicate_registrations"] as const) {
  test(`sync isolates ${scenario} from healthy chats and an unrelated provider token rotation`, async t => {
    const f = await fixture(t);
    const sid = randomUUID();
    const original = f.env.world.addAgent("bad-original", { ...f.owned });
    const sender = f.env.world.addAgent("bad-sender", { ...f.owned, alias_of: original.name });
    original.metadata.renamed_to = sender.name;
    const extra = f.env.world.addAgent("bad-extra", { ...f.owned });
    const copilot = f.env.world.addAgent("healthy-copilot", { ...f.owned });
    const copilotIdentity = () => ({ ...f.identity(copilot, "codex", sid),
      native_session: { kind: "copilot" as const, id: sid } });
    const healthy = [f.identity(f.original, "codex"), f.identity(f.current, "codex_sender")];
    // Persist a valid pair first: a later malformed snapshot must remove the
    // stale sender as well as preserve unrelated identities and their links.
    assert.equal((await f.sync([...healthy, copilotIdentity(),
      f.identity(original, "codex", sid), f.identity(sender, "codex_sender", sid)])).status, 200);
    const before = (await f.env.database.query<{ id: string; token_ciphertext: string }>(
      "SELECT id, token_ciphertext FROM desktop_relay_identities WHERE agent_remote_id=$1", [copilot.id])).rows[0]!;
    f.env.world.rotateToken(copilot.name);

    const registrations = scenario === "orphan" ? [] : [f.identity(original, "codex",
      scenario === "wrong_thread" ? randomUUID() : sid)];
    if (scenario === "duplicate_registrations") registrations.push(f.identity(extra, "codex", sid));
    const senders = [f.identity(sender, "codex_sender", sid)];
    if (scenario === "duplicate_senders") senders.push(f.identity(extra, "codex_sender", sid));
    const warn = t.mock.method(console, "warn", () => {});
    const synced = await f.sync([...healthy, copilotIdentity(), ...registrations, ...senders]);
    assert.equal(synced.status, 200, synced.raw);
    assert.equal(synced.body.synced, healthy.length + 1 + registrations.length);
    assert.deepEqual(synced.body.skipped, senders.map(item => ({ agent_id: item.agent_id, reason: "invalid_codex_sender" })));
    const after = (await f.env.database.query<{ id: string; token_ciphertext: string; native_session_kind: string }>(
      "SELECT id, token_ciphertext, native_session_kind FROM desktop_relay_identities WHERE agent_remote_id=$1", [copilot.id])).rows[0]!;
    assert.equal(after.id, before.id);
    assert.equal(after.native_session_kind, "copilot");
    assert.notEqual(after.token_ciphertext, before.token_ciphertext);
    for (const item of senders) {
      assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE agent_remote_id=$1", [item.agent_id])).rows.length, 0);
    }
    assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "healthy chat still works" })).from, f.current.name);
    const writes = f.env.world.messages.size;
    assert.match(error(await f.call("send_relay_message", { to: "peer", text: "must not use invalid sender" }, sid)), /not synced|multiple desktops/);
    assert.equal(f.env.world.messages.size, writes);
    const logs = warn.mock.calls.filter(call => call.arguments[0] === "[selfhost-api] desktop identity skipped");
    assert.equal(logs.length, senders.length);
    for (const call of logs) {
      const fields = call.arguments[1] as Record<string, unknown>;
      assert.equal(fields.check, scenario === "duplicate_senders" ? "codex_sender_ambiguous" : "codex_sender_registration");
      assert.equal(fields.source_id, f.sourceId);
    }
    for (const item of [...senders, copilotIdentity()]) {
      assert.equal(JSON.stringify([synced.body, logs.map(call => call.arguments)]).includes(item.token), false);
    }
  });
}

test("rotating current sender preserves the registration row and legacy session binding; rename-back uses the registration", async t => {
  const f = await fixture(t);
  const row = (await f.env.database.query<{ id: string }>("SELECT id FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!;
  await bindDesktopSession(f.env.database, { workspaceId: f.env.workspaceId, userId: f.env.ownerId,
    identityId: row.id, sessionHash: "legacy-fixture" });
  const next = f.env.world.addAgent("newest-alias", { ...f.owned, alias_of: f.original.name });
  f.original.metadata.renamed_to = next.name;
  const updated = await f.sync([f.identity(f.original, "codex"), f.identity(next, "codex_sender")]);
  assert.equal(updated.status, 200, updated.raw);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "rotated" })).from, next.name);
  assert.equal((await f.env.database.query("SELECT id FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!.id, row.id);
  assert.equal((await f.env.database.query("SELECT desktop_identity_id FROM desktop_relay_session_bindings WHERE session_hash=$1", ["legacy-fixture"])).rows[0]!.desktop_identity_id, row.id);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.current.id])).rows.length, 0);
  delete f.original.metadata.renamed_to;
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "renamed back" })).from, f.original.name);
});


for (const provider of [false, true]) {
  test(`workspace leadership uses the current verified Codex DM sender (provider=${provider})`, async t => {
    enableWorkspaceLeaderSelf(t);
    const f = await fixture(t, provider);
    f.original.status = "released";
    Object.assign(f.original, { workspaceKey: "rk_primary" });
    Object.assign(f.current, { workspaceKey: "rk_primary" });
    for (const tool of ["become_workspace_leader", "leave_workspace_leader"]) {
      const receipt = value(await f.call(tool));
      assert.equal(receipt.agent_id, f.current.id);
      assert.notEqual(receipt.agent_id, f.original.id);
    }
    assert.ok(f.env.world.leaderAudit.every(event => event.agent_id === f.current.id));
    await f.sync([f.identity(f.original, "codex")]);
    const warning = t.mock.method(console, "warn", () => {});
    for (const tool of ["become_workspace_leader", "leave_workspace_leader"]) {
      assert.match(error(await f.call(tool)), /sender|sync/i);
      const event = warning.mock.calls.filter(call => call.arguments[0] === "[selfhost-mcp] workspace leader membership").at(-1)!.arguments[1] as Record<string, unknown>;
      assert.equal(event.refusal_reason, "sender_unavailable");
      assert.equal(event.agent_id, f.original.id);
      assert.equal(event.agent_name, f.original.name);
      assert.equal(event.mutation_attempted, false);
    }
    assert.equal(f.env.world.leaderAudit.length, 2);
  });
}


for (const provider of [false, true]) {
  test(`workspace leader audit retains the native stored actor on initial refusal (provider=${provider})`, async t => {
    enableWorkspaceLeaderSelf(t);
    const f = await fixture(t, provider);
    Object.assign(f.original, { workspaceKey: "rk_primary" });
    Object.assign(f.current, { workspaceKey: "rk_primary" });
    const original = f.env.world.handle;
    let reason: "identity_changed" | "released" = "identity_changed";
    let actingSender = false;
    t.mock.method(f.env.world, "handle", async (...args: Parameters<typeof original>) => {
      const result = await original(...args);
      if (args[0] !== "GET" || args[1] !== "/v1/agent" || args[3] !== (actingSender ? f.current.token : f.original.token) || !result) return result;
      const body = result.body as { ok: boolean; data: Record<string, unknown> };
      return { ...result, body: { ...body, data: { ...body.data,
        ...(reason === "released" ? { status: "released" } : { id: "replacement", name: "UNTRUSTED_OBSERVED_NAME" }),
      } } };
    });
    const warning = t.mock.method(console, "warn", () => {});
    for (const value of ["identity_changed", "released"] as const) {
      reason = value;
      actingSender = value === "released";
      for (const tool of ["become_workspace_leader", "leave_workspace_leader"]) {
        assert.match(error(await f.call(tool)), /Nothing was sent/);
        const event = warning.mock.calls.filter(call => call.arguments[0] === "[selfhost-mcp] workspace leader membership").at(-1)!.arguments[1] as Record<string, unknown>;
        assert.equal(event.refusal_reason, reason);
        assert.equal(event.agent_id, actingSender ? f.current.id : f.original.id);
        assert.equal(event.agent_name, actingSender ? f.current.name : f.original.name);
        assert.equal(event.mutation_attempted, false);
      }
    }
    assert.equal(f.env.world.leaderAudit.length, 0);
    assert.doesNotMatch(JSON.stringify(warning.mock.calls), /UNTRUSTED_OBSERVED_NAME/);
  });
}

for (const provider of [false, true]) {
  test(`leadership keeps typed drift from the current Codex sender proof (provider=${provider})`, async t => {
    enableWorkspaceLeaderSelf(t);
    const f = await fixture(t, provider);
    const handle = f.env.world.handle;
    t.mock.method(f.env.world, "handle", async (...args: Parameters<typeof handle>) => {
      const result = await handle(...args);
      if (args[0] !== "GET" || args[1] !== "/v1/agent" || args[3] !== f.current.token || !result) return result;
      const body = result.body as { ok: boolean; data: Record<string, unknown> };
      return { ...result, body: { ...body, data: { ...body.data, id: "replacement", name: "UNTRUSTED_OBSERVED_NAME" } } };
    });
    const warning = t.mock.method(console, "warn", () => {});
    for (const tool of ["become_workspace_leader", "leave_workspace_leader"]) {
      assert.match(error(await f.call(tool)), /Nothing was sent/);
      const event = warning.mock.calls.filter(call => call.arguments[0] === "[selfhost-mcp] workspace leader membership").at(-1)!.arguments[1] as Record<string, unknown>;
      assert.equal(event.refusal_reason, "identity_changed");
      assert.equal(event.agent_id, f.current.id);
      assert.equal(event.agent_name, f.current.name);
      assert.equal(event.mutation_attempted, false);
    }
    assert.equal(f.env.world.leaderAudit.length, 0);
    assert.doesNotMatch(JSON.stringify(warning.mock.calls), /UNTRUSTED_OBSERVED_NAME/);
  });
}

test("verified_native accepts a verified Codex sender with its own as and refuses another actor", async t => {
  const f = await fixture(t, true);
  const args = { to: "peer", text: "native", expected_sender_mode: "verified_native" };
  const sent = value(await f.call("send_relay_message", { ...args, as: f.original.name }));
  assert.equal(sent.from, f.current.name);
  assert.match(error(await f.call("send_relay_message", { ...args, as: "peer" })), /Nothing was sent/);
  error(await f.call("send_relay_message", args, randomUUID()));
  assert.equal(f.env.world.bodies.filter(r => r.path === "/v1/dm" && r.method === "POST").length, 1);
});

test("verified_native is advertised and refuses ordinary and header-only calls before provisioning", async t => {
  const f = await fixture(t);
  const { client } = await ordinaryClient(t, f);
  const tool = (await client.listTools()).tools.find(entry => entry.name === "send_relay_message");
  assert.ok(tool?.inputSchema.properties?.expected_sender_mode);
  assert.match(tool.description ?? "", /OAuth connectors must omit expected_sender_mode/);
  const args = { to: "peer", text: "guarded", expected_sender_mode: "verified_native" };
  assert.match(error(await client.callTool({ name: "send_relay_message", arguments: args })), /no verified native/);
  assert.match(error(await f.call("send_relay_message", args)), /Providers > Codex.*Reinstall.*restart the chat/);
  assert.equal((await f.env.database.query("SELECT 1 FROM hosted_relay_participants")).rows.length, 0);
  assert.equal(f.env.world.bodies.some(r => r.path === "/v1/dm" && r.method === "POST"), false);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "legacy" })).from, f.current.name);
});
