import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { close, listen, request } from "./support/harness.js";
import { copilotDesktopSetup, desktopSecret, identitiesPath, installationId, MCP_PATH, tokensPath } from "./support/copilot-desktop.js";
import { claudeSigner, toolUseId } from "./support/claude-signer.js";
import { postgresClaudeHandoffStore } from "../src/mcp/claude-attestation.js";
import { handleDesktopIdentityRoutes } from "../src/messaging/desktop-identities.js";
import { MessagingHttpError } from "../src/messaging/http.js";
import type { EncryptionKeyring } from "../src/crypto.js";
import type { Database } from "../src/database.js";

// Claude Code chat identity end to end: Desktop syncs a Claude chat and its
// attestation key, the site advertises claude_session_attestation, and each
// hosted tool call (app bearer + X-Agent-Relay-Desktop) carries a hook proof.

const ownerHash = (userId: string) => createHash("sha256").update(userId).digest("hex");
const PROOF = "_agent_relay_attestation";

async function rpc(origin: string, token: string, body: unknown, options: { desktop?: boolean; path?: string; headers?: Record<string, string> } = {}) {
  const response = await fetch(`${origin}${options.path ?? MCP_PATH}`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`, accept: "application/json, text/event-stream", "content-type": "application/json",
      ...(options.desktop === false ? {} : { "x-agent-relay-desktop": "1" }), ...options.headers,
    },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) as Record<string, any> : {} };
}

/** A verified Desktop with one synced Claude Code chat identity and its signing key. */
async function claudeDesktop(t: TestContext) {
  const env = await copilotDesktopSetup(t);
  const parent = await env.desktopSignIn({ hostName: "sf-mini" });
  const signer = await claudeSigner();
  const sourceId = "desktop-source-claude";
  const sid = randomUUID();
  const chat = env.world.addAgent("claude-chat", { source: "relay-desktop", owner_hash: ownerHash(env.ownerId) });
  env.world.addAgent("peer");
  const identity = {
    name: "claude-chat", address: `claude-chat@cloud-${chat.id}`, agent_id: chat.id, token: chat.token,
    native_session: { kind: "claude", id: sid },
  };
  const attestationKey = { kid: signer.kid, alg: "Ed25519", public_key: signer.publicKey };
  const synced = await request(env.origin, identitiesPath(env.workspaceId), {
    method: "PUT", token: parent.accessToken, body: { source_id: sourceId, identities: [identity], attestation_key: attestationKey },
  });
  assert.equal(synced.status, 200, synced.raw);
  /** A tools/call carrying Claude Code's tool-use id in _meta and a hook proof over it. */
  const call = async (tool: string, args: Record<string, unknown>, overrides: Partial<Parameters<typeof signer.sign>[0]>
    & { signWith?: typeof signer; meta?: string } = {}) => {
    const { signWith, meta, ...claims } = overrides;
    const tuid = claims.tuid ?? toolUseId();
    const proof = await (signWith ?? signer).sign({ tool, src: sourceId, sid, ...claims, tuid });
    return {
      jsonrpc: "2.0", id: 7, method: "tools/call",
      params: { name: tool, arguments: { ...args, [PROOF]: proof }, _meta: { "claudecode/toolUseId": meta ?? tuid } },
    };
  };
  return { env, parent, signer, sourceId, sid, chat, identity, attestationKey, synced, call };
}

test("desktop identities advertise claude_session_attestation and MCP initialize advertises the capability", async (t) => {
  const { env, parent, sourceId, chat, synced } = await claudeDesktop(t);
  assert.deepEqual(synced.body, { synced: 1, identities: [{ agent_id: chat.id, linked_mcp: null, linked_at: null }] });
  const listed = await request(env.origin, `/cloud${identitiesPath(env.workspaceId)}?source_id=${sourceId}`, { token: parent.accessToken });
  assert.equal(listed.status, 200);
  assert.deepEqual(listed.body.capabilities, {
    native_session_identity: 1, provider_native_session_identity: 1, claude_active_alias: 1, codex_active_sender: 1, spawned_native_session_identity: 1, claude_session_attestation: 1, copilot_session_attestation: 1, cursor_session_attestation: 1, antigravity_session_identity: 1,
    claude_attestation_handoff: 1, claude_attestation_async_handoff: 1,
  });
  const stored = await env.database.query<{ native_session_kind: string }>(
    "SELECT native_session_kind FROM desktop_relay_identities WHERE agent_remote_id = $1", [chat.id]);
  assert.equal(stored.rows[0]!.native_session_kind, "claude");
  const keys = await env.database.query("SELECT 1 FROM desktop_attestation_keys");
  assert.equal(keys.rows.length, 1);
  const initialized = await rpc(env.origin, parent.accessToken, {
    jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "claude-code", version: "1" } },
  });
  assert.deepEqual(initialized.body.result.capabilities.experimental["com.agentrelay/claude-session-attestation"], { version: 1 });
});

test("a signed Claude call joins and sends as the verified desktop identity; the proof never reaches dispatch", async (t) => {
  const { env, parent, chat, call } = await claudeDesktop(t);
  const joined = await rpc(env.origin, parent.accessToken, await call("join_relay", {}));
  assert.equal(joined.status, 200, JSON.stringify(joined.body));
  assert.notEqual(joined.body.result.isError, true, JSON.stringify(joined.body.result));
  assert.equal(joined.body.result.structuredContent.linked, "desktop");
  assert.equal(joined.body.result.structuredContent.address, `claude-chat@cloud-${chat.id}`);

  const sent = await rpc(env.origin, parent.accessToken, await call("send_relay_message", { to: "peer", text: "hello from claude" }),
    { path: `/cloud${MCP_PATH}` });
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.notEqual(sent.body.result.isError, true, JSON.stringify(sent.body.result));
  const conversation = env.world.conversations.find((row) => row.participants.includes("peer"));
  assert.deepEqual(conversation?.participants.slice().sort(), ["claude-chat", "peer"]);
  const dm = env.world.bodies.find((row) => row.method === "POST" && row.path === "/v1/dm");
  assert.deepEqual(dm?.body, { to: "peer", text: "hello from claude" });
  assert.equal(JSON.stringify(env.world.bodies).includes(PROOF), false);
  const hosted = await env.database.query("SELECT 1 FROM hosted_relay_participants");
  assert.equal(hosted.rows.length, 0, "no hosted participant was created");

  const as = await rpc(env.origin, parent.accessToken, await call("send_relay_message", { to: "peer", text: "x", as: "someone" }));
  assert.equal(as.body.result.isError, true, "managed calls cannot choose another actor");
});

test("a signed native call selects its own profile when another source syncs the same chat", async (t) => {
  const { env, parent, identity, call } = await claudeDesktop(t);
  const other = env.world.addAgent("claude-alpha", { source: "relay-desktop", owner_hash: ownerHash(env.ownerId) });
  const synced = await request(env.origin, identitiesPath(env.workspaceId), {
    method: "PUT", token: parent.accessToken, body: {
      source_id: "desktop-source-alpha", identities: [{ ...identity, name: other.name,
        address: `${other.name}@cloud-${other.id}`, agent_id: other.id, token: other.token }],
    },
  });
  assert.equal(synced.status, 200);
  const joined = await rpc(env.origin, parent.accessToken, await call("join_relay", {}));
  assert.equal(joined.body.result.structuredContent.address, identity.address);
});

test("a sync without attestation_key keeps the registered key; null removes it; a new key replaces it", async (t) => {
  const { env, parent, signer, sourceId, identity, call } = await claudeDesktop(t);
  const keys = async () => (await env.database.query<{ kid: string }>("SELECT kid FROM desktop_attestation_keys")).rows;
  const sync = (body: Record<string, unknown>) => request(env.origin, identitiesPath(env.workspaceId), {
    method: "PUT", token: parent.accessToken, body: { source_id: sourceId, identities: [identity], ...body },
  });
  // The Desktop syncs its chats on launch before its key slot is loaded: the
  // key registered earlier must survive, and signed calls keep verifying.
  const keyless = await sync({});
  assert.equal(keyless.status, 200, keyless.raw);
  assert.deepEqual(await keys(), [{ kid: signer.kid }]);
  const status = await rpc(env.origin, parent.accessToken, await call("relay_status", {}));
  assert.equal(status.status, 200, JSON.stringify(status.body));
  assert.notEqual(status.body.result.isError, true, JSON.stringify(status.body.result));
  assert.equal((await sync({})).status, 200);
  assert.deepEqual(await keys(), [{ kid: signer.kid }]);

  const rotated = await claudeSigner();
  const replaced = await sync({ attestation_key: { kid: rotated.kid, alg: "Ed25519", public_key: rotated.publicKey } });
  assert.equal(replaced.status, 200, replaced.raw);
  assert.deepEqual(await keys(), [{ kid: rotated.kid }]);
  const oldKey = await rpc(env.origin, parent.accessToken, await call("relay_status", {}));
  assert.equal(oldKey.status, 400, "the replaced key no longer verifies");
  const newKey = await rpc(env.origin, parent.accessToken, await call("relay_status", {}, { signWith: rotated, kid: rotated.kid }));
  assert.equal(newKey.status, 200, JSON.stringify(newKey.body));

  const removed = await sync({ attestation_key: null });
  assert.equal(removed.status, 200, removed.raw);
  assert.deepEqual(await keys(), []);
  const unverifiable = await rpc(env.origin, parent.accessToken, await call("relay_status", {}, { signWith: rotated, kid: rotated.kid }));
  assert.equal(unverifiable.status, 400, "no key is registered any more");

  // An empty identity list still clears the source, key included.
  assert.equal((await sync({ attestation_key: { kid: rotated.kid, alg: "Ed25519", public_key: rotated.publicKey } })).status, 200);
  assert.deepEqual(await keys(), [{ kid: rotated.kid }]);
  const cleared = await request(env.origin, identitiesPath(env.workspaceId), {
    method: "PUT", token: parent.accessToken, body: { source_id: sourceId, identities: [] },
  });
  assert.equal(cleared.status, 200, cleared.raw);
  assert.deepEqual(await keys(), []);
});

test("a desktop Claude call without a proof fails closed, with no hosted fallback", async (t) => {
  const { env, parent } = await claudeDesktop(t);
  const before = env.world.bodies.length;
  const sent = await rpc(env.origin, parent.accessToken, {
    jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "send_relay_message", arguments: { to: "peer", text: "unproven" } },
  });
  assert.equal(sent.status, 200);
  assert.equal(sent.body.result.isError, true);
  assert.match(sent.body.result.content[0].text, /cannot verify this chat's desktop identity/);
  assert.equal(env.world.bodies.slice(before).some((row) => row.method === "POST"), false, "nothing was sent or registered");
});

test("bad Claude proofs are refused: replay, wrong key, wrong tool use, stale, other source, other provider", async (t) => {
  const { env, parent, signer, call } = await claudeDesktop(t);
  const invalid = (response: { status: number; body: Record<string, any> }, label: string) => {
    assert.equal(response.status, 400, label);
    assert.equal(response.body.error.code, -32602, label);
    assert.equal(response.body.error.message, "Invalid native chat context.", label);
  };
  const once = await call("relay_status", {});
  assert.equal((await rpc(env.origin, parent.accessToken, once)).status, 200);
  invalid(await rpc(env.origin, parent.accessToken, once), "replayed tool use");

  invalid(await rpc(env.origin, parent.accessToken, await call("relay_status", {}, { signWith: await claudeSigner() })), "wrong key");
  invalid(await rpc(env.origin, parent.accessToken,
    await call("relay_status", {}, { signWith: await claudeSigner(), kid: signer.kid })), "forged kid");
  invalid(await rpc(env.origin, parent.accessToken, await call("relay_status", {}, { meta: toolUseId() })), "other tool use");
  const renamed = await call("relay_status", {});
  renamed.params.name = "send_relay_message";
  invalid(await rpc(env.origin, parent.accessToken, renamed), "other tool");
  const now = Math.floor(Date.now() / 1000);
  invalid(await rpc(env.origin, parent.accessToken, await call("relay_status", {}, { iat: now - 120, exp: now - 60 })), "expired");
  invalid(await rpc(env.origin, parent.accessToken, await call("relay_status", {}, { src: randomUUID() })), "other source");
  const withThread = await call("relay_status", {});
  (withThread.params._meta as Record<string, unknown>).threadId = randomUUID();
  invalid(await rpc(env.origin, parent.accessToken, withThread), "conflicting native context");
  assert.equal(env.world.bodies.some((row) => row.method === "POST" && row.path === "/v1/dm"), false);
});

test("a proof for an unsynced chat or another account does not act", async (t) => {
  const { env, call } = await claudeDesktop(t);
  // A signed chat id this Desktop never synced resolves to no identity.
  const unsynced = await rpc(env.origin, (await env.desktopSignIn({ hostName: "sf-mini" })).accessToken,
    await call("send_relay_message", { to: "peer", text: "x" }, { sid: randomUUID() }));
  assert.equal(unsynced.status, 200);
  assert.equal(unsynced.body.result.isError, true);
  assert.match(unsynced.body.result.content[0].text, /not synced/);
  // Another member's login cannot use this owner's registered key.
  const memberId = await env.addMember("member@acme.test");
  const member = await env.desktopSignIn({ hostName: "sf-mini", userId: memberId });
  const foreign = await rpc(env.origin, member.accessToken, await call("send_relay_message", { to: "peer", text: "x" }));
  assert.equal(foreign.status, 400);
  assert.equal(foreign.body.error.message, "Invalid native chat context.");
  assert.equal(env.world.bodies.some((row) => row.method === "POST" && row.path === "/v1/dm"), false);
});

test("outside desktop management a Claude proof is stripped and ignored", async (t) => {
  const { env, parent, call } = await claudeDesktop(t);
  const plain = await rpc(env.origin, parent.accessToken, await call("relay_status", {}), { desktop: false });
  assert.equal(plain.status, 200, JSON.stringify(plain.body));
  const spent = await env.database.query("SELECT 1 FROM mcp_attestation_tool_uses");
  assert.equal(spent.rows.length, 0);
});

// The handoff: Claude Code's auto mode refuses a call whose input a hook
// rewrote, so Desktop posts the proof first and the call goes out unchanged.

const handoffPath = (workspaceId: string) => `${identitiesPath(workspaceId)}/attestations`;

/** A Claude Desktop that hands proofs off: `hand` posts one, `plain` is the unchanged call. */
async function handoffDesktop(t: TestContext) {
  const desktop = await claudeDesktop(t);
  const { env, parent, signer, sourceId, sid } = desktop;
  const sign = (tool: string, tuid: string, overrides: Partial<Parameters<typeof signer.sign>[0]> & { signWith?: typeof signer } = {}) => {
    const { signWith, ...claims } = overrides;
    return (signWith ?? signer).sign({ tool, src: sourceId, sid, tuid, ...claims });
  };
  const hand = (body: unknown, token = parent.accessToken, path = handoffPath(env.workspaceId)) =>
    request(env.origin, path, { method: "POST", token, body });
  const plain = (tool: string, args: Record<string, unknown>, tuid: string) => ({
    jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: tool, arguments: args, _meta: { "claudecode/toolUseId": tuid } },
  });
  return { ...desktop, sign, hand, plain };
}

test("a handed-off proof makes the unchanged call act as the verified desktop identity", async (t) => {
  const { env, parent, chat, sign, hand, plain } = await handoffDesktop(t);
  const tuid = toolUseId();
  const handed = await hand({ attestation: await sign("send_relay_message", tuid) });
  assert.equal(handed.status, 204, handed.raw);
  assert.equal(handed.raw, "");
  const rows = await env.database.query("SELECT 1 FROM mcp_attestation_handoffs");
  assert.equal(rows.rows.length, 1);
  const sent = await rpc(env.origin, parent.accessToken, plain("send_relay_message", { to: "peer", text: "handed off" }, tuid));
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.notEqual(sent.body.result.isError, true, JSON.stringify(sent.body.result));
  const dm = env.world.bodies.find((row) => row.method === "POST" && row.path === "/v1/dm");
  assert.deepEqual(dm?.body, { to: "peer", text: "handed off" });
  assert.deepEqual(env.world.conversations.find((row) => row.participants.includes("peer"))?.participants.slice().sort(),
    ["claude-chat", "peer"]);
  assert.equal((await env.database.query("SELECT 1 FROM mcp_attestation_handoffs")).rows.length, 0, "taken");
  assert.equal((await env.database.query("SELECT 1 FROM mcp_attestation_tool_uses WHERE tool_use_id = $1", [tuid])).rows.length, 1, "spent");

  // Under /cloud too, and an in-argument proof still works next to it.
  const cloudTuid = toolUseId();
  assert.equal((await hand({ attestation: await sign("relay_status", cloudTuid) }, parent.accessToken,
    `/cloud${handoffPath(env.workspaceId)}`)).status, 204);
  const status = await rpc(env.origin, parent.accessToken, plain("relay_status", {}, cloudTuid), { path: `/cloud${MCP_PATH}` });
  assert.equal(status.status, 200, JSON.stringify(status.body));
  assert.equal(status.body.result.structuredContent.address, `claude-chat@cloud-${chat.id}`, JSON.stringify(status.body.result));
});

test("a handoff is used once, binds its tool, and a call with nothing handed off gets today's guidance", async (t) => {
  const { env, parent, sign, hand, plain } = await handoffDesktop(t);
  const tuid = toolUseId();
  const proof = await sign("relay_status", tuid);
  assert.equal((await hand({ attestation: proof })).status, 204);
  assert.equal((await rpc(env.origin, parent.accessToken, plain("relay_status", {}, tuid))).status, 200);
  // The same call again: nothing is handed off any more, so it carries no identity.
  const again = await rpc(env.origin, parent.accessToken, plain("send_relay_message", { to: "peer", text: "x" }, tuid));
  assert.equal(again.status, 200);
  assert.equal(again.body.result.isError, true);
  assert.match(again.body.result.content[0].text, /cannot verify this chat's desktop identity/);
  // Handing the spent proof off again is a conflict, and nothing is stored.
  const respent = await hand({ attestation: proof });
  assert.equal(respent.status, 409, respent.raw);
  assert.equal(respent.body.error, "conflict");
  assert.equal((await env.database.query("SELECT 1 FROM mcp_attestation_handoffs")).rows.length, 0);

  const other = toolUseId();
  assert.equal((await hand({ attestation: await sign("relay_status", other) })).status, 204);
  const wrongTool = await rpc(env.origin, parent.accessToken, plain("send_relay_message", { to: "peer", text: "x" }, other));
  assert.equal(wrongTool.status, 400, "a proof for another tool is refused");
  assert.equal(wrongTool.body.error.message, "Invalid native chat context.");
  assert.equal(env.world.bodies.some((row) => row.method === "POST" && row.path === "/v1/dm"), false);
});

test("a handoff is idempotent for the same proof and 409 for another one", async (t) => {
  const { sign, hand } = await handoffDesktop(t);
  const tuid = toolUseId();
  const proof = await sign("relay_status", tuid);
  assert.equal((await hand({ attestation: proof })).status, 204);
  assert.equal((await hand({ attestation: proof })).status, 204);
  const conflict = await hand({ attestation: await sign("send_relay_message", tuid) });
  assert.equal(conflict.status, 409, conflict.raw);
  assert.equal(conflict.body.error, "conflict");
  assert.equal(conflict.raw.includes(proof.split(".")[2]!), false);
});

test("a malformed, unknown-key, forged, expired or Cursor handoff is refused and nothing is stored", async (t) => {
  const { env, parent, sign, hand } = await handoffDesktop(t);
  const rejected = async (body: unknown, status: number, code: string, label: string) => {
    const response = await hand(body);
    assert.equal(response.status, status, `${label}: ${response.raw}`);
    assert.equal(response.body.error, code, label);
  };
  const tuid = toolUseId();
  const good = await sign("relay_status", tuid);
  await rejected({ attestation: await sign("relay_status", tuid, { signWith: await claudeSigner() }) }, 403, "attestation_rejected", "unknown key");
  const [head, payload] = good.split(".");
  await rejected({ attestation: `${head}.${payload}.${Buffer.alloc(64, 1).toString("base64url")}` }, 403, "attestation_rejected", "bad signature");
  const now = Math.floor(Date.now() / 1000);
  await rejected({ attestation: await sign("relay_status", tuid, { iat: now - 120, exp: now - 60 }) }, 403, "attestation_rejected", "expired");
  await rejected({ attestation: "not-a-proof" }, 400, "invalid_attestation", "malformed");
  await rejected({ attestation: good, extra: true }, 400, "invalid_attestation", "unknown field");
  await rejected({}, 400, "invalid_attestation", "missing");
  await rejected({ attestation: "a".repeat(4097) }, 400, "invalid_attestation", "too large");
  await rejected({ attestation: await sign("relay_status", tuid, { kind: "cursor", extra: { args: {} } }) }, 400, "invalid_attestation", "cursor kind");
  assert.equal((await env.database.query("SELECT 1 FROM mcp_attestation_handoffs")).rows.length, 0);
  // Only POST, and only with the identity sync's auth.
  const get = await request(env.origin, handoffPath(env.workspaceId), { token: parent.accessToken });
  assert.equal(get.status, 405);
  assert.equal(get.headers.get("allow"), "POST");
  const anonymous = await request(env.origin, handoffPath(env.workspaceId), { method: "POST", body: { attestation: good } });
  assert.equal(anonymous.status, 401);
});

test("a Cursor credential never takes a handed-off Claude proof", async (t) => {
  const { env, parent, sign, hand, plain } = await handoffDesktop(t);
  const secret = desktopSecret();
  const registered = await request(env.origin, tokensPath(env.workspaceId), {
    method: "POST", token: parent.accessToken, body: { provider: "cursor", installationId: installationId(), accessToken: secret },
  });
  assert.equal(registered.status, 201, registered.raw);
  const tuid = toolUseId();
  assert.equal((await hand({ attestation: await sign("send_relay_message", tuid) })).status, 204);
  const sent = await rpc(env.origin, secret, plain("send_relay_message", { to: "peer", text: "x" }, tuid), { desktop: false });
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.equal(sent.body.result.isError, true, "no verified chat on a Cursor credential");
  assert.equal((await env.database.query("SELECT 1 FROM mcp_attestation_handoffs")).rows.length, 1, "not taken");
  assert.equal(env.world.bodies.some((row) => row.method === "POST" && row.path === "/v1/dm"), false);
});

test("a native join keeps its name: the verified identity's own name joins, another name or address is refused", async (t) => {
  const { env, parent, chat, sign, hand, plain, call } = await handoffDesktop(t);
  const join = async (args: Record<string, unknown>) => {
    const tuid = toolUseId();
    assert.equal((await hand({ attestation: await sign("join_relay", tuid) })).status, 204);
    return rpc(env.origin, parent.accessToken, plain("join_relay", args, tuid));
  };
  for (const args of [{ name: "claude-chat" }, { name: "  claude-chat " }, { name: "claude-chat", description: "ignored" }, { description: "ignored" }]) {
    const joined = await join(args);
    assert.equal(joined.status, 200, JSON.stringify(joined.body));
    assert.notEqual(joined.body.result.isError, true, `${JSON.stringify(args)}: ${JSON.stringify(joined.body.result)}`);
    assert.equal(joined.body.result.structuredContent.linked, "desktop");
    assert.equal(joined.body.result.structuredContent.address, `claude-chat@cloud-${chat.id}`);
    // An ignored description says so; a join without one carries no note.
    if ("description" in args) assert.match(joined.body.result.structuredContent.note, /description was not applied/);
    else assert.equal(joined.body.result.structuredContent.note, undefined);
  }
  for (const args of [{ name: "someone-else" }, { desktop_address: "other@cloud-x" }]) {
    const refusedJoin = await join(args);
    assert.equal(refusedJoin.status, 200);
    assert.equal(refusedJoin.body.result.isError, true, JSON.stringify(args));
    assert.match(refusedJoin.body.result.content[0].text, /can only use its verified desktop identity/);
  }
  // The in-argument path follows the same rule.
  const inArgument = await rpc(env.origin, parent.accessToken, await call("join_relay", { name: "claude-chat" }));
  assert.notEqual(inArgument.body.result.isError, true, JSON.stringify(inArgument.body.result));
  assert.equal(env.world.bodies.some((row) => row.method === "PATCH" || (row.method === "POST" && row.path.includes("card"))), false);
});

test("a spent tool use cannot be handed off again: the re-POST after the call is 409", async (t) => {
  const { env, parent, sign, hand, plain } = await handoffDesktop(t);
  const tuid = toolUseId();
  const proof = await sign("relay_status", tuid);
  assert.equal((await hand({ attestation: proof })).status, 204);
  assert.equal((await rpc(env.origin, parent.accessToken, plain("relay_status", {}, tuid))).status, 200);
  const again = await hand({ attestation: proof });
  assert.equal(again.status, 409, again.raw);
  assert.equal(again.body.error, "conflict");
  // A different proof for the spent tool use is refused the same way.
  assert.equal((await hand({ attestation: await sign("send_relay_message", tuid) })).status, 409);
});

test("two concurrent calls with one handed-off tool use: exactly one verifies", async (t) => {
  const { env, parent, sign, hand, plain } = await handoffDesktop(t);
  const tuid = toolUseId();
  assert.equal((await hand({ attestation: await sign("send_relay_message", tuid) })).status, 204);
  const [a, b] = await Promise.all([1, 2].map((n) =>
    rpc(env.origin, parent.accessToken, plain("send_relay_message", { to: "peer", text: `race ${n}` }, tuid))));
  const sent = [a!, b!].filter((row) => row.status === 200 && row.body.result?.isError !== true);
  assert.equal(sent.length, 1, JSON.stringify([a, b]));
  const other = sent[0] === a ? b! : a!;
  assert.equal(other.body.result?.isError, true, "the other call had nothing to take");
  assert.equal(env.world.bodies.filter((row) => row.method === "POST" && row.path === "/v1/dm").length, 1);
});

test("the handoff store's take is atomic: of two parallel takes exactly one gets the proof", async (t) => {
  const { env, sign, hand } = await handoffDesktop(t);
  const tuid = toolUseId();
  assert.equal((await hand({ attestation: await sign("relay_status", tuid) })).status, 204);
  const owner = await env.database.query<{ workspace_id: string; user_id: string; token_family_id: string }>(
    "SELECT workspace_id, user_id, token_family_id FROM mcp_attestation_handoffs");
  const store = postgresClaudeHandoffStore(env.database);
  const key = { workspaceId: owner.rows[0]!.workspace_id, userId: owner.rows[0]!.user_id, toolUseId: tuid,
    tokenFamilyId: owner.rows[0]!.token_family_id };
  const taken = await Promise.all([store.take(key), store.take(key)]);
  assert.equal(taken.filter((proof) => proof !== null).length, 1);
});

test("a handoff belongs to the Desktop sign-in that deposited it: another sign-in cannot take it, a refreshed token can", async (t) => {
  const { env, parent, sign, hand, plain } = await handoffDesktop(t);
  const tuid = toolUseId();
  assert.equal((await hand({ attestation: await sign("send_relay_message", tuid) })).status, 204);
  const family = await env.database.query<{ token_family_id: string | null }>("SELECT token_family_id FROM mcp_attestation_handoffs");
  assert.ok(family.rows[0]!.token_family_id, "stored with the depositing session's token family");
  // The same person's second Desktop sign-in holding the tool-use id: the call runs unattested.
  const other = await env.desktopSignIn({ hostName: "other-mac" });
  const stolen = await rpc(env.origin, other.accessToken, plain("send_relay_message", { to: "peer", text: "x" }, tuid));
  assert.equal(stolen.status, 200);
  assert.equal(stolen.body.result.isError, true);
  assert.match(stolen.body.result.content[0].text, /cannot verify this chat's desktop identity/);
  assert.equal((await env.database.query("SELECT 1 FROM mcp_attestation_handoffs")).rows.length, 1, "not taken");
  assert.equal(env.world.bodies.some((row) => row.method === "POST" && row.path === "/v1/dm"), false);
  // The depositing sign-in after an access-token refresh keeps its family and takes it.
  const refreshed = await request(env.origin, "/cloud/api/v1/auth/token/refresh", {
    method: "POST", body: { refreshToken: parent.refreshToken },
  });
  assert.equal(refreshed.status, 200, refreshed.raw);
  const fresh = refreshed.body.accessToken as string;
  assert.notEqual(fresh, parent.accessToken);
  const sent = await rpc(env.origin, fresh, plain("send_relay_message", { to: "peer", text: "mine" }, tuid));
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.notEqual(sent.body.result.isError, true, JSON.stringify(sent.body.result));
  assert.equal((await env.database.query("SELECT 1 FROM mcp_attestation_handoffs")).rows.length, 0, "taken");
});

test("a legacy handoff row with no token family is never taken", async (t) => {
  const { env, sign, hand } = await handoffDesktop(t);
  const tuid = toolUseId();
  assert.equal((await hand({ attestation: await sign("relay_status", tuid) })).status, 204);
  const row = await env.database.query<{ workspace_id: string; user_id: string; token_family_id: string }>(
    "SELECT workspace_id, user_id, token_family_id FROM mcp_attestation_handoffs");
  await env.database.query("UPDATE mcp_attestation_handoffs SET token_family_id = NULL");
  const store = postgresClaudeHandoffStore(env.database);
  assert.equal(await store.take({ workspaceId: row.rows[0]!.workspace_id, userId: row.rows[0]!.user_id, toolUseId: tuid,
    tokenFamilyId: row.rows[0]!.token_family_id }), null);
  assert.equal((await env.database.query("SELECT 1 FROM mcp_attestation_handoffs")).rows.length, 1);
});

test("the sign-in redirect token is refused by the handoff and identity sync, exchanged or not", async (t) => {
  const { env, sign, hand, sourceId } = await handoffDesktop(t);
  const pending = await env.desktopSignIn({ exchange: false });
  const exchanged = await env.desktopSignIn();
  const attestation = await sign("relay_status", toolUseId());
  for (const [token, code] of [[pending.handoffToken, "handoff_not_exchanged"], [exchanged.handoffToken, "forbidden"]] as const) {
    const handed = await hand({ attestation }, token);
    assert.equal(handed.status, 403, handed.raw);
    assert.equal(handed.body.error, code);
    const listed = await request(env.origin, `${identitiesPath(env.workspaceId)}?source_id=${sourceId}`, { token });
    assert.equal(listed.status, 403, listed.raw);
    assert.equal(listed.body.error, code);
    const synced = await request(env.origin, identitiesPath(env.workspaceId), {
      method: "PUT", token, body: { source_id: sourceId, identities: [] },
    });
    assert.equal(synced.status, 403, synced.raw);
  }
  assert.equal((await env.database.query("SELECT 1 FROM mcp_attestation_handoffs")).rows.length, 0);
  // The exchanged Desktop session itself still works.
  assert.equal((await hand({ attestation }, exchanged.accessToken)).status, 204);
});

test("handoff and take outcomes are logged without the proof, the tool-use id or key material", async (t) => {
  const { env, parent, signer, sign, hand, plain } = await handoffDesktop(t);
  const warn = t.mock.method(console, "warn", () => undefined);
  const tuid = toolUseId();
  const proof = await sign("relay_status", tuid);
  await hand({ attestation: proof });
  await hand({ attestation: proof });
  await hand({ attestation: await sign("send_relay_message", tuid) });
  await hand({ attestation: "not-a-proof" });
  await hand({ attestation: await sign("relay_status", toolUseId(), { signWith: await claudeSigner() }) });
  await rpc(env.origin, parent.accessToken, plain("relay_status", {}, tuid));
  await rpc(env.origin, parent.accessToken, plain("relay_status", {}, toolUseId()));
  const other = toolUseId();
  await hand({ attestation: await sign("relay_status", other) });
  await rpc(env.origin, parent.accessToken, plain("send_relay_message", { to: "peer", text: "x" }, other));
  const lines = warn.mock.calls.map((call) => call.arguments as [string, Record<string, unknown>])
    .filter(([message]) => typeof message === "string" && message.includes("claude attestation handoff"));
  const outcomes = (suffix: string) => lines.filter(([message]) => message.endsWith(suffix)).map(([, fields]) =>
    fields.reason ? `${fields.outcome}:${fields.reason}` : fields.outcome);
  assert.deepEqual(outcomes("claude attestation handoff"),
    ["stored", "repeat", "conflict:other_proof", "invalid:malformed_proof", "rejected:unknown_key", "stored"]);
  assert.deepEqual(outcomes("handoff take"), ["hit", "miss", "verify_failed:tool_mismatch"]);
  const serialized = JSON.stringify(lines);
  for (const secret of [proof, tuid, other, signer.publicKey, signer.kid, proof.split(".")[2]!]) {
    assert.equal(serialized.includes(secret), false);
  }
});

test("a synced Claude alias follows the native chat across MCP reconnects and stays isolated from its sibling", async t => {
  const { env, parent, identity, call, sourceId, sid } = await claudeDesktop(t);
  const siblingSid = randomUUID();
  function sender(name: string, nativeId: string) {
    const agent = env.world.addAgent(name, { source: "relay-desktop", owner_hash: ownerHash(env.ownerId) });
    return { name, address: `${name}@cloud-${agent.id}`, agent_id: agent.id, token: agent.token,
      native_session: { kind: "claude", id: nativeId } };
  }
  const sibling = sender("sibling", siblingSid);
  const alias = sender("renamed-chat", sid);
  async function sync(identities: unknown[]) {
    const response = await request(env.origin, identitiesPath(env.workspaceId), {
      method: "PUT", token: parent.accessToken, body: { source_id: sourceId, identities },
    });
    assert.equal(response.status, 200, response.raw);
  }
  async function connect() {
    const client = new Client({ name: "claude-code", version: "1" });
    await client.connect(new StreamableHTTPClientTransport(new URL(env.origin + MCP_PATH), {
      requestInit: { headers: { authorization: `Bearer ${parent.accessToken}`, "x-agent-relay-desktop": "1" } },
    }));
    t.after(() => client.close());
    return client;
  }
  async function invoke(client: Client, nativeId: string, tool: string, args: Record<string, unknown> = {}) {
    return client.callTool((await call(tool, args, { sid: nativeId })).params);
  }
  async function checkSender(client: Client, nativeId: string, expected: Pick<typeof identity, "address" | "agent_id">, text: string) {
    const status = await invoke(client, nativeId, "relay_status");
    assert.equal((status.structuredContent as { address: string }).address, expected.address);
    const result = await invoke(client, nativeId, "send_relay_message", { to: "peer", text });
    const receipt = result.structuredContent as { from_address: string; message_id: string };
    assert.equal(receipt.from_address, expected.address);
    const stored = env.world.messages.get(receipt.message_id);
    assert.equal(stored?.agent_id, expected.agent_id);
    assert.equal(stored?.text, text);
  }

  await sync([identity, sibling]);
  const first = await connect();
  const second = await connect();
  await checkSender(first, sid, identity, "before rename");

  // Keep the original registration addressable; only the current sender carries the signed native chat ID.
  const { native_session, ...original } = identity;
  await sync([original, alias, sibling]);
  await checkSender(first, sid, alias, "after rename on original connection");
  await checkSender(second, siblingSid, sibling, "from sibling");
  const refused = await invoke(second, siblingSid, "join_relay", { desktop_address: alias.address });
  assert.equal(refused.isError, true);
  assert.equal(JSON.stringify(refused.content).includes(alias.address), false);

  await first.close();
  await checkSender(await connect(), sid, alias, "after reconnect without relinking");
});

// Async handoff: Desktop declares its token family, deposits proofs in the
// background and posts a marker for each call it will not sign.

const handoffRows = async (env: { database: Database }) => (await env.database.query<{
  tool_use_id: string; proof: string; token_family_id: string | null; ttl: number;
}>(`SELECT tool_use_id, proof, token_family_id::text AS token_family_id,
           EXTRACT(EPOCH FROM (expires_at - now()))::float8 AS ttl
      FROM mcp_attestation_handoffs ORDER BY created_at, tool_use_id`)).rows;

test("an async declare upserts the token family's sentinel for two hours and answers 204", async (t) => {
  const { env, hand } = await handoffDesktop(t);
  const declared = await hand({ async_handoff: true });
  assert.equal(declared.status, 204, declared.raw);
  assert.equal(declared.raw, "");
  const [sentinel, ...rest] = await handoffRows(env);
  assert.deepEqual(rest, []);
  assert.ok(sentinel!.token_family_id, "bound to the caller's token family");
  assert.equal(sentinel!.tool_use_id, `async-handoff:${sentinel!.token_family_id}`);
  assert.equal(sentinel!.proof, "");
  assert.ok(sentinel!.ttl > 7_190 && sentinel!.ttl <= 7_200, `ttl ${sentinel!.ttl}`);
  // A refresh (Desktop re-declares at each identity sync) extends it in place, expired or not.
  await env.database.query("UPDATE mcp_attestation_handoffs SET expires_at = now() - interval '1 minute'");
  assert.equal((await hand({ async_handoff: true })).status, 204);
  const refreshed = await handoffRows(env);
  assert.equal(refreshed.length, 1);
  assert.ok(refreshed[0]!.ttl > 7_190, `ttl ${refreshed[0]!.ttl}`);
});

test("a proof, declare or marker from a session with no token family is 400 unbound", async () => {
  const signer = await claudeSigner();
  const attestation = await signer.sign({ tool: "relay_status", src: "desktop-source-claude", sid: randomUUID(), tuid: toolUseId() });
  const noDatabase = { query: async () => assert.fail("nothing is stored") } as unknown as Database;
  const logs: Record<string, unknown>[] = [];
  for (const body of [{ attestation }, { async_handoff: true }, { unattested: toolUseId() }]) {
    await assert.rejects(handleDesktopIdentityRoutes({} as IncomingMessage, {} as ServerResponse,
      `/api/v1/workspaces/${randomUUID()}/messaging/desktop-identities/attestations`, "POST", {
        workspaceAccess: async () => ({
          principal: { userId: randomUUID(), scopes: ["cli:auth"] },
          workspace: { id: randomUUID(), organizationId: randomUUID(), relaycastWorkspaceId: "rw", relaycastApiKey: "k" },
        }),
        requestObject: async () => body,
        json: () => assert.fail("no body is written"),
        database: noDatabase,
        keyring: {} as EncryptionKeyring,
        relaycastUrl: "http://relaycast.invalid",
        csrfAllowed: () => true,
        log: (message, fields) => logs.push({ message, ...fields }),
      }), (error: unknown) => error instanceof MessagingHttpError && error.status === 400 && error.code === "unbound",
    Object.keys(body)[0]);
  }
  assert.deepEqual(logs.map(line => line.outcome), ["unbound", "unbound", "unbound"]);
});

test("the handoff body is strict: exactly one of attestation, async_handoff or unattested", async (t) => {
  const { env, sign, hand } = await handoffDesktop(t);
  const good = await sign("relay_status", toolUseId());
  for (const body of [
    { attestation: good, async_handoff: true },
    { attestation: good, unattested: toolUseId() },
    { async_handoff: true, unattested: toolUseId() },
    { async_handoff: true, extra: 1 },
    { unattested: toolUseId(), extra: 1 },
    { async_handoff: false },
    { async_handoff: "true" },
    { async_handoff: 1 },
    { unattested: 5 },
    { unattested: "" },
    { unattested: "has:colon" },
    { unattested: `async-handoff:${randomUUID()}` },
    { unattested: "a".repeat(201) },
  ]) {
    const response = await hand(body);
    assert.equal(response.status, 400, `${JSON.stringify(body)}: ${response.raw}`);
    assert.equal(response.body.error, "invalid_attestation", JSON.stringify(body));
  }
  assert.deepEqual(await handoffRows(env), []);
});

test("a marker is stored for 180 s, never replaces a stored proof, is a no-op once spent, and always answers 204", async (t) => {
  const { env, parent, sign, hand, plain } = await handoffDesktop(t);
  const marked = toolUseId();
  const response = await hand({ unattested: marked });
  assert.equal(response.status, 204, response.raw);
  assert.equal(response.raw, "");
  const [row] = await handoffRows(env);
  assert.equal(row!.tool_use_id, marked);
  assert.equal(row!.proof, "");
  assert.ok(row!.token_family_id);
  assert.ok(row!.ttl > 170 && row!.ttl <= 180, `ttl ${row!.ttl}`);
  assert.equal((await hand({ unattested: marked })).status, 204, "idempotent");
  assert.equal((await handoffRows(env)).length, 1);

  // A marker after a real proof leaves the proof in place, and the call verifies.
  const proven = toolUseId();
  const proof = await sign("send_relay_message", proven);
  assert.equal((await hand({ attestation: proof })).status, 204);
  assert.equal((await hand({ unattested: proven })).status, 204);
  assert.equal((await handoffRows(env)).find(stored => stored.tool_use_id === proven)!.proof, proof);
  const sent = await rpc(env.origin, parent.accessToken, plain("send_relay_message", { to: "peer", text: "proven" }, proven));
  assert.notEqual(sent.body.result.isError, true, JSON.stringify(sent.body.result));

  // The tool use is now spent: a marker for it stores nothing.
  assert.equal((await hand({ unattested: proven })).status, 204);
  assert.equal((await handoffRows(env)).some(stored => stored.tool_use_id === proven), false);
});

test("a marked call gets today's guidance at once and is never verified or spent", async (t) => {
  const { env, parent, hand, plain } = await handoffDesktop(t);
  const warn = t.mock.method(console, "warn", () => undefined);
  assert.equal((await hand({ async_handoff: true })).status, 204);
  const tuid = toolUseId();
  assert.equal((await hand({ unattested: tuid })).status, 204);
  const started = Date.now();
  const marked = await rpc(env.origin, parent.accessToken, plain("send_relay_message", { to: "peer", text: "x" }, tuid));
  assert.ok(Date.now() - started < 5_000, "no wait for a marked call");
  assert.equal(marked.status, 200, JSON.stringify(marked.body));
  assert.equal(marked.body.result.isError, true);
  assert.match(marked.body.result.content[0].text, /cannot verify this chat's desktop identity/);
  assert.equal((await env.database.query("SELECT 1 FROM mcp_attestation_tool_uses")).rows.length, 0, "nothing spent");
  assert.equal(env.world.bodies.some((row) => row.method === "POST" && row.path === "/v1/dm"), false);
  const takes = warn.mock.calls.map((call) => call.arguments as [string, Record<string, unknown>])
    .filter(([message]) => typeof message === "string" && message.endsWith("handoff take")).map(([, fields]) => fields.outcome);
  assert.deepEqual(takes, ["unattested"]);
  // The sentinel is untouched by the take.
  assert.equal((await handoffRows(env)).filter(row => row.tool_use_id.startsWith("async-handoff:")).length, 1);
});

test("a declared Desktop's call that arrives before its proof waits for it and acts as the chat", async (t) => {
  const { env, parent, sign, hand, plain } = await handoffDesktop(t);
  const warn = t.mock.method(console, "warn", () => undefined);
  assert.equal((await hand({ async_handoff: true })).status, 204);
  const tuid = toolUseId();
  const call = rpc(env.origin, parent.accessToken, plain("send_relay_message", { to: "peer", text: "late proof" }, tuid));
  await new Promise((resolve) => setTimeout(resolve, 300));
  assert.equal((await hand({ attestation: await sign("send_relay_message", tuid) })).status, 204);
  const sent = await call;
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.notEqual(sent.body.result.isError, true, JSON.stringify(sent.body.result));
  assert.deepEqual(env.world.conversations.find((row) => row.participants.includes("peer"))?.participants.slice().sort(),
    ["claude-chat", "peer"]);
  // An identity-free tool from the same declared Desktop never waits.
  await rpc(env.origin, parent.accessToken, plain("list_relay_agents", {}, toolUseId()));
  const takes = warn.mock.calls.map((call) => call.arguments as [string, Record<string, unknown>])
    .filter(([message]) => typeof message === "string" && message.endsWith("handoff take")).map(([, fields]) => fields.outcome);
  assert.deepEqual(takes, ["hit", "miss"]);
  const serialized = JSON.stringify(warn.mock.calls.map((call) => call.arguments));
  assert.equal(serialized.includes(tuid), false, "no tool-use id in logs");
  assert.equal(serialized.includes("async-handoff:"), false, "no sentinel in logs");
});

test("a Claude credential revoked while its call waits for the proof is refused, and nothing is dispatched", async (t) => {
  const { env, parent, sign, hand, plain } = await handoffDesktop(t);
  const secret = desktopSecret();
  const registered = await request(env.origin, tokensPath(env.workspaceId), {
    method: "POST", token: parent.accessToken, body: { provider: "claude", installationId: installationId(), accessToken: secret },
  });
  assert.equal(registered.status, 201, registered.raw);
  // The child credential shares its parent's token family, so the parent's declare covers it.
  assert.equal((await hand({ async_handoff: true })).status, 204);
  const late = async (tuid: string) => {
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.equal((await hand({ attestation: await sign("send_relay_message", tuid) })).status, 204);
  };

  // Control: a live child credential's waiting call acts once the proof lands.
  const live = toolUseId();
  const [sent] = await Promise.all([
    rpc(env.origin, secret, plain("send_relay_message", { to: "peer", text: "live" }, live), { desktop: false }),
    late(live),
  ]);
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.notEqual(sent.body.result.isError, true, JSON.stringify(sent.body.result));
  const dms = () => env.world.bodies.filter((row) => row.method === "POST" && row.path === "/v1/dm").length;
  assert.equal(dms(), 1);

  // The credential is revoked while the call waits; the parent then deposits the proof.
  const revokedTuid = toolUseId();
  const call = rpc(env.origin, secret, plain("send_relay_message", { to: "peer", text: "after revoke" }, revokedTuid), { desktop: false });
  await new Promise((resolve) => setTimeout(resolve, 150));
  assert.equal((await request(env.origin, tokensPath(env.workspaceId, registered.body.id as string), {
    method: "DELETE", token: parent.accessToken })).status, 204);
  await late(revokedTuid);
  const refused = await call;
  assert.equal(refused.status, 401, JSON.stringify(refused.body));
  assert.equal(refused.body.error.message, "Unauthorized");
  assert.equal(dms(), 1, "nothing was dispatched for the revoked credential");
  assert.equal(env.world.bodies.some((row) => JSON.stringify(row.body ?? null).includes("after revoke")), false);
});

test("a verified proof replaces another sign-in's marker for the same tool use and is taken by its own sign-in", async (t) => {
  const { env, parent, sign, hand, plain } = await handoffDesktop(t);
  // Sign-in B of the same person marks a tool use that belongs to sign-in A's call.
  const other = await env.desktopSignIn({ hostName: "other-mac" });
  const tuid = toolUseId();
  assert.equal((await hand({ unattested: tuid }, other.accessToken)).status, 204);
  const [marker] = await handoffRows(env);
  assert.equal(marker!.proof, "");
  const markerFamily = marker!.token_family_id;
  // A's signed proof is stored over the marker, with A's token family.
  const proof = await sign("send_relay_message", tuid);
  const stored = await hand({ attestation: proof });
  assert.equal(stored.status, 204, stored.raw);
  const [row] = await handoffRows(env);
  assert.equal(row!.proof, proof);
  assert.notEqual(row!.token_family_id, markerFamily);
  // The same proof again is a repeat; a marker never displaces it.
  assert.equal((await hand({ attestation: proof })).status, 204);
  assert.equal((await hand({ unattested: tuid }, other.accessToken)).status, 204);
  assert.equal((await handoffRows(env))[0]!.proof, proof);
  // A's call takes it and acts as the chat.
  const sent = await rpc(env.origin, parent.accessToken, plain("send_relay_message", { to: "peer", text: "over a marker" }, tuid));
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.notEqual(sent.body.result.isError, true, JSON.stringify(sent.body.result));
  assert.deepEqual(await handoffRows(env), []);
});

test("two different proofs racing over one marker: exactly one is stored, the other conflicts", async (t) => {
  const { env, sign, hand } = await handoffDesktop(t);
  const tuid = toolUseId();
  assert.equal((await hand({ unattested: tuid })).status, 204);
  const owner = await env.database.query<{ workspace_id: string; user_id: string; token_family_id: string }>(
    "SELECT workspace_id, user_id, token_family_id::text AS token_family_id FROM mcp_attestation_handoffs");
  const store = postgresClaudeHandoffStore(env.database);
  const base = { workspaceId: owner.rows[0]!.workspace_id, userId: owner.rows[0]!.user_id, toolUseId: tuid,
    tokenFamilyId: owner.rows[0]!.token_family_id, expiresAt: new Date(Date.now() + 120_000) };
  const proofs = [await sign("relay_status", tuid), await sign("send_relay_message", tuid)];
  const results = await Promise.all(proofs.map((proof) => store.put({ ...base, proof })));
  assert.deepEqual(results.slice().sort(), ["conflict", "stored"]);
  const [row] = await handoffRows(env);
  assert.equal(row!.proof, proofs[results.indexOf("stored")]);
});

test("Desktop v2 snapshot binds argument and handed-off Claude calls to the current alias credential", async t => {
  const { env, parent, sourceId, chat, identity, attestationKey, hand, sign, plain, call } = await handoffDesktop(t);
  const alias = env.world.addAgent("current-claude", { ...chat.metadata, alias_of: chat.name });
  chat.metadata.renamed_to = alias.name;
  const sibling = env.world.addAgent("sibling-claude", { ...chat.metadata, renamed_to: null });
  const siblingAddress = `${sibling.name}@cloud-${sibling.id}`;
  const siblingSid = randomUUID();
  const sync = () => request(env.origin, identitiesPath(env.workspaceId), { method: "PUT", token: parent.accessToken,
    body: { source_id: sourceId, attestation_key: attestationKey, claude_attestation_version: 2,
      identities: [{ name: chat.name, address: identity.address, agent_id: chat.id, token: chat.token },
        { ...identity, name: alias.name, address: `${alias.name}@cloud-${alias.id}`, agent_id: alias.id, token: alias.token },
        { name: sibling.name, address: siblingAddress, agent_id: sibling.id, token: sibling.token,
          native_session: { kind: "claude", id: siblingSid } }] } });
  const legacy = await call("send_relay_message", { to: "peer", text: "stale" });
  const receipt = await sync();
  assert.equal(receipt.status, 200, receipt.raw);
  assert.equal(receipt.body.synced, 3);
  assert.equal(receipt.body.claude_attestation_version, 2);
  const claims = (id: string) => ({ v: 2, workspace_id: env.workspaceId, user_id: env.ownerId, agent_id: alias.id,
    link_address: identity.address, credential_sha256: createHash("sha256").update(id).update(Buffer.from([0])).update(alias.token).digest("base64url") });
  const args = { to: "peer", text: "bound" };
  for (const transport of ["argument", "handoff"]) {
    const id = toolUseId();
    const proof = await sign("send_relay_message", id, { extra: claims(id) });
    const body = plain("send_relay_message", transport === "argument" ? { ...args, [PROOF]: proof } : args, id);
    if (transport === "handoff") assert.equal((await hand({ attestation: proof })).status, 204);
    const sent = await rpc(env.origin, parent.accessToken, body);
    assert.equal(sent.body.result?.structuredContent?.from, alias.name, JSON.stringify(sent.body));
  }
  for (const address of [identity.address, `${alias.name}@cloud-${alias.id}`, "unrelated@cloud-1"]) {
    const id = toolUseId();
    const joined = await rpc(env.origin, parent.accessToken, await call("join_relay", { desktop_address: address },
      { tuid: id, extra: claims(id) }));
    if (address.startsWith("unrelated")) assert.equal(joined.body.result?.isError, true);
    else assert.equal(joined.body.result?.structuredContent?.name, alias.name);
  }
  const notifications: unknown[] = [];
  const backend = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    notifications.push(JSON.parse(Buffer.concat(chunks).toString("utf8")).notify);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ kind: "reply", replies: ["ack"] }));
  });
  env.config.customerSupport = { url: await listen(backend), token: "support-test-token-".repeat(3) };
  t.after(() => close(backend));
  const supportId = toolUseId();
  await rpc(env.origin, parent.accessToken, await call("ask_customer_support",
    { message: "Synthetic support test", request_id: "support-message-001" }, { tuid: supportId, extra: claims(supportId) }));
  assert.deepEqual(notifications, [{ desktopAddress: `${alias.name}@cloud-${alias.id}` }]);
  const writes = env.world.messages.size;
  assert.equal((await rpc(env.origin, parent.accessToken, legacy)).body.result?.isError, true);
  for (const invalid of [{ agent_id: chat.id }, { link_address: siblingAddress }, { workspace_id: randomUUID() },
    { user_id: randomUUID() }, { credential_sha256: "A".repeat(43) }]) {
    const id = toolUseId();
    const result = await rpc(env.origin, parent.accessToken, await call("send_relay_message", args,
      { tuid: id, extra: { ...claims(id), ...invalid } }));
    assert(result.body.error || result.body.result?.isError, JSON.stringify(result.body));
  }
  alias.status = "released";
  const releasedId = toolUseId();
  const released = await rpc(env.origin, parent.accessToken, await call("send_relay_message", args,
    { tuid: releasedId, extra: claims(releasedId) }));
  assert.equal(released.body.result?.isError, true);
  assert.ok(!JSON.stringify(released.body).includes(alias.token));
  assert.equal(env.world.messages.size, writes);
  alias.status = "online";
  const staleId = toolUseId();
  assert.equal((await hand({ attestation: await sign("send_relay_message", staleId, { extra: claims(staleId) }) })).status, 204);
  env.world.rotateToken(alias.name);
  assert.equal((await sync()).status, 200);
  assert.equal((await rpc(env.origin, parent.accessToken, plain("send_relay_message", args, staleId))).body.result?.isError, true);
  assert.equal(env.world.messages.size, writes);
});

test("negotiated provider snapshots dispatch only with the matching provider credential and native identifier", async t => {
  const { env, parent, sourceId, chat } = await claudeDesktop(t);
  const advertised = await request(env.origin, identitiesPath(env.workspaceId) + "?source_id=" + sourceId, { token: parent.accessToken });
  assert.equal(advertised.body.capabilities.provider_native_session_identity, 1);
  for (const kind of ["pi", "grok", "opencode"]) {
    const actor = env.world.addAgent("native-" + kind, { ...chat.metadata });
    const id = kind === "opencode" ? "ses_abcd1234" : randomUUID();
    const synced = await request(env.origin, identitiesPath(env.workspaceId), { method: "PUT", token: parent.accessToken,
      body: { source_id: sourceId, identities: [{ name: actor.name, address: `${actor.name}@cloud-${actor.id}`, token: actor.token,
        agent_id: actor.id, native_session: { kind, id } }] } });
    assert.equal(synced.body.synced, 1, synced.raw);
    const token = desktopSecret();
    const registered = await request(env.origin, tokensPath(env.workspaceId), { method: "POST", token: parent.accessToken,
      body: { provider: kind, installationId: installationId(), accessToken: token } });
    assert.equal(registered.status, 201, registered.raw);
    const send = (native: string, bearer = token) => rpc(env.origin, bearer, { jsonrpc: "2.0", id: 1, method: "tools/call",
      params: { name: "send_relay_message", arguments: { to: "peer", text: kind },
        ...(kind === "opencode" ? { _meta: { "ai.opencode/sessionID": native } } : {}) } },
      { desktop: false, headers: kind === "opencode" ? {} : { "x-agent-relay-native-session-id": native } });
    assert.equal((await send(id)).body.result?.structuredContent?.from, actor.name);
    const writes = env.world.messages.size;
    assert.equal((await send(kind === "opencode" ? "ses_other5678" : randomUUID())).body.result?.isError, true);
    const otherToken = desktopSecret();
    const wrongProvider = await request(env.origin, tokensPath(env.workspaceId), { method: "POST", token: parent.accessToken,
      body: { provider: kind === "pi" ? "grok" : "pi", installationId: installationId(), accessToken: otherToken } });
    assert.equal(wrongProvider.status, 201, wrongProvider.raw);
    const denied = await send(id, otherToken);
    assert(denied.body.error || denied.body.result?.isError, JSON.stringify(denied.body));
    assert.equal(env.world.messages.size, writes);
  }
});
