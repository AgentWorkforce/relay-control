import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { request } from "./support/harness.js";
import {
  copilotDesktopSetup, desktopSecret, identitiesPath, installationId, MCP_PATH, tokensPath, type DesktopGate,
} from "./support/copilot-desktop.js";
import { claudeSigner, toolUseId } from "./support/claude-signer.js";

// Gate-only installs (relaygatePublicUrl set): Agent Relay Desktop enrols each
// chat at relaygate and holds an rg_ token that only relaygate accepts, and
// agent_id is relaygate's agent id. Identity sync and every MCP call made with
// that token are verified through relaygate's GET /v1/whoami (the proof); the
// upstream Relaycast agent card's metadata.relaygate.agent_id is compared only
// when present, and the chat's own messaging goes through relaygate.

const GATE = "https://gate.selfhosted.test";
const PROOF = "_agent_relay_attestation";

type GateAgent = { agent_id: string; name: string; user_id?: string };

/**
 * A fake relaygate in front of the Relaycast world: whoami for its rg_ tokens,
 * 404 relaygate_route_not_proxied for heartbeats and deliveries, and every
 * other /v1 call proxied upstream with the enrolled agent's Relaycast token.
 */
function relaygate() {
  const state = {
    tokens: new Map<string, GateAgent>(),
    mode: "ok" as "ok" | "unavailable" | "throw",
    unavailableTokens: new Set<string>(),
    /** `METHOD path` of every request relaygate received. */
    seen: [] as string[],
    /** rg_ bearers sent straight to Relaycast (always a bug). */
    leaked: [] as string[],
  };
  const gate: DesktopGate = {
    url: GATE,
    fetch: (relaycast, world) => (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input instanceof Request ? input.url : input));
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      const bearer = (headers.get("authorization") ?? "").replace(/^Bearer /, "");
      if (url.origin !== GATE) {
        if (bearer.startsWith("rg_")) state.leaked.push(`${method} ${url.pathname}`);
        return relaycast(input, init);
      }
      const json = (status: number, body: unknown) => new Response(JSON.stringify(body), {
        status, headers: { "content-type": "application/json" },
      });
      state.seen.push(`${method} ${url.pathname}`);
      if (state.mode === "throw") throw new TypeError("fetch failed");
      if (state.mode === "unavailable") return json(503, { error: "relaygate_unavailable" });
      if (state.unavailableTokens.has(bearer)) return json(503, { error: "relaygate_unavailable" });
      const agent = state.tokens.get(bearer);
      if (!agent) return json(401, { error: "relaygate_unauthorized" });
      if (method === "GET" && url.pathname === "/v1/whoami") return json(200, agent);
      if (url.pathname.endsWith("/deliveries") || url.pathname === "/v1/agents/heartbeat") {
        return json(404, { error: "relaygate_route_not_proxied" });
      }
      const upstream = world.agents.get(agent.name);
      if (!upstream) return json(401, { error: "relaygate_unauthorized" });
      headers.set("authorization", `Bearer ${upstream.token}`);
      return relaycast(`http://relaycast.internal${url.pathname}${url.search}`, { ...init, headers });
    }) as typeof fetch,
  };
  return { gate, state };
}

async function rpc(origin: string, token: string, body: unknown) {
  const response = await fetch(`${origin}${MCP_PATH}`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, accept: "application/json, text/event-stream", "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) as Record<string, any> : {} };
}

/** A gate-only self-host with a verified Desktop parent, a peer agent and a fake relaygate. */
async function gateDesktop(t: TestContext) {
  const { gate, state } = relaygate();
  const env = await copilotDesktopSetup(t, {}, gate);
  const parent = await env.desktopSignIn({ hostName: "sf-mini" });
  const signer = await claudeSigner();
  const sourceId = "desktop-source-gate";
  env.world.addAgent("peer");
  /**
   * Enrols a chat at relaygate: an rg_ token whose whoami names relaygate's
   * agent id (and the owner unless `userId` says otherwise; null omits it),
   * and the upstream Relaycast agent whose card carries that id.
   */
  const enrol = (name: string, options: { userId?: string | null; card?: Record<string, unknown> } = {}) => {
    const agentId = `rga_${randomUUID()}`;
    const token = `rg_${randomBytes(24).toString("base64url")}`;
    env.world.addAgent(name, options.card ?? { relaygate: { agent_id: agentId } });
    state.tokens.set(token, { agent_id: agentId, name,
      ...(options.userId === null ? {} : { user_id: options.userId ?? env.ownerId }) });
    return { name, address: `${name}@sf-mini`, agent_id: agentId, token, native_session: { kind: "cursor" as const, id: randomUUID() } };
  };
  const sync = (identities: Array<ReturnType<typeof enrol>>) => request(env.origin, identitiesPath(env.workspaceId), {
    method: "PUT", token: parent.accessToken,
    body: { source_id: sourceId, identities, attestation_key: { kid: signer.kid, alg: "Ed25519", public_key: signer.publicKey } },
  });
  const stored = async () => (await env.database.query<{ agent_name: string; agent_remote_id: string; address: string }>(
    "SELECT agent_name, agent_remote_id, address FROM desktop_relay_identities ORDER BY agent_name")).rows;
  const keys = async () => (await env.database.query<{ kid: string }>("SELECT kid FROM desktop_attestation_keys")).rows;
  return { env, parent, signer, sourceId, state, enrol, sync, stored, keys };
}

test("gate-only legacy Codex compatibility ends at sender adoption even with a missing card", async t => {
  const f = await gateDesktop(t);
  const sid = randomUUID();
  const original = f.enrol("legacy-codex-original");
  const current = f.enrol("legacy-codex-current");
  f.env.world.agents.get(original.name)!.metadata.renamed_to = current.name;
  f.env.world.agents.get(current.name)!.metadata.alias_of = original.name;
  const registration = { ...original, native_session: { kind: "codex", id: sid } };
  const sync = (includeSender: boolean) => request(f.env.origin, identitiesPath(f.env.workspaceId), {
    method: "PUT", token: f.parent.accessToken, body: { source_id: f.sourceId, identities: [registration,
      ...(includeSender ? [{ ...current, native_session: { kind: "codex_sender", id: sid } }] : [])] },
  });
  const call = async () => {
    f.env.world.failNext("GET", `/v1/agents/${original.name}`, 404);
    const response = await fetch(`${f.env.origin}${MCP_PATH}`, {
      method: "POST", headers: { authorization: `Bearer ${f.parent.accessToken}`, "X-Agent-Relay-Desktop": "1",
        accept: "application/json, text/event-stream", "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "send_relay_message",
        arguments: { to: "peer", text: "compatibility check" }, _meta: { threadId: sid } } }),
    });
    assert.equal(response.status, 200);
    return (await response.json() as Record<string, any>).result;
  };
  assert.equal((await sync(false)).status, 200);
  const legacy = await call();
  assert.notEqual(legacy.isError, true, JSON.stringify(legacy));
  assert.equal(legacy.structuredContent.from, original.name);
  assert.equal((await sync(true)).status, 200);
  assert.equal((await sync(false)).status, 200);
  const writes = f.env.world.messages.size;
  assert.equal((await call()).isError, true);
  assert.equal(f.env.world.messages.size, writes);
  assert.deepEqual(f.state.leaked, []);
});

test("gate-only native Codex uses each verified DM sender's rg_ token and refuses unrelated parents", async t => {
  const f = await gateDesktop(t);
  const sid = randomUUID();
  const original = f.enrol("codex-original");
  const current = f.enrol("codex-current");
  f.env.world.agents.get(original.name)!.metadata.renamed_to = current.name;
  f.env.world.agents.get(current.name)!.metadata.alias_of = original.name;
  const synced = await request(f.env.origin, identitiesPath(f.env.workspaceId), {
    method: "PUT", token: f.parent.accessToken, body: { source_id: f.sourceId, identities: [
      { ...original, native_session: { kind: "codex", id: sid } },
      { ...current, native_session: { kind: "codex_sender", id: sid } },
    ] },
  });
  assert.equal(synced.status, 200, synced.raw);
  assert.equal(synced.body.synced, 2);
  f.env.world.addAgent("other-peer");
  const oldParent = f.env.world.sendAs("peer", original.name, "original request");
  const currentParent = f.env.world.sendAs("peer", current.name, "current request");
  const call = async (args: Record<string, unknown>) => {
    const response = await fetch(`${f.env.origin}${MCP_PATH}`, {
      method: "POST", headers: { authorization: `Bearer ${f.parent.accessToken}`, "X-Agent-Relay-Desktop": "1",
        accept: "application/json, text/event-stream", "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: "send_relay_message", arguments: args, _meta: { threadId: sid } } }),
    });
    assert.equal(response.status, 200);
    return (await response.json() as Record<string, any>).result;
  };
  const answer = async (parentId: string, sender: string) => {
    const result = await call({ to: "peer", text: "answer", reply_to: parentId });
    assert.notEqual(result.isError, true, JSON.stringify(result));
    const sent = result.structuredContent;
    assert.equal(sent.from, sender);
    assert.equal(f.env.world.messages.get(sent.message_id)!.thread_id, parentId);
    assert.equal(f.env.world.pending("peer").filter(row => row.message.id === sent.message_id).length, 1);
  };
  await answer(currentParent.message.id, current.name);
  await answer(oldParent.message.id, original.name);
  const before = f.env.world.messages.size;
  const refused = await call({ to: "other-peer", text: "wrong peer", reply_to: oldParent.message.id });
  assert.equal(refused.isError, true);
  assert.match(refused.content[0].text, /must belong to your DM/);
  assert.equal(f.env.world.messages.size, before);

  const currentProof = f.state.tokens.get(current.token)!;
  for (const failure of ["refused", "unavailable"] as const) {
    if (failure === "refused") f.state.tokens.delete(current.token);
    else f.state.unavailableTokens.add(current.token);
    const writes = f.env.world.messages.size;
    const newDm = await call({ to: "peer", text: "no unverified sender" });
    assert.equal(newDm.isError, true);
    assert.match(newDm.content[0].text, failure === "refused" ? /could not verify/ : /Retry shortly/);
    const aliasReply = await call({ to: "peer", text: "no alias history", reply_to: currentParent.message.id });
    assert.equal(aliasReply.isError, true);
    assert.match(aliasReply.content[0].text, /must belong/);
    assert.equal(f.env.world.messages.size, writes);
    await answer(oldParent.message.id, original.name);
    f.state.tokens.set(current.token, currentProof);
    f.state.unavailableTokens.delete(current.token);
  }

  // A missing advisory card still verifies the registration at relaygate,
  // but cannot authorize a current-sender pair through missing markers.
  f.env.world.failNext("GET", `/v1/agents/${original.name}`, 404);
  const missingCard = await call({ to: "peer", text: "no unverifiable pair" });
  assert.equal(missingCard.isError, true);
  assert.match(missingCard.content[0].text, /disagree about the rename/);
  f.env.world.failNext("GET", `/v1/agents/${original.name}`, 404);
  await answer(oldParent.message.id, original.name);

  const originalOnly = await request(f.env.origin, identitiesPath(f.env.workspaceId), {
    method: "PUT", token: f.parent.accessToken, body: { source_id: f.sourceId,
      identities: [{ ...original, native_session: { kind: "codex", id: sid } }] },
  });
  assert.equal(originalOnly.status, 200, originalOnly.raw);
  const writesBeforeMissingBoth = f.env.world.messages.size;
  f.env.world.failNext("GET", `/v1/agents/${original.name}`, 404);
  const missingBoth = await call({ to: "peer", text: "no sender or authoritative forwarding state" });
  assert.equal(missingBoth.isError, true, JSON.stringify(missingBoth));
  assert.match(missingBoth.content[0].text, /not synced/);
  assert.equal(f.env.world.messages.size, writesBeforeMissingBoth, "missing card plus sender row must not write");
  f.env.world.failNext("GET", `/v1/agents/${original.name}`, 404);
  await answer(oldParent.message.id, original.name);
  assert.deepEqual(f.state.leaked, [], "neither rg_ sender credential reached Relaycast");
  assert(f.state.seen.includes(`POST /v1/messages/${currentParent.message.id}/replies`));
  assert(f.state.seen.includes(`POST /v1/messages/${oldParent.message.id}/replies`));
});

test("gate-only sync verifies rg_ identities through relaygate whoami and the upstream card, storing relaygate's agent id and the attestation key", async (t) => {
  const { state, enrol, sync, stored, keys, signer } = await gateDesktop(t);
  const cursor = enrol("cursor-chat");
  // relaygate may not report the enrolling user yet; the identity still verifies.
  const codex = enrol("codex-chat", { userId: null });
  const synced = await sync([cursor, codex]);
  assert.equal(synced.status, 200, synced.raw);
  assert.equal(synced.body.synced, 2);
  assert.equal(synced.body.skipped, undefined);
  assert.deepEqual(await stored(), [
    { agent_name: "codex-chat", agent_remote_id: codex.agent_id, address: "codex-chat@sf-mini" },
    { agent_name: "cursor-chat", agent_remote_id: cursor.agent_id, address: "cursor-chat@sf-mini" },
  ]);
  assert.deepEqual(await keys(), [{ kid: signer.kid }]);
  assert.equal(state.seen.filter((row) => row === "GET /v1/whoami").length, 2);
  assert.deepEqual(state.leaked, [], "no rg_ token was sent to Relaycast");
});

test("gate-only sync skips an identity relaygate refuses, or whose whoami or upstream card relaygate id does not match, as unverified and keeps no attestation key", async (t) => {
  const { state, enrol, sync, stored, keys } = await gateDesktop(t);
  const refused = enrol("refused-chat");
  state.tokens.delete(refused.token);
  const renamed = enrol("renamed-chat");
  state.tokens.set(renamed.token, { ...state.tokens.get(renamed.token)!, name: "someone-else" });
  const otherId = enrol("other-id-chat");
  state.tokens.set(otherId.token, { ...state.tokens.get(otherId.token)!, agent_id: "rga_other" });
  const miscarded = enrol("miscarded-chat", { card: { relaygate: { agent_id: "rga_someone_else" } } });
  const all = [refused, renamed, otherId, miscarded];
  const synced = await sync(all);
  assert.equal(synced.status, 200, synced.raw);
  assert.equal(synced.body.synced, 0);
  assert.deepEqual(
    [...synced.body.skipped].sort((a: any, b: any) => a.agent_id.localeCompare(b.agent_id)),
    all.map((item) => ({ agent_id: item.agent_id, reason: "unverified" })).sort((a, b) => a.agent_id.localeCompare(b.agent_id)),
  );
  assert.deepEqual(await stored(), []);
  assert.deepEqual(await keys(), [], "no verified identity, so no attestation key");
  assert.deepEqual(state.leaked, []);
});

test("gate-only sync skips an identity relaygate enrolled for another user as not_owned and keeps the caller's own", async (t) => {
  const { enrol, sync, stored, keys, signer } = await gateDesktop(t);
  const theirs = enrol("their-chat", { userId: randomUUID() });
  const mine = enrol("my-chat");
  const synced = await sync([theirs, mine]);
  assert.equal(synced.status, 200, synced.raw);
  assert.equal(synced.body.synced, 1);
  assert.deepEqual(synced.body.skipped, [{ agent_id: theirs.agent_id, reason: "not_owned" }]);
  assert.deepEqual((await stored()).map((row) => row.agent_remote_id), [mine.agent_id]);
  assert.deepEqual(await keys(), [{ kid: signer.kid }]);
});

test("gate-only sync answers 503 upstream_unavailable when relaygate fails or is unreachable, and keeps what was synced", async (t) => {
  const { state, enrol, sync, stored, keys } = await gateDesktop(t);
  const chat = enrol("cursor-chat");
  assert.equal((await sync([chat])).status, 200);
  for (const mode of ["unavailable", "throw"] as const) {
    state.mode = mode;
    const failed = await sync([chat]);
    assert.equal(failed.status, 503, `${mode}: ${failed.raw}`);
    assert.equal(failed.body.error, "upstream_unavailable", mode);
    assert.equal((await stored()).length, 1, mode);
    assert.equal((await keys()).length, 1, mode);
  }
});

test("Claude v2 requires token-bound gate markers on both sides and an unreleased sender", async t => {
  const { env, parent, signer, sourceId, state, enrol } = await gateDesktop(t);
  const original = enrol("claude-original");
  const sender = enrol("claude-current");
  const first = env.world.agents.get(original.name)!;
  const active = env.world.agents.get(sender.name)!;
  first.metadata.renamed_to = sender.name;
  active.metadata.alias_of = original.name;
  const sid = randomUUID();
  const synced = await request(env.origin, identitiesPath(env.workspaceId), {
    method: "PUT", token: parent.accessToken, body: {
      source_id: sourceId, claude_attestation_version: 2,
      attestation_key: { kid: signer.kid, alg: "Ed25519", public_key: signer.publicKey },
      identities: [{ ...original, native_session: undefined }, { ...sender, native_session: { kind: "claude", id: sid } }],
    },
  });
  assert.equal(synced.body.synced, 2, synced.raw);
  assert.equal(synced.body.claude_attestation_version, 2);
  const credential = desktopSecret();
  const registered = await request(env.origin, tokensPath(env.workspaceId), {
    method: "POST", token: parent.accessToken, body: { provider: "claude", installationId: installationId(), accessToken: credential },
  });
  assert.equal(registered.status, 201, registered.raw);
  const send = async () => {
    const tuid = toolUseId();
    const tool = "send_relay_message";
    const proof = await signer.sign({ tool, src: sourceId, sid, tuid, extra: {
      v: 2, workspace_id: env.workspaceId, user_id: env.ownerId, agent_id: sender.agent_id, link_address: original.address,
      credential_sha256: createHash("sha256").update(tuid).update(Buffer.from([0])).update(sender.token).digest("base64url"),
    } });
    return rpc(env.origin, credential, { jsonrpc: "2.0", id: 1, method: "tools/call",
      params: { name: tool, arguments: { to: "peer", text: "bound", [PROOF]: proof }, _meta: { "claudecode/toolUseId": tuid } } });
  };
  assert.equal((await send()).body.result?.structuredContent?.from, sender.name);
  const writes = env.world.messages.size;
  const refused = async () => {
    const result = await send();
    assert.equal(result.body.result?.isError, true);
    assert.equal(env.world.messages.size, writes);
    for (const value of [original.token, sender.token, credential]) assert.ok(!JSON.stringify(result.body).includes(value));
  };
  for (const actor of [active, first]) {
    const stamp = actor.metadata.relaygate;
    delete actor.metadata.relaygate;
    await refused();
    actor.metadata.relaygate = { agent_id: "another-agent" };
    await refused();
    actor.metadata.relaygate = stamp;
  }
  active.status = "released";
  await refused();
  active.status = "online";
  env.world.failNext("GET", "/v1/agent", 503);
  await refused();
  assert.equal((await send()).body.result?.structuredContent?.from, sender.name);
  assert.deepEqual(state.leaked, []);
});

test("a signed Cursor call on a gate-only install sends, reads and reports status as the chat's own identity through relaygate", async (t) => {
  const { env, parent, signer, sourceId, state, enrol, sync } = await gateDesktop(t);
  const chat = enrol("cursor-chat");
  assert.equal((await sync([chat])).status, 200);
  const secret = desktopSecret();
  const registered = await request(env.origin, tokensPath(env.workspaceId), {
    method: "POST", token: parent.accessToken, body: { provider: "cursor", installationId: installationId(), accessToken: secret },
  });
  assert.equal(registered.status, 201, registered.raw);
  const call = async (tool: string, args: Record<string, unknown>) => ({
    jsonrpc: "2.0", id: 7, method: "tools/call",
    params: { name: tool, arguments: { ...args, [PROOF]: await signer.sign({ tool, src: sourceId, sid: chat.native_session.id,
      tuid: randomUUID(), kind: "cursor", extra: { args } }) } },
  });

  assert.notEqual(env.world.agents.get(chat.name)?.id, chat.agent_id, "the two agent-id namespaces differ");
  const roster = await rpc(env.origin, secret, await call("list_relay_agents", { status: "all" }));
  assert.equal(roster.status, 200, JSON.stringify(roster.body));
  assert.notEqual(roster.body.result.isError, true, JSON.stringify(roster.body.result));
  const listed = roster.body.result.structuredContent.agents.find((agent: any) => agent.name === chat.name);
  assert.deepEqual([listed.session_id, listed.session_kind, listed.session_attribution],
    [chat.native_session.id, chat.native_session.kind, "synced"]);
  assert.deepEqual({ owner: listed?.owner, is_mine: listed?.is_mine, has_card: listed?.has_card, card_source: listed?.card_source }, {
    owner: { user_id: env.ownerId, name: "Owner" }, is_mine: true, has_card: true, card_source: "inferred",
  });
  const card = await rpc(env.origin, secret, await call("get_relay_agent_card", { agent: chat.name }));
  assert.equal(card.status, 200, JSON.stringify(card.body));
  assert.notEqual(card.body.result.isError, true, JSON.stringify(card.body.result));
  assert.equal(card.body.result.structuredContent["x-agent-relay"].owner, "Owner");
  assert.equal(card.body.result.structuredContent["x-agent-relay"].hasCard, true);

  const sent = await rpc(env.origin, secret, await call("send_relay_message", { to: "peer", text: "hello through the gate" }));
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.notEqual(sent.body.result.isError, true, JSON.stringify(sent.body.result));
  assert.equal(sent.body.result.structuredContent.from, "cursor-chat");
  const conversation = env.world.conversations.find((row) => row.participants.includes("peer"));
  assert.deepEqual(conversation?.participants.slice().sort(), ["cursor-chat", "peer"]);
  assert.ok(state.seen.includes("POST /v1/dm"), JSON.stringify(state.seen));

  const read = await rpc(env.origin, secret, await call("read_relay_conversation", { agent: "peer" }));
  assert.equal(read.status, 200, JSON.stringify(read.body));
  assert.notEqual(read.body.result.isError, true, JSON.stringify(read.body.result));
  assert.deepEqual(read.body.result.structuredContent.messages.map((row: any) => row.text), ["hello through the gate"]);

  // relaygate does not proxy deliveries, so confirmation is unavailable rather than an error.
  const receipt = await rpc(env.origin, secret, await call("get_relay_message_status",
    { message_id: sent.body.result.structuredContent.message_id }));
  assert.equal(receipt.status, 200, JSON.stringify(receipt.body));
  assert.notEqual(receipt.body.result.isError, true, JSON.stringify(receipt.body.result));
  assert.equal(receipt.body.result.structuredContent.confirmation, "unavailable");

  const status = await rpc(env.origin, secret, await call("relay_status", {}));
  assert.equal(status.status, 200, JSON.stringify(status.body));
  assert.notEqual(status.body.result.isError, true, JSON.stringify(status.body.result));

  assert.deepEqual(state.leaked, [], "no rg_ token was sent to Relaycast");
  const hosted = await env.database.query("SELECT 1 FROM hosted_relay_participants");
  assert.equal(hosted.rows.length, 0, "no hosted participant was created");
});

test("a gate-only desktop identity whose rg_ token relaygate no longer accepts fails as gone and sends nothing", async (t) => {
  const { env, parent, signer, sourceId, state, enrol, sync } = await gateDesktop(t);
  const chat = enrol("cursor-chat");
  assert.equal((await sync([chat])).status, 200);
  const secret = desktopSecret();
  const registered = await request(env.origin, tokensPath(env.workspaceId), {
    method: "POST", token: parent.accessToken, body: { provider: "cursor", installationId: installationId(), accessToken: secret },
  });
  assert.equal(registered.status, 201, registered.raw);
  state.tokens.delete(chat.token);
  const args = { to: "peer", text: "after revoke" };
  const sent = await rpc(env.origin, secret, {
    jsonrpc: "2.0", id: 7, method: "tools/call",
    params: { name: "send_relay_message", arguments: { ...args, [PROOF]: await signer.sign({ tool: "send_relay_message", src: sourceId,
      sid: chat.native_session.id, tuid: randomUUID(), kind: "cursor", extra: { args } }) } },
  });
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.equal(sent.body.result.isError, true);
  assert.match(sent.body.result.content[0].text as string, /no longer available\. Open Agent Relay Desktop to re-sync it/);
  assert.equal(env.world.bodies.some((row) => row.method === "POST" && row.path === "/v1/dm"), false, "nothing was sent");
  assert.deepEqual(state.leaked, []);
});

test("gate-only sync verifies by whoami when the upstream card lacks metadata.relaygate or is missing", async (t) => {
  const { env, state, enrol, sync, stored, keys, signer } = await gateDesktop(t);
  // relaygate's takeover path and agent metadata updates leave the card without metadata.relaygate.
  const uncarded = enrol("uncarded-chat", { card: { source: "relay-desktop" } });
  // No upstream card at all (Relaycast answers 404).
  const cardless = enrol("cardless-chat");
  env.world.agents.delete("cardless-chat");
  const synced = await sync([uncarded, cardless]);
  assert.equal(synced.status, 200, synced.raw);
  assert.equal(synced.body.synced, 2);
  assert.equal(synced.body.skipped, undefined);
  assert.deepEqual((await stored()).map((row) => row.agent_remote_id), [cardless.agent_id, uncarded.agent_id]);
  assert.deepEqual(await keys(), [{ kid: signer.kid }]);
  assert.deepEqual(state.leaked, []);
});

test("gate-only sync skips an identity whose upstream card names another relaygate agent id", async (t) => {
  const { enrol, sync, stored } = await gateDesktop(t);
  const miscarded = enrol("miscarded-chat", { card: { relaygate: { agent_id: "rga_someone_else" } } });
  const synced = await sync([miscarded]);
  assert.equal(synced.status, 200, synced.raw);
  assert.equal(synced.body.synced, 0);
  assert.deepEqual(synced.body.skipped, [{ agent_id: miscarded.agent_id, reason: "unverified" }]);
  assert.deepEqual(await stored(), []);
});

test("each skipped gate identity logs one 'desktop identity skipped' line with reason and check, never the token", async (t) => {
  const { env, state, enrol, sync } = await gateDesktop(t);
  const refused = enrol("refused-chat");
  state.tokens.delete(refused.token);
  const theirs = enrol("their-chat", { userId: randomUUID() });
  const warn = t.mock.method(console, "warn", () => {});
  const synced = await sync([refused, theirs]);
  assert.equal(synced.status, 200, synced.raw);
  assert.equal(synced.body.synced, 0);
  // The HTTP response keeps its shape: no check field.
  for (const row of synced.body.skipped) assert.deepEqual(Object.keys(row).sort(), ["agent_id", "reason"]);
  const lines = warn.mock.calls.filter((call) => call.arguments[0] === "[selfhost-api] desktop identity skipped");
  assert.equal(lines.length, 2, JSON.stringify(warn.mock.calls.map((call) => call.arguments[0])));
  const fields = lines.map((call) => call.arguments[1] as Record<string, unknown>)
    .sort((a, b) => String(a.agent_name).localeCompare(String(b.agent_name)));
  assert.deepEqual(fields[0], {
    workspace_id: env.workspaceId, user_id: env.ownerId, source_id: "desktop-source-gate",
    agent_name: "refused-chat", agent_id: refused.agent_id, reason: "unverified", check: "whoami_refused:401", status: 401,
  });
  assert.deepEqual(fields[1], {
    workspace_id: env.workspaceId, user_id: env.ownerId, source_id: "desktop-source-gate",
    agent_name: "their-chat", agent_id: theirs.agent_id, reason: "not_owned", check: "whoami_user_id",
  });
  for (const [index, item] of [refused, theirs].entries()) {
    assert.equal(JSON.stringify(fields).includes(item.token), false, `token ${index} leaked into the log`);
  }
});
