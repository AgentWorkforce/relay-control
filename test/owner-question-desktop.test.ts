import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { encryptSecret } from "../src/crypto.js";
import { copilotDesktopSetup, type DesktopGate } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";

const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };

async function setup(t: TestContext, gate?: DesktopGate) {
  const env = await copilotDesktopSetup(t, {}, gate);
  const desktop = await env.desktopSignIn({ hostName: "khaliq-box" });
  const base = `/api/v1/workspaces/${env.workspaceId}`;
  /** Binds an agent to a person as a synced Desktop identity. */
  async function desktopIdentity(name: string, userId = env.ownerId) {
    const agent = env.world.addAgent(name);
    await env.database.query(
      `INSERT INTO desktop_relay_identities
         (id, workspace_id, organization_id, user_id, relaycast_workspace_id, source_id, agent_name,
          agent_remote_id, address, token_ciphertext)
       VALUES ($1, $2, $3, $4, 'rw_primary', $5, $6, $7, $8, $9)`,
      [randomUUID(), env.workspaceId, env.orgId, userId, randomUUID(), name, agent.id,
        `${name}@cloud-${agent.id}`, encryptSecret(agent.token, KEYRING.active)],
    );
    return agent;
  }
  const call = (path: string, body: unknown, token = desktop.accessToken) =>
    request(env.origin, `/cloud${base}/owner-inbox/questions${path}`, { method: "POST", token, body });
  return { ...env, desktop, base, desktopIdentity, call };
}

const choices = [
  { id: "main", label: "Use main", description: "The default branch" },
  { id: "next", label: "Use next" },
  { id: "both", label: "Both" },
];

test("Desktop owner questions: the caller's own agent asks, polls and cancels; the owner answers with choice_ids", async t => {
  const env = await setup(t);
  const agent = await env.desktopIdentity("relay-coder");
  const proof = { requester_agent_id: agent.id, requester_token: agent.token };
  const ask = { question: "Which branch?", severity: "blocking", inbox_version: 1, idempotency_key: "desktop-q1",
    choices, multi_select: true, allow_other: true, source: { harness: "claude", session_id: "sess-1", tool: "AskUserQuestion", cwd_label: "acme/web" } };

  const created = await env.call("", { ...proof, ...ask });
  assert.equal(created.status, 200, created.raw);
  assert.match(created.body.request_id, /^huq_/u);
  assert.equal(created.body.status, "pending");
  assert.deepEqual(created.body.requester, { agent_id: agent.id, name: "relay-coder" });
  assert.deepEqual(created.body.choices, choices);
  assert.equal(created.body.multi_select, true);
  assert.equal(created.body.allow_other, true);
  assert.deepEqual(created.body.source, ask.source);
  const replay = await env.call("", { ...proof, ...ask });
  assert.equal(replay.body.request_id, created.body.request_id);
  const conflict = await env.call("", { ...proof, ...ask, multi_select: false });
  assert.equal(conflict.status, 409, conflict.raw);
  assert.equal(conflict.body.code, "idempotency_conflict");
  const invalid = await env.call("", { ...proof, ...ask, idempotency_key: "desktop-q2", inbox_version: undefined });
  assert.equal(invalid.status, 400, invalid.raw);
  assert.equal(invalid.body.code, "invalid_choices");

  // The owner's inbox (same Desktop bearer) shows the structured question.
  const inbox = await request(env.origin, `${env.base}/delegates/inbox?inbox_version=1`, { token: env.desktop.accessToken });
  assert.equal(inbox.status, 200, inbox.raw);
  const item = inbox.body.items.find((row: { request_id: string }) => row.request_id === created.body.request_id);
  assert.deepEqual(item.choices, choices);
  assert.equal(item.multi_select, true);
  assert.deepEqual(item.source, ask.source);
  const legacyInbox = await request(env.origin, `${env.base}/delegates/inbox`, { token: env.desktop.accessToken });
  assert.deepEqual(legacyInbox.body.items.find((row: { request_id: string }) => row.request_id === created.body.request_id).choices, choices);

  // Pending poll.
  const pending = await env.call(`/${created.body.request_id}/read`, proof);
  assert.equal(pending.status, 200, pending.raw);
  assert.equal(pending.body.status, "pending");
  assert.equal(pending.body.choice_ids, null);

  // The owner answers directly with {choice_ids, answer}.
  const answerPath = `${env.base}/delegates/inbox/questions/${created.body.request_id}`;
  const badChoice = await request(env.origin, answerPath, { method: "POST", token: env.desktop.accessToken, body: { choice_ids: ["nope"] } });
  assert.equal(badChoice.status, 400, badChoice.raw);
  assert.equal(badChoice.body.code, "invalid_choice");
  const answered = await request(env.origin, answerPath, { method: "POST", token: env.desktop.accessToken,
    body: { choice_ids: ["next", "main"], answer: "after the freeze" } });
  assert.equal(answered.status, 200, answered.raw);
  assert.deepEqual(answered.body.choice_ids, ["main", "next"]);
  assert.equal(answered.body.other, "after the freeze");
  assert.equal(answered.body.answer, "Use main, Use next, after the freeze");
  assert.equal(answered.body.choice_id, "main");

  // The owner's own poll: GET with the Desktop bearer alone, no agent proof.
  const poll = (id: string, token = env.desktop.accessToken) =>
    request(env.origin, `/cloud${env.base}/owner-inbox/questions/${id}`, { token });
  const ownerPoll = await poll(created.body.request_id);
  assert.equal(ownerPoll.status, 200, ownerPoll.raw);
  assert.equal(ownerPoll.body.status, "answered");
  assert.deepEqual(ownerPoll.body.choice_ids, ["main", "next"]);
  assert.equal(ownerPoll.body.choice_id, "main");
  assert.equal(ownerPoll.body.answer, "Use main, Use next, after the freeze");
  assert.equal((await poll(created.body.request_id, await env.deviceLogin())).status, 403);
  assert.equal((await poll("huq_doesnotexist1")).status, 404);
  assert.equal((await env.call(`/${created.body.request_id}`, proof)).status, 405);
  const polled = await env.call(`/${created.body.request_id}/read`, proof);
  assert.equal(polled.body.status, "answered");
  assert.deepEqual(polled.body.choice_ids, ["main", "next"]);
  assert.equal(polled.body.other, "after the freeze");

  // Cancel is the requester's own.
  const second = await env.call("", { ...proof, question: "Ship it?", severity: "normal", inbox_version: 1, idempotency_key: "desktop-q3",
    choices: [{ id: "yes", label: "Yes" }, { id: "no", label: "No" }] });
  const cancelled = await env.call(`/${second.body.request_id}/cancel`, proof);
  assert.equal(cancelled.status, 200, cancelled.raw);
  assert.equal(cancelled.body.status, "cancelled");
  assert.equal((await env.call(`/${second.body.request_id}/cancel`, proof)).status, 409);
});

test("Desktop owner questions refuse another person's agent, a wrong token and a non-Desktop credential", async t => {
  const env = await setup(t);
  const agent = await env.desktopIdentity("relay-coder");
  const bobId = await env.addMember("bob@acme.test");
  const bobsAgent = await env.desktopIdentity("bob-session", bobId);
  const ask = { question: "Which branch?", severity: "normal", idempotency_key: "k1" };

  const notMine = await env.call("", { requester_agent_id: bobsAgent.id, requester_token: bobsAgent.token, ...ask });
  assert.equal(notMine.status, 403, notMine.raw);
  assert.deepEqual(notMine.body, { error: "The requester agent is not yours", code: "forbidden" });
  const wrongToken = await env.call("", { requester_agent_id: agent.id, requester_token: "at_wrong_token_value", ...ask });
  assert.equal(wrongToken.status, 403, wrongToken.raw);
  const cli = await env.call("", { requester_agent_id: agent.id, requester_token: agent.token, ...ask }, await env.deviceLogin());
  assert.equal(cli.status, 403, cli.raw);
  const anonymous = await request(env.origin, `${env.base}/owner-inbox/questions`, { method: "POST",
    body: { requester_agent_id: agent.id, requester_token: agent.token, ...ask } });
  assert.equal(anonymous.status, 401, anonymous.raw);
  const unknownField = await env.call("", { requester_agent_id: agent.id, requester_token: agent.token, ...ask, owner_user_id: bobId });
  assert.equal(unknownField.status, 400, unknownField.raw);
  assert.equal((await request(env.origin, `${env.base}/owner-inbox/questions`, { token: env.desktop.accessToken })).status, 405);

  // Bob's own question is invisible to the owner's agent, and vice versa.
  const bobDesktop = await env.desktopSignIn({ hostName: "bob-box", userId: bobId });
  const bobs = await env.call("", { requester_agent_id: bobsAgent.id, requester_token: bobsAgent.token, ...ask }, bobDesktop.accessToken);
  assert.equal(bobs.status, 200, bobs.raw);
  const read = await env.call(`/${bobs.body.request_id}/read`, { requester_agent_id: agent.id, requester_token: agent.token });
  assert.equal(read.status, 404, read.raw);
  // The owner's poll of another person's question looks missing; Bob reads his own.
  const ownerPoll = await request(env.origin, `/cloud${env.base}/owner-inbox/questions/${bobs.body.request_id}`, { token: env.desktop.accessToken });
  assert.equal(ownerPoll.status, 404, ownerPoll.raw);
  const bobPoll = await request(env.origin, `/cloud${env.base}/owner-inbox/questions/${bobs.body.request_id}`, { token: bobDesktop.accessToken });
  assert.equal(bobPoll.status, 200, bobPoll.raw);
  assert.equal(bobPoll.body.choice_ids, null);
  const malformed = await env.call("/huq_bad!/read", { requester_agent_id: agent.id, requester_token: agent.token });
  assert.equal(malformed.status, 404, malformed.raw);
});

const GATE = "https://gate.selfhosted.test";
/** A fake relaygate: whoami for its rg_ tokens only (the proof on a gate-only install). */
function relaygate() {
  const tokens = new Map<string, { agent_id: string; name: string; user_id?: string }>();
  const state = { mode: "ok" as "ok" | "unavailable" };
  const gate: DesktopGate = {
    url: GATE,
    fetch: relaycast => (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input instanceof Request ? input.url : input));
      if (url.origin !== GATE) return relaycast(input, init);
      const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
      if (state.mode === "unavailable") return json(503, { error: "relaygate_unavailable" });
      const agent = tokens.get((new Headers(init?.headers).get("authorization") ?? "").replace(/^Bearer /u, ""));
      if (!agent) return json(401, { error: "relaygate_unauthorized" });
      if ((init?.method ?? "GET") === "GET" && url.pathname === "/v1/whoami") return json(200, agent);
      return json(404, { error: "relaygate_route_not_proxied" });
    }) as typeof fetch,
  };
  return { gate, tokens, state };
}

test("Desktop owner questions work on a gate-only install, proven by relaygate whoami", async t => {
  const { gate, tokens, state } = relaygate();
  const env = await setup(t, gate);
  const bobId = await env.addMember("bob@acme.test");
  const identity = async (name: string, agentId: string, userId: string) => {
    await env.database.query(
      `INSERT INTO desktop_relay_identities
         (id, workspace_id, organization_id, user_id, relaycast_workspace_id, source_id, agent_name,
          agent_remote_id, address, token_ciphertext)
       VALUES ($1, $2, $3, $4, 'rw_primary', $5, $6, $7, $8, $9)`,
      [randomUUID(), env.workspaceId, env.orgId, userId, randomUUID(), name, agentId, `${name}@gate`,
        encryptSecret(`rg_${name}`, KEYRING.active)]);
    tokens.set(`rg_${name}`, { agent_id: agentId, name, user_id: userId });
    return { requester_agent_id: agentId, requester_token: `rg_${name}` };
  };
  const mine = await identity("gate-coder", "rga_coder", env.ownerId);
  const bobs = await identity("bob-coder", "rga_bob", bobId);
  const ask = { question: "Ship it?", severity: "urgent", inbox_version: 1, idempotency_key: "gate-1",
    choices: [{ id: "yes", label: "Yes" }, { id: "no", label: "No" }] };

  const created = await env.call("", { ...mine, ...ask });
  assert.equal(created.status, 200, created.raw);
  assert.deepEqual(created.body.requester, { agent_id: "rga_coder", name: "gate-coder" });
  const read = await env.call(`/${created.body.request_id}/read`, mine);
  assert.equal(read.status, 200, read.raw);
  const gatePoll = await request(env.origin, `/cloud${env.base}/owner-inbox/questions/${created.body.request_id}`, { token: env.desktop.accessToken });
  assert.equal(gatePoll.status, 200, gatePoll.raw);
  assert.equal(gatePoll.body.status, "pending");
  assert.deepEqual(read.body.choices, ask.choices);

  // Another person's identity, a token for another agent, an unknown token, and a whoami naming another user are refused alike.
  assert.equal((await env.call("", { ...bobs, ...ask })).status, 403);
  assert.equal((await env.call("", { ...mine, requester_token: bobs.requester_token, ...ask })).status, 403);
  assert.equal((await env.call("", { ...mine, requester_token: "rg_unknown", ...ask })).status, 403);
  tokens.set(mine.requester_token, { agent_id: "rga_coder", name: "gate-coder", user_id: bobId });
  assert.equal((await env.call("", { ...mine, ...ask })).status, 403);
  tokens.set(mine.requester_token, { agent_id: "rga_coder", name: "gate-coder" });
  // An outage is 503, not a refusal.
  state.mode = "unavailable";
  const down = await env.call("", { ...mine, ...ask });
  assert.equal(down.status, 503, down.raw);
  state.mode = "ok";
  const cancelled = await env.call(`/${created.body.request_id}/cancel`, mine);
  assert.equal(cancelled.status, 200, cancelled.raw);
  assert.equal(cancelled.body.status, "cancelled");
});
