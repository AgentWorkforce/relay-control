import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { encryptSecret } from "../src/crypto.js";
import { copilotDesktopSetup, type DesktopGate } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";

// The owner-question socket relay-node calls (Cloud's twin: cloud#7058):
// POST /cloud/api/v1/workspaces/{id}/messaging/owner-questions with the
// Desktop bearer and {agent_id, agent_token}; create, read or cancel by body.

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
  const call = (body: unknown, token: string | undefined = desktop.accessToken, method = "POST") =>
    request(env.origin, `/cloud${base}/messaging/owner-questions`, { method, ...(token ? { token } : {}), ...(method === "POST" ? { body } : {}) });
  return { ...env, desktop, base, desktopIdentity, call };
}

const choices = [
  { id: "main", label: "Use main", description: "The default branch" },
  { id: "next", label: "Use next" },
  { id: "both", label: "Both" },
];

test("owner-question socket: the caller's own agent asks, reads and cancels; the owner answers with choice_ids", async t => {
  const env = await setup(t);
  const agent = await env.desktopIdentity("relay-coder");
  const creds = { agent_id: agent.id, agent_token: agent.token };
  const ask = { question: "Which branch?", severity: "blocking", idempotency_key: "desktop-q1",
    choices, multi_select: true, allow_other: true, source: { harness: "claude", session_id: "sess-1", tool: "AskUserQuestion", cwd_label: "acme/web" } };

  const created = await env.call({ ...creds, ...ask });
  assert.equal(created.status, 200, created.raw);
  const view = created.body.data;
  assert.match(view.request_id, /^huq_/u);
  assert.equal(view.status, "pending");
  assert.equal(view.choice_ids, null);
  assert.deepEqual(view.requester, { agent_id: agent.id, name: "relay-coder" });
  assert.deepEqual(view.choices, choices);
  assert.equal(view.multi_select, true);
  assert.equal(view.allow_other, true);
  assert.deepEqual(view.source, ask.source);
  // inbox_version defaults to 1 on the socket: a 60-minute deadline.
  assert.equal(Date.parse(view.expires_at) - Date.parse(view.created_at), 3_600_000);
  assert.equal((await env.call({ ...creds, ...ask })).body.data.request_id, view.request_id);
  const conflict = await env.call({ ...creds, ...ask, multi_select: false });
  assert.equal(conflict.status, 409, conflict.raw);
  assert.deepEqual(conflict.body.error.code, "idempotency_conflict");
  const invalid = await env.call({ ...creds, ...ask, idempotency_key: "desktop-q2", choices: [choices[0]] });
  assert.equal(invalid.status, 400, invalid.raw);
  assert.equal(invalid.body.error.code, "invalid_owner_question");

  // The owner's inbox (same Desktop bearer) shows the structured question.
  const inbox = await request(env.origin, `${env.base}/delegates/inbox?inbox_version=1`, { token: env.desktop.accessToken });
  assert.equal(inbox.status, 200, inbox.raw);
  const item = inbox.body.items.find((row: { request_id: string }) => row.request_id === view.request_id);
  assert.deepEqual(item.choices, choices);
  assert.equal(item.multi_select, true);
  assert.deepEqual(item.source, ask.source);

  const pending = await env.call({ ...creds, request_id: view.request_id });
  assert.equal(pending.status, 200, pending.raw);
  assert.equal(pending.body.data.status, "pending");

  // The owner answers directly with {choice_ids, answer}.
  const answerPath = `${env.base}/delegates/inbox/questions/${view.request_id}`;
  const badChoice = await request(env.origin, answerPath, { method: "POST", token: env.desktop.accessToken, body: { choice_ids: ["nope"] } });
  assert.equal(badChoice.status, 400, badChoice.raw);
  assert.equal(badChoice.body.code, "invalid_choice");
  const answered = await request(env.origin, answerPath, { method: "POST", token: env.desktop.accessToken,
    body: { choice_ids: ["next", "main"], answer: "after the freeze" } });
  assert.equal(answered.status, 200, answered.raw);
  assert.deepEqual(answered.body.choice_ids, ["main", "next"]);
  assert.equal(answered.body.answer, "Use main, Use next, after the freeze");

  const polled = await env.call({ ...creds, request_id: view.request_id });
  assert.equal(polled.body.data.status, "answered");
  assert.deepEqual(polled.body.data.choice_ids, ["main", "next"]);
  assert.equal(polled.body.data.choice_id, "main");
  assert.equal(polled.body.data.other, "after the freeze");
  assert.equal(polled.body.data.answer, "Use main, Use next, after the freeze");

  // Cancel is the requester's own; a later read is 410.
  const second = await env.call({ ...creds, question: "Ship it?", severity: "normal", idempotency_key: "desktop-q3",
    choices: [{ id: "yes", label: "Yes" }, { id: "no", label: "No" }] });
  const cancelled = await env.call({ ...creds, request_id: second.body.data.request_id, cancel: true });
  assert.equal(cancelled.status, 200, cancelled.raw);
  assert.equal(cancelled.body.data.status, "cancelled");
  assert.equal((await env.call({ ...creds, request_id: second.body.data.request_id, cancel: true })).status, 409);
  const gone = await env.call({ ...creds, request_id: second.body.data.request_id });
  assert.equal(gone.status, 410, gone.raw);
  assert.equal(gone.body.error.code, "question_cancelled");
});

test("owner-question socket refuses another person's agent, a wrong token and a non-Desktop credential", async t => {
  const env = await setup(t);
  const agent = await env.desktopIdentity("relay-coder");
  const bobId = await env.addMember("bob@acme.test");
  const bobsAgent = await env.desktopIdentity("bob-session", bobId);
  const ask = { question: "Which branch?", severity: "urgent", idempotency_key: "k1" };

  const notMine = await env.call({ agent_id: bobsAgent.id, agent_token: bobsAgent.token, ...ask });
  assert.equal(notMine.status, 403, notMine.raw);
  assert.deepEqual(notMine.body, { error: { code: "invalid_agent", message: "The agent credential does not match this workspace and agent." } });
  assert.equal((await env.call({ agent_id: agent.id, agent_token: "at_wrong_token_value", ...ask })).status, 403);
  assert.equal((await env.call({ agent_id: agent.id, agent_token: agent.token, ...ask }, await env.deviceLogin())).status, 403);
  const anonymous = await env.call({ agent_id: agent.id, agent_token: agent.token, ...ask }, "");
  assert.equal(anonymous.status, 401);
  assert.equal(anonymous.body.error.code, "unauthorized");
  const cliRefusal = await env.call({ agent_id: agent.id, agent_token: agent.token, ...ask }, await env.deviceLogin());
  assert.equal(cliRefusal.body.error.code, "forbidden");
  const unknownField = await env.call({ agent_id: agent.id, agent_token: agent.token, ...ask, owner_user_id: bobId });
  assert.equal(unknownField.status, 400, unknownField.raw);
  assert.equal((await env.call(undefined, env.desktop.accessToken, "GET")).status, 405);

  // Bob's question is invisible to the owner's agent.
  const bobDesktop = await env.desktopSignIn({ hostName: "bob-box", userId: bobId });
  const bobs = await env.call({ agent_id: bobsAgent.id, agent_token: bobsAgent.token, ...ask }, bobDesktop.accessToken);
  assert.equal(bobs.status, 200, bobs.raw);
  const read = await env.call({ agent_id: agent.id, agent_token: agent.token, request_id: bobs.body.data.request_id });
  assert.equal(read.status, 404, read.raw);
  const cancel = await env.call({ agent_id: agent.id, agent_token: agent.token, request_id: bobs.body.data.request_id, cancel: true });
  assert.equal(cancel.status, 404, cancel.raw);
  // The old owner-inbox/questions paths are not served.
  assert.equal((await request(env.origin, `/cloud${env.base}/owner-inbox/questions`, { method: "POST", token: env.desktop.accessToken,
    body: { agent_id: agent.id, agent_token: agent.token, ...ask } })).status, 404);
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

test("owner-question socket works on a gate-only install, proven by relaygate whoami", async t => {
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
    return { agent_id: agentId, agent_token: `rg_${name}` };
  };
  const mine = await identity("gate-coder", "rga_coder", env.ownerId);
  const bobs = await identity("bob-coder", "rga_bob", bobId);
  const ask = { question: "Ship it?", severity: "urgent", idempotency_key: "gate-1",
    choices: [{ id: "yes", label: "Yes" }, { id: "no", label: "No" }] };

  const created = await env.call({ ...mine, ...ask });
  assert.equal(created.status, 200, created.raw);
  assert.deepEqual(created.body.data.requester, { agent_id: "rga_coder", name: "gate-coder" });
  const read = await env.call({ ...mine, request_id: created.body.data.request_id });
  assert.equal(read.status, 200, read.raw);
  assert.deepEqual(read.body.data.choices, ask.choices);

  // Another person's identity, a token for another agent, an unknown token, and a whoami naming another user are refused alike.
  assert.equal((await env.call({ ...bobs, ...ask })).status, 403);
  assert.equal((await env.call({ ...mine, agent_token: bobs.agent_token, ...ask })).status, 403);
  assert.equal((await env.call({ ...mine, agent_token: "rg_unknown", ...ask })).status, 403);
  tokens.set(mine.agent_token, { agent_id: "rga_coder", name: "gate-coder", user_id: bobId });
  assert.equal((await env.call({ ...mine, ...ask })).status, 403);
  tokens.set(mine.agent_token, { agent_id: "rga_coder", name: "gate-coder" });
  // An outage is 503, not a refusal.
  state.mode = "unavailable";
  const down = await env.call({ ...mine, ...ask });
  assert.equal(down.status, 503, down.raw);
  assert.equal(down.body.error.code, "unavailable");
  state.mode = "ok";
  const cancelled = await env.call({ ...mine, request_id: created.body.data.request_id, cancel: true });
  assert.equal(cancelled.status, 200, cancelled.raw);
  assert.equal(cancelled.body.data.status, "cancelled");
});
