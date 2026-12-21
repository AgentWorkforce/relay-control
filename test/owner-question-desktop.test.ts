import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { encryptSecret } from "../src/crypto.js";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";

const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };

async function setup(t: TestContext) {
  const env = await copilotDesktopSetup(t);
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
    request(env.origin, `${base}/messaging/owner-questions${path}`, { method: "POST", token, body });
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
    choices, multi_select: true, allow_other: true, source: { kind: "session", agent_name: "relay-coder", repository: "acme/web" } };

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
  assert.equal(Object.hasOwn(pending.body, "choice_ids"), false);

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
  assert.equal(answered.body.answer, "Use main\nUse next\nafter the freeze");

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
  const anonymous = await request(env.origin, `${env.base}/messaging/owner-questions`, { method: "POST",
    body: { requester_agent_id: agent.id, requester_token: agent.token, ...ask } });
  assert.equal(anonymous.status, 401, anonymous.raw);
  const unknownField = await env.call("", { requester_agent_id: agent.id, requester_token: agent.token, ...ask, owner_user_id: bobId });
  assert.equal(unknownField.status, 400, unknownField.raw);
  assert.equal((await request(env.origin, `${env.base}/messaging/owner-questions`, { token: env.desktop.accessToken })).status, 405);

  // Bob's own question is invisible to the owner's agent, and vice versa.
  const bobDesktop = await env.desktopSignIn({ hostName: "bob-box", userId: bobId });
  const bobs = await env.call("", { requester_agent_id: bobsAgent.id, requester_token: bobsAgent.token, ...ask }, bobDesktop.accessToken);
  assert.equal(bobs.status, 200, bobs.raw);
  const read = await env.call(`/${bobs.body.request_id}/read`, { requester_agent_id: agent.id, requester_token: agent.token });
  assert.equal(read.status, 404, read.raw);
  const malformed = await env.call("/huq_bad!/read", { requester_agent_id: agent.id, requester_token: agent.token });
  assert.equal(malformed.status, 404, malformed.raw);
});
