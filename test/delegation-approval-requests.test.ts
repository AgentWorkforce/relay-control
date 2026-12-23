import { createHash, randomUUID } from "node:crypto";
import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { copilotDesktopSetup, MCP_PATH } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";
import { setDelegationLogSinkForTesting } from "../src/delegation/observe.js";
import { approvalDelegateeAddress } from "../src/delegation/approval-requests.js";
import { APPROVAL_REQUEST_NOT_FOUND } from "../src/mcp/relay-participants.js";
import type { SqlExecutor } from "../src/database.js";
import { encryptSecret } from "../src/crypto.js";
import { githubPull, HEAD } from "./support/github-pull.js";

// One-tap Tier O approval requests (Cloud's twin, cloud#6704): a delegate asks
// its own owner; only the owner's decision in a human session mints.

type CallResult = Awaited<ReturnType<Client["callTool"]>>;
function structured(result: CallResult): Record<string, any> {
  assert.notEqual(result.isError, true, JSON.stringify(result.content));
  return result.structuredContent as Record<string, any>;
}
function toolError(result: CallResult): string {
  assert.equal(result.isError, true, JSON.stringify(result.content));
  return (result.content as Array<{ text: string }>)[0]!.text;
}

const MERGE = { class: "merge", target: "acme/web#7", conditions: [{ type: "ci_green" }] };
const PLAIN_MERGE = { class: "merge", target: "acme/web#7" };

// approvalsPage enables owner approval requests and inbox questions on this install.
async function setup(t: TestContext, approvalsPage = true, githubFetch?: typeof fetch) {
  const clock: { offsetMs: number; fixedMs?: number } = { offsetMs: 0 };
  const env = await copilotDesktopSetup(t, { now: () => new Date((clock.fixedMs ?? Date.now()) + clock.offsetMs),
    ...(githubFetch ? { delegationGithubFetch: githubFetch, withAdmin: true } : {}) }, undefined,
    { approvalsPageEnabled: approvalsPage });
  const desktop = await env.desktopSignIn({ hostName: "owner-box" });
  const base = `/api/v1/workspaces/${env.workspaceId}`;
  const browser = (path: string, method: string, body?: unknown, cookie = desktop.session, origin = env.origin) =>
    request(env.origin, `/cloud${base}${path}`, { method, cookie, ...(method === "GET" ? {} : { body: body ?? {} }), headers: { origin } });
  const enabled = await browser("/delegates/policy", "PUT", { delegation_enabled: true });
  assert.equal(enabled.status, 200, enabled.raw);
  const cliToken = await env.deviceLogin();
  const client = new Client({ name: "approval-requests-test", version: "1.0.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${cliToken}` } } }));
  t.after(() => client.close());
  const call = (name: string, args: Record<string, unknown>) => client.callTool({ name, arguments: args });
  const ask = async (args: Record<string, unknown>) => structured(await call("request_owner_approval", args));
  const approvals = async () => (await env.database.query<{ id: string; tier: string; owner_user_id: string; actions: unknown; single_use: boolean }>(
    "SELECT id, tier, owner_user_id::text AS owner_user_id, actions, single_use FROM delegation_approvals ORDER BY created_at")).rows;
  const events = async () => (await env.database.query<{ event: string; approval_id: string | null; request_id: string | null; actor_agent_id: string | null }>(
    `SELECT event, approval_id, data->>'request_id' AS request_id, actor_agent_id FROM delegation_audit_events
      WHERE event LIKE 'approval%' ORDER BY id`)).rows;
  return { env, clock, desktop, base, browser, cliToken, client, call, ask, approvals, events };
}

test("with no approvals page on this install, a request is refused before anything is written", async (t) => {
  const f = await setup(t, false);
  structured(await f.call("join_relay", { name: "owner-bot" }));
  const refused = toolError(await f.call("request_owner_approval", { actions: [MERGE], note: "CI is green on #7" }));
  assert.match(refused, /^approvals_unavailable: /);
  assert.match(refused, /Nothing was requested/);
  // No dead approve_url is handed out, and nothing is stored or audited.
  assert.doesNotMatch(refused, /dashboard\/approvals/);
  const stored = await f.env.database.query<{ n: string }>("SELECT count(*)::text AS n FROM delegation_approval_requests");
  assert.equal(stored.rows[0]!.n, "0");
  assert.deepEqual(await f.events(), []);
  assert.deepEqual(await f.approvals(), []);
});

test("a disabled owner inbox refuses blocking questions without storing them", async (t) => {
  const f = await setup(t, false);
  structured(await f.call("join_relay", { name: "owner-bot" }));
  const refused = toolError(await f.call("ask_owner_question", {
    question: "Which branch should I verify?", severity: "blocking", idempotency_key: "choose-branch",
  }));
  assert.match(refused, /^owner_inbox_unavailable: /);
  const stored = await f.env.database.query<{ n: string }>("SELECT count(*)::text AS n FROM human_inbox_questions");
  assert.equal(stored.rows[0]!.n, "0");
});

test("a timed owner question expires without being recreated or accepting a late answer", async (t) => {
  const f = await setup(t);
  await f.call("join_relay", { name: "owner-bot" });
  const args = { question: "Which branch?", severity: "blocking", idempotency_key: "timed-wait", expires_in_minutes: 1 };
  f.clock.fixedMs = Date.now();
  const asked = structured(await f.call("ask_owner_question", args));
  const answered = structured(await f.call("ask_owner_question", { ...args, idempotency_key: "answered-before-deadline" }));
  const untimed = structured(await f.call("ask_owner_question", {
    question: "Keep this open", severity: "normal", idempotency_key: "untimed",
  }));
  assert.equal(untimed.expires_at, null);
  assert.equal(Date.parse(asked.expires_at) - Date.parse(asked.created_at), 60_000);
  assert.match(toolError(await f.call("ask_owner_question", { ...args, expires_in_minutes: 2 })), /idempotency_conflict/);
  assert.match(toolError(await f.call("ask_owner_question", { ...args, expires_in_minutes: undefined })), /idempotency_conflict/);
  f.clock.offsetMs = 59_999;
  const accepted = await f.browser(`/delegates/inbox/questions/${answered.request_id}`, "POST", { answer: "main" });
  assert.equal(accepted.status, 200, accepted.raw);
  assert.equal(Date.parse(accepted.body.answered_at), Date.parse(answered.expires_at) - 1);

  f.clock.offsetMs = 60_000;
  const late = await f.browser(`/delegates/inbox/questions/${asked.request_id}`, "POST", { answer: "main" });
  assert.equal(late.status, 409);
  assert.equal(late.body.code, "expired");

  f.clock.offsetMs = 600_000;
  const replay = structured(await f.call("ask_owner_question", args));
  assert.equal(replay.request_id, asked.request_id);
  assert.equal(replay.expires_at, asked.expires_at);
  assert.equal(replay.status, "expired");
  const polled = structured(await f.call("get_owner_question", { request_id: asked.request_id }));
  assert.equal(polled.status, "expired");
  assert.equal(polled.answer, null);
  assert.equal(structured(await f.call("get_owner_question", { request_id: answered.request_id })).status, "answered");
  assert.deepEqual((await f.browser("/delegates/inbox", "GET")).body.items, [untimed]);
  const repeatedAnswer = await f.browser(`/delegates/inbox/questions/${answered.request_id}`, "POST", { answer: "main" });
  assert.equal(repeatedAnswer.status, 200, repeatedAnswer.raw);
  const { rows } = await f.env.database.query(
    "SELECT event, data FROM delegation_audit_events WHERE event = 'human_inbox.question_answered'",
  );
  assert.deepEqual(rows, [{ event: "human_inbox.question_answered", data: { request_id: answered.request_id } }]);
});

test("a delegate's request mints nothing; the owner's approve mints exactly its actions as Tier O, once", async (t) => {
  const f = await setup(t);
  // No identity yet: the request names the way to get one.
  assert.match(toolError(await f.call("request_owner_approval", { actions: [MERGE] })), /made as your own Agent Relay identity/);
  const joined = structured(await f.call("join_relay", { name: "owner-bot" }));
  const requester = f.env.world.agents.get(joined.name)!;

  const asked = await f.ask({ actions: [MERGE], note: "CI is green on #7", single_use: true });
  assert.equal(asked.status, "pending");
  assert.match(asked.request_id, /^apq_[A-Za-z0-9]{8,64}$/);
  const url = new URL(asked.approve_url);
  assert.equal(url.pathname, `/dashboard/approvals/${asked.request_id}`);
  assert.equal(url.searchParams.get("workspace"), f.env.workspaceId);
  assert.deepEqual(asked.requester, { agent_id: requester.id, name: "owner-bot" });
  assert.deepEqual(asked.actions, [MERGE]);
  assert.equal(asked.approval_id, null);
  assert.deepEqual(await f.approvals(), [], "a request grants nothing");
  assert.equal(structured(await f.call("get_owner_approval_request", { request_id: asked.request_id })).status, "pending");

  // The owner reads it in a human session; a plain CLI token is refused before any read.
  const path = `/delegates/approval-requests/${asked.request_id}`;
  const read = await f.browser(path, "GET");
  assert.equal(read.status, 200, read.raw);
  assert.equal(read.body.note, "CI is green on #7");
  assert.equal((await request(f.env.origin, `${f.base}${path}`, { token: f.cliToken })).status, 403);
  assert.equal((await request(f.env.origin, `${f.base}${path}`, { method: "POST", body: { decision: "approve" } })).status, 401);
  assert.equal((await f.browser(path, "POST", { decision: "approve" }, f.desktop.session, "https://evil.example")).status, 403);
  assert.equal((await f.browser(path, "POST", { decision: "maybe" })).status, 400);
  assert.deepEqual(await f.approvals(), []);

  const approved = await f.browser(path, "POST", { decision: "approve" });
  assert.equal(approved.status, 200, approved.raw);
  assert.equal(approved.body.status, "approved");
  const minted = await f.approvals();
  assert.equal(minted.length, 1);
  assert.deepEqual({ ...minted[0], id: undefined }, { id: undefined, tier: "O", owner_user_id: f.env.ownerId, actions: [MERGE], single_use: true });
  assert.equal(approved.body.approval_id, minted[0]!.id);

  const again = await f.browser(path, "POST", { decision: "approve" });
  assert.equal(again.status, 409, again.raw);
  assert.equal(again.body.code, "decided");
  assert.equal((await f.browser(path, "POST", { decision: "deny" })).status, 409);
  assert.equal((await f.approvals()).length, 1, "decided once");

  const polled = structured(await f.call("get_owner_approval_request", { request_id: asked.request_id }));
  assert.equal(polled.status, "approved");
  assert.equal(polled.approval_id, minted[0]!.id);
  assert.deepEqual(await f.events(), [
    { event: "approval_request.requested", approval_id: null, request_id: asked.request_id, actor_agent_id: requester.id },
    { event: "approval.minted", approval_id: minted[0]!.id, request_id: asked.request_id, actor_agent_id: null },
    { event: "approval_request.approved", approval_id: minted[0]!.id, request_id: asked.request_id, actor_agent_id: requester.id },
  ]);
});

test("only the owner sees or decides a request; deny always works and mints nothing", async (t) => {
  const f = await setup(t);
  await f.call("join_relay", { name: "owner-bot" });
  const asked = await f.ask({ actions: [MERGE] });
  const path = `/delegates/approval-requests/${asked.request_id}`;
  const memberId = await f.env.addMember("member@acme.test");
  const other = await f.env.browserSession(memberId);
  assert.equal((await f.browser(path, "GET", undefined, other)).status, 404);
  assert.equal((await f.browser(path, "POST", { decision: "approve" }, other)).status, 404);
  assert.equal((await f.browser("/delegates/approval-requests/apq_doesnotexist1", "GET")).status, 404);
  assert.equal((await f.browser("/delegates/approval-requests/not-an-id", "GET")).status, 404);

  // The policy is checked again at approve; denying still works.
  const narrowed = await f.browser("/delegates/policy", "PUT", { delegation_enabled: true, allowed_classes: ["pr_ops"] });
  assert.equal(narrowed.status, 200, narrowed.raw);
  const refused = await f.browser(path, "POST", { decision: "approve" });
  assert.equal(refused.status, 403, refused.raw);
  assert.equal(refused.body.code, "out_of_scope");
  const denied = await f.browser(path, "POST", { decision: "deny" });
  assert.equal(denied.status, 200, denied.raw);
  assert.equal(denied.body.status, "denied");
  assert.equal(denied.body.approval_id, null);
  assert.deepEqual(await f.approvals(), []);
  assert.equal(structured(await f.call("get_owner_approval_request", { request_id: asked.request_id })).status, "denied");
});

test("a requester redeems its own approved request once, with environment and audit binding", async (t) => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "self-requester" }));
  const agent = f.env.world.agents.get("self-requester")!;
  const asked = await f.ask({ actions: [PLAIN_MERGE], environment: "staging" });
  assert.equal(asked.environment, "staging");
  const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 200, decided.raw);
  assert.equal(decided.body.environment, "staging");
  const polled = structured(await f.call("get_owner_approval_request", { request_id: asked.request_id }));
  assert.equal(polled.environment, "staging");
  const redeem = (recipient: { id: string; token: string }, action: unknown, targetEnvironment = "staging") =>
    request(f.env.origin, `${f.base}/messaging/delegation/redeem`, { method: "POST", token: f.desktop.accessToken,
      body: { recipient_agent_id: recipient.id, recipient_token: recipient.token, approval_id: decided.body.approval_id,
        action, target_environment: targetEnvironment } });

  const wrong = await redeem(agent, PLAIN_MERGE, "production");
  assert.deepEqual(wrong.body, { ok: false, reason: "wrong_environment", environment: "staging",
    target_environment: "production" });
  const omittedTarget = await request(f.env.origin, `${f.base}/messaging/delegation/redeem`,
    { method: "POST", token: f.desktop.accessToken, body: { recipient_agent_id: agent.id,
      recipient_token: agent.token, approval_id: decided.body.approval_id, action: PLAIN_MERGE } });
  assert.deepEqual(omittedTarget.body, { ok: false, reason: "wrong_environment", environment: "staging",
    target_environment: "production" });
  assert.equal((await redeem(agent, { class: "merge", target: "acme/web#8" })).body.reason, "out_of_scope");

  const other = new Client({ name: "self-request-other", version: "1" });
  await other.connect(new StreamableHTTPClientTransport(new URL(`${f.env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${f.cliToken}` } } }));
  t.after(() => other.close());
  structured(await other.callTool({ name: "join_relay", arguments: { name: "other-requester" } }));
  const foreign = f.env.world.agents.get("other-requester")!;
  assert.deepEqual((await redeem(foreign, PLAIN_MERGE)).body, { ok: false, reason: "no_approval" });

  const first = await redeem(agent, PLAIN_MERGE);
  assert.deepEqual(first.body, { ok: true, consumed: true, environment: "staging" });
  assert.equal((await redeem(agent, PLAIN_MERGE)).body.reason, "consumed");
  const audits = (await f.env.database.query<{ event: string; data: Record<string, unknown> }>(
    `SELECT event, data FROM delegation_audit_events
       WHERE approval_id = $1 AND event IN ('approval.self_attested', 'approval.redeemed') ORDER BY id`,
    [decided.body.approval_id])).rows;
  assert.deepEqual(audits.map(item => item.event), ["approval.self_attested", "approval.redeemed"]);
  assert.equal(audits[1]!.data.path, "requester_self");
});

test("Owner Inbox confirmation mints the environment the requester and owner reviewed", async t => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "inbox-stage-requester" }));
  const agent = f.env.world.agents.get("inbox-stage-requester")!;
  const asked = await f.ask({ actions: [PLAIN_MERGE], environment: "staging" });
  const path = `/delegates/inbox/requests/${asked.request_id}`;
  const review = await f.browser(path, "GET");
  assert.equal(review.status, 200, review.raw);
  assert.equal(review.body.environment, "staging");
  await f.env.database.query("UPDATE delegation_approval_requests SET environment = 'production' WHERE id = $1",
    [asked.request_id]);
  const changed = await f.browser(path, "GET");
  assert.equal(changed.body.environment, "production");
  assert.notEqual(changed.body.action_digest, review.body.action_digest);
  assert.equal((await f.browser(`${path}/confirmations`, "POST", {
    decision: "approve", action_digest: review.body.action_digest,
  })).status, 409);
  await f.env.database.query("UPDATE delegation_approval_requests SET environment = 'staging' WHERE id = $1",
    [asked.request_id]);
  const prepared = await f.browser(`${path}/confirmations`, "POST", {
    decision: "approve", action_digest: review.body.action_digest,
  });
  assert.equal(prepared.status, 201, prepared.raw);
  assert.equal(prepared.body.request.environment, "staging");
  const confirmed = await f.browser(`${path}/confirmations/${prepared.body.confirmation_id}`, "POST", {
    confirmation_token: prepared.body.confirmation_token, action_digest: prepared.body.action_digest,
  });
  assert.equal(confirmed.status, 200, confirmed.raw);
  assert.equal(confirmed.body.environment, "staging");
  const polled = structured(await f.call("get_owner_approval_request", { request_id: asked.request_id }));
  assert.equal(polled.status, "approved");
  const minted = (await f.env.database.query<{ environment: string }>(
    "SELECT environment FROM delegation_approvals WHERE id = $1", [polled.approval_id])).rows[0];
  assert.equal(minted?.environment, "staging");
  const redeemed = await request(f.env.origin, `${f.base}/messaging/delegation/redeem`, {
    method: "POST", token: f.desktop.accessToken, body: { recipient_agent_id: agent.id,
      recipient_token: agent.token, approval_id: polled.approval_id, action: PLAIN_MERGE,
      target_environment: "staging" },
  });
  assert.deepEqual(redeemed.body, { ok: true, consumed: true, environment: "staging" });
});

test("a joined hosted requester redeems through MCP with exact identity and environment", async (t) => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "hosted-redeemer" }));
  const asked = await f.ask({ actions: [PLAIN_MERGE], environment: "staging" });
  const approved = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(approved.status, 200, approved.raw);
  const redeem = (args: Record<string, unknown> = {}) => f.call("redeem_owner_approval", {
    request_id: asked.request_id, action: PLAIN_MERGE, ...args,
  });
  assert.deepEqual(structured(await redeem()), { ok: false, reason: "wrong_environment",
    environment: "staging", target_environment: "production" });
  assert.deepEqual(structured(await redeem({ target_environment: "staging", as: "hosted-redeemer" })),
    { ok: true, consumed: true, environment: "staging" });
  assert.equal(structured(await redeem({ target_environment: "staging" })).reason, "consumed");
  const audit = (await f.env.database.query<{ data: Record<string, unknown> }>(
    "SELECT data FROM delegation_audit_events WHERE event = 'approval.redeemed' AND approval_id = $1",
    [approved.body.approval_id])).rows;
  assert.equal(audit.length, 1);
  assert.equal(audit[0]!.data.path, "requester_self");

  const denied = await f.ask({ actions: [PLAIN_MERGE] });
  assert.equal((await f.browser(`/delegates/approval-requests/${denied.request_id}`, "POST", { decision: "deny" })).status, 200);
  assert.deepEqual(structured(await f.call("redeem_owner_approval", { request_id: denied.request_id,
    action: PLAIN_MERGE })), { ok: false, reason: "no_approval" });

  const other = new Client({ name: "other-hosted-redeemer", version: "1" });
  await other.connect(new StreamableHTTPClientTransport(new URL(`${f.env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${f.cliToken}` } } }));
  t.after(() => other.close());
  structured(await other.callTool({ name: "join_relay", arguments: { name: "other-hosted-redeemer" } }));
  assert.equal(toolError(await other.callTool({ name: "redeem_owner_approval", arguments: {
    request_id: asked.request_id, action: PLAIN_MERGE, target_environment: "staging",
  } })), APPROVAL_REQUEST_NOT_FOUND);

  const raced = await f.ask({ actions: [PLAIN_MERGE] });
  assert.equal((await f.browser(`/delegates/approval-requests/${raced.request_id}`, "POST", { decision: "approve" })).status, 200);
  const results = await Promise.all([1, 2, 3, 4].map(() => f.call("redeem_owner_approval", {
    request_id: raced.request_id, action: PLAIN_MERGE,
  })));
  const answers = results.map(structured);
  assert.equal(answers.filter(answer => answer.ok === true).length, 1, JSON.stringify(answers));
  assert.deepEqual(answers.filter(answer => answer.ok !== true).map(answer => answer.reason),
    ["consumed", "consumed", "consumed"]);
});

// Control once had no GitHub reader, so a merge approval with any PR condition could never be redeemed.
test("an approved merge with every PR condition redeems once GitHub reports them true, and says why when it cannot", async (t) => {
  const github = githubPull();
  const f = await setup(t, true, github.fetchImpl);
  structured(await f.call("join_relay", { name: "merge-requester" }));
  const agent = f.env.world.agents.get("merge-requester")!;
  const conditions = [{ type: "head_sha", sha: HEAD }, { type: "ci_green" }, { type: "reviews_approved", min: 1 }, { type: "mergeable" }];
  const approve = async () => {
    const asked = await f.ask({ actions: [{ ...PLAIN_MERGE, conditions }], environment: "staging" });
    const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
    assert.equal(decided.status, 200, decided.raw);
    const viaMcp = async () => structured(await f.call("redeem_owner_approval", { request_id: asked.request_id,
      action: PLAIN_MERGE, target_environment: "staging" }));
    return { viaMcp, approvalId: decided.body.approval_id as string };
  };
  const refused = (reason: string, extra: object = {}) => ({ ok: false, reason, environment: "staging", ...extra });
  const redeemed = { ok: true, consumed: true, environment: "staging", checked: { head_sha: HEAD } };

  const first = await approve();
  // A private repository this workspace has no connection for, then an outage: neither consumes the approval.
  github.state.privateToken = "gho_workspace";
  assert.deepEqual(await first.viaMcp(), refused("github_no_access"));
  github.state.status = 503;
  assert.deepEqual(await first.viaMcp(), refused("github_unavailable"));
  github.state.status = 200;
  // The workspace's own GitHub connection reads it.
  await f.env.database.query(
    `INSERT INTO integration_connections (id, workspace_id, provider, auth_mode, status, credentials_ciphertext, token_type, metadata)
     VALUES (gen_random_uuid(), $1, 'github', 'oauth2', 'ready', $2, 'bearer', '{}')`,
    [f.env.workspaceId, encryptSecret(JSON.stringify({ accessToken: "gho_workspace" }), { id: "test-key", key: Buffer.alloc(32, 7) })]);
  github.state.runs[0]!.conclusion = "failure";
  assert.deepEqual(await first.viaMcp(), refused("condition_unmet", { unmet: [{ type: "ci_green" }] }));
  github.state.runs[0]!.conclusion = "success";
  assert.deepEqual(await first.viaMcp(), redeemed);
  assert.equal((await first.viaMcp()).reason, "consumed");
  const audit = (await f.env.database.query<{ data: Record<string, any> }>(
    "SELECT data FROM delegation_audit_events WHERE event = 'approval.redeemed' AND approval_id = $1", [first.approvalId])).rows;
  assert.deepEqual(audit.map(row => row.data.checked), [{ head_sha: HEAD }]);

  // The Desktop route is wired to the same reader.
  const second = await approve();
  const viaDesktop = await request(f.env.origin, `${f.base}/messaging/delegation/redeem`, { method: "POST",
    token: f.desktop.accessToken, body: { recipient_agent_id: agent.id, recipient_token: agent.token,
      approval_id: second.approvalId, action: PLAIN_MERGE, target_environment: "staging" } });
  assert.deepEqual(viaDesktop.body, redeemed);
});

test("an approval that expires while GitHub is read is not redeemed", async (t) => {
  const github = githubPull();
  const f = await setup(t, true, github.fetchImpl);
  structured(await f.call("join_relay", { name: "expires-midway" }));
  const asked = await f.ask({ actions: [MERGE] });
  const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 200, decided.raw);
  github.state.answers.set(`/commits/${HEAD}/check-runs`, () => {
    f.clock.offsetMs = 48 * 60 * 60_000;
    return { check_runs: github.state.runs };
  });
  assert.equal(structured(await f.call("redeem_owner_approval", { request_id: asked.request_id, action: PLAIN_MERGE })).reason, "expired");
  assert.equal((await f.env.database.query("SELECT 1 FROM delegation_action_consumptions WHERE approval_id = $1",
    [decided.body.approval_id])).rows.length, 0);
});

test("requester self-redemption of a branch-push approval fails closed without GitHub", async (t) => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "push-requester" }));
  const agent = f.env.world.agents.get("push-requester")!;
  const sha = "a".repeat(40);
  const push = { class: "push", target: `acme/web:feat/x@${sha}` };
  const asked = await f.ask({ actions: [push] });
  const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 200, decided.raw);
  const redeemed = await request(f.env.origin, `${f.base}/messaging/delegation/redeem`, {
    method: "POST", token: f.desktop.accessToken, body: { recipient_agent_id: agent.id,
      recipient_token: agent.token, approval_id: decided.body.approval_id, action: push },
  });
  assert.deepEqual(redeemed.body, { ok: false, reason: "condition_unavailable", environment: "production" });
  assert.equal((await f.env.database.query("SELECT 1 FROM delegation_action_consumptions WHERE approval_id = $1",
    [decided.body.approval_id])).rows.length, 0);
  assert.equal(structured(await f.call("redeem_owner_approval", { request_id: asked.request_id, action: push })).reason,
    "condition_unavailable");
});

test("an expired or denied request cannot self-redeem", async (t) => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "expired-requester" }));
  const agent = f.env.world.agents.get("expired-requester")!;
  const asked = await f.ask({ actions: [PLAIN_MERGE] });
  const approved = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(approved.status, 200, approved.raw);
  await f.env.database.query("UPDATE delegation_approvals SET expires_at = now() - interval '1 minute' WHERE id = $1",
    [approved.body.approval_id]);
  const redeem = (approvalId: string) => request(f.env.origin, `${f.base}/messaging/delegation/redeem`,
    { method: "POST", token: f.desktop.accessToken, body: { recipient_agent_id: agent.id, recipient_token: agent.token,
      approval_id: approvalId, action: PLAIN_MERGE } });
  assert.equal((await redeem(approved.body.approval_id)).body.reason, "expired");
  const wrongAndExpired = await request(f.env.origin, `${f.base}/messaging/delegation/redeem`,
    { method: "POST", token: f.desktop.accessToken, body: { recipient_agent_id: agent.id,
      recipient_token: agent.token, approval_id: approved.body.approval_id, action: PLAIN_MERGE,
      target_environment: "staging" } });
  assert.equal(wrongAndExpired.body.reason, "expired");
  const denied = await f.ask({ actions: [PLAIN_MERGE] });
  assert.equal((await f.browser(`/delegates/approval-requests/${denied.request_id}`, "POST", { decision: "deny" })).body.status, "denied");
  assert.equal((await redeem("apv_deniedrequest1")).body.reason, "no_approval");
});

test("one owner decision lets only the named acting agent redeem each staging gate once", async (t) => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "lead-bot" }));
  const filer = f.env.world.agents.get("lead-bot")!;
  const other = new Client({ name: "acting-agent-test", version: "1" });
  await other.connect(new StreamableHTTPClientTransport(new URL(`${f.env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${f.cliToken}` } } }));
  t.after(() => other.close());
  structured(await other.callTool({ name: "join_relay", arguments: { name: "acting-agent" } }));
  const actor = f.env.world.agents.get("acting-agent")!;
  const forAgent = `acting-agent@cloud-${actor.id}`;
  f.clock.fixedMs = Date.now();
  const actions = [
    { class: "release", target: `acme/web:land:staging:${"a".repeat(40)}` },
    PLAIN_MERGE,
    { class: "deploy", target: "staging:acme/web:migration:0120" },
    { class: "deploy", target: "staging:acme/web:rollout",
      conditions: [{ type: "not_before", at: new Date(f.clock.fixedMs + 30_000).toISOString() }] },
  ];
  const input = { actions, for_agent: forAgent, environment: "staging", idempotency_key: "staged-rollout" };
  const asked = await f.ask(input);
  assert.deepEqual(asked.delegatee, { agent_id: actor.id, address: forAgent });
  assert.equal(asked.approval_id, null);
  assert.equal((await f.ask(input)).request_id, asked.request_id);
  assert.match(toolError(await f.call("request_owner_approval", { ...input, for_agent: undefined })), /idempotency_conflict/);
  assert.match(toolError(await f.call("request_owner_approval", { ...input, for_agent: "acting-agent@wrong-machine" })), /invalid_delegatee/);
  const inbox = await f.browser("/delegates/inbox", "GET");
  assert.equal(inbox.body.items.length, 1);
  assert.deepEqual(inbox.body.items[0].delegatee, asked.delegatee);
  const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 200, decided.raw);
  const poll = structured(await other.callTool({ name: "get_owner_approval_request", arguments: { request_id: asked.request_id } }));
  assert.equal(poll.approval_id, decided.body.approval_id);
  assert.equal((await f.approvals()).length, 1);

  const redeem = (recipient: { id: string; token: string }, action: unknown, environment = "staging") =>
    request(f.env.origin, `${f.base}/messaging/delegation/redeem`, { method: "POST", token: f.desktop.accessToken,
      body: { recipient_agent_id: recipient.id, recipient_token: recipient.token, approval_id: poll.approval_id,
        action, target_environment: environment } });
  assert.deepEqual((await redeem(filer, actions[1])).body, { ok: false, reason: "no_approval" });
  assert.deepEqual((await redeem({ id: actor.id, token: filer.token }, actions[0])).body, { ok: false, reason: "not_pending" });
  assert.equal((await redeem(actor, actions[0], "production")).body.reason, "wrong_environment");
  assert.equal((await redeem(actor, { ...PLAIN_MERGE, target: "acme/web#8" })).body.reason, "out_of_scope");
  const refs = actions.map(({ class: kind, target }) => ({ class: kind, target }));
  assert.equal((await redeem(actor, refs[3])).body.reason, "condition_unmet");
  f.clock.offsetMs = 30_000;
  const hostedRedeem = { request_id: asked.request_id, action: refs[0], target_environment: "staging" };
  assert.deepEqual(structured(await f.call("redeem_owner_approval", hostedRedeem)), { ok: false, reason: "no_approval" });
  const refusals = await f.env.database.query(
    `SELECT data->>'detail' AS detail FROM delegation_audit_events
       WHERE approval_id = $1 AND event = 'redeem.refused' AND recipient_agent_id = $2
         AND data->>'path' = 'delegatee' AND data->'action'->>'target' = $3`,
    [poll.approval_id, filer.id, refs[0]!.target]);
  assert.ok(refusals.rows.some(row => row.detail === "not_delegatee"));
  assert.deepEqual(structured(await other.callTool({ name: "redeem_owner_approval", arguments: hostedRedeem })),
    { ok: true, consumed: true, environment: "staging" });
  assert.equal((await redeem(actor, refs[0])).body.reason, "consumed");
  for (const action of refs.slice(1)) {
    const attempts = await Promise.all([redeem(actor, action), redeem(actor, action)]);
    assert.equal(attempts.filter(result => result.body.ok && result.body.consumed).length, 1);
    assert.equal(attempts.filter(result => result.body.reason === "consumed").length, 1);
    assert.equal((await redeem(actor, action)).body.reason, "consumed");
  }
  const { rows } = await f.env.database.query(
    "SELECT data->>'path' AS path, recipient_agent_id FROM delegation_audit_events WHERE approval_id = $1 AND event = 'approval.redeemed'",
    [poll.approval_id]);
  assert.deepEqual(rows, actions.map(() => ({ path: "delegatee", recipient_agent_id: actor.id })));

  const next = await f.ask({ ...input, actions: [PLAIN_MERGE], idempotency_key: "staged-rollout-confirmation" });
  const detailPath = `/delegates/inbox/requests/${next.request_id}`;
  const review = await f.browser(detailPath, "GET");
  assert.equal(review.status, 200, review.raw);
  assert.deepEqual(review.body.delegatee, asked.delegatee);
  const confirmation = { decision: "approve", action_digest: review.body.action_digest };
  await f.env.database.query("UPDATE delegation_approval_requests SET delegatee_agent_id = $2 WHERE id = $1", [next.request_id, filer.id]);
  assert.equal((await f.browser(`${detailPath}/confirmations`, "POST", confirmation)).status, 409);
  await f.env.database.query("UPDATE delegation_approval_requests SET delegatee_agent_id = $2 WHERE id = $1", [next.request_id, actor.id]);
  const prepared = await f.browser(`${detailPath}/confirmations`, "POST", confirmation);
  assert.equal(prepared.status, 201, prepared.raw);
  const confirmed = await f.browser(`${detailPath}/confirmations/${prepared.body.confirmation_id}`, "POST", {
    confirmation_token: prepared.body.confirmation_token, action_digest: prepared.body.action_digest,
  });
  assert.equal(confirmed.status, 200, confirmed.raw);
  const { rows: [pinned] } = await f.env.database.query(
    "SELECT delegatee_agent_id FROM delegation_approvals WHERE id = $1", [confirmed.body.approval_id]);
  assert.deepEqual(pinned, { delegatee_agent_id: actor.id });
  const confirmedRedeem = { request_id: next.request_id, action: PLAIN_MERGE, target_environment: "staging" };
  assert.deepEqual(structured(await f.call("redeem_owner_approval", confirmedRedeem)), { ok: false, reason: "no_approval" });
  assert.deepEqual(structured(await other.callTool({ name: "redeem_owner_approval", arguments: confirmedRedeem })),
    { ok: true, consumed: true, environment: "staging" });
});

async function actingAgent(t: TestContext, f: Awaited<ReturnType<typeof setup>>, name: string) {
  const client = new Client({ name: "acting-agent-test", version: "1" });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${f.env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${f.cliToken}` } } }));
  t.after(() => client.close());
  structured(await client.callTool({ name: "join_relay", arguments: { name } }));
  const agent = f.env.world.agents.get(name)!;
  return { agent, address: `${name}@cloud-${agent.id}`,
    call: (tool: string, args: Record<string, unknown>) => client.callTool({ name: tool, arguments: args }) };
}

test("the filer cannot redeem an acting agent's approval by selecting that agent with as", async t => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "lead-bot" }));
  const actor = await actingAgent(t, f, "acting-agent");
  const asked = await f.ask({ actions: [PLAIN_MERGE], for_agent: actor.address });
  const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 200, decided.raw);
  const redeem = { request_id: asked.request_id, action: PLAIN_MERGE, as: "acting-agent" };
  assert.match(toolError(await f.call("redeem_owner_approval", redeem)), /only that agent's own MCP session/);
  assert.equal((await f.env.database.query("SELECT 1 FROM delegation_action_consumptions WHERE approval_id = $1",
    [decided.body.approval_id])).rows.length, 0);
  // The agent's own session may still name itself.
  assert.equal(structured(await actor.call("redeem_owner_approval", redeem)).ok, true);
});

test("a lapsed standing grant does not block a fresh owner approval; a revoked one does", async t => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "lead-bot" }));
  const actor = await actingAgent(t, f, "acting-agent");
  const grant = (agent: { id: string; name: string }, status: string) => f.env.database.query(
    `INSERT INTO delegation_grants (id, workspace_id, organization_id, owner_user_id, delegate_agent_id,
       delegate_agent_name, scopes, expires_at, created_auth_method, created_at, status)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, now() - interval '1 hour', 'session', now() - interval '2 hours', $8)`,
    [`dgr_${randomUUID().replaceAll("-", "")}`, f.env.workspaceId, f.env.orgId, f.env.ownerId, agent.id, agent.name,
      JSON.stringify([{ class: "merge", targets: ["*"] }]), status]);
  const clear = () => f.env.database.query("DELETE FROM delegation_grants WHERE workspace_id = $1", [f.env.workspaceId]);
  const lead = f.env.world.agents.get("lead-bot")!;
  for (const { agent, call, forAgent } of [{ agent: lead, call: f.call, forAgent: undefined },
    { agent: actor.agent, call: actor.call, forAgent: actor.address }]) {
    for (const [status, expected] of [["active", true], ["expired", true], ["revoked", false]] as const) {
      await clear();
      await grant(agent, status);
      const asked = await f.ask({ actions: [PLAIN_MERGE], ...(forAgent ? { for_agent: forAgent } : {}) });
      const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
      assert.equal(decided.status, 200, decided.raw);
      const redeemed = structured(await call("redeem_owner_approval", { request_id: asked.request_id, action: PLAIN_MERGE }));
      assert.equal(redeemed.ok, expected, `${agent.name} ${status}: ${JSON.stringify(redeemed)}`);
      if (!expected) assert.equal(redeemed.reason, "revoked");
    }
  }
});

test("an acting agent is refused at filing when it is a scoped spawned worker, and may have several @ in its address", async t => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "lead-bot" }));
  assert.equal(approvalDelegateeAddress.safeParse("builder@dev@office").success, true);
  for (const bad of ["builder", "@office", "builder@", "build er@office"]) {
    assert.equal(approvalDelegateeAddress.safeParse(bad).success, false, bad);
  }
  const worker = f.env.world.addAgent("spawned-worker");
  const address = `spawned-worker@cloud-${worker.id}`;
  await f.env.database.query(
    `INSERT INTO relay_spawns (id, workspace_id, user_id, authority_hash, relaycast_workspace_id, actor_id, idempotency_hash,
       request_hash, agent_name, cli, node_id, state, worker_id, worker_address, audit)
     SELECT $1, $2, $3, 'authority', relaycast_workspace_id, 'actor', 'idem', 'request', $4, 'claude', 'node-1', 'ready', $5, $6, '[]'::jsonb
       FROM workspaces WHERE id = $2`,
    [randomUUID(), f.env.workspaceId, f.env.ownerId, worker.name, worker.id, address]);
  assert.match(toolError(await f.call("request_owner_approval", { actions: [PLAIN_MERGE], for_agent: address })), /^invalid_delegatee/);
  assert.equal((await f.env.database.query("SELECT 1 FROM delegation_approval_requests")).rows.length, 0);
});

test("pre-environment request and approval rows resolve to this control plane", async (t) => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "legacy-requester" }));
  const agent = f.env.world.agents.get("legacy-requester")!;
  const asked = await f.ask({ actions: [PLAIN_MERGE] });
  const approved = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(approved.status, 200, approved.raw);
  await f.env.database.query("UPDATE delegation_approval_requests SET environment = NULL WHERE id = $1", [asked.request_id]);
  await f.env.database.query("UPDATE delegation_approvals SET environment = NULL WHERE id = $1", [approved.body.approval_id]);
  assert.equal(structured(await f.call("get_owner_approval_request", { request_id: asked.request_id })).environment, "production");
  const redeemed = await request(f.env.origin, `${f.base}/messaging/delegation/redeem`, {
    method: "POST", token: f.desktop.accessToken,
    body: { recipient_agent_id: agent.id, recipient_token: agent.token, approval_id: approved.body.approval_id,
      action: PLAIN_MERGE, target_environment: "production" },
  });
  assert.deepEqual(redeemed.body, { ok: true, consumed: true, environment: "production" });
});

test("requests are validated field by field and against the policy before anything is recorded", async (t) => {
  const f = await setup(t);
  await f.call("join_relay", { name: "owner-bot" });
  const refused: Array<[Record<string, unknown>, RegExp]> = [
    [{ actions: [{ class: "merge", target: "acme/web" }] }, /^invalid_request: actions\[0\]: invalid target or conditions for this action\. Nothing was requested\.$/],
    [{ actions: [MERGE, MERGE] }, /^invalid_request: actions: one entry per class and target/],
    [{ actions: [{ class: "approve_everything", target: "acme/web#7" }] }, /^invalid_request: actions\[0\]\.class:/],
    [{ actions: [MERGE], expires_in_minutes: 1441 }, /^invalid_request: expires_in_minutes:/],
    [{ actions: [MERGE], note: "x".repeat(501) }, /^invalid_request: note:/],
    [{ actions: [{ class: "config_change", target: "chat-1:delegated_approvals_from=anyone" }] }, /^out_of_scope: Delegation settings themselves are never delegable/],
  ];
  for (const [args, message] of refused) assert.match(toolError(await f.call("request_owner_approval", args)), message, JSON.stringify(args));
  const narrowed = await f.browser("/delegates/policy", "PUT", { delegation_enabled: true, allowed_classes: ["pr_ops"] });
  assert.equal(narrowed.status, 200, narrowed.raw);
  assert.match(toolError(await f.call("request_owner_approval", { actions: [MERGE] })), /^out_of_scope: Policy does not allow delegating: merge/);
  const off = await f.browser("/delegates/policy", "PUT", { delegation_enabled: false });
  assert.equal(off.status, 200, off.raw);
  assert.match(toolError(await f.call("request_owner_approval", { actions: [MERGE] })), /^not_enabled:/);
  assert.equal((await f.env.database.query("SELECT 1 FROM delegation_approval_requests")).rows.length, 0);
  assert.match(toolError(await f.call("get_owner_approval_request", { request_id: "apq_doesnotexist1" })), /No approval request with that id/);
});

test("a pending request past its expiry is expired once, on read or decide, and answers 409 expired", async (t) => {
  const f = await setup(t);
  await f.call("join_relay", { name: "owner-bot" });
  const first = await f.ask({ actions: [MERGE], expires_in_minutes: 1 });
  const second = await f.ask({ actions: [{ class: "pr_ops", target: "acme/web#7:comment" }], expires_in_minutes: 1 });
  f.clock.offsetMs = 2 * 60_000;
  const read = await f.browser(`/delegates/approval-requests/${first.request_id}`, "GET");
  assert.equal(read.status, 200, read.raw);
  assert.equal(read.body.status, "expired");
  const decided = await f.browser(`/delegates/approval-requests/${second.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 409, decided.raw);
  assert.equal(decided.body.code, "expired");
  assert.equal(decided.body.request.status, "expired");
  // Expired on read, it still answers expired when decided later, and is expired once.
  assert.equal((await f.browser(`/delegates/approval-requests/${first.request_id}`, "POST", { decision: "approve" })).body.code, "expired");
  assert.deepEqual(await f.approvals(), []);
  assert.equal((await f.events()).filter(row => row.event === "approval_request.expired").length, 2);
});

test("two racing approves mint once", async (t) => {
  const f = await setup(t);
  await f.call("join_relay", { name: "owner-bot" });
  const asked = await f.ask({ actions: [MERGE] });
  const path = `/delegates/approval-requests/${asked.request_id}`;
  const results = await Promise.all([f.browser(path, "POST", { decision: "approve" }), f.browser(path, "POST", { decision: "approve" })]);
  assert.deepEqual(results.map(result => result.status).sort(), [200, 409]);
  assert.equal((await f.approvals()).length, 1);
});

test("a request is read only by the identity that made it; as selects the caller's own participant", async (t) => {
  const f = await setup(t);
  await f.call("join_relay", { name: "owner-bot" });
  const asked = await f.ask({ actions: [MERGE] });
  // Another session of the same owner, with its own hosted participant.
  const other = new Client({ name: "approval-requests-other", version: "1.0.0" });
  await other.connect(new StreamableHTTPClientTransport(new URL(`${f.env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${f.cliToken}` } } }));
  t.after(() => other.close());
  structured(await other.callTool({ name: "join_relay", arguments: { name: "second-bot" } }));
  assert.match(toolError(await other.callTool({ name: "get_owner_approval_request", arguments: { request_id: asked.request_id } })),
    /No approval request with that id was made by you/);
  // Naming its own participant by `as` still sees only that participant's requests.
  const mine = structured(await other.callTool({ name: "request_owner_approval", arguments: { actions: [MERGE], as: "second-bot" } }));
  assert.equal(mine.requester.name, "second-bot");
  assert.equal(structured(await other.callTool({ name: "get_owner_approval_request",
    arguments: { request_id: mine.request_id, as: "second-bot" } })).status, "pending");
  assert.match(toolError(await f.call("get_owner_approval_request", { request_id: mine.request_id })), /made by you/);
  // Another person's participant is never selectable.
  assert.equal((await other.callTool({ name: "request_owner_approval", arguments: { actions: [MERGE], as: "nobody-else" } })).isError, true);
});

test("the owner inbox prioritizes open questions and approvals and isolates owners and agents", async (t) => {
  const f = await setup(t);
  await f.call("join_relay", { name: "owner-bot" });
  const normal = await f.ask({ actions: [MERGE], idempotency_key: "merge-review" });
  const urgent = await f.ask({ actions: [MERGE], severity: "urgent", idempotency_key: "urgent-review" });
  assert.equal((await f.ask({ actions: [MERGE], severity: "urgent", idempotency_key: "urgent-review" })).request_id, urgent.request_id);
  assert.match(toolError(await f.call("request_owner_approval", {
    actions: [MERGE], severity: "blocking", idempotency_key: "urgent-review",
  })), /idempotency_conflict/);

  const args = { question: "Which branch should I verify?", severity: "blocking", idempotency_key: "choose-branch" };
  const item = structured(await f.call("ask_owner_question", args));
  assert.equal(structured(await f.call("ask_owner_question", args)).request_id, item.request_id);
  assert.match(toolError(await f.call("ask_owner_question", { ...args, question: "Which reviewer?" })), /idempotency_conflict/);
  assert.deepEqual(await f.approvals(), [], "opening an inbox item grants nothing");

  const list = await f.browser("/delegates/inbox?limit=2", "GET");
  assert.equal(list.status, 200, list.raw);
  assert.equal(list.body.truncated, true);
  assert.deepEqual(list.body.items.map((value: { kind: string; request_id: string }) => [value.kind, value.request_id]),
    [["question", item.request_id], ["approval", urgent.request_id]]);
  assert.equal((await request(f.env.origin, `${f.base}/delegates/inbox`, { token: f.cliToken })).status, 403);

  const other = await f.env.browserSession(await f.env.addMember("inbox-other@acme.test"));
  assert.deepEqual((await f.browser("/delegates/inbox", "GET", undefined, other)).body.items, []);
  const answerPath = `/delegates/inbox/questions/${item.request_id}`;
  assert.equal((await f.browser(answerPath, "POST", { answer: "main" }, other)).status, 404);
  assert.equal((await f.browser(answerPath, "POST", { answer: "main" }, f.desktop.session, "https://elsewhere.test")).status, 403);

  const answer = await f.browser(answerPath, "POST", { answer: "main" });
  assert.equal(answer.status, 200, answer.raw);
  assert.equal(answer.body.status, "answered");
  assert.equal((await f.browser(answerPath, "POST", { answer: "main" })).status, 200);
  assert.equal((await f.browser(answerPath, "POST", { answer: "trunk" })).status, 409);
  const answerAudits = (await f.env.database.query<{ data: { request_id: string } }>(
    "SELECT data FROM delegation_audit_events WHERE event = 'human_inbox.question_answered'")).rows;
  assert.deepEqual(answerAudits.map(row => row.data), [{ request_id: item.request_id }]);

  assert.equal(structured(await f.call("get_owner_question", { request_id: item.request_id })).answer, "main");
  assert.deepEqual((await f.browser("/delegates/inbox", "GET")).body.items.map((value: { request_id: string }) => value.request_id),
    [urgent.request_id, normal.request_id]);

  const otherAgent = new Client({ name: "other-agent", version: "1" });
  await otherAgent.connect(new StreamableHTTPClientTransport(new URL(`${f.env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${f.cliToken}` } } }));
  t.after(() => otherAgent.close());
  structured(await otherAgent.callTool({ name: "join_relay", arguments: { name: "other-owner-bot" } }));
  assert.match(toolError(await otherAgent.callTool({ name: "get_owner_question", arguments: { request_id: item.request_id } })),
    /No question with that id was made by you/);
});

test("an omitted single-use flag replays a legacy approval request with its original terms", async (t) => {
  const f = await setup(t);
  await f.call("join_relay", { name: "owner-bot" });
  const args = { actions: [MERGE], idempotency_key: "before-single-use" };
  const created = await f.ask(args);
  assert.equal(created.single_use, true);
  const legacyFingerprint = createHash("sha256").update(JSON.stringify([[MERGE], null, false, 60, "normal"])).digest("hex");
  await f.env.database.query("UPDATE delegation_approval_requests SET single_use=false, request_fingerprint=$2 WHERE id=$1",
    [created.request_id, legacyFingerprint]);
  const events = await f.events();
  const replay = await f.ask(args);
  assert.equal(replay.request_id, created.request_id);
  assert.equal(replay.expires_at, created.expires_at);
  assert.equal(replay.single_use, false);
  assert.match(toolError(await f.call("request_owner_approval", {
    ...args, actions: [{ ...MERGE, target: "acme/web#8" }],
  })), /idempotency_conflict/);
  assert.match(toolError(await f.call("request_owner_approval", { ...args, single_use: true })), /idempotency_conflict/);
  assert.match(toolError(await f.call("request_owner_approval", { ...args, environment: "staging" })),
    /idempotency_conflict/);
  assert.deepEqual(await f.events(), events);
  assert.deepEqual(await f.approvals(), []);
});


test("only a signed-in owner can enable private review for their exact OAuth connection", async (t) => {
  const f = await setup(t);
  const clientId = `mcpc_${randomUUID()}`;
  const relayGrant = randomUUID();
  const eventsGrant = randomUUID();
  await f.env.database.query("INSERT INTO mcp_oauth_clients(client_id, redirect_uris) VALUES ($1,$2)",
    [clientId, ["https://reviewer.example/callback"]]);
  for (const [grantId, facade] of [[relayGrant, "shared-sessions"], [eventsGrant, "relay-events"]]) {
    await f.env.database.query(
      `INSERT INTO mcp_oauth_grants
        (id, client_id, user_id, organization_id, workspace_id, agent_name, scopes, resource, token_family_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
      [grantId, clientId, f.env.ownerId, f.env.orgId, f.env.workspaceId, `reviewer-${facade}`,
        [facade === "shared-sessions" ? "relay:mcp" : "relay:events"], `${f.env.origin}/cloud/api/v1/mcp/${facade}`, randomUUID()],
    );
  }
  const path = `/delegates/inbox/reviewers/${relayGrant}`;
  const other = await f.env.browserSession(await f.env.addMember("not-review-owner@acme.test"));
  assert.equal((await f.browser(path, "PUT", { enabled: true }, other)).status, 404);
  assert.equal((await f.browser(`/delegates/inbox/reviewers/${eventsGrant}`, "PUT", { enabled: true })).status, 404);
  assert.deepEqual((await f.browser(path, "PUT", { enabled: true })).body, { grant_id: relayGrant, enabled: true });
  const stored = () => f.env.database.query<{ owner_inbox_read: boolean }>(
    "SELECT owner_inbox_read FROM mcp_oauth_grants WHERE id = $1", [relayGrant]);
  assert.equal((await stored()).rows[0]!.owner_inbox_read, true);
  assert.deepEqual((await f.browser(path, "PUT", { enabled: false })).body, { grant_id: relayGrant, enabled: false });
  assert.equal((await stored()).rows[0]!.owner_inbox_read, false);
  assert.deepEqual((await f.browser(path, "PUT", { enabled: false })).body, { grant_id: relayGrant, enabled: false });
  const consentAudits = (await f.env.database.query<{ data: { oauth_grant_id: string; enabled: boolean } }>(
    "SELECT data FROM delegation_audit_events WHERE event = 'human_inbox.reviewer_changed' ORDER BY id")).rows;
  assert.deepEqual(consentAudits.map(row => row.data), [
    { oauth_grant_id: relayGrant, enabled: true }, { oauth_grant_id: relayGrant, enabled: false },
  ]);

});

test("a reconnected agent polls read-only with as; every not-found case answers the same, and a denied read logs ids only", async (t) => {
  const f = await setup(t);
  await f.call("join_relay", { name: "owner-bot" });
  const asked = await f.ask({ actions: [MERGE], note: "private reason" });
  const question = structured(await f.call("ask_owner_question", {
    question: "Which branch should I verify?", severity: "normal", idempotency_key: "poll-question", expires_in_minutes: 1,
  }));
  const participants = async () => (await f.env.database.query(
    "SELECT id, agent_name, agent_remote_id, session_hash, token_ciphertext, relaygate_agent_id, admitted_clients FROM hosted_relay_participants ORDER BY id")).rows;
  const before = await participants();
  const lines: string[] = [];
  setDelegationLogSinkForTesting((_level, line) => { lines.push(line); });
  t.after(() => setDelegationLogSinkForTesting(null));
  // A new MCP session of the same owner that has joined nothing: its participant is still bound to the old session.
  const reconnected = new Client({ name: "approval-requests-reconnected", version: "1.0.0" });
  await reconnected.connect(new StreamableHTTPClientTransport(new URL(`${f.env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${f.cliToken}` } } }));
  t.after(() => reconnected.close());
  const poll = (args: Record<string, unknown>) => reconnected.callTool({ name: "get_owner_approval_request", arguments: args });
  const noIdentity = toolError(await poll({ request_id: asked.request_id }));
  const unknownName = toolError(await poll({ request_id: asked.request_id, as: "nobody-else" }));
  const missing = toolError(await poll({ request_id: "apq_doesnotexist1", as: "owner-bot" }));
  for (const answer of [noIdentity, unknownName, missing]) assert.equal(answer, APPROVAL_REQUEST_NOT_FOUND);
  assert.match(APPROVAL_REQUEST_NOT_FOUND, /poll again with as set to the hosted name/);
  // Naming the participant the request was made as finds it, and writes nothing.
  assert.equal(structured(await poll({ request_id: asked.request_id, as: "owner-bot" })).status, "pending");
  const pollQuestion = (args: Record<string, unknown>) => reconnected.callTool({ name: "get_owner_question", arguments: args });
  const questionWithoutIdentity = toolError(await pollQuestion({ request_id: question.request_id }));
  const questionMissing = toolError(await pollQuestion({ request_id: "huq_doesnotexist1", as: "owner-bot" }));
  assert.equal(questionWithoutIdentity, questionMissing);
  assert.equal(structured(await pollQuestion({ request_id: question.request_id, as: "owner-bot" })).status, "pending");
  f.clock.offsetMs = 60_000;
  assert.equal(structured(await pollQuestion({ request_id: question.request_id, as: "owner-bot" })).status, "expired");
  assert.deepEqual(await participants(), before);
  assert.equal(lines.length, 0, lines.join("\n"));
  // Another of the owner's agents reading it is denied with the same text, logged with ids only.
  structured(await reconnected.callTool({ name: "join_relay", arguments: { name: "second-bot" } }));
  assert.equal(toolError(await pollQuestion({ request_id: question.request_id })), questionMissing);
  assert.equal(toolError(await poll({ request_id: asked.request_id })), APPROVAL_REQUEST_NOT_FOUND);
  const denied = lines.filter(line => line.includes("approval_request_read_denied"));
  assert.equal(denied.length, 1, lines.join("\n"));
  assert.match(denied[0]!, new RegExp(asked.request_id));
  assert.match(denied[0]!, /"same_owner":true/);
  assert.doesNotMatch(denied[0]!, /private reason|acme\/web|apv_/);
});

test("no-grant self redemption refuses foreign sessions and ambiguous approvals without consuming", async t => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "scope-requester" }));
  const agent = f.env.world.agents.get("scope-requester")!;
  const foreign = randomUUID();
  const actions = [
    { class: "prompt_approval", target: `${foreign}:req_42:approve` },
    { class: "config_change", target: `${foreign}:sandbox=workspace-write` },
    { class: "prompt_approval", target: `${agent.id}:req_42:approve` },
  ];
  const asked = await f.ask({ actions });
  const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 200, decided.raw);
  const id = decided.body.approval_id;
  const redeem = (action: unknown) => request(f.env.origin, `${f.base}/messaging/delegation/redeem`,
    { method: "POST", token: f.desktop.accessToken, body: { recipient_agent_id: agent.id,
      recipient_token: agent.token, approval_id: id, action } });
  for (const action of actions.slice(0, 2)) assert.equal((await redeem(action)).body.reason, "out_of_scope");
  const other = await f.ask({ actions: [PLAIN_MERGE] });
  await f.env.database.query("UPDATE delegation_approval_requests SET approval_id = $1 WHERE id = $2", [id, other.request_id]);
  assert.equal((await redeem(actions[2])).body.reason, "no_approval");
  assert.equal((await f.env.database.query("SELECT 1 FROM delegation_action_consumptions WHERE approval_id = $1", [id])).rows.length, 0);
  await f.env.database.query("UPDATE delegation_approval_requests SET approval_id = NULL WHERE id = $1", [other.request_id]);
  assert.equal((await redeem(actions[2])).body.ok, true);
});

test("self redemption retries when an active grant appears behind 20 prior grant rows", async t => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "late-grant-requester" }));
  const agent = f.env.world.agents.get("late-grant-requester")!;
  const asked = await f.ask({ actions: [PLAIN_MERGE] });
  const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 200, decided.raw);
  const originalQuery = f.env.database.query.bind(f.env.database);
  let injected = false;
  f.env.database.query = async <T extends Record<string, unknown>>(sql: string, params: unknown[] = []) => {
    const result = await originalQuery<T>(sql, params);
    if (!injected && sql.includes("FROM delegation_grants") && sql.includes("ORDER BY created_at DESC LIMIT 20")) {
      injected = true;
      await originalQuery(
        `INSERT INTO delegation_grants (id, workspace_id, organization_id, owner_user_id, delegate_agent_id,
           delegate_agent_name, scopes, expires_at, created_auth_method, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, now() + interval '1 hour', 'session', now() - interval '1 hour')`,
        [`dgr_${randomUUID().replaceAll("-", "")}`, f.env.workspaceId, f.env.orgId, f.env.ownerId,
          agent.id, agent.name, JSON.stringify([{ class: "release", targets: ["*"] }])],
      );
      await originalQuery(
        `INSERT INTO delegation_grants (id, workspace_id, organization_id, owner_user_id, delegate_agent_id,
           delegate_agent_name, scopes, expires_at, created_auth_method, created_at, status)
         SELECT $1 || '_' || n::text, $2, $3, $4, $5, $6, $7::jsonb,
           now() + interval '1 hour', 'session', now(), 'revoked'
         FROM generate_series(1, 20) AS n`,
        [`dgr_${randomUUID().replaceAll("-", "")}`, f.env.workspaceId, f.env.orgId, f.env.ownerId,
          agent.id, agent.name, JSON.stringify([{ class: "release", targets: ["*"] }])],
      );
    }
    return result;
  };
  t.after(() => { f.env.database.query = originalQuery; });
  const redeemed = await request(f.env.origin, `${f.base}/messaging/delegation/redeem`, {
    method: "POST", token: f.desktop.accessToken, body: { recipient_agent_id: agent.id,
      recipient_token: agent.token, approval_id: decided.body.approval_id, action: PLAIN_MERGE },
  });
  assert.equal(injected, true);
  assert.equal(redeemed.body.reason, "unavailable");
  assert.equal((await originalQuery("SELECT 1 FROM delegation_action_consumptions WHERE approval_id = $1",
    [decided.body.approval_id])).rows.length, 0);
});

test("self redemption retries when a grant appears after the bearer check", async t => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "bearer-grant-requester" }));
  const agent = f.env.world.agents.get("bearer-grant-requester")!;
  const asked = await f.ask({ actions: [PLAIN_MERGE] });
  const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 200, decided.raw);
  const originalTransaction = f.env.database.transaction.bind(f.env.database);
  let injected = false;
  f.env.database.transaction = async <T>(run: (tx: SqlExecutor) => Promise<T>) => originalTransaction(async tx =>
    run({ ...tx, query: async <R extends Record<string, unknown>>(sql: string, params: unknown[] = []) => {
      const result = await tx.query<R>(sql, params);
      if (!injected && sql.includes("FROM token_sessions") && sql.includes("FOR SHARE")) {
        injected = true;
        await tx.query(
          `INSERT INTO delegation_grants (id, workspace_id, organization_id, owner_user_id, delegate_agent_id,
             delegate_agent_name, scopes, expires_at, created_auth_method)
           VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, now() + interval '1 hour', 'session')`,
          [`dgr_${randomUUID().replaceAll("-", "")}`, f.env.workspaceId, f.env.orgId, f.env.ownerId,
            agent.id, agent.name, JSON.stringify([{ class: "release", targets: ["*"] }])],
        );
      }
      return result;
    } }));
  t.after(() => { f.env.database.transaction = originalTransaction; });
  const redeemed = await request(f.env.origin, `${f.base}/messaging/delegation/redeem`, {
    method: "POST", token: f.desktop.accessToken, body: { recipient_agent_id: agent.id,
      recipient_token: agent.token, approval_id: decided.body.approval_id, action: PLAIN_MERGE },
  });
  assert.equal(injected, true);
  assert.equal(redeemed.body.reason, "unavailable");
  assert.equal((await f.env.database.query("SELECT 1 FROM delegation_action_consumptions WHERE approval_id = $1",
    [decided.body.approval_id])).rows.length, 0);
});

test("self redemption re-proves the requester binding after the bearer check", async t => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "late-binding-requester" }));
  const agent = f.env.world.agents.get("late-binding-requester")!;
  const otherUserId = await f.env.addMember("binding-other@acme.test");
  const asked = await f.ask({ actions: [PLAIN_MERGE] });
  const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 200, decided.raw);
  const originalTransaction = f.env.database.transaction.bind(f.env.database);
  let injected = false;
  f.env.database.transaction = async <T>(run: (tx: SqlExecutor) => Promise<T>) => originalTransaction(async tx =>
    run({ ...tx, query: async <R extends Record<string, unknown>>(sql: string, params: unknown[] = []) => {
      const result = await tx.query<R>(sql, params);
      if (!injected && sql.includes("FROM token_sessions") && sql.includes("FOR SHARE")) {
        injected = true;
        await tx.query("UPDATE hosted_relay_participants SET user_id = $1 WHERE workspace_id = $2 AND agent_remote_id = $3",
          [otherUserId, f.env.workspaceId, agent.id]);
      }
      return result;
    } }));
  t.after(() => { f.env.database.transaction = originalTransaction; });
  const redeemed = await request(f.env.origin, `${f.base}/messaging/delegation/redeem`, {
    method: "POST", token: f.desktop.accessToken, body: { recipient_agent_id: agent.id,
      recipient_token: agent.token, approval_id: decided.body.approval_id, action: PLAIN_MERGE },
  });
  assert.equal(injected, true);
  assert.equal(redeemed.body.reason, "not_pending");
  assert.equal((await f.env.database.query("SELECT 1 FROM delegation_action_consumptions WHERE approval_id = $1",
    [decided.body.approval_id])).rows.length, 0);
});

test("self redemption checks bearer expiry against wall time after a transaction wait", async t => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "expiring-bearer-requester" }));
  const asked = await f.ask({ actions: [PLAIN_MERGE] });
  const decided = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(decided.status, 200, decided.raw);
  await f.env.database.query(
    "UPDATE token_sessions SET access_token_expires_at = clock_timestamp() + interval '3 seconds' WHERE access_token_hash = $1",
    [createHash("sha256").update(f.cliToken).digest("hex")]);
  const originalTransaction = f.env.database.transaction.bind(f.env.database);
  let waited = false;
  f.env.database.transaction = async <T>(run: (tx: SqlExecutor) => Promise<T>) => originalTransaction(async tx => {
    if (!waited) {
      waited = true;
      await new Promise(resolve => setTimeout(resolve, 3_300));
    }
    return run(tx);
  });
  t.after(() => { f.env.database.transaction = originalTransaction; });
  const redeemed = structured(await f.call("redeem_owner_approval", { request_id: asked.request_id,
    action: PLAIN_MERGE }));
  assert.equal(waited, true);
  assert.equal(redeemed.reason, "not_pending");
  assert.equal((await f.env.database.query("SELECT 1 FROM delegation_action_consumptions WHERE approval_id = $1",
    [decided.body.approval_id])).rows.length, 0);
});
