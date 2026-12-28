import { createHash, randomUUID } from "node:crypto";
import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { copilotDesktopSetup, MCP_PATH } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";
import { setDelegationLogSinkForTesting } from "../src/delegation/observe.js";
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
  assert.deepEqual(first.body, { ok: true, consumed: true, standing: "own_owner", environment: "staging" });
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
  assert.deepEqual(redeemed.body, { ok: true, consumed: true, standing: "own_owner", environment: "staging" });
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
    { ok: true, consumed: true, standing: "own_owner", environment: "staging" });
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
  const redeemed = { ok: true, consumed: true, standing: "own_owner", environment: "staging", checked: { head_sha: HEAD } };

  const first = await approve();
  // A private repository this workspace has no connection for, then an outage: neither consumes the approval.
  github.state.privateToken = "gho_workspace";
  const { diagnostic: pull_not_found, ...pull_not_foundResult } = await first.viaMcp();
  assert.deepEqual(pull_not_foundResult, refused("github_no_access"));
  assert.equal(pull_not_found.code, "pull_not_found");
  github.state.status = 503;
  const { diagnostic: unavailable, ...unavailableResult } = await first.viaMcp();
  assert.deepEqual(unavailableResult, refused("github_unavailable"));
  assert.equal(unavailable.code, "unavailable");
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
  assert.deepEqual(redeemed.body, { ok: true, consumed: true, standing: "own_owner", environment: "production" });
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

// Decision notices (cloud#7111's twin): the requester is always subscribed, notify adds the owner's own participants,
// and every recipient is told once through Relaycast's owner-approval-decisions route.
async function noticeFixture(t: TestContext) {
  const f = await setup(t);
  const joined = structured(await f.call("join_relay", { name: "owner-bot" }));
  const requester = f.env.world.agents.get(joined.name)!;
  const other = new Client({ name: "approval-notice-subscriber", version: "1.0.0" });
  await other.connect(new StreamableHTTPClientTransport(new URL(`${f.env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${f.cliToken}` } } }));
  t.after(() => other.close());
  structured(await other.callTool({ name: "join_relay", arguments: { name: "watcher-bot" } }));
  const watcher = f.env.world.agents.get("watcher-bot")!;
  const sent: Array<{ url: string; key: string; body: Record<string, unknown> }> = [];
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const headers = init?.headers as Record<string, string>;
    assert.equal(headers.authorization, "Bearer synthetic-internal-secret");
    sent.push({ url: String(url), key: headers["idempotency-key"]!, body: JSON.parse(String(init?.body)) });
    return Response.json({ ok: true, data: { message_id: `m${sent.length}`, delivery_id: `d${sent.length}` } }, { status: 201 });
  }) as typeof fetch;
  const { createApprovalDecisionNotifier } = await import("../src/delegation/approval-decision-notice.js");
  const notifier = (now: () => Date = () => new Date()) => createApprovalDecisionNotifier({ database: f.env.database,
    relaycastUrl: "https://relaycast.test/", internalSecret: "synthetic-internal-secret", fetchImpl, now,
    relaycastBinding: async () => ({ relaycastWorkspaceId: "rw_notices" }) });
  return { f, other, requester, watcher, sent, notifier };
}

test("private approval notices stay on their original transport through retries and redact subscriber details", async (t) => {
  const { f, requester, watcher } = await noticeFixture(t);
  const asked = await f.ask({ actions: [MERGE], note: "private scope", notify: ["watcher-bot"] });
  const approved = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(approved.status, 200);
  const { createApprovalDecisionNotifier } = await import("../src/delegation/approval-decision-notice.js");
  const secret = "pns_live_" + "a".repeat(43);
  const config = { workspace_id: "rw_notices", cutover_at: "2025-01-01T00:00:00Z", secret };
  const sent: { url: string; authorization: string; body: string; key: string }[] = [];
  const notifier = (privateNotices: string, internalSecret: string | null = "legacy") =>
    createApprovalDecisionNotifier({ database: f.env.database, relaycastUrl: "https://relaycast.test",
      privateNotices, internalSecret, relaycastBinding: async () => ({ relaycastWorkspaceId: "rw_notices" }),
      fetchImpl: async (url, init) => {
        const headers = new Headers(init?.headers);
        sent.push({ url: String(url), authorization: headers.get("authorization")!,
          body: String(init?.body), key: headers.get("idempotency-key")! });
        if (sent.length === 1) throw new Error("response lost");
        return Response.json({ ok: true, data: { message_id: "m1", delivery_id: "d1" } }, { status: 201 });
      } });
  for (const raw of ["broken", JSON.stringify([{ ...config, secret: null }]), JSON.stringify([config, config])]) {
    await notifier(raw).sweep();
    assert.equal(sent.length, 0);
  }
  await notifier(JSON.stringify([config]), null).sweep();
  assert.equal(sent.length, 3);
  assert.deepEqual(sent[0], sent[1]);
  assert.ok(sent.every(row => row.url === "https://relaycast.test/internal/workspaces/rw_notices/notices"
    && row.authorization === "Bearer " + secret && !row.body.includes("private scope") && !row.body.includes("acme/web")));
  assert.equal(sent[0]!.key, `owner-approval-decision:${asked.request_id}:${requester.id}:approved`);
  const first = JSON.parse(sent[0]!.body);
  assert.deepEqual(Object.keys(first).sort(), ["recipient_agent_id", "text"]);
  assert.equal(first.recipient_agent_id, requester.id);
  assert.ok(first.text.includes(approved.body.approval_id));
  const second = JSON.parse(sent[2]!.body);
  assert.equal(second.recipient_agent_id, watcher.id);
  assert.doesNotMatch(second.text, /apv_|expires at/);
  assert.match(second.text, /get_owner_approval_request/);
  assert.deepEqual(await notifier(JSON.stringify([config])).sweep(), { expired: 0, notified: 0 });
});

test("a full sweep of paused notice requests leaves room for other workspaces and stays retryable", async (t) => {
  const { f } = await noticeFixture(t);
  const { database, workspaceId, otherWorkspaceId, ownerId } = f.env;
  await database.query(`INSERT INTO delegation_approval_requests
    (id, workspace_id, owner_user_id, requester_agent_id, requester_agent_name, actions, status, expires_at, decided_at)
    SELECT 'apq_sweep' || lpad(i::text, 4, '0'), CASE WHEN i <= 100 THEN $1::uuid ELSE $2::uuid END,
      $3, 'agent', 'Agent', '[]'::jsonb, 'denied', now() + interval '1 hour', now()
    FROM generate_series(1, 101) AS i`, [workspaceId, otherWorkspaceId, ownerId]);
  const { createApprovalDecisionNotifier } = await import("../src/delegation/approval-decision-notice.js");
  const sent: string[] = [];
  const run = (secret: string | null) => createApprovalDecisionNotifier({
    database, relaycastUrl: "https://relaycast.test", internalSecret: "legacy",
    privateNotices: JSON.stringify([{ workspace_id: "paused", cutover_at: "2025-01-01T00:00:00Z", secret }]),
    relaycastBinding: async id => ({ relaycastWorkspaceId: id === workspaceId ? "paused" : "active" }),
    fetchImpl: async url => {
      sent.push(String(url));
      return Response.json({ ok: true, data: { message_id: "m", delivery_id: "d" } }, { status: 201 });
    },
  }).sweep();
  assert.equal((await run(null)).notified, 100);
  assert.equal(sent.length, 0);
  await run(null);
  assert.deepEqual(sent, ["https://relaycast.test/internal/workspaces/active/owner-approval-decisions"]);
  const pending = await database.query("SELECT request_id FROM delegation_approval_decision_notices WHERE sent_at IS NULL");
  assert.equal(pending.rows.length, 100);
  const restored = "pns_live_" + "x".repeat(43);
  await run(restored);
  assert.equal(sent.length, 101);
  assert.ok(sent.slice(1).every(url => url === "https://relaycast.test/internal/workspaces/paused/notices"));
  assert.equal((await run(restored)).notified, 0);
});

test("private notice routing is pinned to request creation time even when the decision occurs after cutover", async () => {
  const { approvalNoticeTransport } = await import("../src/delegation/private-approval-notice.js");
  const secret = "pns_live_" + "a".repeat(43);
  const at = new Date("2026-12-17T05:00:00Z");
  const raw = JSON.stringify([{ workspace_id: "ws", cutover_at: at.toISOString(), secret }]);
  assert.deepEqual(approvalNoticeTransport(raw, "ws", new Date(at.getTime() - 1), "v1"),
    { path: "owner-approval-decisions", secret: "v1" });
  assert.deepEqual(approvalNoticeTransport(raw, "ws", at, "v1"), { path: "notices", secret });
  assert.equal(approvalNoticeTransport(raw, "ws", at, secret), null);
});

test("an approved request tells its requester the approval id and expiry, and each notify subscriber the decision only", async (t) => {
  const { f, other, requester, watcher, sent, notifier } = await noticeFixture(t);
  assert.match(toolError(await f.call("request_owner_approval", { actions: [MERGE], notify: ["nobody-here"] })), /^invalid_request: notify: nobody-here is not a current participant/);
  assert.match(toolError(await f.call("request_owner_approval", { actions: [MERGE], notify: Array.from({ length: 11 }, (_, index) => `bot-${index}`) })), /notify/);
  const asked = await f.ask({ actions: [MERGE], note: "CI is green on #7", notify: ["watcher-bot", "owner-bot"] });
  const stored = await f.env.database.query<{ notify_agents: unknown }>("SELECT notify_agents FROM delegation_approval_requests WHERE id = $1", [asked.request_id]);
  // The requester is not stored again; the subscriber is stored by its immutable id.
  assert.deepEqual(stored.rows[0]!.notify_agents, [{ agent_id: watcher.id, name: "watcher-bot" }]);
  const approved = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(approved.status, 200, approved.raw);

  assert.deepEqual(await notifier().sweep(), { expired: 0, notified: 1 });
  assert.equal(sent.length, 2);
  assert.ok(sent.every(item => item.url === "https://relaycast.test/internal/workspaces/rw_notices/owner-approval-decisions"));
  const decidedAt = approved.body.decided_at as string;
  const expiresAt = new Date(Math.min(Date.parse(decidedAt) + 3_600_000, Date.parse(approved.body.expires_at))).toISOString();
  assert.deepEqual(sent[0], { url: sent[0]!.url, key: `owner-approval-decision:${asked.request_id}:${requester.id}:approved`,
    body: { recipient_agent_id: requester.id, request_id: asked.request_id, decision: "approved", decided_at: decidedAt,
      approval_id: approved.body.approval_id, approval_expires_at: expiresAt } });
  assert.deepEqual(sent[1], { url: sent[1]!.url, key: `owner-approval-decision:${asked.request_id}:${watcher.id}:approved`,
    body: { recipient_agent_id: watcher.id, request_id: asked.request_id, decision: "approved", decided_at: decidedAt } });
  for (const item of sent) for (const leaked of ["CI is green", "acme/web#7"]) assert.doesNotMatch(JSON.stringify(item.body), new RegExp(leaked));
  // Sent once: a later pass owes nothing.
  assert.deepEqual(await notifier().sweep(), { expired: 0, notified: 0 });
  assert.equal(sent.length, 2);

  // The requester's read names the approval's expiry; the subscriber reads the decision only; the subscriber cannot redeem.
  assert.equal(structured(await f.call("get_owner_approval_request", { request_id: asked.request_id })).approval_expires_at, expiresAt);
  const subscriberRead = structured(await other.callTool({ name: "get_owner_approval_request", arguments: { request_id: asked.request_id } }));
  assert.deepEqual(subscriberRead, { request_id: asked.request_id, status: "approved", decided_at: decidedAt, expires_at: approved.body.expires_at });
  assert.match(toolError(await other.callTool({ name: "redeem_owner_approval",
    arguments: { request_id: asked.request_id, action: PLAIN_MERGE } })), /No approval request with that id was made by you/);
});

test("a denied or expired request tells the requester and subscribers, and a cancelled one is never expired", async (t) => {
  const { f, requester, watcher, sent, notifier } = await noticeFixture(t);
  const denied = await f.ask({ actions: [MERGE], notify: ["watcher-bot"] });
  assert.equal((await f.browser(`/delegates/approval-requests/${denied.request_id}`, "POST", { decision: "deny" })).status, 200);
  await notifier().sweep();
  assert.deepEqual(sent.map(item => [item.body.recipient_agent_id, item.body.decision, "approval_id" in item.body]),
    [[requester.id, "denied", false], [watcher.id, "denied", false]]);

  sent.length = 0;
  const expiring = await f.ask({ actions: [PLAIN_MERGE], notify: ["watcher-bot"], expires_in_minutes: 1 });
  const cancelled = await f.ask({ actions: [{ class: "merge", target: "acme/web#8" }], expires_in_minutes: 1 });
  await f.env.database.query("UPDATE delegation_approval_requests SET cancelled_at = now() WHERE id = $1", [cancelled.request_id]);
  const later = () => new Date(Date.now() + 2 * 60_000);
  assert.deepEqual(await notifier(later).sweep(), { expired: 1, notified: 1 });
  assert.deepEqual(sent.map(item => [item.body.recipient_agent_id, item.body.decision, item.key]), [
    [requester.id, "expired", `owner-approval-decision:${expiring.request_id}:${requester.id}:expired`],
    [watcher.id, "expired", `owner-approval-decision:${expiring.request_id}:${watcher.id}:expired`]]);
  const statuses = await f.env.database.query<{ id: string; status: string }>(
    "SELECT id, status FROM delegation_approval_requests WHERE id = ANY($1)", [[expiring.request_id, cancelled.request_id]]);
  assert.deepEqual(Object.fromEntries(statuses.rows.map(row => [row.id, row.status])),
    { [expiring.request_id]: "expired", [cancelled.request_id]: "pending" });
});

test("a failed notice stays owed, is retried least recently tried first, and a contract refusal is not retried", async (t) => {
  const { f, requester, notifier } = await noticeFixture(t);
  const first = await f.ask({ actions: [MERGE], idempotency_key: "notice-a" });
  const second = await f.ask({ actions: [MERGE], idempotency_key: "notice-b" });
  for (const asked of [first, second]) {
    assert.equal((await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "deny" })).status, 200);
  }
  const statuses: number[] = [];
  const calls: string[] = [];
  const { createApprovalDecisionNotifier } = await import("../src/delegation/approval-decision-notice.js");
  const flaky = createApprovalDecisionNotifier({ database: f.env.database, relaycastUrl: "https://relaycast.test",
    internalSecret: "synthetic-internal-secret", relaycastBinding: async () => ({ relaycastWorkspaceId: "rw_notices" }),
    fetchImpl: (async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { request_id: string };
      calls.push(body.request_id);
      const status = statuses.shift() ?? 201;
      return status === 201 ? Response.json({ ok: true, data: { message_id: "m", delivery_id: "d" } }, { status })
        : Response.json({ ok: false, error: { code: "x" } }, { status });
    }) as typeof fetch });
  // The head request's send fails with 503 and stays owed; the next request is sent.
  statuses.push(503);
  await flaky.sweep();
  const [head, next] = calls[0] === first.request_id ? [first, second] : [second, first];
  assert.deepEqual(calls, [head.request_id, next.request_id]);
  // Nothing is owed but the failed one, which is retried; a 400 is recorded as final.
  calls.length = 0;
  statuses.push(400);
  await flaky.sweep();
  assert.deepEqual(calls, [head.request_id]);
  calls.length = 0;
  await notifier().sweep();
  await flaky.sweep();
  assert.deepEqual(calls, []);
  const notices = await f.env.database.query<{ request_id: string; sent: boolean }>(
    "SELECT request_id, sent_at IS NOT NULL AS sent FROM delegation_approval_decision_notices WHERE recipient_agent_id = $1 ORDER BY request_id", [requester.id]);
  assert.ok(notices.rows.length === 2 && notices.rows.every(row => row.sent));
});

test("a started notifier sends as soon as the owner decides, without waiting for its next tick", async (t) => {
  const { f, requester, sent, notifier } = await noticeFixture(t);
  const running = notifier();
  running.start();
  t.after(() => running.stop());
  const asked = await f.ask({ actions: [MERGE] });
  assert.equal((await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" })).status, 200);
  const deadline = Date.now() + 5_000;
  while (!sent.length && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 25));
  assert.equal(sent[0]?.body.recipient_agent_id, requester.id);
  assert.equal(sent[0]?.body.decision, "approved");
});

test("deployment faults keep a notice owed, and a request long past its deadline is expired without a notice", async (t) => {
  const { f, requester, notifier } = await noticeFixture(t);
  const asked = await f.ask({ actions: [MERGE] });
  assert.equal((await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "deny" })).status, 200);
  const answers: Array<{ status: number; body: unknown }> = [
    { status: 401, body: { ok: false, error: { code: "unauthorized" } } },
    { status: 403, body: { ok: false, error: { code: "forbidden" } } },
    { status: 404, body: { ok: false, error: { code: "not_found", message: "Route not found" } } },
  ];
  let calls = 0;
  const { createApprovalDecisionNotifier } = await import("../src/delegation/approval-decision-notice.js");
  const faulty = createApprovalDecisionNotifier({ database: f.env.database, relaycastUrl: "https://relaycast.test",
    internalSecret: "synthetic-internal-secret", relaycastBinding: async () => ({ relaycastWorkspaceId: "rw_notices" }),
    fetchImpl: (async () => {
      calls += 1;
      const answer = answers.shift() ?? { status: 201, body: { ok: true, data: { message_id: "m", delivery_id: "d" } } };
      return Response.json(answer.body, { status: answer.status });
    }) as typeof fetch });
  for (let pass = 0; pass < 4; pass += 1) await faulty.sweep();
  assert.equal(calls, 4, "each fault stays owed until the fourth pass is sent");
  await faulty.sweep();
  assert.equal(calls, 4);
  const sent = await f.env.database.query<{ sent: boolean }>(
    "SELECT sent_at IS NOT NULL AS sent FROM delegation_approval_decision_notices WHERE request_id = $1 AND recipient_agent_id = $2",
    [asked.request_id, requester.id]);
  assert.deepEqual(sent.rows, [{ sent: true }]);

  // A request whose deadline passed three hours ago is expired, but nobody is told now.
  const stale = await f.ask({ actions: [{ class: "merge", target: "acme/web#9" }], expires_in_minutes: 1 });
  const before = calls;
  assert.deepEqual(await notifier(() => new Date(Date.now() + 3 * 3_600_000)).sweep(), { expired: 1, notified: 0 });
  assert.equal(calls, before);
  const row = await f.env.database.query<{ status: string }>("SELECT status FROM delegation_approval_requests WHERE id = $1", [stale.request_id]);
  assert.equal(row.rows[0]!.status, "expired");
});

test("within one request, a recipient that keeps failing does not starve the next one", async (t) => {
  const { f, requester, watcher } = await noticeFixture(t);
  const asked = await f.ask({ actions: [MERGE], notify: ["watcher-bot"] });
  assert.equal((await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "deny" })).status, 200);
  const order: string[] = [];
  const { createApprovalDecisionNotifier } = await import("../src/delegation/approval-decision-notice.js");
  const notifier = createApprovalDecisionNotifier({ database: f.env.database, relaycastUrl: "https://relaycast.test",
    internalSecret: "synthetic-internal-secret", relaycastBinding: async () => ({ relaycastWorkspaceId: "rw_notices" }),
    fetchImpl: (async (_url: string | URL | Request, init?: RequestInit) => {
      const recipient = (JSON.parse(String(init?.body)) as { recipient_agent_id: string }).recipient_agent_id;
      order.push(recipient);
      // The requester is always unavailable.
      return recipient === requester.id ? Response.json({ ok: false }, { status: 503 })
        : Response.json({ ok: true, data: { message_id: "m", delivery_id: "d" } }, { status: 201 });
    }) as typeof fetch });
  // Simulate a pass whose budget ran out after the requester: only its claim was touched.
  await f.env.database.query(`INSERT INTO delegation_approval_decision_notices (request_id, recipient_agent_id, status)
    VALUES ($1, $2, 'denied')`, [asked.request_id, requester.id]);
  const { owedApprovalDecisions } = await import("../src/delegation/approval-requests.js");
  const [owed] = await owedApprovalDecisions(f.env.database, new Date(0), 10);
  await notifier.notify(owed!);
  assert.deepEqual(order, [watcher.id, requester.id], "the never-tried subscriber goes first");
});

test("operational approvals require a live Relay owner or admin and bind the exact operation at redemption", async t => {
  const f = await setup(t);
  structured(await f.call("join_relay", { name: "deploy-requester" }));
  const deploy = { class: "deploy", target: `acme/web:deploy.yml:staging:${HEAD}` };
  const release = { class: "release", target: `acme/web:stable:v1.2.3:${HEAD}:123` };
  const actions = [deploy, release, { class: "deploy", target: "web:staging" },
    { class: "deploy", target: `acme/web:deploy.yml:production:${HEAD}` }];
  const asked = await f.ask({ actions, environment: "staging", single_use: true });
  const approved = await f.browser(`/delegates/approval-requests/${asked.request_id}`, "POST", { decision: "approve" });
  assert.equal(approved.status, 200, approved.raw);
  const redeem = async (action: unknown) => structured(await f.call("redeem_owner_approval", {
    request_id: asked.request_id, action, target_environment: "staging",
  }));
  assert.equal((await redeem({ ...deploy, target: deploy.target.replace("deploy.yml", "other.yml") })).reason, "out_of_scope");
  for (const action of [deploy, release]) {
    const receipt = await redeem(action);
    assert.deepEqual(receipt.operational_approval, { workspace_id: f.env.workspaceId, source: "owner",
      request_id: asked.request_id, action, source_sha: HEAD });
    assert.equal(receipt.consumed, true);
    assert.equal((await redeem(action)).reason, "consumed");
  }
  for (const action of actions.slice(2)) assert.equal((await redeem(action)).operational_approval, undefined);
  const next = await f.ask({ actions: [deploy], environment: "staging" });
  assert.equal((await f.browser(`/delegates/approval-requests/${next.request_id}`, "POST", { decision: "approve" })).status, 200);
  await f.env.database.query("UPDATE organization_memberships SET role='member' WHERE organization_id=$1 AND user_id=$2",
    [f.env.orgId, f.env.ownerId]);
  const demoted = structured(await f.call("redeem_owner_approval", { request_id: next.request_id,
    action: deploy, target_environment: "staging" }));
  assert.equal(demoted.standing, "own_owner");
  assert.equal(demoted.operational_approval, undefined);
});
