import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { verifyWebhook } from "../src/amp/webhook.js";
import { createHostedAssistants } from "../src/assistants/setup.js";
import { createMcpOAuthProtocol } from "../src/mcp/oauth/protocol.js";
import { McpOAuthSessions } from "../src/mcp/oauth/sessions.js";
import { ControlPlaneStore } from "../src/store.js";
import { copilotDesktopSetup, MCP_PATH } from "./support/copilot-desktop.js";
import { testFeatures } from "./support/features.js";
import { request } from "./support/harness.js";

const WEBHOOK_ORIGIN = "https://hooks.partner.test";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const deadline = (ms = 60_000) => new Date(Date.now() + ms).toISOString();

async function setup(t: TestContext) {
  const env = await copilotDesktopSetup(t, { features: testFeatures("assistants") }, undefined, { assistantWebhookOrigins: [WEBHOOK_ORIGIN] });
  const cookie = await env.browserSession();
  const origin = env.origin;
  type Options = { method?: string; body?: unknown; token?: string; cookie?: string; origin?: string };
  const call = async (path: string, options: Options = {}, status = 200) => {
    const answer = await fetch(`${origin}/cloud/api/v1${path}`, { method: options.method ?? (options.body === undefined ? "GET" : "POST"),
      headers: { ...(options.token ? { authorization: `Bearer ${options.token}` } : {}), ...(options.cookie ? { cookie: options.cookie } : {}),
        origin: options.origin ?? origin, ...(options.body === undefined ? {} : { "content-type": "application/json" }) },
      ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }) });
    const text = await answer.text();
    assert.equal(answer.status, status, `${options.method ?? ""} ${path}: ${text}`);
    assert.equal(answer.headers.get("cache-control")?.includes("no-store"), true, path);
    return JSON.parse(text) as Record<string, any>;
  };
  const apps = `/workspaces/${env.workspaceId}/assistant-apps`;
  const newApp = (name: string, extra: object = {}) => call(apps, { cookie, body: { name, environment: "test",
    returnOrigins: ["https://crm.partner.test"], ...extra } }, 201);

  /** An opted-in assistant of the owner, as its real OAuth connection leaves it. */
  async function assistant(provider: "dot" | "grok-bot", name: string = provider, userId = env.ownerId) {
    const peer = env.world.addAgent(name), db = env.database, dot = provider === "dot";
    const grantId = randomUUID(), bindingId = dot ? randomUUID() : grantId, family = randomUUID(), clientId = "mcpc_" + randomUUID();
    const path = dot ? "/api/v1/mcp/relay-events" : MCP_PATH, scopes = dot ? ["relay:events", "relay:mcp"] : ["relay:mcp"];
    const protocol = createMcpOAuthProtocol({ publicOrigin: origin, enabledResources: [path] });
    await db.query("INSERT INTO mcp_oauth_clients(client_id,redirect_uris) VALUES ($1,$2)",
      [clientId, [dot ? "https://chatgpt.com/connector_platform_oauth_redirect" : "https://x.ai/callback"]]);
    await db.query(`INSERT INTO mcp_oauth_grants(id,client_id,user_id,organization_id,workspace_id,agent_name,scopes,resource,
      token_family_id,chatgpt_events,agent_remote_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
    [grantId, clientId, userId, env.orgId, env.workspaceId, name, scopes, protocol.mcpResourceUrl(path), family, dot, peer.id]);
    await db.transaction(tx => new McpOAuthSessions(db, { protocol, tenancyMode: "multi" }).issue(tx,
      { organizationId: env.orgId, workspaceId: env.workspaceId, userId, grantId, tokenFamilyId: family, scopes }));
    const participant = randomUUID();
    await db.query(`INSERT INTO hosted_relay_participants(id,workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,
      token_ciphertext,chat_grant_id) VALUES ($1,$2,$3,'rw_primary',$4,$5,'unused',$6)`,
    [participant, env.workspaceId, userId, name, peer.id, dot ? grantId : null]);
    if (dot) await db.query(`INSERT INTO mcp_chat_identities(id,grant_id,session_hash,participant_id,created_at,last_seen_at)
      VALUES ($1,$2,$3,$4,now(),now())`, [bindingId, grantId, "chat-" + name, participant]);
    else await db.query("INSERT INTO grok_bot_routines(grant_id,credentials_ciphertext,cloud_copy,reply_mode) VALUES ($1,'unused',true,'answer')", [grantId]);
    return { provider, bindingId, peer, grantId };
  }
  const hosted = (webhook?: typeof fetch) => createHostedAssistants(new ControlPlaneStore(env.database, KEYRING, 0), env.config,
    { ...(webhook ? { webhook } : {}) });
  const start = async (app: Record<string, any>, user = "maya", org = "acme") => {
    const made = await call(`/assistants/organizations/${org}/users/${user}/connect-sessions`, { token: app.apiKey, body: {} }, 201);
    return { ...made, secret: new URL(made.url).hash.slice(1) } as { id: string; url: string; secret: string };
  };
  /** The assistant answers the request privately in the right thread. */
  const draft = (peer: { name: string }, requestId: string, text: string) => {
    const asked = [...env.world.messages.values()].find(message => message.text.includes(requestId))!;
    const reply = env.world.sendAs(peer.name, asked.agent_name, `[draft ${requestId}]\n${text}`);
    env.world.messages.get(reply.message.id)!.thread_id = asked.thread_id ?? asked.id;
    return asked;
  };
  return { env, cookie, call, apps, newApp, assistant, hosted, start, draft };
}

test("hosted connect, private review, approval, webhook and follow-up for Dot and Grok Bot", { timeout: 60_000 }, async t => {
  const { env, cookie, call, newApp, assistant, hosted, start, draft } = await setup(t);
  const app = await newApp("CRM", { webhookUrl: `${WEBHOOK_ORIGIN}/relay` });
  const received: Array<{ headers: Headers; body: string }> = [];
  let failing = 1;
  const relay = hosted((async (_url: string, init: RequestInit) => {
    received.push({ headers: new Headers(init.headers), body: String(init.body) });
    return new Response(null, { status: failing-- > 0 ? 500 : 204 });
  }) as unknown as typeof fetch);
  const base = "/assistants/organizations/acme/users/maya";

  for (const provider of ["dot", "grok-bot"] as const) {
    const bot = await assistant(provider);
    const setupLink = await start(app);
    assert.ok(!setupLink.url.split("#")[0]!.includes(setupLink.secret), "the secret is only in the fragment");
    assert.equal((await call(`${base}/connect-sessions/${setupLink.id}`, { token: app.apiKey })).status, "pending");
    const claimed = await call(`/assistant-connect/${setupLink.id}/claim`, { cookie, body: { secret: setupLink.secret } });
    assert.equal(claimed.applicationName, "CRM");
    assert.equal((await call(`${base}/connect-sessions/${setupLink.id}`, { token: app.apiKey })).status, "pending", "opening stays private");
    const owner = `/assistant-connect/${setupLink.id}/v1/me`;
    const me = await call(owner, { cookie });
    const choice = me.choices.find((item: { bindingId: string }) => item.bindingId === bot.bindingId);
    assert.ok(choice, JSON.stringify(me));
    const connection = await call(`${owner}/connections`, { cookie, body: choice }, 201);
    assert.deepEqual(await call(`${base}/connect-sessions/${setupLink.id}`, { token: app.apiKey }),
      { id: setupLink.id, status: "connected", connectionId: connection.id });
    await call(`${owner}/connections`, { cookie, body: choice }, 410);

    const question = { text: "Did James book a demo?", idempotencyKey: provider, expiresAt: deadline() };
    const asked = await call(`${base}/connections/${connection.id}/requests`, { token: app.apiKey, body: question });
    assert.deepEqual(await call(`${base}/connections/${connection.id}/requests`, { token: app.apiKey, body: question }), asked);
    draft(bot.peer, asked.id, "PRIVATE Thursday 10am");
    const links = `/assistant-links/${claimed.linkId}/v1/me`;
    const shown = (await call(`${links}/requests/${asked.id}/preview`, { cookie })).draft;
    assert.equal(shown.text, "PRIVATE Thursday 10am");
    // Nothing about the private draft is visible to the partner before approval.
    assert.deepEqual(await call(`${base}/requests/${asked.id}`, { token: app.apiKey }), asked);
    await call(`${links}/requests/${asked.id}/approve`, { cookie, body: { ...shown, text: "changed" } }, 409);
    await call(`${links}/requests/${asked.id}/approve`, { cookie, body: shown });
    assert.equal((await call(`${base}/requests/${asked.id}`, { token: app.apiKey })).answer.text, "PRIVATE Thursday 10am");
    await call(`${links}/requests/${asked.id}/approve`, { cookie, body: shown }, 409);

    // A follow-up stays in the thread, needs its own decision and expires with no hint of the private choice.
    const next = await call(`${base}/threads/${asked.threadId}/requests`, { token: app.apiKey,
      body: { ...question, text: "Send the deck?", idempotencyKey: provider + "-2" } });
    assert.equal(next.threadId, asked.threadId);
    draft(bot.peer, next.id, "SECRET no");
    assert.equal((await call(`${links}/requests/${next.id}/preview`, { cookie })).draft.text, "SECRET no");
    await env.database.query("UPDATE assistant_requests SET expires_at=now()-interval '1 second' WHERE id=$1", [next.id]);
    await env.database.query("UPDATE assistant_events SET next_attempt_at=now() WHERE subject_id=$1", [next.id]);
    assert.equal((await call(`${base}/requests/${next.id}`, { token: app.apiKey })).status, "expired");
  }

  // Cancelled before its deadline, so it never reports an expiry.
  const [open] = (await call(`${base}/connections`, { token: app.apiKey })).connections;
  const dropped = await call(`${base}/connections/${open.id}/requests`, { token: app.apiKey,
    body: { text: "Never mind", idempotencyKey: "dropped", expiresAt: deadline() } });
  await call(`${base}/requests/${dropped.id}/cancel`, { token: app.apiKey, method: "POST" });
  await relay.deliver();
  await env.database.query("UPDATE assistant_events SET next_attempt_at=now()");
  await relay.deliver(); await relay.deliver();
  const events = received.map(item => JSON.parse(item.body));
  assert.equal(received.length, 7, "six events, one retried after a 500");
  assert.equal(new Set(events.map(event => event.id)).size, 6);
  assert.deepEqual(events.map(event => event.type).filter((type, index) => events.findIndex(e => e.id === events[index].id) === index).sort(),
    ["connection.created", "connection.created", "request.answered", "request.answered", "request.expired", "request.expired"]);
  for (const item of received) {
    const headers = { id: item.headers.get("webhook-id"), timestamp: item.headers.get("webhook-timestamp"), signature: item.headers.get("webhook-signature") };
    assert.ok(verifyWebhook(app.webhookSecret, headers, item.body, Math.floor(Date.now() / 1000)));
    assert.ok(!verifyWebhook(app.webhookSecret, headers, item.body + " ", Math.floor(Date.now() / 1000)));
    assert.ok(!/PRIVATE|SECRET|draft|@cloud|assistant-inbox/.test(item.body), "events carry identifiers only");
  }
});

test("setup links, keys and owner access are bound to one customer", { timeout: 60_000 }, async t => {
  const { env, cookie, call, apps, newApp, assistant, start } = await setup(t);
  const app = await newApp("CRM"), other = await newApp("Other");
  const bot = await assistant("grok-bot");
  const maya = "/assistants/organizations/acme/users/maya";

  await call(apps, { body: { name: "x", environment: "test" } }, 401);
  await call(apps, { cookie, origin: "https://evil.test", body: { name: "x", environment: "test" } }, 403);
  await call(apps, { cookie, body: { name: "x", environment: "test", webhookUrl: "https://elsewhere.test/x" } }, 400);
  const listed = await call(apps, { cookie });
  assert.equal(listed.apps.length, 2);
  assert.ok(!JSON.stringify(listed).includes(app.apiKey) && !JSON.stringify(listed).includes("whsec_"));
  await call(`${maya}/connections`, { token: "ar_assistant_test_wrong" }, 401);
  await call(`${maya}/connections`, { cookie }, 401);
  await call(`${maya}/connect-sessions`, { token: app.apiKey, body: { returnUrl: "https://evil.test/back" } }, 400);

  const one = await start(app), two = await start(app, "noah");
  await call(`/assistant-connect/${one.id}/claim`, { cookie, body: { secret: two.secret } }, 404);
  await call(`/assistant-connect/${one.id}/claim`, { token: app.apiKey, body: { secret: one.secret } }, 401);
  await call(`${maya}/connect-sessions/${two.id}`, { token: app.apiKey }, 404);
  await call(`${maya}/connect-sessions/${one.id}`, { token: other.apiKey }, 404);
  const claimed = await call(`/assistant-connect/${one.id}/claim`, { cookie, body: { secret: one.secret } });
  await call(`/assistant-connect/${two.id}/claim`, { cookie, body: { secret: two.secret } });

  // Two setups open at once each connect only their own customer.
  const me = await call(`/assistant-connect/${one.id}/v1/me`, { cookie });
  const first = await call(`/assistant-connect/${one.id}/v1/me/connections`, { cookie, body: me.choices[0] }, 201);
  assert.equal((await call(`/assistants/organizations/acme/users/noah/connect-sessions/${two.id}`, { token: app.apiKey })).status, "pending");
  assert.deepEqual(await call("/assistants/organizations/acme/users/noah/connections", { token: app.apiKey }), { connections: [] });
  assert.deepEqual(await call("/assistants/organizations/globex/users/maya/connections", { token: app.apiKey }), { connections: [] });
  assert.deepEqual(await call(`${maya}/connections`, { token: other.apiKey }), { connections: [] });
  // Outside a live setup the owner reviews and disconnects, but cannot add a connection.
  await call(`/assistant-links/${claimed.linkId}/v1/me/connections`, { cookie, body: me.choices[0] }, 404);

  // Another Relay account cannot take over a customer who is already linked.
  const email = `other-${randomUUID()}@acme.test`;
  const member = await request(env.origin, `/api/v1/organizations/${env.orgId}/memberships`, { method: "POST",
    token: "bootstrap-token-that-is-at-least-32-bytes", body: { email, name: "Other", role: "member" } });
  assert.equal(member.status, 200, JSON.stringify(member.body));
  const otherId = (await env.database.query<{ id: string }>("SELECT id FROM users WHERE email=$1", [email])).rows[0]!.id;
  const otherCookie = await env.browserSession(otherId);
  const again = await start(app);
  assert.equal((await call(`/assistant-connect/${again.id}/claim`, { cookie: otherCookie, body: { secret: again.secret } }, 409)).error, "wrong_account");
  await call(`/assistant-links/${claimed.linkId}/v1/me`, { cookie: otherCookie }, 404);
  assert.deepEqual(await call("/assistant-links", { cookie: otherCookie }), { links: [] });
  await call(apps, { cookie: otherCookie }, 403);

  // An expired setup neither opens nor connects.
  const late = await start(app);
  await call(`/assistant-connect/${late.id}/claim`, { cookie, body: { secret: late.secret } });
  await env.database.query("UPDATE assistant_connect_sessions SET expires_at=now()-interval '1 second' WHERE id=$1", [late.id]);
  assert.equal((await call(`${maya}/connect-sessions/${late.id}`, { token: app.apiKey })).status, "expired");
  await call(`/assistant-connect/${late.id}/claim`, { cookie, body: { secret: late.secret } }, 410);
  await call(`/assistant-connect/${late.id}/v1/me/connections`, { cookie, body: me.choices[0] }, 404);

  // Revoking mid-thread cancels what is pending and refuses a late reply.
  const question = { text: "Booked?", idempotencyKey: "one", expiresAt: deadline() };
  const asked = await call(`${maya}/connections/${first.id}/requests`, { token: app.apiKey, body: question });
  await call(`${maya}/connections/${first.id}`, { token: other.apiKey, method: "DELETE" });
  assert.equal((await call(`${maya}/requests/${asked.id}`, { token: app.apiKey })).status, "pending", "another app's revoke changes nothing");
  await call(`/assistant-links/${claimed.linkId}/v1/me/connections/${first.id}`, { cookie, method: "DELETE" });
  assert.equal((await call(`${maya}/requests/${asked.id}`, { token: app.apiKey })).status, "cancelled");
  assert.equal((await call(`/assistant-links/${claimed.linkId}/v1/me/requests/${asked.id}/preview`, { cookie })).draft, null);
  await call(`${maya}/threads/${asked.threadId}/requests`, { token: app.apiKey, body: { ...question, idempotencyKey: "two" } }, 404);

  // A sender filter that shuts out the private inbox is reported, not offered.
  await env.database.query("UPDATE grok_bot_routines SET from_filter='someone-else' WHERE grant_id=$1", [bot.grantId]);
  const fresh = await start(app);
  const opened = await call(`/assistant-connect/${fresh.id}/claim`, { cookie, body: { secret: fresh.secret } });
  const blocked = await call(`/assistant-connect/${fresh.id}/v1/me`, { cookie });
  assert.deepEqual([blocked.choices, blocked.unavailable], [[], [{ provider: "grok-bot", bindingId: bot.bindingId, error: "sender_excluded" }]]);
  await env.database.query("UPDATE grok_bot_routines SET from_filter=$2 WHERE grant_id=$1", [bot.grantId, opened.inboxName]);
  assert.equal((await call(`/assistant-connect/${fresh.id}/v1/me`, { cookie })).choices.length, 1);

  // Disabling an application stops its key and owner access.
  await call(`${apps}/${app.id}`, { cookie, method: "DELETE" });
  await call(`${maya}/connections`, { token: app.apiKey }, 401);
  await call(`/assistant-links/${claimed.linkId}/v1/me`, { cookie }, 404);
});

test("the private inbox replaces a refused token and refuses a changed assistant", { timeout: 60_000 }, async t => {
  const { env, cookie, call, newApp, assistant, start } = await setup(t);
  const app = await newApp("CRM"), bot = await assistant("grok-bot"), made = await start(app);
  await call(`/assistant-connect/${made.id}/claim`, { cookie, body: { secret: made.secret } });
  const me = await call(`/assistant-connect/${made.id}/v1/me`, { cookie });
  const connection = await call(`/assistant-connect/${made.id}/v1/me/connections`, { cookie, body: me.choices[0] }, 201);
  const path = `/assistants/organizations/acme/users/maya/connections/${connection.id}/requests`;
  await call(path, { token: app.apiKey, body: { text: "One?", idempotencyKey: "1", expiresAt: deadline() } });
  const inbox = [...env.world.agents.values()].find(agent => agent.name.startsWith("assistant-inbox-"))!;
  inbox.token = "at_rotated_elsewhere";
  await call(path, { token: app.apiKey, body: { text: "Two?", idempotencyKey: "2", expiresAt: deadline() } });
  const stored = (await env.database.query<{ token_ciphertext: string }>("SELECT token_ciphertext FROM assistant_inboxes")).rows;
  assert.equal(stored.length, 1);
  assert.ok(!stored[0]!.token_ciphertext.includes(inbox.token));
  // Same name, different immutable identity: nothing is sent.
  const before = env.world.messages.size;
  env.world.agents.get(bot.peer.name)!.id = "ag_replaced";
  await call(path, { token: app.apiKey, body: { text: "Three?", idempotencyKey: "3", expiresAt: deadline() } }, 503);
  assert.equal(env.world.messages.size, before);
});

test("the personal assistant API answers 404 before authentication while it is off", { timeout: 60_000 }, async t => {
  const env = await copilotDesktopSetup(t, { features: testFeatures("connect") });
  for (const path of ["/assistant-links", "/assistants/organizations/acme/connections", `/workspaces/${env.workspaceId}/assistant-apps`]) {
    assert.equal((await fetch(`${env.origin}/cloud/api/v1${path}`)).status, 404, path);
  }
});
