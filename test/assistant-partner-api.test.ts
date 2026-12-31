import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { verifyWebhook } from "../src/amp/webhook.js";
import { draftRequest } from "../src/assistants/draft-request.js";
import { assistantSetup, deadline, WEBHOOK_ORIGIN } from "./support/assistants.js";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { testFeatures } from "./support/features.js";
import { request } from "./support/harness.js";
import { eventFromDelivery, insertEvent, getEvent } from "../src/mcp/grok-events.js";
import { museEventView } from "../src/mcp/muse-event-view.js";
import { museSettings } from "../src/mcp/muse-service.js";

test("Muse partner discovery requires both scopes, active delivery and the private-inbox sender", async t => {
  const { env, cookie, call, newApp, assistant, start } = await assistantSetup(t);
  const bot = await assistant("muse"), app = await newApp("Muse restrictions"), setup = await start(app);
  const claimed = await call(`/assistant-connect/${setup.id}/claim`, { cookie, body: { secret: setup.secret } });
  const path = `/assistant-connect/${setup.id}/v1/me`;
  const choices = async () => (await call(path, { cookie })).choices;
  assert.equal((await choices()).length, 1);
  await env.database.query("UPDATE muse_polling SET delivery_paused=true WHERE grant_id=$1", [bot.grantId]);
  assert.equal((await choices()).length, 0);
  await env.database.query("UPDATE muse_polling SET delivery_paused=false WHERE grant_id=$1", [bot.grantId]);
  await env.database.query("UPDATE grok_bot_routines SET from_filter='excluded' WHERE grant_id=$1", [bot.grantId]);
  assert.equal((await choices()).length, 0);
  await env.database.query("UPDATE grok_bot_routines SET from_filter=$2 WHERE grant_id=$1", [bot.grantId, claimed.inboxName.toUpperCase()]);
  assert.equal((await choices()).length, 1);
  await env.database.query("UPDATE mcp_oauth_grants SET scopes=ARRAY['relay:events'] WHERE id=$1", [bot.grantId]);
  assert.equal((await choices()).length, 0);
});

test("hosted connect, private review, approval, webhook and follow-up for Dot, Grok Bot and Muse", { timeout: 120_000 }, async t => {
  const { env, cookie, call, newApp, assistant, hosted, start, draft } = await assistantSetup(t);
  const app = await newApp("CRM", { webhookUrl: `${WEBHOOK_ORIGIN}/relay` });
  const received: Array<{ headers: Headers; body: string }> = [];
  let failing = 1;
  const relay = hosted((async (_url: string, init: RequestInit) => {
    received.push({ headers: new Headers(init.headers), body: String(init.body) });
    return new Response(null, { status: failing-- > 0 ? 500 : 204 });
  }) as unknown as typeof fetch);
  const base = "/assistants/organizations/acme/users/maya";

  for (const provider of ["dot", "grok-bot", "muse"] as const) {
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
    // The assistant's own event reader recognizes the message this service really sent.
    const recognized = async (id: string, owner: object = {}, reader: object = {}) => {
      const sent = [...env.world.messages.values()].find(message => message.text.includes(id) && message.agent_name !== bot.peer.name)!;
      const participant = (await env.database.query<{ id: string }>("SELECT id FROM hosted_relay_participants WHERE agent_name=$1", [provider])).rows[0]!.id;
      return draftRequest(env.database, { workspaceId: env.workspaceId, userId: env.ownerId, relaycastWorkspaceId: "rw_primary", ...owner },
        { grantId: bot.grantId, ...(provider === "dot" ? { participantId: participant } : {}), ...reader },
        { senderAgentId: env.world.agents.get(sent.agent_name)!.id, text: sent.text });
    };
    assert.deepEqual(await recognized(asked.id), { id: asked.id, live: true });
    await env.database.query("UPDATE assistant_requests SET created_at=now()-interval '720 hours' WHERE id=$1", [asked.id]);
    assert.deepEqual(await recognized(asked.id), { id: asked.id, live: false }, "expired retention never grants private draft authority");
    await env.database.query("UPDATE assistant_requests SET created_at=now() WHERE id=$1", [asked.id]);
    if (provider === "muse") {
      const sent = [...env.world.messages.values()].find(message => message.text.includes(asked.id))!;
      const event = eventFromDelivery({ grantId: bot.grantId, agent: bot.peer.name, channel: null, senderKind: "agent", now: new Date(),
        message: { delivery_id: "draft-delivery", message_id: sent.id, sender: sent.agent_name, sender_id: sent.agent_id,
          text: sent.text, thread_id: sent.thread_id ?? null, conversation_id: sent.conversation_id, channel_id: null,
          reason: null, created_at: new Date().toISOString() } });
      const keyring = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
      await insertEvent(env.database, keyring, bot.grantId, event, false, new Date(), "rw_primary");
      const fetchDraft = (supportsDrafts = false) => getEvent(env.database, keyring, { id: bot.grantId, agent_name: bot.peer.name }, "acknowledge", event.eventId,
        new Date(0), { userId: env.ownerId, workspaceId: env.workspaceId, relaycastWorkspaceId: "rw_primary" },
        { ...museSettings(), replyMode: "acknowledge", replyConsent: "yes" }, supportsDrafts);
      await assert.rejects(fetchDraft(), /private_drafts=true/);
      assert.equal((await env.database.query("SELECT 1 FROM grok_bot_answered_messages WHERE grant_id=$1", [bot.grantId])).rows.length, 0);
      const fetched = await fetchDraft(true);
      assert.ok(fetched);
      const view = museEventView(fetched) as any;
      assert.equal(view.replyConsent, "yes", "partner consent never changes ordinary reply consent");
      assert.equal(view.replyMode, "acknowledge");
      assert.equal(view.alreadyAnswered, false);
      assert.deepEqual(view.privateDraft, { requestId: asked.id, live: true, consent: "owner-connected", responsePrefix: `[draft ${asked.id}]` });
      assert.equal(view.reply.tool, "send_relay_message");
      assert.equal(view.reply.arguments.to, sent.agent_name);
      assert.equal(view.reply.instruction, undefined);
      assert.equal(view.nextSteps, undefined);
    }
    // Another person's inbox and an inbox of another Relay workspace are ordinary senders.
    assert.equal(await recognized(asked.id, { userId: randomUUID() }), null);
    assert.equal(await recognized(asked.id, { relaycastWorkspaceId: "rw_other" }), null);
    // The person's own other assistants are never told to draft it.
    for (const reader of [{ grantId: randomUUID() }, ...(provider === "dot" ? [{ participantId: randomUUID() }] : [])]) {
      assert.deepEqual(await recognized(asked.id, {}, reader), { id: asked.id, live: false });
    }
    draft(bot.peer, asked.id, "PRIVATE Thursday 10am");
    if (provider === "muse") await env.database.query("UPDATE muse_polling SET delivery_paused=true WHERE grant_id=$1", [bot.grantId]);
    const links = `/assistant-links/${claimed.linkId}/v1/me`;
    const shown = (await call(`${links}/requests/${asked.id}/preview`, { cookie })).draft;
    assert.equal(shown.text, "PRIVATE Thursday 10am");
    if (provider === "muse") {
      await env.database.query("UPDATE muse_polling SET delivery_paused=false WHERE grant_id=$1", [bot.grantId]);
      env.config.mcpOAuth!.eventsEnabled = false;
      const offline = hosted(), identity = { organizationId: env.orgId, workspaceId: env.workspaceId, userId: env.ownerId };
      assert.ok(!(await offline.choices(identity)).choices.some(item => item.provider === "muse"));
      const scoped = await offline.ownerRelay(identity, { linkId: claimed.linkId });
      assert.deepEqual(await scoped.relay.owner(scoped.actor).preview(asked.id), shown);
      const sentBefore = env.world.messages.size;
      await assert.rejects(scoped.relay.user(scoped.actor).ask(connection.id,
        { text: "Cannot send", idempotencyKey: "events-off", expiresAt: deadline() }), /Assistant unavailable/);
      assert.equal(env.world.messages.size, sentBefore);
      // Failed sends retain their idempotency record for a later retry. Cancel
      // this synthetic one so the webhook checks below cover the actual sends.
      const failed = (await env.database.query<{ id: string }>("SELECT id FROM assistant_requests WHERE request_key='events-off'")).rows[0]!;
      await scoped.relay.user(scoped.actor).requests.cancel(failed.id);
      env.config.mcpOAuth!.eventsEnabled = true;
      await env.database.query("UPDATE muse_polling SET delivery_paused=true WHERE grant_id=$1", [bot.grantId]);
    }
    // Nothing about the private draft is visible to the partner before approval.
    assert.deepEqual(await call(`${base}/requests/${asked.id}`, { token: app.apiKey }), asked);
    await call(`${links}/requests/${asked.id}/approve`, { cookie, body: { ...shown, text: "changed" } }, 409);
    await call(`${links}/requests/${asked.id}/approve`, { cookie, body: shown });
    assert.equal((await call(`${base}/requests/${asked.id}`, { token: app.apiKey })).answer.text, "PRIVATE Thursday 10am");
    await call(`${links}/requests/${asked.id}/approve`, { cookie, body: shown }, 409);
    if (provider === "muse") await env.database.query("UPDATE muse_polling SET delivery_paused=false WHERE grant_id=$1", [bot.grantId]);

    // A follow-up stays in the thread, needs its own decision and expires with no hint of the private choice.
    const next = await call(`${base}/threads/${asked.threadId}/requests`, { token: app.apiKey,
      body: { ...question, text: "Send the deck?", idempotencyKey: provider + "-2" } });
    assert.equal(next.threadId, asked.threadId);
    assert.deepEqual(await recognized(next.id), { id: next.id, live: true });
    assert.deepEqual(await recognized(asked.id), { id: asked.id, live: false }, "an answered question is not drafted again");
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
  assert.equal(received.length, 10, "nine events, one retried after a 500");
  assert.equal(new Set(events.map(event => event.id)).size, 9);
  assert.deepEqual(events.map(event => event.type).filter((type, index) => events.findIndex(e => e.id === events[index].id) === index).sort(),
    ["connection.created", "connection.created", "connection.created", "request.answered", "request.answered", "request.answered", "request.expired", "request.expired", "request.expired"]);
  for (const item of received) {
    const headers = { id: item.headers.get("webhook-id"), timestamp: item.headers.get("webhook-timestamp"), signature: item.headers.get("webhook-signature") };
    assert.ok(verifyWebhook(app.webhookSecret, headers, item.body, Math.floor(Date.now() / 1000)));
    assert.ok(!verifyWebhook(app.webhookSecret, headers, item.body + " ", Math.floor(Date.now() / 1000)));
    assert.ok(!/PRIVATE|SECRET|draft|@cloud|assistant-inbox/.test(item.body), "events carry identifiers only");
  }
});

test("setup links, keys and owner access are bound to one customer", { timeout: 60_000 }, async t => {
  const { env, cookie, call, apps, newApp, assistant, start } = await assistantSetup(t);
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
  const { env, cookie, call, newApp, assistant, start } = await assistantSetup(t);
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
  for (const page of ["/cloud/assistants", "/cloud/assistants/connect/" + randomUUID()]) {
    assert.equal((await fetch(env.origin + page)).status, 404, page);
  }
  for (const path of ["/assistant-links", "/assistants/organizations/acme/connections", `/workspaces/${env.workspaceId}/assistant-apps`]) {
    assert.equal((await fetch(`${env.origin}/cloud/api/v1${path}`)).status, 404, path);
  }
});
