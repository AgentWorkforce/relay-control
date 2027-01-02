import assert from "node:assert/strict";
import test from "node:test";
import { assistantPartnerWorkspaces } from "../src/assistants/invitations.js";
import { purgeAssistantRequests } from "../src/assistants/retention.js";
import { assistantSetup, deadline, WEBHOOK_ORIGIN } from "./support/assistants.js";

test("partner invitations are exact workspace UUIDs and fail closed", () => {
  const id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  assert.deepEqual(assistantPartnerWorkspaces(undefined), []);
  assert.deepEqual(assistantPartnerWorkspaces("  "), []);
  assert.deepEqual(assistantPartnerWorkspaces(` ${id.toUpperCase()},${id} `), [id]);
  for (const value of ["*", "all", id + ",", "prefix-" + id, id.slice(0, -1)]) {
    assert.throws(() => assistantPartnerWorkspaces(value), /workspace UUIDs/);
  }
});

test("invitation removal stops registration, keys, setup claims and webhooks, but owners can disconnect", async t => {
  const { env, cookie, call, apps, newApp, assistant, start, hosted } = await assistantSetup(t);
  const app = await newApp("Beta", { webhookUrl: WEBHOOK_ORIGIN + "/events" });
  await assistant("grok-bot");
  const setup = await start(app);
  const link = (await call(`/assistant-connect/${setup.id}/claim`, { cookie, body: { secret: setup.secret } })).linkId;
  const me = await call(`/assistant-connect/${setup.id}/v1/me`, { cookie });
  const connection = await call(`/assistant-connect/${setup.id}/v1/me/connections`, { cookie, body: me.choices[0] }, 201);
  const pending = await start(app, "another-customer");
  env.config.assistantPartnerWorkspaces!.splice(0);
  const refused = await call(apps, { cookie, body: { name: "Uninvited", environment: "test" } }, 403);
  assert.equal(refused.error, "partner_invitation_required");
  await call("/assistants/organizations/acme/users/maya/connections", { token: app.apiKey }, 401);
  await call(`${apps}/${app.id}/activity`, { cookie }, 403);
  await call(`/assistant-connect/${pending.id}/claim`, { cookie, body: { secret: pending.secret } }, 404);
  let deliveries = 0;
  assert.equal(await hosted((async () => { deliveries++; return new Response(null, { status: 204 }); }) as typeof fetch).deliver(), 0);
  assert.equal(deliveries, 0);
  await call(`/assistant-links/${link}/v1/me/connections/${connection.id}`, { cookie, method: "DELETE" });
  // A different invited workspace is not a wildcard invitation for this one.
  env.config.assistantPartnerWorkspaces!.push("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
  await call(apps, { cookie, body: { name: "Still uninvited", environment: "test" } }, 403);
});

for (const provider of ["grok-bot", "muse"] as const) test(`${provider}: requests disappear at 30 days before sweeping, and purge removes their content and webhook records`, async t => {
  const { env, cookie, call, apps, newApp, assistant, start, draft } = await assistantSetup(t);
  const app = await newApp("Retention", { webhookUrl: WEBHOOK_ORIGIN + "/events" });
  const bot = await assistant(provider);
  const setup = await start(app);
  const link = (await call(`/assistant-connect/${setup.id}/claim`, { cookie, body: { secret: setup.secret } })).linkId;
  const me = await call(`/assistant-connect/${setup.id}/v1/me`, { cookie });
  const connection = await call(`/assistant-connect/${setup.id}/v1/me/connections`, { cookie, body: me.choices[0] }, 201);
  const base = "/assistants/organizations/acme/users/maya";
  const questions = new Map<string, { text: string; idempotencyKey: string; expiresAt: string }>();
  const ask = (key: string, status = 200) => {
    if (!questions.has(key)) questions.set(key, { text: "Synthetic question " + key, idempotencyKey: key, expiresAt: deadline() });
    return call(`${base}/connections/${connection.id}/requests`, { token: app.apiKey, body: questions.get(key) }, status);
  };
  const answered = await ask("answered"), pending = await ask("pending"), cancelled = await ask("cancelled"), fresh = await ask("fresh");
  draft(bot.peer, answered.id, "Synthetic approved response");
  const shown = (await call(`/assistant-links/${link}/v1/me/requests/${answered.id}/preview`, { cookie })).draft;
  await call(`/assistant-links/${link}/v1/me/requests/${answered.id}/approve`, { cookie, body: shown });
  await call(`${base}/requests/${cancelled.id}/cancel`, { token: app.apiKey, body: {} });
  const old = [answered.id, pending.id, cancelled.id];
  // Model legacy requests whose originally accepted deadline is still future.
  await env.database.query("UPDATE assistant_requests SET created_at=now()-interval '30 days' WHERE id=ANY($1::uuid[])", [old]);
  await env.database.query("UPDATE assistant_requests SET created_at=now()-interval '29 days' WHERE id=$1", [fresh.id]);
  for (const id of old) {
    await call(`${base}/requests/${id}`, { token: app.apiKey }, 404);
    await call(`/assistant-links/${link}/v1/me/requests/${id}/preview`, { cookie }, 404);
  }
  assert.deepEqual((await call(`${apps}/${app.id}/activity`, { cookie })).requests.map((r: { id: string }) => r.id), [fresh.id]);
  const ownerHistory = await call(`/assistant-links/${link}/v1/me`, { cookie });
  assert.deepEqual(ownerHistory.requests.map((r: { id: string }) => r.id), [fresh.id]);
  // Refuse a deadline beyond retention before a transport call or database write.
  await call(`${base}/connections/${connection.id}/requests`, { token: app.apiKey,
    body: { text: "Too long", idempotencyKey: "long", expiresAt: deadline(31 * 86_400_000) } }, 400);
  // A deleted customer link must not strand partner-owned request webhooks.
  await env.database.query("DELETE FROM assistant_links WHERE id=$1", [link]);
  const messages = env.world.messages.size;
  await ask("pending", 404);
  assert.equal(await purgeAssistantRequests(env.database), 3);
  assert.equal((await env.database.query("SELECT 1 FROM assistant_requests WHERE id=ANY($1::uuid[]) AND (question<>'' OR answer IS NOT NULL OR fingerprint<>'')", [old])).rows.length, 0);
  await ask("pending", 404);
  assert.deepEqual((await env.database.query("SELECT id FROM assistant_requests WHERE request_key='pending'")).rows, [{ id: pending.id }]);
  assert.equal(env.world.messages.size, messages, "legacy retry never sends again");
  assert.equal((await env.database.query("SELECT 1 FROM assistant_events WHERE subject_id=ANY($1::uuid[])", [old])).rows.length, 0);
  assert.equal((await call(`${base}/requests/${fresh.id}`, { token: app.apiKey })).status, "pending");
  assert.equal(await purgeAssistantRequests(env.database), 0);
  await env.database.query("UPDATE assistant_requests SET expires_at=now()-interval '1 second' WHERE id=ANY($1::uuid[])", [old]);
  assert.equal(await purgeAssistantRequests(env.database), 3);
  assert.equal((await env.database.query("SELECT 1 FROM assistant_requests WHERE id=ANY($1::uuid[])", [old])).rows.length, 0);
});
