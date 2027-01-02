import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { GROK_SETUP_PATH } from "../src/mcp/grok-routines.js";
import { grokFixture, KEY, URL } from "./support/grok-fixture.js";

test("polling settings save preserves delivery state, queued events and the polling cursor", async t => {
  const f = await grokFixture(t);
  await f.tool("connect_grok_bot_routine", { mode: "polling", from: "sender" });
  await f.ownAgent("sender");
  await f.message("sender", "first");
  await f.message("sender", "second");
  await f.routines.tick();
  const first = (await f.tool("get_recent_events", { scheduled: true, since: "0", limit: 1 })).structuredContent as any;
  assert.equal(first.events.length, 1);
  const before = (await f.database.query("SELECT * FROM grok_bot_routines WHERE grant_id=$1", [f.owner.grantId])).rows[0]!;
  const events = (await f.database.query("SELECT * FROM grok_bot_events ORDER BY event_id")).rows;
  f.advance(1000);
  const saved = await f.setup("POST", { reply_mode: "answer" });
  assert.equal(saved.status, 200, await saved.clone().text());
  assert.deepEqual(await saved.json(), { configured: true, mode: "polling", message: "Polling settings saved." });
  const after = (await f.database.query("SELECT * FROM grok_bot_routines WHERE grant_id=$1", [f.owner.grantId])).rows[0]!;
  assert.deepEqual(after, { ...before, reply_mode: "answer", updated_at: f.clock() });
  assert.deepEqual((await f.database.query("SELECT * FROM grok_bot_events ORDER BY event_id")).rows, events);
  const next = (await f.tool("get_recent_events", { scheduled: true, since: first.cursor, limit: 50 })).structuredContent as any;
  assert.equal(next.polling_active, true);
  assert.deepEqual(next.events.map((event: any) => event.text), ["second"]);
  const event = await f.tool("get_event", { eventId: next.events[0].eventId });
  assert.match(JSON.stringify(event), /Reply setting: replyMode answer/);
  assert.equal(f.calls.length, 0, "settings-only saves never send a webhook");
});

test("polling policy patches preserve omitted settings and accept an explicit filter clear", async t => {
  const f = await grokFixture(t);
  await f.tool("connect_grok_bot_routine", { mode: "polling", from: "sender" });
  assert.equal((await f.setup("POST", { reply_mode: "answer" })).status, 200);
  assert.equal((await f.setup("POST", { from: "  other-agent  " })).status, 200);
  let state = await f.routines.status(f.owner.grantId, f.owner) as any;
  assert.equal(state.reply_mode, "answer");
  assert.equal(state.from, "other-agent");
  assert.equal(state.mode, "polling");
  assert.equal((await f.setup("POST", { from: "" })).status, 200);
  state = await f.routines.status(f.owner.grantId, f.owner) as any;
  assert.equal(state.reply_mode, "answer");
  assert.equal(state.from, null);
  assert.equal(state.cloud_copy, true);
});

test("polling page renders policy controls and the saved polling instructions without webhook fields", async t => {
  const f = await grokFixture(t);
  await f.tool("connect_grok_bot_routine", { mode: "polling", from: "sender" });
  const page = await (await f.setup()).text();
  assert.match(page, /Saving these settings keeps polling connected/);
  assert.match(page, /get_recent_events/);
  assert.match(page, /name="from"[^>]*value="sender"/);
  assert.match(page, />Save settings<\/button>/);
  assert.doesNotMatch(page, /name="(?:routine_details|webhook_url|authorization)"/);
  assert.equal((await f.setup("POST", { reply_mode: "answer" })).status, 200);
  const reloaded = await (await f.setup()).text();
  assert.match(reloaded, /value="answer" selected/);
  assert.match(reloaded, /if\(response.ok\)location.reload\(\)/);
});

test("invalid and partial credential payloads cannot silently become polling settings saves", async t => {
  const f = await grokFixture(t);
  await f.tool("connect_grok_bot_routine", { mode: "polling", from: "sender" });
  const before = (await f.database.query("SELECT * FROM grok_bot_routines")).rows;
  for (const body of [
    {}, { reply_mode: "" }, { reply_mode: "invalid" }, { reply_mode: null },
    { from: null }, { from: "bad sender" }, { from: "a".repeat(513) },
    { reply_mode: "answer", delivery_mode: "webhook" },
    { reply_mode: "answer", webhook_url: URL },
    { reply_mode: "answer", authorization: KEY },
    { reply_mode: "answer", routine_details: "invalid" },
    { reply_mode: "answer", webhook_url: 3 },
    { reply_mode: "answer", routine_details: "", webhook_url: "", authorization: "" },
  ]) {
    assert.equal((await f.setup("POST", body)).status, 400, JSON.stringify(body));
    assert.deepEqual((await f.database.query("SELECT * FROM grok_bot_routines")).rows, before);
  }
});

test("blank webhook forms retain the missing-credential error for new and existing routines", async t => {
  const f = await grokFixture(t);
  for (const mode of ["new", "polling", "webhook"]) {
    if (mode === "polling") await f.tool("connect_grok_bot_routine", { mode: "polling" });
    if (mode === "webhook") assert.equal((await f.setup("POST", { webhook_url: URL, authorization: KEY })).status, 200);
    const before = (await f.database.query("SELECT * FROM grok_bot_routines")).rows;
    const response = await f.setup("POST", { reply_mode: "answer", routine_details: "", webhook_url: "", authorization: "" });
    assert.equal(response.status, 400, mode);
    assert.match((await response.json()).error_description, /Enter the routine's webhook URL/);
    assert.deepEqual((await f.database.query("SELECT * FROM grok_bot_routines")).rows, before);
  }
});

test("settings save cannot recreate a disconnected routine or change a webhook routine", async t => {
  const f = await grokFixture(t);
  await f.tool("connect_grok_bot_routine", { mode: "polling" });
  assert.equal((await f.setup("POST", { webhook_url: URL, authorization: KEY, reply_mode: "acknowledge" })).status, 200);
  const before = (await f.database.query("SELECT * FROM grok_bot_routines")).rows;
  assert.equal((await f.setup("POST", { reply_mode: "answer" })).status, 400);
  assert.deepEqual((await f.database.query("SELECT * FROM grok_bot_routines")).rows, before);
  await f.tool("disconnect_grok_bot_routine");
  assert.equal((await f.setup("POST", { reply_mode: "answer" })).status, 400);
  assert.equal((await f.database.query("SELECT * FROM grok_bot_routines")).rows.length, 0);
});

test("polling policy saves retain origin, owner, active-grant and feature checks", async t => {
  const f = await grokFixture(t);
  await f.tool("connect_grok_bot_routine", { mode: "polling" });
  const before = (await f.database.query("SELECT * FROM grok_bot_routines")).rows;
  const request = (origin = "https://relay.example.test") => new Request(
    "https://relay.example.test" + GROK_SETUP_PATH + "?grant=" + f.owner.grantId,
    { method: "POST", headers: { origin, "content-type": "application/json" }, body: JSON.stringify({ reply_mode: "answer" }) });
  assert.equal((await f.routines.handle(request("https://other.example.test"), f.owner)).status, 403);
  for (const field of ["userId", "workspaceId", "organizationId"]) {
    assert.equal((await f.routines.handle(request(), { ...f.owner, [field]: randomUUID() })).status, 400);
  }
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=now() WHERE id=$1", [f.owner.grantId]);
  assert.equal((await f.routines.handle(request(), f.owner)).status, 400);
  assert.deepEqual((await f.database.query("SELECT * FROM grok_bot_routines")).rows, before);
  const legacy = await grokFixture(t, false);
  assert.equal((await legacy.setup("POST", { reply_mode: "answer" })).status, 400);
  assert.equal((await legacy.database.query("SELECT * FROM grok_bot_routines")).rows.length, 0);
});

test("explicit webhook setup from a polling bot exposes credentials without disconnecting or discarding events", async t => {
  const f = await grokFixture(t);
  await f.tool("connect_grok_bot_routine", { mode: "polling" });
  await f.message();
  await f.routines.tick();
  const before = (await f.database.query("SELECT * FROM grok_bot_routines")).rows;
  const events = (await f.database.query("SELECT * FROM grok_bot_events ORDER BY event_id")).rows;
  const webhook = (await f.tool("connect_grok_bot_routine", { mode: "webhook", from: "sender" })).structuredContent as any;
  assert.equal(new globalThis.URL(webhook.setup_url).searchParams.get("mode"), "webhook");
  const page = await (await f.routines.handle(new Request(webhook.setup_url), f.owner)).text();
  assert.match(page, /name="webhook_url"/);
  assert.match(page, /name="authorization"/);
  assert.match(page, />Save wake-ups<\/button>/);
  const post = (body: unknown) => f.routines.handle(new Request(webhook.setup_url, {
    method: "POST", headers: { origin: "https://relay.example.test", "content-type": "application/json" }, body: JSON.stringify(body),
  }), f.owner);
  assert.equal((await post({ reply_mode: "answer" })).status, 400, "webhook intent still requires credentials");
  assert.deepEqual((await f.database.query("SELECT * FROM grok_bot_routines")).rows, before);
  assert.equal((await post({ webhook_url: URL, authorization: KEY, reply_mode: "answer" })).status, 200);
  assert.equal((await f.database.query("SELECT delivery_mode FROM grok_bot_routines")).rows[0]!.delivery_mode, "webhook");
  assert.deepEqual((await f.database.query("SELECT * FROM grok_bot_events ORDER BY event_id")).rows, events);
});
