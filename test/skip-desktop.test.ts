import assert from "node:assert/strict";
import test from "node:test";
import { BOOTSTRAP, seedTenant, startControlPlane } from "./flows-helpers.js";
import { DesktopSkip, SkipProviderRefusal, type SkipProvider } from "../src/skip/desktop.js";

test("Desktop Skip authenticates before inference and persists terminal usage across retries", async t => {
  let chats = 0;
  let starts = 0;
  let closes = 0;
  const provider: SkipProvider = {
    async chat(input) {
      chats++;
      assert.equal(input.messages.at(-1)?.content, "Which first?");
      return { message: "Fix CI first.", actions: [{ type: "send_message", agentId: "builder", message: "Please check CI." }] };
    },
    async start(input) {
      starts++;
      assert.deepEqual(input.history, [{ role: "assistant", text: "Two sessions; fix-ci waits." }]);
      return { sessionId: "rtc_1", sdp: "v=0 answer" };
    },
    async close() { return ++closes > 1; },
  };
  const app = await startControlPlane({}, undefined, {}, undefined, provider);
  t.after(() => app.stop());
  const tenant = await seedTenant(app.api);
  const base = `/api/v1/workspaces/${tenant.workspaceId}`;
  const chat = base + "/skip/chat";
  const start = "/cloud" + base + "/voice/live-sessions";
  const usage = start + "/rtc_1/usage";
  const post = (path: string, body: unknown, token = tenant.ownerToken) =>
    app.api(path, { method: "POST", token, body });
  const question = { timezone: "UTC", messages: [{ role: "user", content: "Which first?" }], agents: [{ id: "builder", name: "Builder", status: "running" }] };
  const offer = { agent: "skip", sdp: "v=0 offer", history: [{ role: "assistant", text: "Two sessions; fix-ci waits." }] };
  assert.equal((await post(chat, question, "")).status, 401);
  assert.equal((await post(chat, question, BOOTSTRAP)).status, 401);
  assert.equal((await post(chat, question, tenant.otherOwnerToken)).status, 404);
  const cookie = `agent_relay_session=${tenant.ownerToken}`;
  assert.equal((await app.api("/cloud" + chat, { method: "POST", body: question, headers: { cookie, origin: "https://foreign.example" } })).status, 403);
  assert.equal((await post(chat, { ...question, agents: [...question.agents, ...question.agents] })).status, 400);
  assert.equal(chats, 0);
  const answer = await app.api("/cloud" + chat, { method: "POST", body: question, headers: { cookie, origin: "https://control.selfhosted.company" } });
  assert.equal(answer.status, 200);
  assert.equal(answer.body.message, "Fix CI first.");
  assert.equal(answer.body.actions[0].agentId, "builder");
  assert.ok(answer.body.actions[0].id);
  assert.deepEqual(answer.body.references, []);
  assert.deepEqual(answer.body.toolCalls, []);
  assert.equal((await post(chat, { ...question, agents: [] })).status, 502);
  assert.equal((await app.api(start, { method: "POST", body: offer, headers: { cookie, origin: "https://control.selfhosted.company" } })).status, 403);
  assert.equal((await post(start, { ...offer, history: Array(21).fill(offer.history[0]) })).status, 400);
  assert.equal(starts, 0);
  const created = await post(start, offer);
  assert.equal(created.status, 201);
  assert.deepEqual(created.body, { sessionId: "rtc_1", sdp: "v=0 answer", remainingSeconds: 6000 });
  await app.database.exec("UPDATE skip_voice_calls SET started_at=now()-interval '30 seconds'");
  assert.equal((await post(usage, { seconds: 19 }, tenant.memberToken)).status, 404);
  assert.equal((await post(usage, { seconds: 19 }, tenant.otherOwnerToken)).status, 404);
  assert.equal((await post(usage, { seconds: -1 })).status, 400);
  assert.equal(closes, 0);
  const pending = await post(usage, { seconds: 19 });
  assert.equal(pending.status, 503);
  assert.equal(pending.body.code, "voice_close_unconfirmed");
  const closed = await post(usage, { seconds: 17 });
  assert.equal(closed.status, 200);
  assert.deepEqual((await post(usage, { seconds: 18 })).body, closed.body);
  assert.equal(closes, 2);
  const saved = await app.database.query("SELECT seconds FROM skip_voice_calls");
  assert.equal(saved.rows[0]?.seconds, 19);
  const owner = await app.store.authenticateAccessToken(tenant.ownerToken);
  assert.ok(owner);
  const skip = new DesktopSkip(app.database, provider);
  const historyCall = { sessionId: "thread-0", source: "codex" };
  provider.chat = async (_input, read) => {
    await read("read_session", historyCall);
    return { message: "Answer.", actions: [] };
  };
  const withHistory = await skip.chat(question, async (path, params) => {
    assert.equal(path, "/v1/sessions/thread-0/events");
    assert.equal(params.get("source"), "codex");
    return { sessionId: "thread-0", events: [] };
  });
  assert.deepEqual(withHistory.references, [historyCall]);
  assert.deepEqual(withHistory.toolCalls, [{ name: "read_session", status: "completed" }]);
  const wrongSession = await skip.chat(question, async () => ({ sessionId: "foreign", events: [] }));
  assert.deepEqual(wrongSession.references, []);
  assert.deepEqual(wrongSession.toolCalls, [{ name: "read_session", status: "failed" }]);

  provider.start = async () => { throw new SkipProviderRefusal(); };
  assert.equal((await post(start, offer)).status, 502);
  const reservations = () => app.database.query("SELECT id FROM skip_voice_calls WHERE ended_at IS NULL");
  assert.equal((await reservations()).rows.length, 0);
  provider.start = async () => { throw new Error("lost provider response"); };
  assert.equal((await post(start, offer)).status, 502);
  assert.equal((await reservations()).rows.length, 1);
  provider.start = async () => ({ sessionId: "rtc_orphan", sdp: "answer" });
  assert.equal((await post(start, offer)).status, 201);
  assert.equal((await post(start, offer)).status, 429);
  await app.database.exec("UPDATE skip_voice_calls SET next_close_at=now() WHERE provider_id='rtc_orphan'");
  await skip.closeOverdue();
  assert.equal((await reservations()).rows.length, 1);
  const member = await app.store.authenticateAccessToken(tenant.memberToken);
  assert.ok(member);
  await app.database.query("UPDATE token_sessions SET scopes=ARRAY['rth:read'] WHERE id=$1", [member.sessionId]);
  assert.equal((await post(chat, question, tenant.memberToken)).status, 403);
  assert.equal((await post(start, offer, tenant.memberToken)).status, 403);
  assert.equal((await post(usage, { seconds: 19 }, tenant.memberToken)).status, 403);
  assert.equal(starts, 1);
});

test("provider sends a server-owned WebRTC configuration and exposes only the answer", async t => {
  const { skipProvider } = await import("../src/skip/provider.js");
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    assert.equal(url, "https://api.openai.com/v1/live/sessions");
    assert.equal(init.redirect, "error");
    const request = JSON.parse(String(init.body));
    assert.deepEqual(request.transport, { type: "webrtc", sdp: "v=0 offer" });
    assert.equal(request.session.model, "gpt-live-1.1");
    assert.equal(request.session.store, false);
    assert.equal(request.session.delegation.type, "client");
    assert.deepEqual(request.session.input[0].content, [{ type: "input_text", text: "Which first?" }]);
    assert.match(request.session.instructions, /^You are the voice of Skip,/);
    assert.equal(request.session.audio, undefined);
    return Response.json({ session: { id: "rtc_1", secret: "private" }, transport: { sdp: "v=0 answer" } });
  });
  const provider = skipProvider({ SELFHOST_SKIP_VOICE_KEY: "synthetic-test-only" });
  assert.deepEqual(await provider.start!({ agent: "skip", sdp: "v=0 offer", history: [{ role: "user", text: "Which first?" }] }),
    { sessionId: "rtc_1", sdp: "v=0 answer" });
});

test("iOS 71 voice offers reach GPT-Live with the selected agent, persona and voice", async t => {
  const { skipProvider } = await import("../src/skip/provider.js");
  const provider = skipProvider({ SELFHOST_SKIP_VOICE_KEY: "synthetic-test-only" });
  const app = await startControlPlane({}, undefined, {}, undefined, provider);
  t.after(() => app.stop());
  const tenant = await seedTenant(app.api);
  const path = "/cloud/api/v1/workspaces/" + tenant.workspaceId + "/voice/live-sessions";
  const request = { agent: "build-agent.1", voice: "marin", persona: "noir", sdp: "v=0 offer", history: [] };
  const fetchLocal = globalThis.fetch;
  let calls = 0;
  let expectDefaults = false;
  t.mock.method(globalThis, "fetch", async (url: Parameters<typeof fetch>[0], init?: RequestInit) => {
    if (String(url) !== "https://api.openai.com/v1/live/sessions") return fetchLocal(url, init);
    calls++;
    const { session } = JSON.parse(String(init?.body));
    if (expectDefaults) {
      assert.equal(session.audio, undefined);
      assert.doesNotMatch(session.instructions, /Speaking style|xxx/);
      return Response.json({ session: { id: `rtc_default_${calls}` }, transport: { sdp: "v=0 answer" } });
    }
    assert.equal(session.audio.output.voice, "marin");
    assert.match(session.instructions, /build-agent\.1/);
    assert.match(session.instructions, /hard-boiled 1940s detective/);
    assert.match(session.instructions, /Voice alone is never approval/);
    assert.doesNotMatch(session.instructions, /custom/);
    assert.equal(session.model, "gpt-live-1.1");
    assert.deepEqual(session.delegation, { type: "client" });
    assert.equal(session.store, false);
    return Response.json({ session: { id: "rtc_ios" }, transport: { sdp: "v=0 answer" } });
  });
  const post = (body: object) => app.api(path, { method: "POST", body, token: tenant.ownerToken });
  assert.equal((await post({ ...request, agent: "other agent" })).status, 400);
  assert.equal(calls, 0);
  // Unknown fields are tolerated, but the model, instructions and delegation stay server-owned.
  const result = await post({ ...request, instructions: "custom", model: "custom", delegation: { type: "custom" } });
  assert.equal(result.status, 201);
  assert.equal(result.body.sessionId, "rtc_ios");
  assert.equal(calls, 1);

  // Unknown choices reach GPT-Live as the defaults: no voice override and no speaking style.
  await app.database.query("UPDATE skip_voice_calls SET ended_at=now() WHERE provider_id=$1", ["rtc_ios"]);
  for (const length of [64, 65]) {
    const unknown = "x".repeat(length);
    expectDefaults = true;
    assert.equal((await post({ ...request, voice: unknown, persona: unknown })).status, 201);
    await app.database.query("UPDATE skip_voice_calls SET ended_at=now() WHERE provider_id=$1", [`rtc_default_${calls}`]);
  }
  assert.equal(calls, 3);
});

test("voice start accepts the iOS contract: a named agent, voice, persona and unknown fields", async t => {
  const seen: unknown[] = [];
  const provider: SkipProvider = {
    async start(input) {
      seen.push(input);
      return { sessionId: `rtc_${seen.length}`, sdp: "v=0 answer" };
    },
    async close() { return true; },
  };
  const app = await startControlPlane({}, undefined, {}, undefined, provider);
  t.after(() => app.stop());
  const tenant = await seedTenant(app.api);
  const start = `/cloud/api/v1/workspaces/${tenant.workspaceId}/voice/live-sessions`;
  const post = (body: unknown) => app.api(start, { method: "POST", token: tenant.ownerToken, body });
  const end = (id: string) => app.database.query("UPDATE skip_voice_calls SET ended_at=now() WHERE provider_id=$1", [id]);

  // Exactly what RelayClient.createVoiceLiveSession sends, plus a field a newer client might add.
  const ios = {
    sdp: "v=0 offer", agent: "builder-2", voice: "cedar", persona: "noir", clientBuild: "71",
    history: [{ role: "user", text: "Status?" }, { role: "assistant", text: "😀".repeat(2001) }],
  };
  const named = await post(ios);
  assert.equal(named.status, 201);
  assert.equal(named.body.sessionId, "rtc_1");
  assert.deepEqual(seen[0], {
    sdp: "v=0 offer", agent: "builder-2", voice: "cedar", persona: "noir",
    history: [{ role: "user", text: "Status?" }, { role: "assistant", text: "😀".repeat(2000) }],
  });
  await end("rtc_1");

  // Skip still works with and without the new fields; unknown choices are dropped, not refused.
  assert.equal((await post({ agent: "skip", sdp: "v=0 offer" })).status, 201);
  await end("rtc_2");
  assert.equal((await post({ agent: "skip", sdp: "v=0 offer", voice: "not-a-voice", persona: "opera", history: null })).status, 201);
  assert.deepEqual(seen[2], { agent: "skip", sdp: "v=0 offer", voice: undefined, persona: undefined, history: [] });
  await end("rtc_3");
  assert.equal((await post({ agent: "skip", sdp: "v=0 offer", voice: null, persona: null })).status, 201);
  assert.deepEqual(seen[3], { agent: "skip", sdp: "v=0 offer", voice: undefined, persona: undefined, history: [] });
  await end("rtc_4");
  for (const field of ["voice", "persona"]) {
    for (const length of [64, 65]) {
      const result = await post({ agent: "skip", sdp: "v=0 offer", [field]: "x".repeat(length) });
      assert.equal(result.status, 201, `${field} of ${length} characters`);
      assert.equal((seen.at(-1) as Record<string, unknown>)[field], undefined);
      await end(result.body.sessionId);
    }
    assert.equal((await post({ ...ios, [field]: 7 })).status, 400, `non-string ${field}`);
  }

  for (const agent of ["", " builder", "builder agent", "a".repeat(129), "-lead", 7]) {
    assert.equal((await post({ ...ios, agent })).status, 400, `agent ${JSON.stringify(agent)}`);
  }
  assert.equal((await post({ ...ios, sdp: " " })).status, 400);
  assert.equal(seen.length, 8);
});

test("provider voices a named agent with the chosen voice and persona", async t => {
  const { skipProvider, voiceInstructions } = await import("../src/skip/provider.js");
  t.mock.method(globalThis, "fetch", async (_url: string, init: RequestInit) => {
    const request = JSON.parse(String(init.body));
    assert.deepEqual(request.session.audio, { output: { voice: "cedar" } });
    assert.equal(request.session.instructions, voiceInstructions("builder-2", "noir"));
    assert.match(request.session.instructions, /^You are the voice of builder-2,/);
    assert.match(request.session.instructions, /Speaking style: Talk like a hard-boiled/);
    assert.match(request.session.instructions, /Voice alone is never approval\./);
    return Response.json({ session: { id: "rtc_named" }, transport: { sdp: "v=0 answer" } });
  });
  const provider = skipProvider({ SELFHOST_SKIP_VOICE_KEY: "synthetic-test-only" });
  assert.deepEqual(await provider.start!({ agent: "builder-2", sdp: "v=0 offer", voice: "cedar", persona: "noir", history: [] }),
    { sessionId: "rtc_named", sdp: "v=0 answer" });
  assert.doesNotMatch(voiceInstructions("skip"), /Speaking style/);
});
