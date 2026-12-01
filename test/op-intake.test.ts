import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { authenticatedCaller, decideOpRequest, engineEvidenceClient, enrollmentPath, verifierPath, type OpAuthority } from "../src/op-intake.js";

const now = Date.UTC(2026, 11, 1);
const time = (delta: number) => new Date(now + delta).toISOString();
const text = JSON.stringify({ provider: "onepassword", profile: "dev", targetHostId: "host-1", grantMinutes: 5, purpose: "dev request 🧪" }) + "\r\n";
const hash = createHash("sha256").update(text).digest("hex");
const binding = { active: true, principalType: "person", enrollmentFamily: "approved-family", ownerId: "owner-1", appWorkspaceId: "2d8bb678-8c4c-455a-b757-d377c97bd1be",
  workspaceId: "300000000000000000", agentId: "300000000000000001", runtimeKey: "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
  enrollmentRef: "ref-1", revision: "rev-1", logicalRuntimeId: "host-1", translatorId: "gate", epoch: "si_test",
  validFrom: time(-1000), validUntil: time(90000) };
const request = { purpose: "op-runtime-enrollment:resolve", operation: "send", approved_enrollment_ref: binding.enrollmentRef,
  workspace_id: binding.workspaceId, agent_id: binding.agentId, runtime_public_key: binding.runtimeKey, sender_incarnation_id: binding.epoch };
const messageId = "300000000000000002";
const observed = { status: "bound", purpose: "op-credential-intake.v3", message_id: messageId, workspace_id: binding.workspaceId,
  agent_id: binding.agentId, registration_epoch: binding.epoch, approved_enrollment_ref: binding.enrollmentRef,
  logical_runtime_id: binding.logicalRuntimeId, accepted_at: time(-600), original_proof_sha256: hash, accepted_request_sha256: hash,
  content: { accepted_text_sha256: hash, current_text_sha256: hash, unchanged: true },
  current: { local_observed_at: time(-100), local_epoch_active: true, retired_at: null, enrollment_revision: "rev-1",
    observed_at: time(-100), valid_until: time(10000) } };
const msg = { id: messageId, actor: binding.agentId, workspace: binding.workspaceId, text };
const grant = { enrollment: binding, grant: { ...binding, hostId: binding.logicalRuntimeId,
  orderingQualified: true, environment: "test", profile: "dev", maxGrantMinutes: 10, enrollmentRevision: binding.revision, validUntil: time(5000) } };
const auth: OpAuthority = { callers: [], enrollment: async () => binding, observeMessage: async () => observed,
  readMessage: async () => msg, authorizeMessage: async () => grant };
function verify(overrides: Partial<OpAuthority> = {}) {
  return decideOpRequest(verifierPath, { messageId }, { ...auth, ...overrides }, () => now);
}

const engineConfig = { origin: "https://engine.test", workspaceId: binding.workspaceId,
  brokerAgentId: "300000000000000003", observerToken: "fixture" };
const channel = "dmch_" + createHash("sha256").update([binding.workspaceId, binding.agentId,
  engineConfig.brokerAgentId].join(":")).digest("hex").slice(0, 24);
const messageEnvelope = { ok: true, data: { id: messageId, agent_id: binding.agentId, channel_id: channel, text } };

// Real byte streams, with no eager buffering by the fixture. A trailing chunk
// proves an overflow stops reading rather than buffering everything then refusing.
function streamedResponse(raw: unknown, options: { length?: string; status?: number; chunkSize?: number } = {}) {
  const bytes = new TextEncoder().encode(JSON.stringify(raw));
  let offset = 0, pulls = 0, cancelled = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulls++;
      if (offset === bytes.length) { controller.close(); return; }
      const end = Math.min(bytes.length, offset + (options.chunkSize ?? 1024));
      controller.enqueue(bytes.slice(offset, end));
      offset = end;
    },
    cancel() { cancelled++; },
  }, { highWaterMark: 0 });
  return { response: new Response(body, { status: options.status ?? 200,
    headers: options.length === undefined ? {} : { "content-length": options.length } }),
    stats: () => ({ pulls, cancelled, bytesRead: offset, totalBytes: bytes.length }) };
}

test("bounded Engine streams retain wrapped UTF-8 evidence with absent and exact Content-Length", async () => {
  for (const declared of [false, true]) {
    const streams: ReturnType<typeof streamedResponse>[] = [];
    const client = engineEvidenceClient(engineConfig, async url => {
      const raw = String(url).endsWith("/sender-incarnation") ? { ok: true, data: observed } : messageEnvelope;
      const stream = streamedResponse(raw, { chunkSize: 1,
        length: declared ? String(Buffer.byteLength(JSON.stringify(raw))) : undefined });
      streams.push(stream);
      return stream.response;
    });
    assert.equal((await verify(client)).status, 200);
    assert.equal(streams.length, 2);
    for (const stream of streams) {
      assert.equal(stream.stats().cancelled, 0);
      assert.equal(stream.stats().bytesRead, stream.stats().totalBytes);
      assert.equal(stream.response.body!.locked, false);
    }
  }
});

test("each Engine endpoint cancels oversized streams without trusting missing or lying lengths", async () => {
  for (const endpoint of ["observer", "message"] as const) {
    const budget = endpoint === "observer" ? 64 * 1024 : 256 * 1024;
    for (const length of [undefined, "1", "not-a-length"]) {
      // Multibyte padding catches character-count limits as well as post-JSON checks.
      const raw = { ...(endpoint === "observer" ? { ok: true, data: observed } : messageEnvelope),
        padding: "🧪".repeat(budget / 2) };
      const stream = streamedResponse(raw, { length, chunkSize: budget / 2 });
      const client = engineEvidenceClient(engineConfig, async url =>
        (String(url).endsWith("/sender-incarnation") === (endpoint === "observer"))
          ? stream.response : Response.json(endpoint === "observer" ? messageEnvelope : { ok: true, data: observed }));
      await assert.rejects(verify(client), { message: "OP observer unavailable" });
      assert.deepEqual(stream.stats(), { pulls: 3, cancelled: 1,
        bytesRead: budget * 1.5, totalBytes: Buffer.byteLength(JSON.stringify(raw)) });
      assert.equal(stream.response.body!.locked, false);
    }
  }
});

test("declared oversize cancels before reading, and refusal/outage bodies are released", async () => {
  for (const endpoint of ["observer", "message"] as const) {
    const budget = endpoint === "observer" ? 64 * 1024 : 256 * 1024;
    const stream = streamedResponse({}, { length: String(budget + 1) });
    const client = engineEvidenceClient(engineConfig, async () => stream.response);
    await assert.rejects(endpoint === "observer" ? client.observeMessage(messageId) : client.readMessage(messageId),
      { message: "OP observer unavailable" });
    assert.equal(stream.stats().pulls, 0);
    assert.equal(stream.stats().cancelled, 1);
  }
  for (const status of [403, 404, 410, 500, 302]) {
    const stream = streamedResponse({ private: "never exposed" }, { status });
    const client = engineEvidenceClient(engineConfig, async () => stream.response);
    if ([403, 404, 410].includes(status)) assert.equal(await client.observeMessage(messageId), null);
    else await assert.rejects(client.observeMessage(messageId), { message: "OP observer unavailable" });
    assert.equal(stream.stats().pulls, 0);
    assert.equal(stream.stats().cancelled, 1);
  }
});

test("both byte budgets accept the exact limit and refuse one byte more", async () => {
  for (const endpoint of ["observer", "message"] as const) {
    const budget = endpoint === "observer" ? 64 * 1024 : 256 * 1024;
    const base = { ...(endpoint === "observer" ? { ok: true, data: observed } : messageEnvelope), padding: "" };
    const paddingLength = budget - Buffer.byteLength(JSON.stringify(base));
    for (const extra of [0, 1]) {
      const raw = { ...base, padding: "x".repeat(paddingLength + extra) };
      const stream = streamedResponse(raw, { chunkSize: budget });
      const client = engineEvidenceClient(engineConfig, async url =>
        (String(url).endsWith("/sender-incarnation") === (endpoint === "observer"))
          ? stream.response : Response.json(endpoint === "observer" ? messageEnvelope : { ok: true, data: observed }));
      if (extra) {
        await assert.rejects(verify(client), { message: "OP observer unavailable" });
        assert.equal(stream.stats().cancelled, 1);
      } else {
        assert.equal((await verify(client)).status, 200);
        assert.equal(stream.stats().cancelled, 0);
      }
    }
  }
});

test("malformed JSON and stream errors never expose upstream contents", async () => {
  for (const mode of ["json", "stream"] as const) {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        if (mode === "stream") controller.error(new Error("private upstream proof"));
        else { controller.enqueue(new TextEncoder().encode("private upstream proof")); controller.close(); }
      },
    });
    const response = new Response(stream);
    const client = engineEvidenceClient(engineConfig, async () => response);
    await assert.rejects(client.observeMessage(messageId), { message: "OP observer unavailable" });
    assert.equal(response.body!.locked, false);
  }
});
test("service identity binds one configured caller, purpose and HTTPS audience", () => {
  const token = "x".repeat(32);
  const audience = "https://control.test";
  const policy: OpAuthority = { ...auth, callers: [{ caller: "gate", token, audience, purpose: "op-runtime-enrollment:resolve" }] };
  assert.equal(authenticatedCaller(policy, enrollmentPath, audience, "Bearer " + token), true);
  for (const [path, origin, credential] of [[verifierPath, audience, token], [enrollmentPath, "https://another.test", token],
    [enrollmentPath, audience, "sh_at_fixture"]] as const) assert.equal(authenticatedCaller(policy, path, origin, "Bearer " + credential), false);
});
test("resolver returns only canonical active enrollment and clips TTL", async () => {
  const resolve = (body: unknown, provider = auth) => decideOpRequest(enrollmentPath, body, provider, () => now);
  assert.deepEqual((await resolve(request)).body, { active: true, enrollment_ref: "ref-1", revision: "rev-1",
    workspace_id: binding.workspaceId, agent_id: binding.agentId, logical_runtime_id: "host-1", runtime_public_key: binding.runtimeKey,
    allowed_translator_id: "gate", observed_at: time(0), valid_until: time(60000) });
  assert.equal((await resolve({ ...request, caller: "engine" })).status, 400);
  for (const field of ["approved_enrollment_ref", "sender_incarnation_id", "workspace_id", "agent_id", "runtime_public_key"])
    assert.notEqual((await resolve({ ...request, [field]: "other" })).status, 200);
  assert.equal((await resolve(request, { ...auth, enrollment: async () => null })).status, 403);
});
test("initial and final broker calls bind exact accepted UTF-8 text and freshest grant deadline", async () => {
  const expected = { messageId, agentId: binding.agentId, workspaceId: binding.workspaceId, ownerId: binding.ownerId,
    hostId: binding.logicalRuntimeId, registrationEpoch: binding.epoch, taskId: "relay:" + messageId,
    acceptedTextSha256: hash, validUntil: time(5000) };
  assert.deepEqual((await verify()).body, expected);
  assert.deepEqual((await verify()).body, expected);
  assert.equal((await verify({ readMessage: async () => ({ ...msg, text: text.replace("\r\n", "\n") }) })).status, 403);
  for (const observation of [{ status: "unknown" }, { ...observed, content: { ...observed.content, accepted_text_sha256: undefined } },
    { ...observed, content: { ...observed.content, current_text_sha256: "a".repeat(64) } }])
    assert.equal((await verify({ observeMessage: async () => observation })).status, 403);
  for (const change of [{ active: false }, { revision: "rev-2" }, { epoch: "si_new" }, { validUntil: time(0) }])
    assert.equal((await verify({ authorizeMessage: async () => ({ ...grant, enrollment: { ...binding, ...change } }) })).status, 403);
  for (const change of [{ orderingQualified: false }, { active: false }, { profile: "prod" }, { environment: "production" },
    { appWorkspaceId: "2d8bb678-8c4c-455a-b757-d377c97bd1bf" }, { ownerId: "other" }, { maxGrantMinutes: 1 }])
    assert.equal((await verify({ authorizeMessage: async () => ({ ...grant, grant: { ...grant.grant, ...change } }) })).status, 403);
  assert.equal((await verify({ authorizeMessage: async () => null })).status, 403);
});

test("final authorization can refuse an unqualified ordering even when the Engine proof is current", async () => {
  assert.equal((await verify({ authorizeMessage: async () => null })).status, 403);
  assert.equal((await verify({ observeMessage: async () => ({ ...observed,
    current: { ...observed.current, local_observed_at: time(1) } }) })).status, 403);
  assert.equal((await verify({ observeMessage: async () => ({ ...observed,
    current: { ...observed.current, retired_at: time(-2) } }) })).status, 403);
});

test("protected observer and separate DM read pin origin, workspace and broker recipient", async () => {
  const brokerAgentId = "300000000000000003";
  const channel = "dmch_" + createHash("sha256").update([binding.workspaceId, binding.agentId, brokerAgentId].join(":")).digest("hex").slice(0, 24);
  const calls: string[] = [];
  let channelId = channel;
  const client = engineEvidenceClient({ origin: "https://engine.test", workspaceId: binding.workspaceId,
    brokerAgentId, observerToken: "fixture" }, async (url, init) => {
    assert.equal(init?.redirect, "error");
    assert.equal(new Headers(init?.headers).get("Authorization"), "Bearer fixture");
    calls.push(String(url));
    return Response.json(String(url).endsWith("/sender-incarnation") ? { ok: true, data: observed } :
      { ok: true, data: { id: messageId, agent_id: binding.agentId, channel_id: channelId, text } });
  });
  assert.equal((await verify(client)).status, 200);
  assert.deepEqual(calls, ["https://engine.test/v1/messages/" + messageId + "/sender-incarnation",
    "https://engine.test/v1/messages/" + messageId]);
  channelId = "unrelated-channel";
  assert.equal((await verify(client)).status, 403);
});

test("both mounted internal routes refuse absent authority and preserve outage vs denial", async t => {
  const { createServer } = await import("node:http");
  const { createApp } = await import("../src/app.js");
  const { ControlPlaneStore } = await import("../src/store.js");
  const { close, listen, PGliteDatabase, request: post } = await import("./support/harness.js");
  const audience = "https://control.test";
  const token = "test-only-broker-credential".repeat(2);
  const database = new PGliteDatabase();
  t.after(() => database.close());
  const config = { databaseUrl: "unused", publicBaseUrl: audience, dashboardUrl: audience,
    relaycastUrl: "http://unused.test", relaycastPublicUrl: "https://cast.test",
    relayhistoryUrl: "http://unused.test", relayhistoryPublicUrl: "https://history.test",
    sessionReadApi: { url: "http://unused.test", publicUrl: "https://history.test", secret: "unused".repeat(8) },
    internalServiceToken: null, bootstrapToken: "unused".repeat(8), encryptionKeyring: { active: { id: "test", key: Buffer.alloc(32) } },
    oauthRedirectUrl: audience + "/unused", host: "127.0.0.1", port: 3000 };
  const store = new ControlPlaneStore(database, config.encryptionKeyring, 0);

  for (const configured of [false, true]) {
    const server = createServer();
    const base = await listen(server);
    const pinnedOrigin = base.replace("http:", "https:");
    const opAuthority: OpAuthority | undefined = configured ? { ...auth,
      callers: [{ caller: "broker", audience: pinnedOrigin, purpose: "credential-intake:verify", token }],
      observeMessage: async () => { throw new Error("private provider error"); } } : undefined;
    server.on("request", createApp({ config: { ...config, publicBaseUrl: pinnedOrigin }, store, opAuthority }));
    try {
      for (const path of [verifierPath, enrollmentPath]) {
        const result = await post(base, path, { method: "POST", body: { messageId } });
        assert.equal(result.status, configured ? 403 : 503);
      }
      if (configured) {
        const result = await post(base, verifierPath, { method: "POST", token, body: { messageId } });
        assert.equal(result.status, 503);
        assert.deepEqual(result.body, { error: "op_authority_unavailable" });
        let authorizations = 0;
        opAuthority!.authorizeMessage = async () => { authorizations++; return grant; };
        for (const endpoint of ["observer", "message"] as const) {
          const overflow = streamedResponse({ ...(endpoint === "observer" ? { ok: true, data: observed } : messageEnvelope),
            private: "private upstream proof must not escape ".repeat(16000) }, { length: "1", chunkSize: 32768 });
          Object.assign(opAuthority!, engineEvidenceClient(engineConfig, async url =>
            (String(url).endsWith("/sender-incarnation") === (endpoint === "observer"))
              ? overflow.response : Response.json({ ok: true, data: observed })));
          const refused = await post(base, verifierPath, { method: "POST", token, body: { messageId } });
          assert.equal(refused.status, 503);
          assert.deepEqual(refused.body, { error: "op_authority_unavailable" });
          assert.equal(overflow.stats().cancelled, 1);
          assert.equal(authorizations, 0);
        }
      }
    } finally { await close(server); }
  }
});

test("Engine envelope failures, explicit refusal and wrong numeric workspace stay distinct", async () => {
  const configured = { origin: "https://engine.test", workspaceId: binding.workspaceId, brokerAgentId: "300000000000000003", observerToken: "fixture" };
  for (const malformed of [observed, {ok:false,data:observed}, {ok:true}, {ok:true,data:{status:"bound"}}]) {
    const client = engineEvidenceClient(configured, async () => Response.json(malformed));
    await assert.rejects(verify(client), /OP observer unavailable/);
  }
  for (const reply of [new Response(null,{status:403}), Response.json({ok:true,data:{status:"unknown"}}),
    Response.json({ok:true,data:{...observed,workspace_id:"300000000000000099"}})]) {
    const client = engineEvidenceClient(configured, async () => reply);
    assert.equal((await verify(client)).status,403);
  }
  assert.equal((await decideOpRequest(enrollmentPath,{...request,workspace_id:"300000000000000099"},auth,()=>now)).status,403);
  assert.equal((await verify({authorizeMessage:async()=>({...grant,grant:{...grant.grant,workspaceId:"300000000000000099"}})})).status,403);
});
