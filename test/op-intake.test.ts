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
