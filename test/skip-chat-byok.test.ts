import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { seedTenant, startControlPlane } from "./flows-helpers.js";
import { encryptSecret } from "../src/crypto.js";
import { skipProvider } from "../src/skip/provider.js";

const SERVER_KEY = "sk-ant-server-synthetic-key-0001";
const question = { messages: [{ role: "user", content: "Which first?" }], agents: [{ id: "builder", name: "Builder", status: "running" }] };
const answer = JSON.stringify({ message: "Fix CI first.", actions: [{ type: "send_message", agentId: "builder", message: "Please check CI." }] });
type Sent = { url: string; headers: Record<string, string>; body: any };

/** Control with the real provider and key routes; only model providers are faked. */
async function start(t: TestContext, env: Record<string, string>, reply: (sent: Sent, round: number) => Response) {
  const app = await startControlPlane({}, undefined, {}, undefined, skipProvider(env), true);
  t.after(() => app.stop());
  const tenant = await seedTenant(app.api);
  const logs: unknown[] = [];
  t.mock.method(console, "error", (...line: unknown[]) => { logs.push(line); });
  const sent: Sent[] = [];
  const local = globalThis.fetch;
  t.mock.method(globalThis, "fetch", async (url: Parameters<typeof fetch>[0], init?: RequestInit) => {
    if (String(url).startsWith("http://127.0.0.1")) return local(url, init);
    if (String(url).startsWith("http://relayhistory.invalid")) throw new Error("History is unreachable");
    assert.equal(init?.redirect, "error");
    sent.push({ url: String(url), headers: init!.headers as Record<string, string>, body: JSON.parse(String(init!.body)) });
    return reply(sent.at(-1)!, sent.length);
  });
  const base = `/api/v1/workspaces/${tenant.workspaceId}`;
  return {
    app, tenant, sent, logs,
    addKey: async (modelProvider: string, key: string) => {
      const saved = await app.api(`${base}/provider-credentials/byok`, { method: "POST", token: tenant.ownerToken, body: { modelProvider, key } });
      assert.equal(saved.status, 201);
      return saved.body.id as string;
    },
    chat: (token = tenant.ownerToken, path = `/cloud${base}`) => app.api(`${path}/skip/chat`, { method: "POST", token, body: question }),
  };
}

const providers = [
  {
    id: "anthropic", key: "sk-ant-api03-synthetic-workspace-0001", url: "https://api.anthropic.com/v1/messages", model: "claude-sonnet-4-6",
    header: ["x-api-key", ""],
    call: { content: [{ type: "tool_use", id: "c1", name: "list_sessions", input: { query: "ci" } }] },
    final: { content: [{ type: "text", text: answer }] },
    replayed: [
      { role: "assistant", content: [{ type: "tool_use", id: "c1", name: "list_sessions", input: { query: "ci" } }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "c1", content: "History evidence unavailable." }] },
    ],
  },
  ...[
    { id: "openai", key: "sk-synthetic-openai-workspace-0001", url: "https://api.openai.com/v1/responses", model: "gpt-6.2-sol" },
    { id: "xai", key: "xai-synthetic-workspace-key-0001", url: "https://api.x.ai/v1/responses", model: "grok-4.7" },
  ].map(provider => {
    const output = [
      { type: "reasoning", id: "r1", encrypted_content: "opaque" },
      { type: "function_call", id: "f1", call_id: "c1", name: "list_sessions", arguments: "{\"query\":\"ci\"}" },
    ];
    return {
      ...provider, header: ["authorization", "Bearer "], call: { output },
      final: { output: [{ type: "message", content: [{ type: "output_text", text: answer }] }] },
      replayed: [...output, { type: "function_call_output", call_id: "c1", output: "History evidence unavailable." }],
    };
  }),
  ...[
    { id: "openrouter", key: "sk-or-v1-synthetic-workspace-0001", url: "https://openrouter.ai/api/v1/chat/completions", model: "anthropic/claude-sonnet-5.6" },
    { id: "google", key: "AIza-synthetic-workspace-key-0001", url: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", model: "gemini-3.8-flash" },
  ].map(provider => {
    const message = {
      role: "assistant", content: null,
      // Gemini refuses the next round unless its signature comes back.
      tool_calls: [{ id: "c1", type: "function", extra_content: { google: { thought_signature: "opaque" } }, function: { name: "list_sessions", arguments: "{\"query\":\"ci\"}" } }],
    };
    return {
      ...provider, header: ["authorization", "Bearer "], call: { choices: [{ message }] },
      final: { choices: [{ message: { role: "assistant", content: "```json\n" + answer + "\n```" } }] },
      replayed: [message, { role: "tool", tool_call_id: "c1", content: "History evidence unavailable." }],
    };
  }),
];

for (const provider of providers) {
  test(`Skip chat uses the workspace's ${provider.id} key and keeps its contract across a history tool round`, async t => {
    const h = await start(t, { SELFHOST_SKIP_CHAT_KEY: SERVER_KEY }, (_sent, round) => Response.json(round === 1 ? provider.call : provider.final));
    const id = await h.addKey(provider.id, provider.key);
    // Any member can chat with the workspace key.
    const result = await h.chat(h.tenant.memberToken);
    assert.equal(result.status, 200, result.text);
    assert.equal(result.body.message, "Fix CI first.");
    assert.equal(result.body.actions[0].agentId, "builder");
    // History is unreachable here: the failed call is reported and answered.
    assert.deepEqual(result.body.toolCalls, [{ name: "list_sessions", status: "failed" }]);
    assert.equal(h.sent.length, 2);
    for (const sent of h.sent) {
      assert.equal(sent.url, provider.url);
      assert.equal(sent.headers[provider.header[0]!], provider.header[1] + provider.key);
      assert.equal(sent.body.model, provider.model);
      assert.equal(sent.body.tools.length, 3);
      assert.doesNotMatch(JSON.stringify(sent), new RegExp(SERVER_KEY));
    }
    assert.deepEqual((h.sent[1]!.body.messages ?? h.sent[1]!.body.input).slice(-provider.replayed.length), provider.replayed);
    assert.ok(!result.text.includes(provider.key));
    const audit = await h.app.database.query("SELECT actor_kind, target FROM admin_audit_events WHERE action = 'coding_agent.model_call'");
    assert.deepEqual(audit.rows, [{ actor_kind: "user", target: `${provider.id}:${id}` }]);
    const used = await h.app.database.query<{ used: boolean }>("SELECT last_used_at IS NOT NULL AS used FROM coding_agent_credentials");
    assert.equal(used.rows[0]?.used, true);
  });
}

test("Skip chat follows the workspace's key selection and never crosses workspaces", async t => {
  const h = await start(t, {}, sent => Response.json(sent.url.includes("anthropic") ? providers[0]!.final : providers[1]!.final));
  await h.addKey("openai", "sk-synthetic-openai-first-0001");
  const second = await h.addKey("openai", "sk-synthetic-openai-second-0002");
  const usedKey = async () => { assert.equal((await h.chat()).status, 200); return h.sent.at(-1)!.headers; };
  assert.equal((await usedKey()).authorization, "Bearer sk-synthetic-openai-first-0001");
  const activated = await h.app.api(`/api/v1/workspaces/${h.tenant.workspaceId}/cloud-agents/${second}/activate`, {
    method: "POST", token: h.tenant.ownerToken, body: { selection: "model" },
  });
  assert.equal(activated.status, 200);
  assert.equal((await usedKey()).authorization, "Bearer sk-synthetic-openai-second-0002");

  // With several providers, the documented order decides; a key that failed its check is passed over.
  const anthropic = await h.addKey("anthropic", "sk-ant-api03-synthetic-0003");
  assert.equal((await usedKey())["x-api-key"], "sk-ant-api03-synthetic-0003");
  await h.app.database.query("UPDATE coding_agent_credentials SET status='error' WHERE id=$1", [anthropic]);
  assert.equal((await usedKey()).authorization, "Bearer sk-synthetic-openai-second-0002");

  const calls = h.sent.length;
  const other = await h.chat(h.tenant.otherOwnerToken, `/api/v1/workspaces/${h.tenant.otherWorkspaceId}`);
  assert.equal(other.status, 409, other.text);
  assert.equal(other.body.code, "provider_key_missing");
  assert.equal(h.sent.length, calls);
});

test("Skip chat without a workspace key uses the server key, or says no key is configured", async t => {
  await t.test("server key", async t => {
    const h = await start(t, { SELFHOST_SKIP_CHAT_KEY: SERVER_KEY, SELFHOST_SKIP_CHAT_MODEL: "custom-model" }, () => Response.json(providers[0]!.final));
    assert.equal((await h.chat()).status, 200);
    assert.equal(h.sent[0]!.headers["x-api-key"], SERVER_KEY);
    assert.equal(h.sent[0]!.body.model, "custom-model");
  });
  await t.test("server key refused", async t => {
    const h = await start(t, { SELFHOST_SKIP_CHAT_KEY: SERVER_KEY }, () => new Response(null, { status: 401 }));
    const refused = await h.chat();
    // The workspace cannot fix the server's key, so it is not told to.
    assert.equal(refused.status, 502);
    assert.equal(refused.body.code, "skip_upstream");
  });
  await t.test("no key", async t => {
    const h = await start(t, {}, () => assert.fail("no provider call"));
    const missing = await h.chat();
    assert.equal(missing.status, 409);
    assert.equal(missing.body.code, "provider_key_missing");
    // A setup token holds the selection but cannot call the model API.
    const setup = await h.app.api(`/api/v1/workspaces/${h.tenant.workspaceId}/provider-credentials/setup-token`, {
      method: "POST", token: h.tenant.ownerToken, body: { token: "sk-ant-oat01-synthetic-setup-0001" },
    });
    assert.equal(setup.status, 201);
    assert.equal((await h.chat()).body.code, "provider_key_missing");
  });
});

test("a workspace key that does not work is reported without falling back or leaking", async t => {
  const key = "xai-synthetic-rejected-key-0001";
  let reply = () => new Response(null, { status: 401 });
  const h = await start(t, { SELFHOST_SKIP_CHAT_KEY: SERVER_KEY }, () => reply());
  const id = await h.addKey("xai", key);
  const expect = async (status: number, code: string, calls: number) => {
    const before = h.sent.length;
    const result = await h.chat();
    assert.equal(result.status, status, result.text);
    assert.equal(result.body.code, code);
    assert.ok(!result.text.includes(key));
    assert.equal(h.sent.length - before, calls);
  };
  await expect(409, "provider_key_rejected", 1);
  reply = () => Response.json({ code: "invalid-argument", error: `Incorrect API key provided: ${key}` }, { status: 400 });
  await expect(409, "provider_key_rejected", 1);
  reply = () => Response.json({ error: "Unknown model" }, { status: 400 });
  await expect(502, "skip_upstream", 1);
  reply = () => new Response(null, { status: 429 });
  await expect(502, "skip_upstream", 1);

  await h.app.database.query("UPDATE coding_agent_credentials SET status='error' WHERE id=$1", [id]);
  await expect(409, "provider_key_rejected", 0);
  await h.app.database.query("UPDATE coding_agent_credentials SET status='connected', secret_ciphertext=$2 WHERE id=$1",
    [id, encryptSecret(key, { id: "test-key", key: Buffer.alloc(32, 8) })]);
  await expect(409, "provider_key_rejected", 0);
  assert.ok(h.sent.every(sent => sent.url === "https://api.x.ai/v1/responses"));
  assert.ok(h.logs.length > 0);
  assert.ok(!JSON.stringify(h.logs).includes(key));
});

test("a malformed fenced answer is refused without blocking the server", async t => {
  const h = await start(t, { SELFHOST_SKIP_CHAT_KEY: SERVER_KEY }, () =>
    Response.json({ content: [{ type: "text", text: "```json" + "\n".repeat(100_000) + "x" }] }));
  const started = performance.now();
  const result = await h.chat();
  assert.equal(result.status, 502);
  assert.equal(result.body.code, "skip_upstream");
  assert.ok(performance.now() - started < 5_000);
});
