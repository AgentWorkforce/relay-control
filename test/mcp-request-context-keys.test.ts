import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { logMcpRequestContextKeys } from "../src/mcp/request-context-keys.js";

const ENV = "RELAY_MCP_DIAGNOSTIC_KEYS_LOG";
const headers = { Authorization: "Bearer secret-authorization", cookie: "secret-cookie", "X-Api-Key": "secret-api-key" };
const call = { jsonrpc: "2.0", id: "secret-rpc-id", method: "tools/call", params: {
  name: "list_relay_agents", arguments: { text: "secret-tool-argument" }, _meta: {
    "openai/session": "secret-openai-session", "claudecode/toolUseId": "secret-tool-use",
    nested: { chat: "secret-chat", count: 927364, flag: true, empty: null, items: [{ token: "secret-token" }] },
  },
} };

function setEnv(t: TestContext, value?: string) {
  const previous = process.env[ENV];
  t.after(() => { if (previous === undefined) delete process.env[ENV]; else process.env[ENV] = previous; });
  if (value === undefined) delete process.env[ENV]; else process.env[ENV] = value;
}

test("context key diagnostics are off unless explicitly enabled", t => {
  setEnv(t);
  const log = t.mock.method(console, "info", () => {});
  for (const value of [undefined, "false", "0", "true", "", "yes"]) {
    if (value === undefined) delete process.env[ENV]; else process.env[ENV] = value;
    logMcpRequestContextKeys(headers, call, "mcp");
  }
  assert.equal(log.mock.callCount(), 0);
});

test("context key diagnostics emit one sanitized JSON line per call", t => {
  setEnv(t, "1");
  const log = t.mock.method(console, "info", () => {});
  logMcpRequestContextKeys(headers, call, "mcp");
  assert.equal(log.mock.callCount(), 1);
  const args = log.mock.calls[0]!.arguments as unknown[];
  assert.equal(args.length, 1);
  const line = String(args[0]);
  assert.equal(line.split("\n").length, 1);
  assert.deepEqual(JSON.parse(line), {
    event: "mcp_request_context_keys", header_names: ["authorization", "cookie", "x-api-key"],
    meta_keys: [
      { path: "claudecode/toolUseId", type: "string", string_length: 15 },
      { path: "nested", type: "object" },
      { path: "nested.chat", type: "string", string_length: 11 },
      { path: "nested.count", type: "number" },
      { path: "nested.empty", type: "null" },
      { path: "nested.flag", type: "boolean" },
      { path: "nested.items", type: "array" },
      { path: "nested.items.0", type: "object" },
      { path: "nested.items.0.token", type: "string", string_length: 12 },
      { path: "openai/session", type: "string", string_length: 21 },
    ],
    tool: "list_relay_agents", oauth_connector_kind: "mcp",
    has_openai_session: true, has_claudecode_tool_use_id: true,
  });
  for (const secret of ["secret-", "927364", "Bearer", "arguments", "rpc-id"]) assert.ok(!line.includes(secret), secret);
});

test("context key diagnostics skip other RPC methods and tolerate absent metadata", t => {
  setEnv(t, "1");
  const log = t.mock.method(console, "info", () => {});
  logMcpRequestContextKeys({}, [null, [], { method: "tools/list" }, { method: "tools/call", params: { name: 7 } },
    { method: "tools/call", params: { name: "ping" } },
    { method: "tools/call", params: { name: "ping", _meta: { "openai/session": null } } }], "chatgpt");
  assert.equal(log.mock.callCount(), 2);
  const [first, second] = log.mock.calls.map(entry => JSON.parse(String(entry.arguments[0])));
  assert.deepEqual(first.meta_keys, []);
  assert.equal(first.oauth_connector_kind, "chatgpt");
  assert.equal(first.has_openai_session, false);
  assert.equal(first.has_claudecode_tool_use_id, false);
  assert.equal(second.has_openai_session, true);
});
