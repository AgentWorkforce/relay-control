import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { admissionConnectorKind, connectorKind } from "../src/mcp/oauth/connector-kind.js";
import { chatSessionHash } from "../src/mcp/chatgpt-events/protocol.js";

const priorClaudeFlag = process.env.CLAUDE_CHAT_IDENTITIES_ENABLED;
before(() => { process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = "true"; });
after(() => { if (priorClaudeFlag === undefined) delete process.env.CLAUDE_CHAT_IDENTITIES_ENABLED; else process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = priorClaudeFlag; });

const callback = "https://claude.ai/api/mcp/auth_callback";
const params = { _meta: { "com.anthropic/session": "claude-session-fixture" } };
const expected = "c3c579495cb70d95c829df3e01639320565306a2de5ae3524a33485fff75c59a";

test("every advertised Connect operation keeps the original connector authority", async () => {
  const { CONNECT_TOOLS } = await import("../src/mcp/connect-tool-names.js");
  const { prepareClaudeChat } = await import("../src/mcp/claude-chat.js");
  for (const name of CONNECT_TOOLS) {
    const context = { oauth: { access: { agentName: "original", agentRemoteId: "original-id" } }, relay: {
      database: { transaction: async () => { throw new Error("Connect must not resolve a chat actor"); } },
      keyring: { active: { id: "test", key: Buffer.alloc(32, 1) } },
    } } as unknown as import("../src/mcp/context.js").McpContext;
    await prepareClaudeChat(context, { method: "tools/call", params: { name, _meta: params._meta } }, new Headers());
    assert.equal(context.oauth!.access.agentName, "original", name);
    assert.equal(context.oauth!.chatIdentity, undefined, name);
  }
});

test("Claude host context uses a separate stable hash namespace without transport fallback", () => {
  assert.equal(chatSessionHash(params, new Headers(), "claude-chat"), expected);
  assert.equal(chatSessionHash(params, new Headers({ "mcp-session-id": "reconnected" }), "claude-chat"), expected);
  assert.notEqual(chatSessionHash({ _meta: { "openai/session": "claude-session-fixture" } }, new Headers()), expected);
  assert.notEqual(chatSessionHash({ _meta: { "com.anthropic/session": "second-chat" } }, new Headers(), "claude-chat"), expected);
  assert.equal(chatSessionHash(params, new Headers(), "mcp"), null);
  assert.equal(chatSessionHash(params, new Headers(), "chatgpt"), null);
});

test("missing or malformed Claude metadata never selects another provider or a model argument", () => {
  const headers = new Headers({ "x-anthropic-session": "guess", "x-openai-session": "guess", "mcp-session-id": "guess" });
  for (const value of [undefined, null, "", 1, {}, [], "x".repeat(513)]) {
    assert.equal(chatSessionHash({ _meta: { "com.anthropic/session": value, "openai/session": "guess" } }, headers, "claude-chat"), null);
  }
  assert.equal(chatSessionHash({ arguments: params }, headers, "claude-chat"), null);
  assert.ok(chatSessionHash({ _meta: { "com.anthropic/session": "x".repeat(512) } }, headers, "claude-chat"));
});

test("Claude classification follows actual OAuth code delivery and refuses mixed or lookalike registration", () => {
  assert.equal(connectorKind({ clientName: "Other", redirectUris: [callback] }), "claude-chat");
  const mixed = { clientName: "Claude", redirectUris: [callback, "https://example.test/callback"] };
  assert.equal(connectorKind(mixed), "mcp");
  assert.equal(admissionConnectorKind(mixed, [callback]), "claude-chat");
  assert.equal(admissionConnectorKind(mixed, ["https://example.test/callback"]), "mcp");
  assert.equal(admissionConnectorKind(mixed, [callback, "https://example.test/callback"]), "mcp");
  for (const uri of ["http://claude.ai/cb", "https://claude.ai.evil.test/cb", "https://evilclaude.ai/cb", "https://claude.ai:8443/cb", "https://user@claude.ai/cb", "https://api.anthropic.com/cb", "claude://claude.ai/cb", "bad"]) {
    assert.equal(admissionConnectorKind({ clientName: "Claude Chat", redirectUris: [uri] }), "mcp");
  }
});

test("Claude actor selection rejects a new 65-character name before allocation", async () => {
  const { selectClaudeChatIdentity } = await import("../src/mcp/claude-chat.js");
  const context = {
    oauth: { access: { agentName: "original" } },
    workspace: { relaycastWorkspaceId: "workspace" },
    claudeChat: { sessionHash: "chat", service: { resolveSession: async () => null } },
  } as unknown as import("../src/mcp/context.js").McpContext;
  await assert.rejects(selectClaudeChatIdentity(context, "n".repeat(65)), /at most 64 characters/);
});
