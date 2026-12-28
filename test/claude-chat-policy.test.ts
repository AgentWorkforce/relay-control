import assert from "node:assert/strict";
import test from "node:test";
import { automaticClaudeChatName, claudeChatIdentitiesEnabled, claudeChatIdentityBudget, MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES } from "../src/mcp/claude-chat-policy.js";
import { connectorKind } from "../src/mcp/oauth/connector-kind.js";
import { prepareClaudeChat } from "../src/mcp/claude-chat.js";
import type { McpContext } from "../src/mcp/context.js";

test("Claude identity rollout is dormant by default and rollback leaves legacy context untouched", async t => {
  const prior = process.env.CLAUDE_CHAT_IDENTITIES_ENABLED;
  t.after(() => { if (prior === undefined) delete process.env.CLAUDE_CHAT_IDENTITIES_ENABLED; else process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = prior; });
  const client = { clientName: "Claude", redirectUris: ["https://claude.ai/callback"] };
  delete process.env.CLAUDE_CHAT_IDENTITIES_ENABLED;
  assert.equal(claudeChatIdentitiesEnabled(), false);
  assert.equal(connectorKind(client), "mcp");
  const context = {} as McpContext;
  await prepareClaudeChat(context, { method: "tools/call", params: { name: "join_relay", _meta: { "com.anthropic/session": "legacy" } } }, new Headers());
  assert.equal(context.claudeChat, undefined);
  process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = "true";
  assert.equal(connectorKind(client), "claude-chat");
  process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = "false";
  assert.equal(connectorKind(client), "mcp");
});

test("automatic Claude names have a separate bounded budget from person-chosen names", () => {
  const automatic = Array.from({ length: 100 }, (_, n) => automaticClaudeChatName("grant", String(n)));
  const named = Array.from({ length: 100 }, (_, n) => "named-" + n);
  const next = automaticClaudeChatName("grant", "next");
  assert.equal(claudeChatIdentityBudget(next, [...automatic, ...named], 100).names.length, 100);
  assert.equal(claudeChatIdentityBudget(next, [...automatic, ...named], 100).limit, MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES);
  assert.equal(claudeChatIdentityBudget("new-name", [...automatic, ...named], 100).names.length, 100);
  assert.equal(claudeChatIdentityBudget("new-name", [...automatic, ...named], 100).limit, 100);
  const full = Array.from({ length: MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES }, (_, n) => automaticClaudeChatName("grant", String(n)));
  assert.equal(claudeChatIdentityBudget(next, full, 100).names.length, MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES);
});
