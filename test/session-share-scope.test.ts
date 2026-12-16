import assert from "node:assert/strict";
import test from "node:test";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { planToolGroups } from "../src/mcp/catalog.js";
import { historyReadable, type McpContext } from "../src/mcp/context.js";
import { registerSessionShareTools } from "../src/mcp/session-shares.js";
import type { Principal } from "../src/store.js";
import type { SessionShareService } from "../src/sessions/share-service.js";

test("Share MCP tools require the same history permission for visibility and every call", async () => {
  const oauthToken = `mcp_at_${"a".repeat(43)}`;
  const nativeToken = `sh_at_${"b".repeat(43)}`;
  const cases = [
    { token: oauthToken, scopes: ["relay:mcp"], allowed: false },
    { token: oauthToken, scopes: ["relay:mcp", "relay:history"], allowed: true },
    { token: nativeToken, scopes: ["account", "rth:read"], allowed: true },
  ];
  for (const item of cases) {
    const principal = { userId: "person", scopes: item.scopes } as Principal;
    const readable = () => historyReadable(principal, item.token);
    assert.equal(readable(), item.allowed);
    assert.equal(planToolGroups({ sessionShares: readable() }).some(group => group.group === "session_shares"), item.allowed);
    const handlers = new Map<string, (input: Record<string, unknown>) => Promise<{ structuredContent: Record<string, unknown> }>>();
    const server = { registerTool(name: string, _options: unknown,
      handler: (input: Record<string, unknown>) => Promise<{ structuredContent: Record<string, unknown> }>) {
      handlers.set(name, handler);
    } } as unknown as McpServer;
    const service = { async listBoth() { return { created: { shares: [], nextCursor: null },
      received: { shares: [], nextCursor: null } }; },
      async create() { throw Error("unexpected create"); }, async revoke() { throw Error("unexpected revoke"); },
      async openTranscript() { throw Error("unexpected open"); }, async claim() { throw Error("unexpected claim"); },
    } as unknown as SessionShareService;
    const context = { principal, workspace: { organizationId: "org", id: "workspace" },
      desktopCall: {}, shareScope: readable, sessionShares: service,
    } as unknown as McpContext;
    registerSessionShareTools(server, context);
    assert.deepEqual([...handlers.keys()], ["create_share", "list_shares", "revoke_share", "open_share"]);
    if (item.allowed) {
      assert.deepEqual((await handlers.get("list_shares")!({})).structuredContent.created, []);
    } else {
      for (const [name, input] of [
        ["create_share", { sessionId: "one", source: "codex" }], ["list_shares", {}],
        ["revoke_share", { shareId: "00000000-0000-4000-8000-000000000001" }],
        ["open_share", { url: "https://example.test/cloud/shared/" + "a".repeat(43), part: "transcript" }],
      ] as const) assert.equal((await handlers.get(name)!(input)).structuredContent.error, "insufficient_scope", name);
    }
  }
});
