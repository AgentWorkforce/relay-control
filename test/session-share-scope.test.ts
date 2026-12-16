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

test("Share MCP creation requires personal sign-in while list and revoke stay available", async () => {
  const cases: Array<{ name: string; principal: Partial<Principal>; authMode: "oauth" | "cli_login"; allowed: boolean }> = [
    { name: "enrolled device", principal: { provisionedByTokenId: "enrollment-key" }, authMode: "cli_login", allowed: false },
    { name: "derived device", principal: { nonPersonalSignIn: true }, authMode: "cli_login", allowed: false },
    { name: "pending handoff", principal: { pendingHandoff: true }, authMode: "cli_login", allowed: false },
    { name: "handoff", principal: { handoff: true }, authMode: "cli_login", allowed: false },
    { name: "old OAuth grant", principal: {}, authMode: "oauth", allowed: false },
    { name: "provisioned OAuth grant", principal: { personalSignIn: false }, authMode: "oauth", allowed: false },
    { name: "marked OAuth token with device provenance", principal: { personalSignIn: true, provisionedByTokenId: "enrollment-key" }, authMode: "oauth", allowed: false },
    { name: "marked OAuth token derived from a device", principal: { personalSignIn: true, nonPersonalSignIn: true }, authMode: "oauth", allowed: false },
    { name: "personal OAuth grant", principal: { personalSignIn: true, nonPersonalSignIn: false }, authMode: "oauth", allowed: true },
    { name: "personal device", principal: { nonPersonalSignIn: false }, authMode: "cli_login", allowed: true },
    { name: "unknown native origin", principal: {}, authMode: "cli_login", allowed: false },
    { name: "unknown OAuth origin", principal: { personalSignIn: true }, authMode: "oauth", allowed: false },
  ];
  for (const item of cases) {
    const handlers = new Map<string, (input: Record<string, unknown>) => Promise<{ structuredContent: Record<string, unknown> }>>();
    const server = { registerTool(name: string, _options: unknown,
      handler: (input: Record<string, unknown>) => Promise<{ structuredContent: Record<string, unknown> }>) {
      handlers.set(name, handler);
    } } as unknown as McpServer;
    let creates = 0;
    const service = { async create() { creates++; return { share: { id: "share" }, url: "https://example.test/cloud/shared/link" }; },
      async listBoth() { return { created: { shares: [], nextCursor: null }, received: { shares: [], nextCursor: null } }; },
      async revoke() { return; },
    } as unknown as SessionShareService;
    const context = { principal: { userId: "person", ...item.principal }, workspace: { organizationId: "org", id: "workspace" },
      authMode: item.authMode, desktopCall: {}, relay: {}, shareScope: () => true, sessionShares: service,
    } as unknown as McpContext;
    registerSessionShareTools(server, context);
    const created = await handlers.get("create_share")!({ sessionId: "one", source: "codex" });
    assert.equal(created.structuredContent.error, item.allowed ? undefined : "personal_sign_in_required", item.name);
    assert.equal(creates, item.allowed ? 1 : 0, item.name);
    assert.deepEqual((await handlers.get("list_shares")!({})).structuredContent.created, [], item.name);
    assert.equal((await handlers.get("revoke_share")!({ shareId: "00000000-0000-4000-8000-000000000001" })).structuredContent.revoked,
      true, item.name);
  }
});
