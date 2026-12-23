import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { MCP_EVENT_REGISTRY } from "@relayfile/mcp-events";
import { ChatEventsError, parseSubscription } from "../src/mcp/chatgpt-events/protocol.js";

const fixture = JSON.parse(readFileSync(new URL("./fixtures/mcp-events/github-public-subscriptions.json", import.meta.url), "utf8")) as {
  cases: { name: string; arguments: Record<string, unknown>; filters: Record<string, unknown> }[];
};
const delivery = { url: "https://connectors.api.openai.com/github", secret: "whsec_" + Buffer.alloc(32, 9).toString("base64") };
for (const row of fixture.cases) test(`public GitHub canonical fixture: ${row.name} ${JSON.stringify(row.arguments)}`, () => {
  assert.deepEqual(MCP_EVENT_REGISTRY.get(row.name)!.parseFilters(row.arguments), row.filters);
  for (const secret of [true, false]) assert.deepEqual(parseSubscription({ name: row.name, arguments: row.arguments, delivery }, secret).filters, row.filters);
});

test("public GitHub prefix matching is case-sensitive and defaults to created, with no general glob", () => {
  const entry = MCP_EVENT_REGISTRY.get("github.branch")!;
  const args = parseSubscription({ name: entry.name, arguments: { repo: "acme/repo", branchPrefix: "review/*" }, delivery }, true).filters;
  for (const [branch, action, expected] of [["review/fix", "created", true], ["Review/fix", "created", false],
    ["review/fix", "updated", false], ["review/fix", "deleted", false], ["other/fix", "created", false]] as const)
    assert.equal(entry.matches(args, { repo: "acme/repo", branch, action }), expected);
});

test("public GitHub parser refusals retain the argument-stage protocol error", () => {
  for (const [name, args] of [
    ["github.branch", { repo: "acme/repo", branch: "review/*" }],
    ["github.branch", { repo: "acme/repo", branchPrefix: "review/*/bad" }],
    ["github.branch", { repo: "acme/repo", branch: "one", branchPrefix: "review/" }],
    ["github.branch", { repo: "acme/repo", branchGlob: "review/*" }],
    ["github.issue", { repo: "acme/repo", issueNumber: 0 }],
    ["github.issue", { repo: "acme/repo", pullNumber: 1 }],
  ] as const) {
    let expected = "";
    try { MCP_EVENT_REGISTRY.get(name)!.parseFilters(args); } catch (error) { expected = (error as Error).message; }
    assert.ok(expected);
    assert.throws(() => parseSubscription({ name, arguments: args, delivery }, true), error => {
      assert.ok(error instanceof ChatEventsError);
      assert.equal(error.message, expected);
      assert.equal(error.code, -32602);
      assert.deepEqual(error.data, { stage: "arguments", retryable: false });
      return true;
    });
  }
  assert.throws(() => parseSubscription({ name: "notion.page.updated", arguments: {}, delivery }, true),
    (error: unknown) => error instanceof ChatEventsError && error.code === -32011);
});
