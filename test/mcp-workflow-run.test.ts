import assert from "node:assert/strict";
import test from "node:test";
import { MCP_EVENT_REGISTRY } from "@relayfile/mcp-events";
import { additionalGitHubEvent, additionalGitHubEventDefinitions } from "../src/mcp/chatgpt-events/github-events.js";
import { catalogEvent, matchesEvent } from "../src/mcp/chatgpt-events/event-catalog.js";
import { ChatEventsError, parseSubscription } from "../src/mcp/chatgpt-events/protocol.js";

const name = "github.workflow_run";
const sha = "0123456789abcdef0123456789abcdef01234567";
const delivery = { url: "https://connectors.api.openai.com/workflow", secret: "whsec_" + Buffer.alloc(32, 9).toString("base64") };
const entry = () => { const result = MCP_EVENT_REGISTRY.get(name); assert.ok(result, "published registry must contain workflow_run"); return result; };

test("workflow_run public discovery uses the published definition and read guidance", () => {
  const published = entry();
  const { description, delivery, inputSchema, payloadSchema } = published;
  assert.deepEqual(additionalGitHubEventDefinitions.find(row => row.name === name), { name, description, delivery, inputSchema, payloadSchema });
  assert.equal(additionalGitHubEvent(name)?.nextSteps, published.nextSteps);
  assert.match(published.nextSteps, /not job checkout evidence/);
});

test("workflow_run host subscription canonicalizes all selectors and strips only the chat route", () => {
  const args = { repo: " https://github.com/Acme/API/ ", headRepo: "Contributor/API", headSha: sha.toUpperCase(),
    branchPrefix: "refs/heads/review/*", workflowId: 17, runId: "12345", runAttempt: "02", conclusions: ["SUCCESS", "failure", " FAILURE "] };
  const expected = { repo: "acme/api", headRepo: "contributor/api", headSha: sha, branchPrefix: "review/", workflowId: "17", runId: "12345", runAttempt: 2, conclusions: ["failure", "success"] };
  assert.deepEqual(entry().parseFilters(args), expected);
  for (const required of [true, false]) {
    const parsed = parseSubscription({ name, arguments: { ...args, chat: "rck1_" + "a".repeat(32) }, delivery }, required);
    assert.deepEqual(parsed.filters, expected);
    assert.equal(parsed.chat, "rck1_" + "a".repeat(32));
    assert.ok(!Object.hasOwn(parsed.filters, "chat"));
  }
  assert.deepEqual(parseSubscription({ name, arguments: { repo: "Acme/API" }, delivery }, true).filters, { repo: "acme/api" }, "no failed-only default");
});

test("workflow_run invalid selectors fail at the argument stage with the package reason", () => {
  const invalid = [{ repo: "acme/api", runAttempt: 1 }, { repo: "acme/api", runId: "001" },
    { repo: "acme/api", runId: Number.MAX_SAFE_INTEGER + 1 }, { repo: "acme/api", conclusions: ["failed"] },
    { repo: "acme/api", branch: "review/x", branchPrefix: "review/" }, { repo: "acme/api", pullNumber: 7 },
    ...Array.from({ length: 33 }, (_, index) => ({ repo: "acme/api", headSha: sha.slice(0, index + 7) }))];
  for (const args of invalid) {
    let reason = "";
    try { entry().parseFilters(args); } catch (error) { reason = (error as Error).message; }
    assert.ok(reason);
    assert.throws(() => parseSubscription({ name, arguments: args, delivery }, true), error => {
      assert.ok(error instanceof ChatEventsError);
      assert.equal(error.code, -32602);
      assert.equal(error.message, reason);
      assert.deepEqual(error.data, { stage: "arguments", retryable: false });
      return true;
    });
  }
});

test("workflow_run Control live/replay rules agree with published selectors", () => {
  const published = entry();
  const event = catalogEvent(name); assert.ok(event);
  const fact = { repo: "acme/api", headRepo: "contributor/api", headSha: sha, branch: "review/fix", workflowId: "17", runId: "12345", runAttempt: 2, conclusion: "failure" };
  const raw = [{ repo: "acme/api" }, { repo: "acme/api", headRepo: "other/api" }, { repo: "acme/api", headSha: "f".repeat(40) },
    { repo: "acme/api", branchPrefix: "review/*" }, { repo: "acme/api", branch: "Review/fix" },
    { repo: "acme/api", workflowId: 18 }, { repo: "acme/api", runId: 12345, runAttempt: 1 },
    { repo: "acme/api", conclusions: ["failure", "unknown"] }];
  for (const input of raw) {
    const args = published.parseFilters(input);
    for (const fields of [fact, { ...fact, headRepo: null }, { ...fact, branch: null }, { ...fact, conclusion: "unknown" }])
      assert.equal(matchesEvent(event, args, fields), published.matches(args, fields), JSON.stringify({ args, fields }));
  }
});
