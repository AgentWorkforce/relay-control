import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { parseSubscription } from "../src/mcp/chatgpt-events/protocol.js";

test("subscription TTL follows the same fixtures as Cloud's HTTP handler", () => {
  const contract = JSON.parse(readFileSync(new URL("./fixtures/mcp-events/subscription-ttl.json", import.meta.url), "utf8"));
  for (const item of contract.cases) {
    const args = parseSubscription({ name: "relay.message", delivery: {
      url: "https://connectors.api.openai.com/ttl", secret: "whsec_" + Buffer.alloc(32, 7).toString("base64") }, ...item.params }, true);
    assert.equal(args.ttlMs, item.ttlMs, item.label);
  }
});
