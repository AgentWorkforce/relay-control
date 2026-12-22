import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { parseSubscription } from "../src/mcp/chatgpt-events/protocol.js";

test("subscription TTL policy matches the shared Cloud grant fixtures", () => {
  const contract = JSON.parse(readFileSync(new URL("./fixtures/mcp-events/subscription-ttl.json", import.meta.url), "utf8"));
  const delivery = { url: "https://connectors.api.openai.com/ttl", secret: "whsec_" + Buffer.alloc(32).toString("base64") };
  for (const item of contract.cases) {
    assert.equal(parseSubscription({ name: "relay.message", delivery, ...item.params }, true).ttlMs, item.ttlMs, item.label);
  }
});
