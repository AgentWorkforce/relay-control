import assert from "node:assert/strict";
import test from "node:test";
import { createRelaycastClient } from "../src/messaging/relaycast.js";

// Relaycast's GET /v1/agents validates include_stale as z.enum(['0', '1']);
// any other spelling is a 400 "Invalid agent list query".
test("listAgents sends include_stale as 1, the only value Relaycast accepts", async () => {
  const urls: URL[] = [];
  const relay = createRelaycastClient({
    internalOrigin: "https://fixture.invalid",
    fetchImpl: async (input) => { urls.push(new URL(String(input))); return Response.json({ ok: true, data: [] }); },
  });
  await relay.listAgents("key", "all", { includeStale: true });
  await relay.listAgents("key", "active");
  assert.equal(urls[0]?.searchParams.get("include_stale"), "1");
  assert.equal(urls[0]?.searchParams.get("status"), "all");
  assert.equal(urls[1]?.searchParams.has("include_stale"), false);
});
