import assert from "node:assert/strict";
import test from "node:test";
import { messagePushCapabilities, messagePushCatalog, messagePushResponse } from "../src/mcp/relay-message-stream.js";

const params = { name: "relay.message", arguments: {}, cursor: null, _meta: {} };
test("push discovery and reconnect announce the pre-replay cursor and preserve request IDs", async () => {
  assert.deepEqual(messagePushCapabilities.extensions["io.modelcontextprotocol/events"], {});
  assert.deepEqual(messagePushCatalog.events[0]?.delivery, ["push"]);
  for (const id of [0, "reconnect"]) {
    const resume = id ? { cursor: "1", maxAgeMs: 3600000 } : { cursor: null };
    const response = await messagePushResponse(id, { ...params, ...resume }, new AbortController().signal, async input => {
      assert.deepEqual(input, resume);
      return { start: "1", truncated: false, events: (async function* () {
        yield { cursor: "2", eventId: "evt2", timestamp: new Date(0).toISOString(), data: { summary: "hello\nworld" } };
      })() };
    });
    assert.equal(response.headers.get("cache-control"), "no-store");
    const frames = (await response.text()).trim().split("\n\n").map(f => JSON.parse(f.split("data: ")[1]!));
    assert.deepEqual(frames.map(f => [f.method, f.params.cursor, f.params._meta["io.modelcontextprotocol/subscriptionId"]]),
      [["notifications/events/active", "1", id], ["notifications/events/event", "2", id]]);
    assert.equal(frames[1].params.name, "relay.message");
  }
});

test("reject unsupported filters and invalid cursors before opening a feed", async () => {
  for (const bad of [{ arguments: { to: "other" } }, { cursor: 1 }, { maxAgeMs: -1 }, { name: "other" }]) {
    await assert.rejects(messagePushResponse(1, { ...params, ...bad }, new AbortController().signal,
      async () => assert.fail("opened")), TypeError);
  }
});

test("reader cancellation and request abort release the source without unsubscribe", async () => {
  for (const disconnect of [true, false]) {
    const request = new AbortController();
    let closed = false;
    const response = await messagePushResponse(1, params, request.signal, async (_, signal) => {
      signal.addEventListener("abort", () => { closed = true; });
      return { start: "0", truncated: false, events: (async function* () {})() };
    });
    const reader = response.body!.getReader();
    await reader.read();
    if (disconnect) request.abort();
    else await reader.cancel();
    assert.ok(closed);
  }
});
