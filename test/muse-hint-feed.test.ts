import assert from "node:assert/strict";
import test from "node:test";
import { museHintResponse } from "../src/mcp/muse-hint-feed.js";

const feed = `sub_${"a".repeat(32)}`;
const request = (tag?: string, wait = false, signal?: AbortSignal) => new Request(
  `https://relay.test/api/v1/muse-hints/${feed}${wait ? "?wait=25" : ""}`,
  { headers: tag ? { "If-None-Match": tag } : {}, signal });
const admit = async () => null;

test("hint admission precedes lookup, including unknown feeds; malformed ids never reach storage", async () => {
  const calls: string[] = [];
  const read = async () => { calls.push("read"); return null; };
  const rate = async () => { calls.push("admit"); return 17; };
  const limited = await museHintResponse(request('"7"', true), feed, read, rate);
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get("retry-after"), "17");
  assert.equal(limited.headers.has("etag"), false);
  assert.deepEqual(calls, ["admit"]);
  calls.length = 0;
  assert.equal((await museHintResponse(request(), "invalid", read, rate)).status, 404);
  assert.equal(calls.length, 0);
  assert.equal((await museHintResponse(request(), feed, read, async () => { calls.push("admit"); return null; })).status, 404);
  assert.deepEqual(calls, ["admit", "read"]);
});

test("hint response contains only the sequence and accepts weak, list and wildcard ETags", async () => {
  const read = async () => 7;
  const result = await museHintResponse(request(), feed, read, admit);
  assert.deepEqual(await result.json(), { sequence: 7 });
  assert.equal(result.headers.get("etag"), '"7"');
  assert.equal(result.headers.get("cache-control"), "private, no-store");
  for (const tag of ['"7"', 'W/"7"', '"6", W/"7"', "*"]) {
    const unchanged = await museHintResponse(request(tag), feed, read, admit);
    assert.equal(unchanged.status, 304);
    assert.equal(await unchanged.text(), "");
  }
  assert.equal((await museHintResponse(request('"6"'), feed, read, admit)).status, 200);
});

test("long poll changes, disappears, cancels, times out and bounds per-feed/global waiters", async () => {
  let reads = 0;
  const changed = await museHintResponse(request('"1"', true), feed, async () => ++reads, admit);
  assert.deepEqual(await changed.json(), { sequence: 2 });
  reads = 0;
  assert.equal((await museHintResponse(request('"1"', true), feed, async () => ++reads === 1 ? 1 : null, admit)).status, 404);
  const abort = new AbortController();
  reads = 0;
  const pending = museHintResponse(request('"1"', true, abort.signal), feed, async () => { reads++; return 1; }, admit);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal((await museHintResponse(request('"1"', true), feed, async () => 1, admit)).status, 304);
  assert.equal((await museHintResponse(request(), feed, async () => 1, admit)).status, 200);
  abort.abort();
  assert.equal((await pending).status, 304);
  assert.equal(reads, 1);
  const alreadyAborted = await museHintResponse(request('"1"', true, abort.signal), feed, async () => 1, admit);
  assert.equal(alreadyAborted.status, 304);
  const controllers = Array.from({ length: 32 }, () => new AbortController());
  const waiting = controllers.map((controller, n) => museHintResponse(request('"1"', true, controller.signal),
    `sub_${n.toString(16).padStart(32, "0")}`, async () => 1, admit));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal((await museHintResponse(request('"1"', true), feed, async () => 1, admit)).status, 304);
  controllers.forEach(controller => controller.abort());
  await Promise.all(waiting);
  const start = performance.now();
  const timedOut = await museHintResponse(request('"1"', true), feed, async () => 1, admit);
  assert.equal(timedOut.status, 304);
  assert.ok(performance.now() - start >= 24_900);
  assert.equal(await timedOut.text(), "");
});
