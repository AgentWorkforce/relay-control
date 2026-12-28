import assert from "node:assert/strict";
import { test } from "node:test";
import { timelineEvents } from "../src/history.tsx";
import type { SessionEvent } from "../src/contracts.ts";
import { sessionGraphKey, SESSION_GRAPH_RELATIONSHIPS } from "../src/contracts.ts";

test("timeline filters loaded kinds and preserves chronological order without changing evidence", () => {
  const event = (event_id: string, timestamp: string, kind: string) => ({ event_id, timestamp, kind }) as SessionEvent;
  const input = [event("later", "2026-12-28T12:00:00Z", "tool"), event("first", "2026-12-28T11:00:00Z", "message"), event("tie", "2026-12-28T12:00:00Z", "message")];
  assert.deepEqual(timelineEvents(input, "").map(row => row.event_id), ["first", "later", "tie"]);
  assert.deepEqual(timelineEvents(input, "message").map(row => row.event_id), ["first", "tie"]);
  assert.deepEqual(timelineEvents(input, "missing"), []);
  assert.deepEqual(input.map(row => row.event_id), ["later", "first", "tie"]);
});

test("history shares the dashboard relationship vocabulary and provider-scoped natural identity", () => {
  assert.notEqual(sessionGraphKey("codex", "same"), sessionGraphKey("claude", "same"));
  assert.notEqual(sessionGraphKey("a:b", "c"), sessionGraphKey("a", "b:c"));
  assert.deepEqual(SESSION_GRAPH_RELATIONSHIPS, ["delegated", "materialized_local", "continuation", "fork", "resume", "unknown"]);
});

test("unparseable timestamps sort after valid times and retain their source order", () => {
  const event = (event_id: string, timestamp: string) => ({ event_id, timestamp, kind: "message" }) as SessionEvent;
  const input = [event("unknown-a", "not a time"), event("later", "2026-12-28T12:00:00Z"),
    event("unknown-b", ""), event("earlier", "2026-12-28T12:30:00+02:00")];
  assert.deepEqual(timelineEvents(input, "").map(row => row.event_id), ["earlier", "later", "unknown-a", "unknown-b"]);
  assert.deepEqual(input.map(row => row.event_id), ["unknown-a", "later", "unknown-b", "earlier"]);
});
