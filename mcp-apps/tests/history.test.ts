import assert from "node:assert/strict";
import { test } from "node:test";
import { timelineEvents, lineageForest } from "../src/history.tsx";
import type { SessionEvent, SessionLineage } from "../src/contracts.ts";
import { sessionGraphKey, SESSION_GRAPH_RELATIONSHIPS, parseSession, recordedReplayToolId } from "../src/contracts.ts";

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

const relationship = (parent: string, child: string, kind = "delegated") => ({relationship_id: parent + child, source: "codex", parent_session_id: parent, child_session_id: child, relationship: kind, spawned_at: null, evidence_kind: null, evidence_ref: null, tool_use_id: "call-1"}) as SessionLineage["relationships"][number];
test("lineage renders ancestors, all relationship kinds and shared descendants without infinite cycles", () => {
  const lineage: SessionLineage = {coverage: "complete", nodes: ["parent", "selected", "fork", "resume", "local", "continuation"].map(session_id => ({source: "codex", session_id})),
    relationships: [relationship("parent", "selected"), relationship("selected", "fork", "fork"), relationship("fork", "resume", "resume"), relationship("resume", "local", "materialized_local"), relationship("local", "continuation", "continuation"), relationship("continuation", "parent")]};
  const forest = lineageForest(lineage);
  const flattened: ReturnType<typeof lineageForest> = [];
  const visit = (rows: ReturnType<typeof lineageForest>) => rows.forEach(row => {flattened.push(row); visit(row.children);});
  visit(forest);
  assert.equal(flattened.length, 7);
  assert.equal(flattened.filter(row => row.reference).length, 1);
  assert.deepEqual(new Set(flattened.flatMap(row => row.edge ? [row.edge.relationship] : [])), new Set(["delegated", "fork", "resume", "materialized_local", "continuation"]));
});

test("browser rejects lineage endpoints outside the verified provider or node set", () => {
  const selected = {session_id: "root", source: "codex"} as SessionEvent;
  const base = {workspace_id: "w", session_id: "root", source: "codex", citation_url: "https://example.test", events: [], next_cursor: null};
  const lineage: SessionLineage = {coverage: "complete", nodes: [{source: "codex", session_id: "root"}, {source: "codex", session_id: "child"}], relationships: [relationship("root", "child")]};
  assert.equal(parseSession({...base, lineage}, selected, "w").lineage?.coverage, "complete");
  assert.throws(() => parseSession({...base, lineage: {...lineage, nodes: [{source: "claude", session_id: "root"}]}}, selected, "w"));
  assert.throws(() => parseSession({...base, lineage: {...lineage, relationships: [relationship("root", "hidden")]}}, selected, "w"));
  assert.throws(() => parseSession({...base, lineage: {...lineage, coverage: "unavailable"}}, selected, "w"));
  assert.equal(parseSession(base, selected, "w").lineage, undefined);
});

test("recorded correlation is unique for projected metadata and exact native IDs take precedence", () => {
  assert.equal(recordedReplayToolId({toolCalls: [{id: "a"}, {id: "b"}]}), null);
  assert.equal(recordedReplayToolId({toolCalls: {result: [{call_id: "a"}, {call_id: "b"}]}}), null);
  assert.equal(recordedReplayToolId({toolCalls: {id: "wrapper", result: [{call_id: "a"}, {call_id: "b"}]}}), null);
  assert.equal(recordedReplayToolId({toolCalls: {tool_use_id: "a", output: [{tool_use_id: "b"}]}}), null);
  assert.equal(recordedReplayToolId({toolCalls: {id: "a", params: {cmd: "example"}, result: "done"}}), "a");
  assert.equal(recordedReplayToolId({toolCalls: [{output: [{tool_use_id: "a"}, {tool_use_id: "b"}]}]}), null);
  assert.equal(recordedReplayToolId({toolCalls: {result: [{call_id: "a"}, {call_id: "a"}]}}), "a");
  assert.equal(recordedReplayToolId({toolCalls: {result: [{call_id: "a"}, {}]}}), null);
  assert.equal(recordedReplayToolId({toolUseId: "a", call_id: "b"}), null);
  assert.equal(recordedReplayToolId([{id: "a"}, {id: "b"}]), null);
  assert.equal(recordedReplayToolId({toolCalls: [{id: "a"}, {}]}), null);
  assert.equal(recordedReplayToolId({toolCalls: [{id: "a"}, {id: "a"}]}), "a");
  assert.equal(recordedReplayToolId({toolUseId: "native", toolCalls: [{id: "a"}, {id: "b"}]}), "native");
});
