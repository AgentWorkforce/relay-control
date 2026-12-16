import assert from "node:assert/strict";
import test from "node:test";
import { foreignSessionIds, projectShareAnalysis, projectShareEvent, projectShareSummary, redactShareText } from "../src/sessions/share-egress.js";

const own = { sessionId: "root-session", source: "codex" };
const child = "child-session-secret";

test("foreign analysis evidence makes the result unavailable without revealing a child session", () => {
  const raw = {
    schemaVersion: 1, analysisVersion: "v1", sourceFingerprint: "fingerprint", durationMs: 2,
    analysis: {
      sessionId: own.sessionId, source: own.source, title: "Parent with child-session-secret",
      evidence: { relatedSessionIds: [child], references: [
        { id: "r1", sessionId: own.sessionId, summary: "root" },
        { id: "c1", sessionId: child, summary: "private child detail" },
      ] },
      understanding: { claims: [{ text: "Child did private work", evidenceIds: ["c1"] }] },
    },
  };
  const projected = projectShareAnalysis(raw, own);
  assert.deepEqual(projected, { status: "unavailable" });
  assert.ok(!JSON.stringify(projected).includes(child));
});

test("transcript projection keeps only rendered fields and redacts credentials, IDs, paths and remotes", () => {
  const event = {
    eventId: "event-1", ts: "2026-12-16T00:00:00Z", sessionId: own.sessionId, source: own.source,
    type: "tool_call", toolName: "Bash", toolStatus: "ok", machineId: "machine-private",
    userId: "user-private", projectId: "project-private", nativeResumeId: "resume-private",
    parentSessionId: child, childSessionIds: ["another-child"],
    repositoryRemote: "https://alice:secret@example.test/repo.git",
    content: "machine-private user-private project-private resume-private child-session-secret another-child /Users/alice/private/project ghp_123456789012345678901234 https://alice:secret@example.test/repo.git",
    toolCalls: [{ args: { token: "private-arg" } }], metadata: { child: "private-detail" },
  };
  const forbidden = foreignSessionIds(event, own.sessionId);
  const projected = projectShareEvent(event, own, forbidden);
  assert.ok(projected);
  assert.deepEqual(Object.keys(projected).sort(), ["eventId", "ts", "source", "type", "toolName", "toolStatus", "content"].sort());
  const serialized = JSON.stringify(projected);
  for (const secret of [child, "another-child", "machine-private", "user-private", "project-private", "resume-private", "/Users/alice", "ghp_123456789012345678901234", "alice:secret", "private-arg", "private-detail"]) {
    assert.ok(!serialized.includes(secret), secret);
  }
  assert.equal(projectShareEvent({ ...event, sessionId: child }, own, forbidden), null);
});

test("summaries are root-session text but their output is still untrusted", () => {
  const forbidden = new Set([child]);
  const summary = projectShareSummary({ status: "ready", summary: `Worked with ${child} and sk-12345678901234567890`, model: "model", builtAt: "2026-12-16T00:00:00Z" }, forbidden);
  assert.equal(summary.status, "ready");
  assert.ok(!JSON.stringify(summary).includes(child));
  assert.ok(!JSON.stringify(summary).includes("sk-12345678901234567890"));
  assert.equal(redactShareText("Bearer abcdefghijklmnop"), "Bearer [credential]");
});
