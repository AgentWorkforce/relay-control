import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync, readdirSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { join } from "node:path";
import { Ajv2020 } from "ajv/dist/2020.js";
import YAML from "yaml";
import { SHARE_ANALYSIS_ALLOWLIST } from "../src/sessions/share-analysis-allowlist.js";
import { SHARE_REDACT_TOKEN_PREFIXES, foreignSessionIds, projectShareAnalysis, projectShareEvent, projectShareSummary, redactShareText } from "../src/sessions/share-egress.js";

const own = { sessionId: "root-session", source: "codex" };
const child = "child-session-secret";

test("share text scrubber stays bounded on hostile four MiB inputs and covers link and credential forms", () => {
  const mib = 1024 * 1024;
  const cases = [
    "http://".repeat(600_000).slice(0, 4 * mib),
    "-----BEGIN PRIVATE KEY-----".repeat(170_000).slice(0, 4 * mib),
    ('{"url":"https://example.test/path","next":"http://example.test/a"},').repeat(80_000).slice(0, 4 * mib),
    ...["a-", "eyJabcdefgh-", "abcdefgh.", "sh_a_", "token=", "/home/", "abcdef0123456789_-",
      "-eyJ", "sh_at_", "sh_at_abc-", "-sk-", "Basic "].map(part => part.repeat(Math.ceil(4 * mib / part.length)).slice(0, 4 * mib)),
  ];
  redactShareText("http://example.test a- eyJabcdefgh- token=abc");
  for (const hostile of cases) {
    const half = hostile.slice(0, mib / 2);
    const double = hostile.slice(0, mib);
    redactShareText(hostile); // Warm up the shape before measuring growth.
    const halfTimes: number[] = [];
    const doubleTimes: number[] = [];
    const wallTimes: number[] = [];
    for (let run = 0; run < 3; run++) {
      const halfStart = process.cpuUsage();
      redactShareText(half);
      const halfUsage = process.cpuUsage(halfStart);
      halfTimes.push((halfUsage.user + halfUsage.system) / 1000);
      const doubleStart = process.cpuUsage();
      redactShareText(double);
      const doubleUsage = process.cpuUsage(doubleStart);
      doubleTimes.push((doubleUsage.user + doubleUsage.system) / 1000);
      const wallStart = performance.now();
      redactShareText(hostile);
      wallTimes.push(performance.now() - wallStart);
    }
    const halfMs = Math.min(...halfTimes);
    const doubleMs = Math.min(...doubleTimes);
    const wallMs = Math.min(...wallTimes);
    assert.ok(wallMs < 500, `four MiB of hostile text must scrub in under 500 ms (${wallMs.toFixed(1)} ms)`);
    assert.ok(doubleMs < Math.max(halfMs * 3, 30), `scrubber growth must be near-linear for ${hostile.slice(0, 18)} (${halfMs.toFixed(1)} to ${doubleMs.toFixed(1)} ms)`);
  }
  const secrets = [
    "https://elsewhere.test/cloud/shared/AbCd0123456789_-", "https://elsewhere.test/connect/connect-id-123",
    "https://elsewhere.test/cloud/connect/connect-id-456", "sh_wrk_enr_abcdefghijklmnop",
    "https:\\/\\/elsewhere.test\\/cloud\\/shared\\/AbCd0123456789_-",
    "rth_at_abcdefghijklmnop", "rc_seat_abcdefghijklmnop", "rc_claim_abcdefghijklmnop",
    "github_pat_abcdefghijklmnop", "xoxb-abcdefghijklmnop", "rk_live_abcdefghijklmnop", "sk_live_abcdefghijklmnop",
    "AWS_SECRET_ACCESS_KEY=abcdefghijklmnop", '"password":"json-secret-value"', "apiKey=abcdefghijklmnop",
    "eyJabcdefgh.abcdefghijk.abcdefghijk",
  ];
  for (const secret of secrets) assert.ok(!redactShareText(secret).includes(secret), `failed to scrub ${secret.slice(0, 18)}`);
  assert.equal(redactShareText("https://example.test/path?token=abc123"), "[credential-bearing remote]");
  assert.equal(projectShareEvent({ eventId: "one", ts: "2026-12-16T00:00:00Z" },
    { sessionId: own.sessionId, source: "sh_at_abcdefghijklmnop" }, new Set())?.source, "[credential]");
});

test("share scrubber catches secrets beside punctuation, in JSON and in URL paths", () => {
  const secrets = [
    `ghp_${"A".repeat(24)}`, `github_pat_${"A".repeat(24)}`, `sk-${"A".repeat(24)}`,
    `sk_live_${"A".repeat(24)}`, `rk_live_${"A".repeat(24)}`, `xoxb-${"A".repeat(24)}`,
    `AKIA${"A".repeat(16)}`, `sh_at_${"A".repeat(24)}`, `rc_seat_${"A".repeat(24)}`,
    `eyJabcdefgh.${"A".repeat(24)}.${"A".repeat(24)}`,
  ];
  for (const secret of secrets) {
    for (const surrounding of [
      secret, `${secret}.`, `${secret}...`, `${secret}.txt`, `-${secret}`, `.${secret}`,
      `key-${secret}`, `MY_${secret}`, `{"value":"${secret}"}`, `https://example.test/path/${secret}/tail`,
    ]) {
      assert.ok(!redactShareText(surrounding).includes(secret), `leaked ${secret.slice(0, 12)} in ${surrounding.slice(0, 32)}`);
    }
  }
  for (const secret of [
    "token=abcdef123456789012", `secret = ${"a".repeat(26)}`,
    "Authorization: Basic dXNlcjpwYXNzd29yZA==",
  ]) assert.ok(!redactShareText(secret).includes(secret), `leaked ${secret.slice(0, 20)}`);
  for (const plain of [
    "token = getAccessToken()", "the basic authentication flow", "risk-management-configuration-file",
  ]) assert.equal(redactShareText(plain), plain);
});

test("share scrubber preserves ordinary identifiers and tracks issued token prefixes", () => {
  for (const plain of [
    "mcp__github__create_issue", "mcp__claude_ai_Gmail__authenticate", "configuration.something.otherThings",
    "document.documentElement.scrollHeight", "sh_run_integration_tests", "rc_load_configuration",
    "agent-relay-desktop.installer.manifest", "const token: string", "const secret: value",
  ]) assert.equal(redactShareText(plain), plain);

  const sourceRoot = new URL("../src/", import.meta.url).pathname;
  const issued = new Set<string>();
  const visit = (directory: string): void => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) { visit(path); continue; }
      if (!entry.name.endsWith(".ts")) continue;
      const source = readFileSync(path, "utf8");
      for (const match of source.matchAll(/(?:opaqueToken\(|[A-Z_]*(?:TOKEN|CREDENTIAL|KEY)_PREFIX\s*=)\s*["']((?:sh|rth|cld|mcp|rc)_[a-z_]+_)["']/g)) {
        issued.add(match[1]!);
      }
    }
  };
  visit(sourceRoot);
  for (const prefix of issued) {
    if (prefix === "sh_run_") continue; // Public run IDs are not credentials.
    assert.ok(SHARE_REDACT_TOKEN_PREFIXES.some(known => prefix.startsWith(known)), `new issued prefix needs a share scrub rule: ${prefix}`);
  }
  for (const prefix of SHARE_REDACT_TOKEN_PREFIXES) {
    assert.equal(redactShareText(`${prefix}${"A".repeat(32)}`), "[credential]", prefix);
  }
});

test("foreign identifier replacement scales with text and identifier count", () => {
  assert.equal(redactShareText("abcde", new Set(["bc", "abcde"])), "[other session]");
  const ids = new Set(Array.from({ length: 128 }, (_, index) => `child-session-${index.toString().padStart(4, "0")}`));
  const text = "ordinary transcript words and child-session-0127. ".repeat(100_000).slice(0, 4 * 1024 * 1024);
  const startHalf = performance.now();
  redactShareText(text.slice(0, text.length / 2), ids);
  const halfMs = performance.now() - startHalf;
  const startFull = performance.now();
  const redacted = redactShareText(text, ids);
  const fullMs = performance.now() - startFull;
  assert.ok(!redacted.includes("child-session-0127"));
  assert.ok(fullMs < 500, `four MiB with foreign IDs must scrub in under 500 ms (${fullMs.toFixed(1)} ms)`);
  assert.ok(fullMs < Math.max(halfMs * 3, 30), `foreign-ID growth must be near-linear (${halfMs.toFixed(1)} to ${fullMs.toFixed(1)} ms)`);
});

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
    type: "tool_call", toolName: "Bash", toolStatus: "ok", actorName: "ctl:private-user", machineId: "machine-private",
    userId: "user-private", projectId: "project-private", nativeResumeId: "resume-private",
    parentSessionId: child, childSessionIds: ["another-child"],
    repositoryRemote: "https://alice:secret@example.test/repo.git",
    content: "machine-private user-private project-private resume-private child-session-secret another-child /Users/alice/private/project ghp_123456789012345678901234 https://alice:secret@example.test/repo.git",
    toolCalls: [{ args: { token: "private-arg" } }], metadata: { child: "private-detail" },
  };
  const forbidden = foreignSessionIds(event, own.sessionId);
  const projected = projectShareEvent(event, own, forbidden);
  assert.ok(projected);
  assert.deepEqual(Object.keys(projected).sort(), ["eventId", "ts", "source", "type", "toolName", "toolStatus", "actorName", "content"].sort());
  assert.equal(projected.actorName, "Person");
  const serialized = JSON.stringify(projected);
  for (const secret of [child, "another-child", "machine-private", "user-private", "project-private", "resume-private", "/Users/alice", "ghp_123456789012345678901234", "alice:secret", "private-arg", "private-detail"]) {
    assert.ok(!serialized.includes(secret), secret);
  }
  assert.ok(serialized.includes("~/private/project"));
  assert.equal(redactShareText("project/src/file.ts 00000000-0000-4000-8000-000000000001"),
    "project/src/file.ts 00000000-0000-4000-8000-000000000001");
  assert.equal(redactShareText("ssh://secret-token@example.test/repo.git"), "[credential-bearing remote]");
  assert.equal(projectShareEvent({ ...event, sessionId: child }, own, forbidden), null);
});

test("summaries are root-session text but their output is still untrusted", () => {
  const forbidden = new Set([child]);
  const summary = projectShareSummary({ status: "ready", summary: `Worked with ${child} and sk-12345678901234567890`, model: "model", builtAt: "2026-12-16T00:00:00Z" }, forbidden);
  assert.equal(summary.status, "ready");
  assert.ok(!JSON.stringify(summary).includes(child));
  assert.ok(!JSON.stringify(summary).includes("sk-12345678901234567890"));
  assert.equal(redactShareText("Bearer abcdefghijklmnop"), "Bearer [credential]");
  assert.deepEqual(projectShareSummary({ status: "ready", summary: "cross-session", model: "model",
    builtAt: "2026-12-16T00:00:00Z", relatedSessionIds: [child] }, forbidden, own.sessionId), { status: "unavailable" });
});

test("ready analysis is a closed one-session projection matching the contract", () => {
  const document = YAML.parse(readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8"));
  const schema = document.components.schemas.SessionShareAnalysisResult;
  const tree = (node: any): unknown => {
    if (node?.properties) return Object.fromEntries(Object.entries(node.properties).map(([key, child]) => [key, tree(child)]));
    if (node?.items) return [tree(node.items)];
    if (node?.anyOf) { const object = node.anyOf.find((entry: any) => entry.properties); if (object) return tree(object); }
    return true;
  };
  assert.deepEqual(SHARE_ANALYSIS_ALLOWLIST, tree(schema), "runtime allow-list must track the closed contract");
  const fixture = (node: any): any => {
    if (node.const !== undefined) return node.const;
    if (node.enum) return node.enum[0];
    if (node.anyOf) return fixture(node.anyOf.find((entry: any) => entry.type !== "null") ?? node.anyOf[0]);
    if (node.type === "object") return Object.fromEntries((node.required ?? []).map((key: string) => [key, fixture(node.properties[key])]));
    if (node.type === "array") return [];
    if (Array.isArray(node.type)) return fixture({ ...node, type: node.type.find((value: string) => value !== "null") });
    if (node.type === "number" || node.type === "integer") return 0;
    if (node.type === "boolean") return false;
    if (node.type === "string") return node.format === "date-time" ? "2026-12-16T00:00:00Z" : "x";
    throw Error(`Unknown schema node ${JSON.stringify(node)}`);
  };
  const raw = fixture(schema);
  raw.analysis.sessionId = own.sessionId;
  raw.analysis.source = own.source;
  raw.analysis.snapshotId = "machine-private";
  raw.analysis.evidence.relatedSessionIds = [];
  raw.analysis.metrics.filesChanged = [{ path: "/Users/alice/private/project/file.ts", editCount: 1, linesAdded: 1, linesRemoved: 0, userModified: false }];
  raw.analysis.evidence.references = [{ id: "r1", sessionId: own.sessionId, kind: "human-message", at: null,
    summary: "root", detail: null, truncated: false, isError: null, toolCallId: null }];
  const projected = projectShareAnalysis(raw, own);
  assert.equal(projected.status, "ready");
  if (projected.status !== "ready") return;
  const validate = new Ajv2020({ strict: false, validateFormats: false }).compile(schema);
  assert.ok(validate(projected.result), JSON.stringify(validate.errors));
  const serial = JSON.stringify(projected);
  assert.ok(!serial.includes("machine-private"));
  assert.ok(!serial.includes("/Users/alice"));
  assert.ok(!serial.includes("relatedSessionIds"));
  assert.ok(!serial.includes("sourceFingerprint"));
});
