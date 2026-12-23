import assert from "node:assert/strict";
import test from "node:test";
import { capabilityRateLimitKey, safeRequestError, safeRequestTarget } from "../src/request-target.js";

const BASE = "https://control.example.test";

test("capability URL secrets never reach request-path or error sinks", () => {
  const secret = "a".repeat(43);
  for (const route of [`/cloud/shared/${secret}`, `/connect/${secret}`, `/cloud/connect/${secret}`,
    `/cloud/api/v1/connect/saved/${secret}`, `/api/v1/connect/saved/${secret}`]) {
    const target = `${route}?cursor=${secret}`;
    const safeTarget = safeRequestTarget(target, BASE);
    const original = new Error(`read failed for ${target}`);
    original.name = secret;
    const reportError = safeRequestError(original, safeTarget);
    const captured = JSON.stringify({
      telemetry: { path: safeTarget, error: String(reportError) },
      log: { path: safeTarget, error: reportError instanceof Error ? reportError.message : String(reportError) },
      audit: `GET ${safeTarget}`,
    });
    assert.ok(safeTarget.endsWith("/[redacted]"));
    assert.ok(!captured.includes(secret));
    assert.ok(!captured.includes("cursor="));
  }
});

test("ordinary request paths keep their pathname but never a query", () => {
  assert.equal(safeRequestTarget("/api/v1/capabilities?key=private", BASE), "/api/v1/capabilities");
  const error = new Error("normal error");
  assert.equal(safeRequestError(error, "/api/v1/capabilities"), error);
});

test("capability rate-limit keys contain only a token hash", () => {
  const token = "private-link-token";
  const key = capabilityRateLimitKey("session-share-open", token);
  assert.match(key, /^session-share-open:[0-9a-f]{64}$/);
  assert.ok(!key.includes(token));
  assert.equal(key, capabilityRateLimitKey("session-share-open", token));
});
