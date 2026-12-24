import assert from "node:assert/strict";
import test from "node:test";
import type { SelfhostConfig } from "../src/config.js";
import type { WorkspaceDirectory } from "../src/group-directory/store.js";
import { publishWorkspaceDirectory } from "../src/sessions/group-share.js";

const config = {
  sessionReadApi: { url: "http://gate.example.test", publicUrl: "http://gate.example.test", secret: "issuer-secret-must-not-be-logged" },
} as SelfhostConfig;
const snapshot: WorkspaceDirectory = {
  workspaceId: "workspace-fixture",
  directoryVersion: 7,
  issuedAt: "2026-12-24T10:00:00.000Z",
  validUntil: "2026-12-24T10:01:00.000Z",
  groups: [],
  members: [],
};
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });

test("directory publish logs the exact Gate status and outcome/error code for every failed PUT", async t => {
  const cases = [
    { status: 409, body: { outcome: "stale", directoryVersion: 8 }, reason: "stale", outcome: "stale", errorCode: null },
    { status: 401, body: { error: "relaygate_unauthenticated" }, reason: "http_error", outcome: null, errorCode: "relaygate_unauthenticated" },
    { status: 400, body: { error: "relaygate_bad_request", detail: "groups must be a list of at most 512" }, reason: "http_error", outcome: null, errorCode: "relaygate_bad_request" },
    { status: 502, body: { error: "bad_gateway" }, reason: "http_error", outcome: null, errorCode: "bad_gateway" },
    { status: 409, body: { error: "other_conflict" }, reason: "http_error", outcome: null, errorCode: "other_conflict" },
    { status: 200, body: { outcome: "unexpected" }, reason: "invalid_response", outcome: "unexpected", errorCode: null },
    { status: 503, body: null, reason: "http_error", outcome: null, errorCode: null },
  ];
  for (const scenario of cases) {
    await t.test(`${scenario.status} ${scenario.reason}`, async t => {
      const log = t.mock.method(console, "error", () => {});
      const fetch = t.mock.method(globalThis, "fetch", async () => json(scenario.status, scenario.body));
      const result = await publishWorkspaceDirectory(config, snapshot, { leaseOnly: true });
      assert.deepEqual(result, scenario.outcome === "stale" ? { outcome: "stale", directoryVersion: 8 } : { outcome: "unavailable" });
      assert.equal(fetch.mock.callCount(), 1);
      assert.deepEqual(log.mock.calls.map(call => call.arguments), [["[directory] publication failed", {
        workspaceId: snapshot.workspaceId,
        directoryVersion: snapshot.directoryVersion,
        operation: "PUT",
        status: scenario.status,
        outcome: scenario.outcome,
        errorCode: scenario.errorCode,
        reason: scenario.reason,
      }]]);
      assert.ok(!JSON.stringify(log.mock.calls).includes(config.sessionReadApi!.secret!));
      assert.ok(!JSON.stringify(log.mock.calls).includes("groups must be"), "response details and directory contents are omitted");
    });
  }
});

test("directory publish distinguishes timeouts, transport failures and missing configuration", async t => {
  for (const operation of ["PUT", "GET"] as const) {
    for (const name of ["TimeoutError", "AbortError", "TypeError"]) {
      await t.test(`${operation} ${name}`, async t => {
        const log = t.mock.method(console, "error", () => {});
        let calls = 0;
        t.mock.method(globalThis, "fetch", async () => {
          if (operation === "GET" && calls++ === 0) return json(200, { outcome: "applied" });
          throw Object.assign(new Error(`sensitive text ${config.sessionReadApi!.secret}`), { name });
        });
        assert.deepEqual(await publishWorkspaceDirectory(config, snapshot), { outcome: "unavailable" });
        const diagnostic = log.mock.calls[0]!.arguments[1] as Record<string, unknown>;
        assert.equal(diagnostic.operation, operation);
        assert.equal(diagnostic.status, null, "there was no HTTP response for this operation");
        assert.equal(diagnostic.reason, name === "TypeError" ? "transport_error" : "timeout");
        assert.ok(!JSON.stringify(log.mock.calls).includes("sensitive text"));
      });
    }
  }
  await t.test("unconfigured", async t => {
    const log = t.mock.method(console, "error", () => {});
    const fetch = t.mock.method(globalThis, "fetch", async () => { throw new Error("must not fetch"); });
    assert.deepEqual(await publishWorkspaceDirectory({ ...config, sessionReadApi: { ...config.sessionReadApi, url: "" } }, snapshot), { outcome: "unavailable" });
    assert.equal(fetch.mock.callCount(), 0);
    assert.equal((log.mock.calls[0]!.arguments[1] as Record<string, unknown>).reason, "not_configured");
  });
});

test("directory map failures log GET diagnostics, including version races", async t => {
  for (const scenario of [
    { status: 401, body: { error: "relaygate_unauthenticated" }, reason: "http_error", outcome: "unavailable" },
    { status: 500, body: { error: "internal_error" }, reason: "http_error", outcome: "unavailable" },
    { status: 200, body: { workspaceId: "wrong-workspace", groups: [], directoryVersion: 7 }, reason: "invalid_response", outcome: "unavailable" },
    { status: 200, body: { workspaceId: snapshot.workspaceId, groups: [], directoryVersion: 8 }, reason: "version_mismatch", outcome: "stale" },
  ]) {
    await t.test(`${scenario.status} ${scenario.reason}`, async t => {
      const log = t.mock.method(console, "error", () => {});
      let calls = 0;
      t.mock.method(globalThis, "fetch", async () => ++calls === 1 ? json(200, { outcome: "applied" }) : json(scenario.status, scenario.body));
      const result = await publishWorkspaceDirectory(config, snapshot);
      assert.deepEqual(result, scenario.outcome === "stale" ? { outcome: "stale", directoryVersion: 8 } : { outcome: "unavailable" });
      assert.equal(log.mock.callCount(), 1);
      const diagnostic = log.mock.calls[0]!.arguments[1] as Record<string, unknown>;
      assert.equal(diagnostic.operation, "GET");
      assert.equal(diagnostic.status, scenario.status);
      assert.equal(diagnostic.errorCode, "error" in scenario.body ? scenario.body.error : null);
      assert.equal(diagnostic.reason, scenario.reason);
    });
  }
});

test("directory publish retains the HTTP status when the response body times out or is invalid JSON", async t => {
  for (const operation of ["PUT", "GET"] as const) {
    for (const timeout of [true, false]) {
      await t.test(`${operation} ${timeout ? "body timeout" : "invalid JSON"}`, async t => {
        const log = t.mock.method(console, "error", () => {});
        let calls = 0;
        t.mock.method(globalThis, "fetch", async () => {
          if (operation === "GET" && calls++ === 0) return json(200, { outcome: "applied" });
          return new Response(timeout ? new ReadableStream({
            start(controller) { controller.error(new DOMException("body deadline", "TimeoutError")); },
          }) : "not JSON", { status: 200 });
        });
        assert.deepEqual(await publishWorkspaceDirectory(config, snapshot), { outcome: "unavailable" });
        const diagnostic = log.mock.calls[0]!.arguments[1] as Record<string, unknown>;
        assert.equal(diagnostic.operation, operation);
        assert.equal(diagnostic.status, 200);
        assert.equal(diagnostic.reason, timeout ? "timeout" : "invalid_response");
      });
    }
  }
});

test("accepted directory publishes remain quiet and lease-only unchanged does not GET", async t => {
  for (const leaseOnly of [true, false]) {
    await t.test(`leaseOnly=${leaseOnly}`, async t => {
      const log = t.mock.method(console, "error", () => {});
      let calls = 0;
      t.mock.method(globalThis, "fetch", async () => ++calls === 1 ? json(200, { outcome: "unchanged" })
        : json(200, { workspaceId: snapshot.workspaceId, groups: [], directoryVersion: snapshot.directoryVersion }));
      assert.deepEqual(await publishWorkspaceDirectory(config, snapshot, { leaseOnly }), {
        outcome: "ok", groups: [], directoryVersion: snapshot.directoryVersion,
      });
      assert.equal(calls, leaseOnly ? 1 : 2);
      assert.equal(log.mock.callCount(), 0);
    });
  }
});
