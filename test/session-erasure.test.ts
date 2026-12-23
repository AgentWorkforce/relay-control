import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { SessionErasureProbe } from "../src/session-erasure.js";
import { BOOTSTRAP, close, listen, seedTenant, startControlPlane } from "./flows-helpers.js";

const SECRET = "session-erase-secret-that-is-at-least-32-bytes";
const ORIGIN = "https://control.selfhosted.company";
const SESSION = "ses_01-abc";
const SOURCE = "codex";
/** Replaced by the fake pipeline with the request id Control last sent. */
const ECHO_REQUEST = "echo-the-request-id";
const ARTIFACTS = Object.fromEntries([
  "transcriptObjects", "stagedObjects", "bufferedBatches", "bufferedRows", "pointerRows", "ledgerRows",
  "directoryRows", "catalogRows", "largeReadJobs", "searchDocuments", "briefDocuments", "summaries", "briefs",
  "replayPublications", "analysisPublications", "historyDerivedObjects",
].map((key) => [key, { count: 1, state: "done" }]));

/** `raw` is sent verbatim instead of the JSON-serialized `body`. */
/** `drop` destroys the connection after the request is read: the answer is lost. */
type Reply = { status: number; body: unknown; raw?: string; headers?: Record<string, string>; drop?: boolean };
type Call = { method: string; path: string; authorization?: string; body: any };

async function fakePipeline(t: TestContext) {
  const calls: Call[] = [];
  const state: { reply: (call: Call) => Reply | Promise<Reply> } = { reply: () => ({ status: 503, body: {} }) };
  let requestId = "";
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", async () => {
      const text = Buffer.concat(chunks).toString("utf8");
      const call: Call = {
        method: request.method ?? "",
        path: request.url ?? "",
        authorization: request.headers.authorization,
        body: text ? JSON.parse(text) : undefined,
      };
      calls.push(call);
      if (call.body?.requestId) requestId = call.body.requestId;
      const reply = await state.reply(call);
      if (reply.drop) {
        request.socket.destroy();
        return;
      }
      if (reply.raw !== undefined) {
        response.writeHead(reply.status, { "content-type": "application/json", ...reply.headers });
        response.end(reply.raw);
        return;
      }
      const body = reply.body as Record<string, unknown>;
      const segments = call.path.split("/").map(decodeURIComponent);
      const echoed = body && typeof body === "object" && "orgId" in body
        ? {
            workspaceId: segments[7],
            source: segments[9],
            ...body,
            requestId: body.requestId === ECHO_REQUEST ? requestId : body.requestId,
          }
        : body;
      response.writeHead(reply.status, { "content-type": "application/json", ...reply.headers });
      response.end(JSON.stringify(echoed));
    });
  });
  const url = await listen(server);
  t.after(() => close(server));
  return { url, calls, state };
}

function receipt(orgId: string, overrides: Record<string, unknown> = {}) {
  return {
    orgId,
    sessionId: SESSION,
    requestId: ECHO_REQUEST,
    status: "completed",
    requestedAt: "2026-01-01T00:00:00.000Z",
    completedAt: "2026-01-01T00:00:03.000Z",
    artifacts: ARTIFACTS,
    uploadsFenced: true,
    unreadable: true,
    unreadableAt: "2026-01-01T00:00:01.000Z",
    bytesErased: true,
    bytesErasedAt: "2026-01-01T00:00:03.000Z",
    legacyScope: "excluded",
    failure: null,
    ...overrides,
  };
}

async function setup(t: TestContext) {
  const pipeline = await fakePipeline(t);
  const app = await startControlPlane({}, undefined, { sessionErasureApi: { url: pipeline.url, secret: SECRET } });
  t.after(() => app.stop());
  const tenant = await seedTenant(app.api);
  const base = `/api/v1/organizations/${tenant.organizationId}/sessions/${SESSION}`;
  const query = `?workspaceId=${tenant.workspaceId}&source=${SOURCE}`;
  const path = `${base}${query}`;
  const erasure = `${base}/erasure${query}`;
  const internal = `/internal/v1/session-erase/organizations/${tenant.organizationId}/workspaces/${tenant.workspaceId}/sources/${SOURCE}/sessions`;
  const audits = async () => (await app.database.query<{ action: string; actor_id: string | null; target: string }>(
    `SELECT action, actor_id, target FROM admin_audit_events
      WHERE organization_id = $1 AND action LIKE 'session.hard_%' ORDER BY created_at, action`,
    [tenant.organizationId],
  )).rows;
  return { app, tenant, pipeline, base, path, erasure, internal, query, audits };
}

test("session hard delete stays 501 until the pipeline erase is configured", async (t) => {
  const app = await startControlPlane();
  t.after(() => app.stop());
  const tenant = await seedTenant(app.api);
  for (const endpoint of ["/api/v1/capabilities", "/cloud/api/v1/capabilities", "/readyz"]) {
    const read = await app.api(endpoint, { token: tenant.ownerToken });
    assert.equal(read.status, 200);
    assert.equal(read.body.capabilities.session_delete, false, endpoint);
  }
  const path = `/api/v1/organizations/${tenant.organizationId}/sessions/${SESSION}`;
  for (const [route, method] of [[path, "DELETE"], [`${path}/erasure`, "GET"]] as const) {
    const result = await app.api(route, { method, token: tenant.ownerToken });
    assert.equal(result.status, 501);
    assert.equal(result.body.error, "not_implemented");
  }
  const rows = await app.database.query(`SELECT 1 FROM admin_audit_events WHERE action LIKE 'session.hard_%'`);
  assert.equal(rows.rows.length, 0);
});

const PROBE_PATH = "/internal/v1/session-erase/organizations/relay-control%3Acapability-probe/workspaces/relay-control%3Acapability-probe/sources/relay-control%3Acapability-probe/sessions/relay-control%3Acapability-probe";

/** The pipeline contract's answer to a GET for a key with no erase. */
const NOT_FOUND: Reply = { status: 404, body: { error: "erasure_not_found", feature: "session_erase" } };

const CAPABILITIES_PATH = "/internal/v1/session-erase/capabilities";
const OWN_READY: Reply = { status: 200, body: { features: { session_delete_own: true } } };
const read0 = (read: { body: any }) => read.body.capabilities.session_delete_own as boolean;

function operatorControls(t: TestContext, mode: string) {
  const previous = process.env.SELFHOST_OPERATOR_CONTROLS;
  process.env.SELFHOST_OPERATOR_CONTROLS = mode;
  t.after(() => {
    if (previous === undefined) delete process.env.SELFHOST_OPERATOR_CONTROLS;
    else process.env.SELFHOST_OPERATOR_CONTROLS = previous;
  });
}

test("session_delete is advertised once the pipeline erase route answers, without erasing", async (t) => {
  operatorControls(t, "always");
  const { app, tenant, pipeline, audits } = await setup(t);
  pipeline.state.reply = (call) => call.method === "GET" && call.path === PROBE_PATH ? NOT_FOUND : { status: 500, body: {} };
  for (const token of [tenant.ownerToken, tenant.memberToken]) {
    const read = await app.api("/api/v1/capabilities", { token });
    assert.equal(read.status, 200);
    assert.equal(read.body.capabilities.session_delete, true);
    assert.equal(JSON.stringify(read.body).includes(SECRET), false);
    assert.equal(JSON.stringify(read.body.capabilities).includes(pipeline.url), false);
  }
  // Readiness reports the last known verdict.
  const ready = await app.api("/readyz", { token: tenant.ownerToken });
  assert.equal(ready.body.capabilities.session_delete, true);
  const cookie = await app.api("/cloud/api/v1/capabilities", {
    headers: { cookie: `agent_relay_session=${tenant.ownerToken}` },
  });
  assert.equal(cookie.status, 200);
  assert.equal(cookie.body.capabilities.session_delete, true);
  assert.equal(cookie.headers.get("cache-control"), "no-store");
  assert.equal((await app.api("/api/v1/capabilities")).status, 401);
  // One cached probe: a side-effect-free GET for the sentinel key, with the real bearer.
  // (plus the owner-erase feature read, which the 500 here keeps false).
  assert.deepEqual(pipeline.calls.map((call) => [call.method, call.path, call.authorization]), [
    ["GET", PROBE_PATH, `Bearer ${SECRET}`],
    ["GET", CAPABILITIES_PATH, `Bearer ${SECRET}`],
  ]);
  assert.equal(read0(await app.api("/api/v1/capabilities", { token: tenant.ownerToken })), false);

  for (const mode of ["off", "invalid"]) {
    process.env.SELFHOST_OPERATOR_CONTROLS = mode;
    for (const endpoint of ["/api/v1/capabilities", "/readyz"]) {
      const read = await app.api(endpoint, { token: tenant.ownerToken });
      assert.equal(read.body.capabilities.session_delete, false, mode);
    }
  }
  assert.equal(pipeline.calls.filter((call) => call.path === PROBE_PATH).length, 1);
  assert.equal((await audits()).length, 0);
});

test("session_delete stays false while the pipeline erase route is off, unauthenticated or unhealthy", async (t) => {
  operatorControls(t, "always");
  const replies: Array<[string, Reply]> = [
    ["flag off or secret unset", { status: 501, body: { error: "not_implemented", feature: "session_erase" } }],
    ["wrong secret", { status: 401, body: { error: "invalid_token", feature: "session_erase" } }],
    ["not the erase route", { status: 404, body: { error: "not_found", feature: "session_erase" } }],
    ["generic 404 envelope", { status: 404, body: { error: { code: "not_found", message: "Not found" } } }],
    ["config invalid", { status: 503, body: { error: "unavailable", feature: "session_erase" }, headers: { "retry-after": "30" } }],
    ["invalid id", { status: 400, body: { error: "invalid_request", feature: "session_erase" } }],
  ];
  for (const [label, reply] of replies) {
    const { app, tenant, pipeline, path } = await setup(t);
    pipeline.state.reply = () => reply;
    const read = await app.api("/api/v1/capabilities", { token: tenant.ownerToken });
    assert.equal(read.status, 200, label);
    assert.equal(read.body.capabilities.session_delete, false, label);
    // The DELETE keeps its own error handling: a 501 is still a 501.
    if (reply.status === 501) {
      const result = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
      assert.equal(result.status, 501, label);
      assert.equal(result.body.error, "not_implemented");
    }
  }
});

test("session_delete is false when the pipeline cannot be reached, and capabilities still answer", async (t) => {
  operatorControls(t, "always");
  const app = await startControlPlane({}, undefined, { sessionErasureApi: { url: "http://127.0.0.1:1", secret: SECRET } });
  t.after(() => app.stop());
  const tenant = await seedTenant(app.api);
  const ready = await app.api("/readyz", { token: tenant.ownerToken });
  assert.equal(ready.status, 200);
  assert.equal(ready.body.capabilities.session_delete, false);
  const read = await app.api("/api/v1/capabilities", { token: tenant.ownerToken });
  assert.equal(read.status, 200);
  assert.equal(read.body.capabilities.session_delete, false);
});

test("legacy erasure is terminal without a verified completion audit", async (t) => {
  const { app, tenant, pipeline, path, erasure, audits } = await setup(t);
  const legacy = { status: "erased_unverified", verificationClass: "legacy_unverified",
    legacyResidual: "unverified", completedAt: null, bytesErased: false, bytesErasedAt: null,
    sweepEndsAt: "2027-03-09T10:00:01.000Z", sweepExpired: false, failedPasses: 0 };
  pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId, legacy) });
  const deleted = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(deleted.status, 200);
  assert.equal(deleted.body.status, "erased_unverified");
  assert.equal(deleted.body.audit, null);
  assert.equal(deleted.body.sweepEndsAt, legacy.sweepEndsAt);
  legacy.failedPasses++;
  legacy.sweepExpired = true;
  const read = await app.api(erasure, { token: tenant.ownerToken });
  assert.equal(read.status, 200);
  assert.equal(read.body.requestId, deleted.body.requestId);
  assert.equal(read.body.legacyResidual, "unverified");
  assert.equal(read.body.bytesErased, false);
  assert.equal(read.body.sweepExpired, true);
  assert.equal(read.body.failedPasses, 1);
  assert.equal(read.body.audit, null);
  assert.deepEqual((await audits()).map(event => event.action), ["session.hard_delete.requested"]);

  pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId, { ...legacy, requestId: "wrong-request" }) });
  assert.equal((await app.api(erasure, { token: tenant.ownerToken })).status, 502);

  for (const bad of [{ bytesErased: true }, { completedAt: legacy.sweepEndsAt }, { uploadsFenced: false },
    { requestId: "wrong-request" }, { requestId: undefined }, { sessionId: "wrong-session" },
    { verificationClass: "unknown" }, { verificationClass: undefined }, { sweepEndsAt: null },
    { sweepExpired: undefined }, { failedPasses: 10 }, { verificationClass: "zero_worker" }, { legacyResidual: undefined }, { artifacts: {} },
    { status: "completed", completedAt: legacy.sweepEndsAt, bytesErased: true }]) {
    pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId, { ...legacy, ...bad }) });
    const rejected = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
    assert.equal(rejected.body.error, "invalid_session_erasure_response");
    assert.equal(rejected.status, 502);
  }
});

test("classified active and failed receipts preserve null residual and flat sweep metadata", async (t) => {
  const { app, tenant, pipeline, path, erasure } = await setup(t);
  for (const status of ["in_progress", "failed"]) {
    const fields = { verificationClass: "legacy_unverified", legacyResidual: null,
      sweepEndsAt: null, sweepExpired: false, failedPasses: 0 };
    pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId, {
      ...fields, status, completedAt: null, bytesErased: false, bytesErasedAt: null,
      failure: status === "failed" ? { step: "transcriptObjects", code: "erase_unavailable", retryable: true } : null,
    }) });
    const deleted = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
    assert.equal(deleted.status, status === "failed" ? 502 : 202);
    const read = await app.api(erasure, { token: tenant.ownerToken });
    assert.equal(read.status, 200);
    for (const body of [status === "failed" ? deleted.body.erasure : deleted.body, read.body]) {
      assert.equal(body.status, status);
      for (const [key, value] of Object.entries(fields)) assert.equal(body[key], value);
    }
  }
});

test("session hard delete: owner erases, audits once, repeat is idempotent, membership kept", async (t) => {
  const { app, tenant, pipeline, path, internal, audits } = await setup(t);
  pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId) });
  const owner = await app.database.query<{ user_id: string }>(
    "SELECT user_id FROM organization_memberships WHERE organization_id=$1 AND role='owner' LIMIT 1", [tenant.organizationId]);
  const shareId = randomUUID();
  await app.database.query(`INSERT INTO session_shares
    (id,owner_user_id,owner_organization_id,owner_workspace_id,session_id,source,token_hash,expires_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,now()+interval '7 days')`,
    [shareId, owner.rows[0]!.user_id, tenant.organizationId, tenant.workspaceId, SESSION, SOURCE, "a".repeat(64)]);
  await app.database.query(`INSERT INTO session_share_receipts
    (share_id,recipient_user_id,recipient_organization_id,recipient_workspace_id) VALUES ($1,$2,$3,$4)`,
    [shareId, tenant.memberUserId, tenant.organizationId, tenant.workspaceId]);
  const members = async () => (await app.database.query(
    `SELECT 1 FROM organization_memberships WHERE organization_id = $1`, [tenant.organizationId],
  )).rows.length;
  const before = await members();

  const first = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(first.status, 200);
  assert.equal(first.body.status, "completed");
  assert.equal((await app.database.query("SELECT 1 FROM session_shares WHERE id=$1", [shareId])).rows.length, 0,
    "verified erasure deletes its share and recipient receipt by cascade");
  for (const key of ["verificationClass", "legacyResidual", "sweepEndsAt", "sweepExpired", "failedPasses"]) {
    assert.equal(Object.hasOwn(first.body, key), false);
  }
  assert.equal(first.body.audit.action, "session.hard_deleted");
  assert.equal(first.headers.get("cache-control"), "no-store");

  const call = pipeline.calls[0]!;
  assert.equal(call.method, "POST");
  assert.equal(call.path, `${internal}/${SESSION}`);
  assert.equal(call.authorization, `Bearer ${SECRET}`);
  assert.equal(call.body.actor.kind, "user");

  const second = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(second.status, 200);
  assert.deepEqual(second.body, first.body);
  assert.equal(pipeline.calls[1]!.body.requestId, call.body.requestId);

  const events = await audits();
  assert.deepEqual(events.map((event) => event.action).sort(), [
    "session.hard_delete.requested",
    "session.hard_delete.requested",
    "session.hard_deleted",
  ]);
  for (const event of events) {
    assert.equal(event.target, `session:${SESSION} source=${SOURCE} request=${call.body.requestId}`);
    assert.ok(event.actor_id);
  }
  assert.equal(await members(), before);
});

test("session hard delete: authorization, entitlement and CSRF gates reach no pipeline", async (t) => {
  const { app, tenant, pipeline, base, path, erasure } = await setup(t);
  assert.equal((await app.api(path, { method: "DELETE" })).status, 401);
  // A member without the pipeline's owner-only erase: 501, and nothing is erased or read.
  for (const [route, method] of [[path, "DELETE"], [erasure, "GET"]] as const) {
    const member = await app.api(route, { method, token: tenant.memberToken });
    assert.equal(member.status, 501);
    assert.equal(member.body.error, "not_implemented");
  }

  for (const suffix of ["", `?workspaceId=${tenant.workspaceId}`, `?source=${SOURCE}`]) {
    const incomplete = await app.api(`${base}${suffix}`, { method: "DELETE", token: tenant.ownerToken });
    assert.equal(incomplete.status, 400);
    assert.equal(incomplete.body.error, "invalid_session_target");
  }
  for (const workspaceId of [randomUUID(), "not-a-uuid"]) {
    const unknown = await app.api(`${base}?workspaceId=${workspaceId}&source=${SOURCE}`, {
      method: "DELETE", token: tenant.ownerToken,
    });
    assert.equal(unknown.status, 404);
    assert.equal(unknown.body.error, "workspace_not_found");
  }
  assert.equal((await app.api(
    `/api/v1/organizations/${randomUUID()}/sessions/${SESSION}`, { method: "DELETE", token: tenant.ownerToken },
  )).status, 404);

  const previous = process.env.SELFHOST_OPERATOR_CONTROLS;
  process.env.SELFHOST_OPERATOR_CONTROLS = "off";
  t.after(() => {
    if (previous === undefined) delete process.env.SELFHOST_OPERATOR_CONTROLS;
    else process.env.SELFHOST_OPERATOR_CONTROLS = previous;
  });
  const gated = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(gated.status, 403);
  assert.equal(gated.body.error, "operator_controls_not_entitled");
  delete process.env.SELFHOST_OPERATOR_CONTROLS;

  for (const id of ["a\u0001b", " padded ", "x".repeat(513), "é".repeat(257)]) {
    const invalid = await app.api(`/api/v1/organizations/${tenant.organizationId}/sessions/${encodeURIComponent(id)}`, {
      method: "DELETE", token: tenant.ownerToken,
    });
    assert.equal(invalid.status, 400);
    assert.equal(invalid.body.error, "invalid_session_id");
  }

  // Only the owner-erase feature read (one cached GET); no erase was ever called.
  assert.deepEqual(pipeline.calls.map((call) => [call.method, call.path, call.body]), [["GET", CAPABILITIES_PATH, undefined]]);
});

test("session hard delete: in-progress erase completes and is audited through the read", async (t) => {
  const { tenant, app, pipeline, path, erasure, audits } = await setup(t);
  pipeline.state.reply = () => ({
    status: 202,
    body: receipt(tenant.organizationId, { status: "in_progress", completedAt: null, bytesErased: false, bytesErasedAt: null }),
  });
  const started = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(started.status, 202);
  assert.equal(started.body.audit, null);
  assert.deepEqual((await audits()).map((event) => event.action), ["session.hard_delete.requested"]);

  pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId) });
  const read = await app.api(erasure, { token: tenant.ownerToken });
  assert.equal(read.status, 200);
  assert.equal(read.body.status, "completed");
  assert.equal(read.body.audit.action, "session.hard_deleted");
  await app.api(erasure, { token: tenant.ownerToken });
  assert.equal((await audits()).filter((event) => event.action === "session.hard_deleted").length, 1);
});

test("session hard delete never reports success it cannot prove", async (t) => {
  const { tenant, app, pipeline, path, audits } = await setup(t);
  const org = tenant.organizationId;
  const cases: Array<[Reply, number, string]> = [
    [{ status: 200, body: receipt(org, { completedAt: null }) }, 502, "invalid_session_erasure_response"],
    [{ status: 200, body: receipt(org, { uploadsFenced: false }) }, 502, "invalid_session_erasure_response"],
    [{ status: 200, body: receipt(org, { unreadable: false }) }, 502, "invalid_session_erasure_response"],
    [{ status: 200, body: receipt(org, { bytesErased: false }) }, 502, "invalid_session_erasure_response"],
    [{ status: 200, body: receipt(org, { artifacts: { ...ARTIFACTS, ledgerRows: { count: 1, state: "pending" } } }) }, 502, "invalid_session_erasure_response"],
    [{ status: 200, body: receipt(org, { artifacts: { ledgerRows: { count: 1, state: "done" } } }) }, 502, "invalid_session_erasure_response"],
    [{ status: 200, body: receipt(org, { artifacts: { ...ARTIFACTS, invented: { count: 0, state: "done" } } }) }, 502, "invalid_session_erasure_response"],
    [{ status: 200, body: receipt(org, { workspaceId: randomUUID() }) }, 502, "invalid_session_erasure_response"],
    [{ status: 200, body: receipt(org, { source: "another-source" }) }, 502, "invalid_session_erasure_response"],
    [{ status: 400, body: { error: "invalid_request", feature: "session_erase" } }, 502, "invalid_session_erasure_response"],
    [{ status: 401, body: { error: "invalid_token", feature: "session_erase" } }, 502, "invalid_session_erasure_response"],
    [{ status: 503, body: { error: "too_many_owners", feature: "session_erase" } }, 503, "session_erasure_unavailable"],
    [{ status: 501, body: { error: "not_implemented", feature: "session_erase" } }, 501, "not_implemented"],
    [{ status: 200, body: receipt(randomUUID()) }, 502, "invalid_session_erasure_response"],
    [{ status: 200, body: receipt(org, { sessionId: "other" }) }, 502, "invalid_session_erasure_response"],
    [{ status: 200, body: { ok: true } }, 502, "invalid_session_erasure_response"],
    [{ status: 404, body: { error: "route not found" } }, 502, "invalid_session_erasure_response"],
    [{ status: 401, body: {} }, 502, "invalid_session_erasure_response"],
    [{ status: 503, body: {} }, 503, "session_erasure_unavailable"],
  ];
  for (const [reply, status, error] of cases) {
    pipeline.state.reply = () => reply;
    const result = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
    assert.equal(result.status, status, JSON.stringify(reply));
    assert.equal(result.body.error, error);
  }

  pipeline.state.reply = () => ({
    status: 200,
    body: receipt(org, {
      status: "failed", completedAt: null, failure: { step: "transcriptObjects", code: "object_store_error", retryable: true },
    }),
  });
  const failed = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(failed.status, 502);
  assert.equal(failed.body.error, "session_erasure_failed");
  assert.equal(failed.body.erasure.failure.code, "object_store_error");
  assert.equal(failed.body.erasure.audit, null);
  assert.equal((await audits()).filter((event) => event.action === "session.hard_deleted").length, 0);

  pipeline.state.reply = () => ({ status: 200, body: { ...receipt(org), artifacts: { note: "secret text" } } });
  const content = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(content.status, 502);
  assert.doesNotMatch(JSON.stringify(content.body), /secret text/);
});

test("session hard delete maps only the pipeline's exact unsupported_storage refusal to a static 503", async (t) => {
  const { tenant, app, pipeline, path, erasure } = await setup(t);
  const UNSUPPORTED = { error: "unsupported_storage", feature: "session_erase" };
  const MESSAGE = "This session cannot be erased with the current storage or ingest configuration.";
  const expectUnsupported = (result: Awaited<ReturnType<typeof app.api>>, label: string) => {
    assert.equal(result.status, 503, label);
    assert.equal(result.body.error, "session_erasure_unsupported_storage", label);
    assert.equal(result.body.message, MESSAGE, label);
    assert.equal(result.headers.get("retry-after"), null, label);
    assert.doesNotMatch(result.text, /retry/i, label);
  };

  // The erase request.
  pipeline.state.reply = () => ({ status: 503, body: UNSUPPORTED, headers: { "retry-after": "60" } });
  expectUnsupported(await app.api(path, { method: "DELETE", token: tenant.ownerToken }), "DELETE");

  // The verification read of an erase that was recorded.
  pipeline.state.reply = () => ({
    status: 202,
    body: receipt(tenant.organizationId, { status: "in_progress", completedAt: null, bytesErased: false, bytesErasedAt: null }),
  });
  assert.equal((await app.api(path, { method: "DELETE", token: tenant.ownerToken })).status, 202);
  pipeline.state.reply = () => ({ status: 503, body: UNSUPPORTED, headers: { "retry-after": "60" } });
  expectUnsupported(await app.api(erasure, { token: tenant.ownerToken }), "GET");
  assert.equal(pipeline.calls.at(-1)!.method, "GET");

  // Provider text alongside the exact shape is never echoed.
  pipeline.state.reply = () => ({ status: 503, body: { ...UNSUPPORTED, detail: "secret provider text" } });
  const detailed = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  expectUnsupported(detailed, "detail");
  assert.doesNotMatch(detailed.text, /secret provider text/);

  // Anything other than the exact shape on a 503 stays the static retryable error.
  const prefix = JSON.stringify(UNSUPPORTED).slice(0, -1);
  const oversized = `${prefix},"pad":"${"x".repeat(8_192)}"}`;
  const fallbacks: Reply[] = [
    { status: 503, body: { error: "unsupported_storage", feature: "other" } },
    { status: 503, body: { error: "unsupported_storage" } },
    { status: 503, body: { error: "UNSUPPORTED_STORAGE", feature: "session_erase" } },
    { status: 503, body: { error: "too_many_owners", feature: "session_erase" } },
    { status: 503, body: [] },
    { status: 503, body: "unsupported_storage" },
    { status: 503, body: null, raw: "not json" },
    { status: 503, body: null, raw: "" },
    { status: 503, body: null, raw: oversized },
  ];
  for (const reply of fallbacks) {
    pipeline.state.reply = () => reply;
    const label = reply.raw === undefined ? JSON.stringify(reply.body) : `raw ${reply.raw.slice(0, 40)}`;
    const result = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
    assert.equal(result.status, 503, label);
    assert.equal(result.body.error, "session_erasure_unavailable", label);
    assert.equal(result.headers.get("retry-after"), null, label);
  }

  // Other 5xx statuses never read the body.
  pipeline.state.reply = () => ({ status: 501, body: UNSUPPORTED });
  const notImplemented = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(notImplemented.status, 501);
  assert.equal(notImplemented.body.error, "not_implemented");
  pipeline.state.reply = () => ({ status: 500, body: UNSUPPORTED });
  const serverError = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(serverError.status, 503);
  assert.equal(serverError.body.error, "session_erasure_unavailable");
});

test("session hard delete reaches a session id containing a slash", async (t) => {
  const { tenant, app, pipeline, query, internal } = await setup(t);
  const id = "agent/run:1";
  pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId, { sessionId: id }) });
  const result = await app.api(`/api/v1/organizations/${tenant.organizationId}/sessions/${encodeURIComponent(id)}${query}`, {
    method: "DELETE", token: tenant.ownerToken,
  });
  assert.equal(result.status, 200);
  assert.equal(pipeline.calls[0]!.path, `${internal}/agent%2Frun%3A1`);
});

test("session hard delete does not audit a receipt for a different request", async (t) => {
  const { tenant, app, pipeline, path, audits } = await setup(t);
  pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId, { requestId: "someone-else" }) });
  const result = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(result.status, 200);
  assert.equal(result.body.requestId, "someone-else");
  assert.equal(result.body.audit, null);
  assert.deepEqual((await audits()).map((event) => event.action), ["session.hard_delete.requested"]);
});

test("the same session id in another source is a separate erasure", async (t) => {
  const { tenant, app, pipeline, base, path } = await setup(t);
  pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId) });
  await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  await app.api(`${base}?workspaceId=${tenant.workspaceId}&source=claude`, { method: "DELETE", token: tenant.ownerToken });
  assert.notEqual(pipeline.calls[0]!.body.requestId, pipeline.calls[1]!.body.requestId);
  const rows = await app.database.query(
    `SELECT source FROM session_erasures WHERE organization_id = $1 ORDER BY source`, [tenant.organizationId],
  );
  assert.deepEqual(rows.rows.map((row) => row.source), ["claude", "codex"]);
});

test("the bootstrap bearer is sent to the pipeline with a non-empty actor id", async (t) => {
  const { tenant, app, pipeline, path } = await setup(t);
  pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId) });
  const result = await app.api(path, { method: "DELETE", token: BOOTSTRAP });
  assert.equal(result.status, 200);
  assert.deepEqual(pipeline.calls[0]!.body.actor, { kind: "bootstrap", id: "bootstrap" });
});

test("a session with nothing stored is fenced with a zero-count receipt", async (t) => {
  const { tenant, app, pipeline, path } = await setup(t);
  const empty = Object.fromEntries(Object.keys(ARTIFACTS).map((key) => [key, { count: 0, state: "not_applicable" }]));
  pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId, { artifacts: empty }) });
  const result = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(result.status, 200);
  assert.equal(result.body.artifacts.ledgerRows.count, 0);
});

test("session hard delete: a read with no recorded erase is a 404", async (t) => {
  const { tenant, app, pipeline, erasure } = await setup(t);
  pipeline.state.reply = () => ({ status: 404, body: { error: "erasure_not_found", feature: "session_erase" } });
  const read = await app.api(erasure, { token: tenant.ownerToken });
  assert.equal(read.status, 404);
  assert.equal(read.body.error, "erasure_not_found");
});

test("session hard delete is served under the cloud prefix with cookie CSRF protection", async (t) => {
  const { tenant, app, pipeline, path } = await setup(t);
  pipeline.state.reply = () => ({ status: 200, body: receipt(tenant.organizationId) });
  const cloud = await app.api(`/cloud${path}`, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(cloud.status, 200);

  const cookie = `agent_relay_session=${tenant.ownerToken}`;
  const calls = pipeline.calls.length;
  const attempts: Array<Record<string, string>> = [
    { cookie, origin: "https://attacker.example" },
    { cookie },
    { cookie, origin: "null" },
  ];
  for (const headers of attempts) {
    const refused = await app.api(`/cloud${path}`, { method: "DELETE", headers });
    assert.equal(refused.status, 403);
    assert.equal(refused.body.error, "csrf_rejected");
  }
  assert.equal(pipeline.calls.length, calls);

  const allowed = await app.api(`/cloud${path}`, { method: "DELETE", headers: { cookie, origin: ORIGIN } });
  assert.equal(allowed.status, 200);
  assert.equal(pipeline.calls.length, calls + 1);
});

/** A scripted pipeline for the probe: each call takes the next answer. */
function scriptedFetch(answers: Array<() => Promise<Response>>) {
  const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
  const impl = (async (input: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    const next = answers.shift();
    if (!next) throw new Error("unexpected probe");
    return next();
  }) as typeof fetch;
  return { impl, calls };
}

const answer = (status: number, body: unknown) => async () => new Response(JSON.stringify(body), { status });
const notFound = answer(404, { error: "erasure_not_found", feature: "session_erase" });
const off = answer(501, { error: "not_implemented", feature: "session_erase" });
const API = { url: "http://ingest.internal:8080", secret: SECRET };

test("erase probe caches live verdicts longer than dead ones and serves the last verdict while refreshing", async () => {
  let now = 0;
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const pipeline = scriptedFetch([off, notFound, async () => { await held; return off(); }]);
  const logs: Array<Record<string, unknown>> = [];
  const probe = new SessionErasureProbe(API, {
    fetch: pipeline.impl, now: () => now, liveTtlMs: 60_000, deadTtlMs: 5_000,
    log: (_message, fields) => logs.push(fields),
  });

  assert.equal(await probe.live(), false); // first read waits for the probe: 501 is off
  now = 4_999;
  assert.equal(await probe.live(), false); // dead verdict still cached
  assert.equal(pipeline.calls.length, 1);
  now = 5_000;
  assert.equal(await probe.live(), false); // expired: last verdict served, refresh started
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(await probe.live(), true); // refresh found the route live
  assert.equal(pipeline.calls.length, 2);
  now = 64_999;
  assert.equal(await probe.live(), true); // live verdict cached for 60 s
  assert.equal(pipeline.calls.length, 2);
  now = 65_000;
  // Expired while the pipeline hangs: concurrent reads share one probe and do not wait for it.
  assert.deepEqual(await Promise.all([probe.live(), probe.live(), probe.live(false)]), [true, true, true]);
  assert.equal(pipeline.calls.length, 3);
  release();
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(await probe.live(), false);

  const call = pipeline.calls[0]!;
  assert.equal(call.url, `${API.url}${PROBE_PATH}`);
  assert.equal(call.init?.method, "GET");
  assert.equal(call.init?.body, undefined);
  assert.equal((call.init?.headers as Record<string, string>).authorization, `Bearer ${SECRET}`);
  assert.deepEqual(logs, [
    { feature: "erase", live: false, result: 501 },
    { feature: "erase", live: true, result: 404 },
    { feature: "erase", live: false, result: 501 },
  ]);
  assert.equal(JSON.stringify(logs).includes(SECRET), false);
});

test("erase probe: only erasure_not_found and a receipt prove the route is live", async () => {
  const cases: Array<[string, () => Promise<Response>, boolean]> = [
    ["404 erasure_not_found", notFound, true],
    ["200 receipt for the sentinel", answer(200, {
      ...receipt("relay-control:capability-probe", { sessionId: "relay-control:capability-probe", requestId: "r1" }),
      workspaceId: "relay-control:capability-probe",
      source: "relay-control:capability-probe",
    }), true],
    ["200 receipt for another key", answer(200, { ...receipt("org-1", { requestId: "r1" }), workspaceId: "w1", source: SOURCE }), false],
    ["200 malformed receipt", answer(200, { status: "completed" }), false],
    ["200 HTML fallback", async () => new Response("<!doctype html><title>app</title>", { status: 200 }), false],
    ["501 off", off, false],
    ["401 wrong secret", answer(401, { error: "invalid_token", feature: "session_erase" }), false],
    ["400 invalid id", answer(400, { error: "invalid_request", feature: "session_erase" }), false],
    ["404 not the route", answer(404, { error: "not_found", feature: "session_erase" }), false],
    ["404 not JSON", async () => new Response("<html>nope</html>", { status: 404 }), false],
    ["405", answer(405, { error: "method_not_allowed", feature: "session_erase" }), false],
    ["503", answer(503, { error: "unavailable", feature: "session_erase" }), false],
    ["network error", async () => { throw new TypeError("fetch failed"); }, false],
  ];
  for (const [label, reply, live] of cases) {
    const probe = new SessionErasureProbe(API, { fetch: scriptedFetch([reply]).impl });
    assert.equal(await probe.live(), live, label);
  }
});

test("erase probe bounds a hanging pipeline by its timeout", async () => {
  const hanging = (async (_input: string | URL | Request, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
    init?.signal?.addEventListener("abort", () => reject(init.signal!.reason));
  })) as typeof fetch;
  const logs: Array<Record<string, unknown>> = [];
  const probe = new SessionErasureProbe(API, { fetch: hanging, timeoutMs: 50, log: (_message, fields) => logs.push(fields) });
  // AbortSignal.timeout's timer is unref'd; a server keeps the loop alive, so the test must too.
  const keepAlive = setTimeout(() => {}, 5_000);
  const started = Date.now();
  assert.equal(await probe.live(), false);
  clearTimeout(keepAlive);
  assert.ok(Date.now() - started < 2_000);
  assert.deepEqual(logs, [{ feature: "erase", live: false, result: "timeout" }]);
});

/** A pipeline offering the owner-only erase; `erase` answers every erase call. */
function ownerReady(erase: (call: Call) => Reply | Promise<Reply>) {
  return (call: Call): Reply | Promise<Reply> => (call.method === "GET" && call.path === CAPABILITIES_PATH ? OWN_READY : erase(call));
}
const erases = (calls: Call[]) => calls.filter((call) => call.path !== CAPABILITIES_PATH && call.path !== PROBE_PATH);

test("session_delete_own is read only from the pipeline's feature endpoint", async (t) => {
  operatorControls(t, "always");
  const cases: Array<[string, Reply, boolean]> = [
    ["ready", OWN_READY, true],
    ["feature false", { status: 200, body: { features: { session_delete_own: false } } }, false],
    ["feature truthy string", { status: 200, body: { features: { session_delete_own: "true" } } }, false],
    ["no features", { status: 200, body: {} }, false],
    ["old pipeline 404", { status: 404, body: { error: "not_found" } }, false],
    ["owner-route style 403", { status: 403, body: { error: "not_session_owner", feature: "session_erase" } }, false],
    ["501", { status: 501, body: { error: "not_implemented", feature: "session_erase" } }, false],
    ["401", { status: 401, body: { error: "invalid_token", feature: "session_erase" } }, false],
  ];
  for (const [label, reply, own] of cases) {
    const { app, tenant, pipeline } = await setup(t);
    pipeline.state.reply = (call) => (call.path === CAPABILITIES_PATH ? reply : { status: 500, body: {} });
    const read = await app.api("/api/v1/capabilities", { token: tenant.memberToken });
    assert.equal(read.status, 200, label);
    assert.equal(read0(read), own, label);
    const call = pipeline.calls.find((c) => c.path === CAPABILITIES_PATH)!;
    assert.equal(call.method, "GET", label);
    assert.equal(call.authorization, `Bearer ${SECRET}`, label);
    assert.equal(call.body, undefined, label);
  }
  const { app, tenant, pipeline } = await setup(t);
  pipeline.state.reply = ownerReady(() => ({ status: 500, body: {} }));
  process.env.SELFHOST_OPERATOR_CONTROLS = "off";
  assert.equal(read0(await app.api("/api/v1/capabilities", { token: tenant.memberToken })), false);
});

test("a member deletes their own session only through the owner route", async (t) => {
  operatorControls(t, "always");
  const { tenant, app, pipeline, path, erasure, internal, audits } = await setup(t);
  const member = (tenant as typeof tenant & { memberUserId: string }).memberUserId;
  pipeline.state.reply = ownerReady(() => ({ status: 200, body: receipt(tenant.organizationId) }));

  const deleted = await app.api(path, { method: "DELETE", token: tenant.memberToken });
  assert.equal(deleted.status, 200);
  assert.equal(deleted.body.status, "completed");
  assert.equal(deleted.body.audit.actorId, member);

  const [post] = erases(pipeline.calls);
  assert.equal(post!.method, "POST");
  assert.equal(post!.path, `${internal}/${SESSION}/owners/${member}`);
  assert.deepEqual(post!.body.actor, { kind: "user", id: member });

  const read = await app.api(erasure, { token: tenant.memberToken });
  assert.equal(read.status, 200);
  const get = erases(pipeline.calls).at(-1)!;
  assert.equal(get.method, "GET");
  assert.equal(get.path, `${internal}/${SESSION}/owners/${member}`);

  // Owners still use the operator route, never an owner path.
  await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(erases(pipeline.calls).at(-1)!.path, `${internal}/${SESSION}`);

  assert.ok((await audits()).some((event) => event.action === "session.hard_deleted" && event.actor_id === member));
});

test("a member's refused delete erases nothing and a later operator erase is the operator's", async (t) => {
  operatorControls(t, "always");
  const { tenant, app, pipeline, path, erasure, audits } = await setup(t);
  const member = (tenant as typeof tenant & { memberUserId: string }).memberUserId;
  pipeline.state.reply = ownerReady((call) => (call.path.includes("/owners/")
    ? { status: 403, body: { error: "not_session_owner", feature: "session_erase" } }
    : { status: 200, body: receipt(tenant.organizationId) }));

  const refused = await app.api(path, { method: "DELETE", token: tenant.memberToken });
  assert.equal(refused.status, 403);
  assert.deepEqual(refused.body, { error: "not_session_owner", message: "You can only delete sessions you own" });
  assert.equal((await app.api(erasure, { token: tenant.memberToken })).status, 403);
  const ledger = async () => (await app.database.query<{ request_id: string; actor_id: string | null; actor_pending: boolean }>(
    `SELECT request_id::text, actor_id, actor_pending FROM session_erasures WHERE organization_id = $1`, [tenant.organizationId],
  )).rows;
  const [pending] = await ledger();
  assert.equal(pending!.actor_id, member);
  assert.equal(pending!.actor_pending, true);

  // The operator erase shares the request id and takes over the attribution.
  const owner = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(owner.status, 200);
  assert.equal(erases(pipeline.calls).at(-1)!.body.requestId, pending!.request_id);
  const [row] = await ledger();
  assert.notEqual(row!.actor_id, member);
  assert.equal(row!.actor_pending, false);
  const completed = (await audits()).filter((event) => event.action === "session.hard_deleted");
  assert.equal(completed.length, 1);
  assert.equal(completed[0]!.actor_id, row!.actor_id);
});

test("an accepted member erase and a concurrent operator erase share one request id", async (t) => {
  operatorControls(t, "always");
  const { tenant, app, pipeline, path } = await setup(t);
  const member = (tenant as typeof tenant & { memberUserId: string }).memberUserId;
  let release!: () => void;
  const parked = new Promise<void>((resolve) => { release = resolve; });
  let accepted = "";
  const unverified = (requestId: string) => ({
    status: 200,
    body: receipt(tenant.organizationId, {
      requestId, status: "erased_unverified", verificationClass: "legacy_unverified", legacyResidual: "unverified",
      sweepEndsAt: "2026-01-03T00:00:00.000Z", sweepExpired: false, failedPasses: 0, completedAt: null,
      bytesErased: false, bytesErasedAt: null,
    }),
  });
  pipeline.state.reply = ownerReady(async (call) => {
    // The pipeline keeps the first accepted request id, as its idempotency does.
    accepted ||= call.body?.requestId ?? "";
    if (call.path.includes("/owners/")) await parked; // member's response is held after acceptance
    return unverified(accepted);
  });

  const memberDelete = app.api(path, { method: "DELETE", token: tenant.memberToken });
  const deadline = Date.now() + 5_000;
  while (!accepted) {
    if (Date.now() > deadline) throw new Error("member erase was not dispatched");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  const operator = await app.api(path, { method: "DELETE", token: tenant.ownerToken });
  assert.equal(operator.status, 200, JSON.stringify(operator.body));
  release();
  const memberResult = await memberDelete;
  assert.equal(memberResult.status, 200, JSON.stringify(memberResult.body));
  const ids = erases(pipeline.calls).map((call) => call.body.requestId);
  assert.equal(new Set(ids).size, 1);
  // The operator asked outright while the member's acceptance was not yet recorded.
  const [row] = (await app.database.query<{ actor_id: string; actor_pending: boolean }>(
    `SELECT actor_id, actor_pending FROM session_erasures WHERE organization_id = $1`, [tenant.organizationId],
  )).rows;
  assert.notEqual(row!.actor_id, member);
  assert.equal(row!.actor_pending, false);
  // A retry keeps working.
  assert.equal((await app.api(path, { method: "DELETE", token: tenant.ownerToken })).status, 200);
});

test("a member's accepted erase whose response is lost is retried with the same request id", async (t) => {
  operatorControls(t, "always");
  const { tenant, app, pipeline, path } = await setup(t);
  const member = (tenant as typeof tenant & { memberUserId: string }).memberUserId;
  let lose = true;
  pipeline.state.reply = ownerReady(() => {
    if (lose) { lose = false; return { status: 200, body: {}, drop: true }; } // accepted, connection lost before the answer
    return { status: 200, body: receipt(tenant.organizationId) };
  });
  assert.equal((await app.api(path, { method: "DELETE", token: tenant.memberToken })).status, 503);
  const retry = await app.api(path, { method: "DELETE", token: tenant.memberToken });
  assert.equal(retry.status, 200);
  assert.equal(retry.body.audit.actorId, member);
  const [first, second] = erases(pipeline.calls);
  assert.equal(first!.body.requestId, second!.body.requestId);
});

test("a member's delete never trusts an unexpected owner-route answer or falls back", async (t) => {
  operatorControls(t, "always");
  const cases: Array<[string, Reply, number, string]> = [
    ["403 other body", { status: 403, body: { error: "forbidden" } }, 502, "invalid_session_erasure_response"],
    ["old pipeline 404", { status: 404, body: { error: "not_found" } }, 501, "not_implemented"],
    ["404 html", { status: 404, body: null, raw: "<html>nope</html>" }, 501, "not_implemented"],
    ["501", { status: 501, body: {} }, 501, "not_implemented"],
  ];
  for (const [label, reply, status, error] of cases) {
    const { tenant, app, pipeline, path } = await setup(t);
    pipeline.state.reply = ownerReady(() => reply);
    const result = await app.api(path, { method: "DELETE", token: tenant.memberToken });
    assert.equal(result.status, status, label);
    assert.equal(result.body.error, error, label);
    assert.ok(erases(pipeline.calls).every((call) => call.path.includes("/owners/")), label);
  }
});

test("a member's refused delete never removes or replaces an existing operator ledger row", async (t) => {
  operatorControls(t, "always");
  const { tenant, app, pipeline, path } = await setup(t);
  let refuse = false;
  pipeline.state.reply = ownerReady((call) => (refuse && call.path.includes("/owners/")
    ? { status: 403, body: { error: "not_session_owner", feature: "session_erase" } }
    : { status: 202, body: receipt(tenant.organizationId, {
        status: "in_progress", completedAt: null, bytesErased: false, bytesErasedAt: null,
      }) }));
  assert.equal((await app.api(path, { method: "DELETE", token: tenant.ownerToken })).status, 202);
  const ledger = async () => (await app.database.query(
    `SELECT request_id::text, actor_id FROM session_erasures WHERE organization_id = $1`, [tenant.organizationId],
  )).rows;
  const before = await ledger();
  assert.equal(before.length, 1);

  refuse = true;
  assert.equal((await app.api(path, { method: "DELETE", token: tenant.memberToken })).status, 403);
  assert.deepEqual(await ledger(), before);
  // The member's attempt carried the existing request id, for correlation only.
  assert.equal(erases(pipeline.calls).at(-1)!.body.requestId, before[0]!.request_id);
});

test("a refused member's provisional attribution is never credited with another member's completed erase", async (t) => {
  operatorControls(t, "always");
  const { tenant, app, pipeline, path, erasure, audits } = await setup(t);
  const member = (tenant as typeof tenant & { memberUserId: string }).memberUserId;
  // An earlier member was refused: their attribution is still provisional.
  await app.database.query(
    `INSERT INTO session_erasures
       (organization_id, workspace_id, source, session_id, request_id, actor_kind, actor_id, actor_pending)
     VALUES ($1, $2::uuid, $3, $4, $5, 'user', 'refused-user', true)`,
    [tenant.organizationId, tenant.workspaceId, SOURCE, SESSION, randomUUID()],
  );
  // The real owner's erase is accepted and completed, but the answer is lost.
  let lose = true;
  pipeline.state.reply = ownerReady(() => {
    if (lose) { lose = false; return { status: 200, body: {}, drop: true }; }
    return { status: 200, body: receipt(tenant.organizationId) };
  });
  assert.equal((await app.api(path, { method: "DELETE", token: tenant.memberToken })).status, 503);

  // An operator read sees the receipt but credits nobody while attribution is provisional.
  const operatorRead = await app.api(erasure, { token: tenant.ownerToken });
  assert.equal(operatorRead.status, 200);
  assert.equal(operatorRead.body.audit, null);
  assert.equal((await audits()).filter((event) => event.action === "session.hard_deleted").length, 0);

  // The owner's own read is authorized by the pipeline: it confirms and completes as them.
  const ownerRead = await app.api(erasure, { token: tenant.memberToken });
  assert.equal(ownerRead.status, 200);
  assert.equal(ownerRead.body.audit.actorId, member);
  const completed = (await audits()).filter((event) => event.action === "session.hard_deleted");
  assert.deepEqual(completed.map((event) => event.actor_id), [member]);
  const [row] = (await app.database.query<{ actor_id: string; actor_pending: boolean }>(
    `SELECT actor_id, actor_pending FROM session_erasures WHERE organization_id = $1`, [tenant.organizationId],
  )).rows;
  assert.deepEqual(row, { actor_id: member, actor_pending: false });
});

test("the database refuses to complete a provisional attribution, so an older Control cannot credit it", async (t) => {
  const { tenant, app } = await setup(t);
  const requestId = randomUUID();
  await app.database.query(
    `INSERT INTO session_erasures
       (organization_id, workspace_id, source, session_id, request_id, actor_kind, actor_id, actor_pending)
     VALUES ($1, $2::uuid, $3, $4, $5, 'user', 'refused-user', true)`,
    [tenant.organizationId, tenant.workspaceId, SOURCE, SESSION, requestId],
  );
  // Exactly the completion claim an older Control (before actor_pending) runs.
  await assert.rejects(app.database.query(
    `UPDATE session_erasures SET completed_at = now()
      WHERE organization_id = $1 AND workspace_id::text = $2 AND source = $3 AND session_id = $4
        AND completed_at IS NULL AND request_id::text = $5
      RETURNING request_id, actor_kind, actor_id, completed_at`,
    [tenant.organizationId, tenant.workspaceId, SOURCE, SESSION, requestId],
  ), /session_erasures_pending_not_completed|check constraint/i);
  const [row] = (await app.database.query<{ completed_at: Date | null; actor_pending: boolean }>(
    `SELECT completed_at, actor_pending FROM session_erasures WHERE organization_id = $1`, [tenant.organizationId],
  )).rows;
  assert.deepEqual(row, { completed_at: null, actor_pending: true });
});

test("a member removed between the access check and the erase scope erases nothing", async (t) => {
  operatorControls(t, "always");
  const { tenant, app, pipeline, path } = await setup(t);
  pipeline.state.reply = ownerReady(() => ({ status: 200, body: receipt(tenant.organizationId) }));
  const member = (tenant as typeof tenant & { memberUserId: string }).memberUserId;
  const original = app.store.memberRole.bind(app.store);
  let calls = 0;
  // The first lookup (organizationAccess) sees the member; the next, after removal, does not.
  app.store.memberRole = async (organizationId: string, userId: string) =>
    userId === member && ++calls > 1 ? null : original(organizationId, userId);
  t.after(() => { app.store.memberRole = original; });
  const removed = await app.api(path, { method: "DELETE", token: tenant.memberToken });
  assert.equal(removed.status, 404);
  assert.equal(removed.body.error, "organization_not_found");
  assert.deepEqual(erases(pipeline.calls), []);
});

test("a member's erase is bound to the workspace their credential was issued for", async (t) => {
  operatorControls(t, "always");
  const { tenant, app, pipeline, base } = await setup(t);
  pipeline.state.reply = ownerReady(() => ({ status: 200, body: receipt(tenant.organizationId) }));
  const other = `?workspaceId=${tenant.otherWorkspaceId}&source=${SOURCE}`;
  for (const [route, method] of [[`${base}${other}`, "DELETE"], [`${base}/erasure${other}`, "GET"]] as const) {
    const refused = await app.api(route, { method, token: tenant.memberToken });
    assert.equal(refused.status, 404, method);
    assert.equal(refused.body.error, "workspace_not_found", method);
  }
  assert.deepEqual(erases(pipeline.calls), []);
  // An owner keeps operator access to any workspace in the organization.
  assert.equal((await app.api(`${base}${other}`, { method: "DELETE", token: tenant.ownerToken })).status, 200);
});
