import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { routesFixture } from "./claude-chat-routes.fixture.js";

test("personal Desktop HTTP routing reads only its hosted inbox and fences competing dispatches and acknowledgements", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const path = `/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes`;
  const request = async (method: string, suffix = "", body?: unknown, token = personal.accessToken) => {
    const response = await fetch(f.base + path + suffix, { method, headers: {
      authorization: `Bearer ${token}`, "content-type": "application/json",
    }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: response.status, body: await response.json() };
  };
  const mcp = await f.anotherConnection();
  assert.ok([401, 403].includes((await request("GET", "", undefined, mcp.token)).status));
  const inventory = await request("GET");
  assert.equal(inventory.status, 200);
  assert.ok(inventory.body.targets.some((target: { identity_id: string }) => target.identity_id === f.target.identity_id));
  assert.deepEqual(inventory.body.routes, []);
  const input = { identity_id: f.target.identity_id, native_organization_id: f.native.nativeOrganizationId,
    native_session_id: f.native.nativeSessionId, confirmed: true };
  assert.equal((await request("PUT", "", { ...input, confirmed: false })).status, 400);
  assert.equal((await request("PUT", "", { ...input, assert_actor: f.scope.relayAgentId })).status, 400);
  const bound = await request("PUT", "", input);
  assert.equal(bound.status, 201, JSON.stringify(bound.body));
  assert.equal((await request("PUT", "", input)).status, 409);
  const route = bound.body.route;
  assert.ok([401,403].includes((await request("GET", `/${route.id}/events`, undefined, mcp.token)).status));
  assert.equal((await request("POST", `/${route.id}/events`, {})).status, 405);
  assert.ok(!JSON.stringify(bound.body).includes("ciphertext"));
  const msg = await f.dm("claude-delivery-test", "native inbox HTTP proof");
  const prefix = `/${route.id}/deliveries`;
  const deliveries = await request("GET", prefix);
  assert.equal(deliveries.status, 200, JSON.stringify(deliveries.body));
  assert.equal(deliveries.body.deliveries[0].message_id, msg.message.id);
  assert.equal(deliveries.body.deliveries[0].text, "native inbox HTTP proof");
  const item = `${prefix}/${msg.message.id}`;
  const a = await request("POST", item + "/claim", { source_id: "desktop-a" });
  assert.equal(a.status, 200, JSON.stringify(a.body));
  assert.equal(a.body.claim.state, "claimed");
  const b = await request("POST", item + "/claim", { source_id: "desktop-b" });
  assert.equal(b.body.claim, null);
  assert.equal(b.body.existing_state, "claimed");
  assert.ok(Date.parse(b.body.retry_at) > Date.now());
  const start = { source_id: "desktop-a", attempt_id: a.body.claim.attemptId };
  assert.equal((await request("POST", item + "/begin", { ...start, source_id: "desktop-b" })).body.dispatch, false);
  assert.equal((await request("POST", item + "/begin", start)).body.dispatch, true);
  assert.equal((await request("POST", item + "/begin", start)).body.dispatch, false);
  assert.equal((await request("POST", item + "/settle", { ...start, outcome: "uncertain" })).body.settled, true);
  assert.equal((await request("POST", item + "/claim", { source_id: "desktop-b" })).body.existing_state, "uncertain");
  assert.equal(f.world.pending("claude-delivery-test").length, 1, "uncertain dispatch does not acknowledge or retry");
  assert.equal((await request("POST", item + "/settle", { ...start, outcome: "delivered" })).body.settled, true);
  assert.equal(f.world.pending("claude-delivery-test").length, 0);
  assert.equal((await request("POST", item + "/settle", { ...start, outcome: "delivered" })).body.settled, true);
  assert.deepEqual((await request("GET", prefix)).body.deliveries, []);
  await f.database.query("UPDATE token_sessions SET revoked_at=now() WHERE id=$1", [personal.sessionId]);
  assert.equal((await request("GET", prefix)).status, 401);
  assert.equal((await request("GET", `/${route.id}/events`)).status, 401);
});

test("unlink and delegated Desktop credentials cannot turn a delivery association into another authority", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const route = await f.routes.bind(f.owner, f.native);
  const path = `/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}`;
  const request = async (method: string, suffix = "", body?: unknown) => {
    const response = await fetch(f.base + path + suffix, { method, headers: { authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: response.status, body: await response.json() };
  };
  const beforeNative = (await f.database.query("SELECT * FROM desktop_relay_identities")).rows;
  const msg = await f.dm("claude-delivery-test", "must stay hosted after unlink");
  const claim = await request("POST", `/deliveries/${msg.message.id}/claim`, { source_id: "desktop" });
  assert.equal(claim.status, 200, JSON.stringify(claim.body));
  assert.equal((await request("DELETE")).status, 200);
  assert.equal((await request("POST", `/deliveries/${msg.message.id}/begin`, { source_id: "desktop", attempt_id: claim.body.claim.attemptId })).status, 403);
  assert.equal((await request("GET", "/deliveries")).status, 403);
  assert.equal((await request("GET", "/events")).status, 403);
  assert.equal(f.world.pending("claude-delivery-test").length, 1);
  assert.deepEqual((await f.database.query("SELECT * FROM desktop_relay_identities")).rows, beforeNative);
  await f.database.query("UPDATE token_sessions SET non_personal_sign_in=true WHERE id=$1", [personal.sessionId]);
  assert.equal((await request("DELETE")).status, 403);
});

test("relink recovers a lost delivered acknowledgement without granting another dispatch", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const path = `/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes`;
  const request = async (method: string, suffix: string, body?: unknown) => {
    const response = await fetch(f.base + path + suffix, { method, headers: { authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: response.status, body: await response.json() };
  };
  const route = await f.routes.bind(f.owner, f.native);
  const msg = await f.dm("claude-delivery-test", "ack recovery across a route generation");
  const prefix = `/${route.id}/deliveries/${msg.message.id}`;
  const a = await request("POST", prefix + "/claim", { source_id: "desktop-a" });
  const attempt = { source_id: "desktop-a", attempt_id: a.body.claim.attemptId };
  assert.equal((await request("POST", prefix + "/begin", attempt)).body.dispatch, true);
  const pending = f.world.pending("claude-delivery-test");
  f.world.failNext("POST", `/v1/deliveries/${pending[0]!.id}/ack`, 503, { code: "internal_error" });
  assert.notEqual((await request("POST", prefix + "/settle", { ...attempt, outcome: "delivered" })).status, 200);
  assert.equal(f.world.pending("claude-delivery-test").length, 1);
  assert.equal((await request("DELETE", `/${route.id}`)).status, 200);
  const rebound = await f.routes.bind(f.owner, f.native);
  assert.notEqual(rebound.id, route.id);
  const recovered = await request("POST", `/${rebound.id}/deliveries/${msg.message.id}/claim`, { source_id: "desktop-b" });
  assert.equal(recovered.status, 200, JSON.stringify(recovered.body));
  assert.equal(recovered.body.claim, null);
  assert.equal(recovered.body.existing_state, "delivered");
  assert.equal(f.world.pending("claude-delivery-test").length, 0);
  assert.equal((await request("POST", prefix + "/begin", attempt)).status, 403);
});

test("a retained first inbox page cannot hide later Claude deliveries", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const route = await f.routes.bind(f.owner, f.native);
  for (let i = 0; i < 101; i++) await f.dm("claude-delivery-test", `paged message ${i}`);
  const path = `${f.base}/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}/deliveries`;
  const request = async (suffix = "", body?: unknown) => {
    const response = await fetch(path + suffix, { method: body ? "POST" : "GET", headers: {
      authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    return { status: response.status, body: await response.json() };
  };
  const first = await request();
  assert.equal(first.body.deliveries.length, 100);
  const cursor = first.body.next_after_seq;
  assert.ok(Number.isSafeInteger(cursor) && cursor > 0);
  const next = await request(`?after_seq=${cursor}`);
  assert.equal(next.body.deliveries.length, 1);
  assert.equal(next.body.deliveries[0].text, "paged message 100");
  const message = next.body.deliveries[0].message_id;
  const claim = await request(`/${message}/claim`, { source_id: "desktop", after_seq: cursor });
  assert.equal(claim.status, 200, JSON.stringify(claim.body));
  assert.ok(claim.body.claim);
  assert.equal((await request(`/${message}/begin`, { source_id: "desktop", attempt_id: claim.body.claim.attemptId, after_seq: cursor })).body.dispatch, true);
  assert.equal((await request(`?after_seq=${next.body.next_after_seq}`)).body.next_after_seq, null);
  assert.equal((await request("?after_seq=-1")).status, 400);
  assert.equal((await request("?after_seq=1&after_seq=2")).status, 400);
  assert.equal(f.world.pending("claude-delivery-test").length, 101, "pagination does not acknowledge skipped or uncertain messages");
});
