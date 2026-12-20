import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { openQuestion } from "../src/human-inbox/questions.js";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";

test("Task Ledger owner routes: controllers, dismissal and the owner event feed over HTTP", async t => {
  const env = await copilotDesktopSetup(t, {}, undefined, { approvalsPageEnabled: true });
  const desktop = await env.desktopSignIn({ hostName: "owner-client" });
  const base = `/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox`;
  const post = (path: string, body: unknown, origin = env.origin) => request(env.origin, base + path,
    { method: "POST", cookie: desktop.session, body, headers: { origin } });

  assert.equal((await request(env.origin, base + "/task-controllers")).status, 401);
  assert.equal((await post("/task-controllers", { agent_id: "reconciler", role: "reconciler" }, "https://phishing.example.test")).status, 403);
  assert.equal((await post("/task-controllers", { agent_id: "reconciler", role: "owner" })).status, 400);
  const granted = await post("/task-controllers", { agent_id: "reconciler", role: "reconciler" });
  assert.equal(granted.status, 201, granted.raw);
  assert.equal((await post("/task-controllers", { agent_id: "reconciler", role: "reconciler" })).status, 200);
  const listed = await request(env.origin, base + "/task-controllers", { cookie: desktop.session });
  assert.equal(listed.status, 200, listed.raw);
  assert.deepEqual(listed.body.controllers.map((c: { agent_id: string }) => c.agent_id), ["reconciler"]);
  const other = await env.addMember("other@example.test"), otherSession = await env.browserSession(other);
  const foreign = await request(env.origin, base + "/task-controllers", { cookie: otherSession });
  assert.equal(foreign.status, 200); assert.equal(foreign.body.controllers.length, 0);
  // Another member is refused before the id is looked up (no existence oracle either way).
  assert.ok([403, 404].includes((await request(env.origin, `${base}/task-controllers/${granted.body.controller_id}`,
    { method: "DELETE", cookie: otherSession, body: {}, headers: { origin: env.origin } })).status));

  const question = await openQuestion(env.database, { workspaceId: env.workspaceId, ownerUserId: env.ownerId },
    { agentId: "task-agent", name: "Task agent" },
    { question: "Still needed?", severity: "normal", idempotency_key: randomUUID(), inbox_version: 1 }, undefined,
    { task: { task_id: randomUUID(), dedupe_key: "http-dismiss" } });
  const item = await request(env.origin, `${base}/requests/${question.request_id}`, { cookie: desktop.session });
  assert.equal(item.status, 200, item.raw); assert.equal(item.body.task.dedupe_key, "http-dismiss");
  const v1 = await request(env.origin, `${base}?inbox_version=1`, { cookie: desktop.session });
  assert.equal(v1.body.items.find((i: { request_id: string }) => i.request_id === question.request_id).task.dedupe_key, "http-dismiss");
  const dismissBody = { idempotency_key: "dismiss-1", reason_detail: "handled elsewhere" };
  const dismissed = await post(`/requests/${question.request_id}/dismiss`, dismissBody);
  assert.equal(dismissed.status, 200, dismissed.raw);
  assert.equal(dismissed.body.resolution.reason, "owner_dismissed");
  assert.equal(dismissed.body.task.resolution.resolution, "dismissed");
  assert.equal((await post(`/requests/${question.request_id}/dismiss`, dismissBody)).body.replayed, true);
  assert.equal((await post(`/requests/${question.request_id}/dismiss`, { idempotency_key: "dismiss-2" })).status, 409);
  const otherDismiss = await request(env.origin, `${base}/requests/${question.request_id}/dismiss`,
    { method: "POST", cookie: otherSession, body: { idempotency_key: "x" }, headers: { origin: env.origin } });
  assert.ok([403, 404].includes(otherDismiss.status), otherDismiss.raw);

  const feed = await request(env.origin, `${base}/owner-events`, { cookie: desktop.session });
  assert.equal(feed.status, 200, feed.raw);
  assert.deepEqual(feed.body.events.map((e: { event: { type: string } }) => e.event.type), ["question.dismissed"]);
  assert.equal((await request(env.origin, `${base}/owner-events?after=${encodeURIComponent(feed.body.next_cursor)}`, { cookie: desktop.session })).body.events.length, 0);
  assert.equal((await request(env.origin, `${base}/owner-events?after=12`, { cookie: desktop.session })).status, 400, "a seq is not a cursor");
  assert.equal((await request(env.origin, `${base}/owner-events`, { cookie: otherSession })).body.events.length, 0);
  assert.equal((await request(env.origin, `${base}/owner-events?limit=0`, { cookie: desktop.session })).status, 400);
  const claimed = await request(env.origin, `${base}/events/claim`, { method: "POST", body: {} });
  assert.equal(claimed.status, 401);
  const replay = await post("/owner-events/replay", { include_delivered: true });
  assert.equal(replay.status, 200, `${replay.status} ${replay.raw}`); assert.equal(typeof replay.body.replayed, "number");
  const revoked = await request(env.origin, `${base}/task-controllers/${granted.body.controller_id}`,
    { method: "DELETE", cookie: desktop.session, body: {}, headers: { origin: env.origin } });
  assert.equal(revoked.status, 200, revoked.raw); assert.ok(revoked.body.revoked_at);
});
