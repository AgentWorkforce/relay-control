import assert from "node:assert/strict";
import test from "node:test";
import { wakeHealth } from "../src/shepherd/wake-health.js";
import { rotatingWakeFixture, eventEnvelope } from "./chatgpt-events.fixture.js";

test("shepherd_status separates accepted PR callbacks from successful DMs and workflows for one hour", async t => {
  const f = await rotatingWakeFixture(t);
  const status = async () => (await f.tool("shepherd_status", {}, "work")).wakeHealth;
  const repo = f.binding.repo;
  const pr = await f.sub("github.pull_request", { repo }, "pr", "work");
  const workflow = await f.sub("github.workflow_run", { repo }, "workflow", "work");
  f.binding.wakeSubscriptionIds!.push(pr.id, workflow.id);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId)), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, {
    name: "github.workflow_run", eventType: "workflow_run.completed", sourceId: "workflow-run",
    fields: { repo, action: "completed", runId: "123", runAttempt: 1, conclusion: "failure" },
  })), [202, { queued: 1 }]);
  const start = f.clock();
  await f.worker.deliver();
  const run = f.callbacks.find(c => c.path === "/workflow")!;
  const { alias } = await f.deliver("private dm");
  await f.get(alias, "pool");
  await f.get(run.eventId, "pool");
  const read = f.clock().toISOString();
  f.advance();
  await f.get(run.eventId, "pool");
  assert.equal((await status()).subscriptions[1].stalledUnread, 0);
  f.advance(600_000);
  const health = await status();
  assert.equal(health.through, f.clock().toISOString());
  assert.equal(health.from, new Date(+f.clock() - 3_600_000).toISOString());
  const success = { state: "active", accepted: 1, firstReads: 1, stalledUnread: 0, sharedReadTimes: 0,
    lastStartedAt: start.toISOString(), lastReadAt: read };
  assert.deepEqual(health.subscriptions, [
    { ...success, pin: 1, event: "relay.message", lastStartedAt: read },
    { ...success, pin: 2, event: "github.pull_request", firstReads: 0, stalledUnread: 1, lastReadAt: null },
    { ...success, pin: 3, event: "github.workflow_run" },
  ]);
  assert.deepEqual(await status(), health);
  assert.equal(f.callbacks.length, 3);
  const later = await wakeHealth(f.database, f.binding, new Date(+start + 3_600_000));
  assert.deepEqual(later?.subscriptions.map(s => "accepted" in s && s.accepted), [1, 0, 0]);
  await f.deny("peer", "shepherd_status", {});
});

test("overlapping pins cannot credit a sibling's read or misattribute a shared timestamp", async t => {
  const f = await rotatingWakeFixture(t);
  const status = async () => (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions;
  for (const path of ["first", "second"]) {
    const sub = await f.sub("github.pull_request", { repo: f.binding.repo }, path, "work");
    f.binding.wakeSubscriptionIds!.push(sub.id);
  }
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId)), [202, { queued: 2 }]);
  await f.worker.deliver();
  await f.get(f.callbacks.find(c => c.path === "/first")!.eventId, "pool");
  let [, first, second] = await status();
  assert.equal(first.firstReads, 1);
  assert.equal(second.firstReads, 0);
  assert.equal(second.lastReadAt, null);
  f.advance();
  await f.get(f.callbacks.find(c => c.path === "/second")!.eventId, "pool");
  [, first, second] = await status();
  for (const row of [first, second]) {
    assert.equal(row.firstReads, 1);
    assert.equal(row.sharedReadTimes, 1);
    assert.equal(row.lastReadAt, null);
  }
});

test("wake health hides foreign or moved pins and excludes stale audiences and event origins", async t => {
  const f = await rotatingWakeFixture(t);
  const { canonical } = await f.deliver("private dm");
  const status = async () => (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions;
  const other = await f.subscribe("foreign", {}, "peer");
  const pr = await f.sub("github.pull_request", { repo: f.binding.repo }, "other", "work");
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET arguments=$2 WHERE id=$1",
    [pr.id, JSON.stringify({ repo: "other/repo" })]);
  const expired = await f.sub("github.issue", { repo: f.binding.repo }, "expired", "work");
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1", [expired.id, f.clock()]);
  f.binding.wakeSubscriptionIds!.push(other.id, pr.id, expired.id, "absent");
  const [dm, ...rest] = await status();
  assert.equal(dm.accepted, 1);
  assert.deepEqual(rest, [
    { pin: 2, state: "missing" }, { pin: 3, state: "missing" },
    { pin: 4, event: "github.issue", state: "inactive" }, { pin: 5, state: "missing" },
  ]);
  const changed = await wakeHealth(f.database, { ...f.binding, repoId: "999" }, f.clock());
  assert.deepEqual(changed?.subscriptions[0], { ...dm, accepted: 0, lastStartedAt: null });
  await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id='moved' WHERE id=$1", [canonical]);
  assert.equal((await status())[0].accepted, 0);
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET relay_workspace_id='moved' WHERE id=$1", [f.subscription.id]);
  assert.deepEqual((await status())[0], { pin: 1, state: "missing" });
  assert.equal(await wakeHealth(f.database, { ...f.binding, wakeSubscriptionIds: [] }, f.clock()), null);
});

test("a failed provider callback and its synthetic wake count as neither accepted PRs nor DMs", async t => {
  const f = await rotatingWakeFixture(t);
  const sub = await f.sub("github.pull_request", { repo: f.binding.repo }, "failed", "work");
  f.binding.wakeSubscriptionIds!.push(sub.id);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId)), [202, { queued: 1 }]);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status='failed' WHERE subscription_id=$1", [sub.id]);
  assert.equal((await f.reconciler.runOnce(f.clock()))[0]!.queued, 1);
  await f.worker.deliver();
  await f.get(f.callbacks[0]!.eventId, "pool");
  const [dm, pr] = (await f.tool("shepherd_status", {}, "work")).wakeHealth.subscriptions;
  assert.equal(dm.accepted, 0);
  assert.equal(dm.reconciliation.accepted, 1);
  assert.equal(dm.reconciliation.firstReads, 1);
  assert.equal(pr.accepted, 0);
});

test("a sender-filtered pin receives matching DMs but cannot run general reconciliation", async t => {
  const f = await rotatingWakeFixture(t);
  const filtered = await f.subscribe("shepherd", { from: "test-peer" }, "work");
  f.binding.wakeSubscriptionIds = [filtered.id];
  f.advance();
  await f.dm(f.agent, "unrelated", "other-sender");
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 0);
  const { alias } = await f.deliver("matching dm");
  await f.get(alias, "pool");
  const { wakeHealth } = await f.tool("shepherd_status", {}, "work");
  assert.deepEqual(wakeHealth.subscriptions, [{
    pin: 1, event: "relay.message", state: "active", accepted: 1, firstReads: 1,
    stalledUnread: 0, sharedReadTimes: 0, lastStartedAt: f.clock().toISOString(), lastReadAt: f.clock().toISOString(),
  }]);
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{ health: "subscription_unavailable", queued: 0 }]);
  assert.equal(f.callbacks.length, 1);
});
