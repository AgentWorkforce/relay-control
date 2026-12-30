import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  incidentAdapter,
  type IncidentProvider,
  type IncidentStore,
  type OnCallRoute,
  type ReplyWatch,
} from "../src/shepherd/on-call.js";

function fixture() {
  const config: OnCallRoute = {
    environment: "staging",
    workspaceId: randomUUID(),
    identityId: randomUUID(),
    repo: "relay-app",
    connectionId: randomUUID(),
    authorizationRevision: "0",
    subscriptionId: "subscription-1",
    subscriptionRevision: "version-93",
    teamId: "TTEST0001",
    channel: "CTEST0001",
    appId: "ATEST0001",
    botUserId: "UTEST0001",
    responders: ["UTEST0002", "UTEST0003"],
  };
  const watch: ReplyWatch = {
    workspaceId: config.workspaceId,
    identityId: config.identityId,
    repo: config.repo,
    receipt: "a".repeat(64),
  };
  const rows = new Map<string, NonNullable<Awaited<ReturnType<IncidentStore["find"]>>>>();
  const acknowledged = new Map<string, string>();
  const events = new Set<string>();
  const posts: string[] = [];
  const ts = "1798600000.123456";
  const store: IncidentStore = {
    async reserve(r) {
      if (rows.has(r.key)) return false;
      rows.set(r.key, r);
      return true;
    },
    async find(k) {
      return rows.get(k) ?? null;
    },
    async confirm(r) {
      if (rows.get(r.key)?.messageId !== r.messageId) return false;
      rows.set(r.key, r);
      return true;
    },
    async acknowledge(r, e) {
      const proof = JSON.stringify([e.eventId, e.sender, e.ts]);
      if (acknowledged.has(r.key)) return acknowledged.get(r.key) === proof ? "duplicate" : "refused";
      if (events.has(e.eventId)) return "refused";
      events.add(e.eventId);
      acknowledged.set(r.key, proof);
      return "acknowledged";
    },
  };
  const reply = () => ({
    route: config,
    sender: "UTEST0002",
    member: true,
    human: true,
    signed: true,
    bot: false,
    edited: false,
    kind: "message",
    eventId: "EvTEST001",
    ts: "1798600000.123457",
    threadTs: ts,
    command: "ACK " + [...rows.values()][0]?.messageId,
  });
  const provider: IncidentProvider = {
    async eligible() {
      return true;
    },
    async currentRoute() {
      return config;
    },
    async post(route, messageId, text) {
      posts.push(text);
      return { route, messageId, ts };
    },
    async lookup() {
      return null;
    },
    async verifiedReply() {
      return reply();
    },
  };
  const start = () => incidentAdapter(config, store, provider);
  return { config, store, provider, start, rows, acknowledged, posts, watch, ts, reply };
}

test("unconfigured adapter has no side effects", async () => {
  const f = fixture();
  f.provider.currentRoute = async () => assert.fail("provider contacted");
  const a = incidentAdapter(null, f.store, f.provider);
  assert.equal(await a.deliver(f.watch), "disabled");
  assert.equal(await a.acknowledge(f.watch, "ref"), "disabled");
  assert.equal(f.rows.size, 0);
});

test("overlapping batches and restarts reserve one sanitized notification", async () => {
  const f = fixture();
  await Promise.all(Array.from({ length: 5 }, () => f.start().deliver(f.watch)));
  assert.equal(await f.start().deliver(f.watch), "recorded");
  assert.equal(f.rows.size, 1);
  assert.equal(f.posts.length, 1);
  assert.match(
    f.posts[0]!,
    /^Staging relay-app missed an automatic reply\. Acknowledge only in this thread with ACK [0-9a-f-]{36}$/,
  );
  assert.equal(await f.start().deliver({ ...f.watch, receipt: "b".repeat(64) }), "recorded");
  assert.equal(f.posts.length, 2);
});

test("lost post receipt survives restart and only exact lookup resolves it", async () => {
  const f = fixture();
  f.provider.post = async (_r, _id, text) => {
    f.posts.push(text);
    throw new Error("sensitive provider error");
  };
  assert.equal(await f.start().deliver(f.watch), "uncertain");
  assert.equal(await f.start().acknowledge(f.watch, "ref"), "unconfirmed");
  assert.equal(await f.start().deliver(f.watch), "uncertain");
  f.provider.lookup = async (route) => ({ route, messageId: randomUUID(), ts: f.ts });
  assert.equal(await f.start().deliver(f.watch), "uncertain");
  f.provider.lookup = async (route, messageId) => ({
    route: { ...route, channel: "CTEST0002" },
    messageId,
    ts: f.ts,
  });
  assert.equal(await f.start().deliver(f.watch), "uncertain");
  f.provider.lookup = async (route, messageId) => ({ route, messageId, ts: f.ts });
  assert.equal(await f.start().deliver(f.watch), "recorded");
  assert.equal(f.posts.length, 1);
});

test("crash after reservation never authorizes posting on recovery", async () => {
  const f = fixture();
  const reserve = f.store.reserve;
  f.store.reserve = async (r) => {
    await reserve(r);
    throw new Error("crash");
  };
  await assert.rejects(f.start().deliver(f.watch), /crash/);
  f.store.reserve = reserve;
  assert.equal(await f.start().deliver(f.watch), "uncertain");
  assert.equal(f.posts.length, 0);
});

test("binding and responder changes block old incident delivery and acknowledgment", async () => {
  const f = fixture();
  for (const patch of [
    { workspaceId: randomUUID() },
    { identityId: randomUUID() },
    { repo: "relay-control" as const },
  ])
    assert.equal(await f.start().deliver({ ...f.watch, ...patch }), "refused");
  assert.equal(f.rows.size, 0);
  assert.equal(await f.start().deliver(f.watch), "recorded");
  for (const patch of [
    { workspaceId: randomUUID() },
    { teamId: "TTEST0002" },
    { channel: "CTEST0002" },
    { appId: "ATEST0002" },
    { botUserId: "UTEST0999" },
    { authorizationRevision: "1" },
    { subscriptionId: "subscription-2" },
    { subscriptionRevision: "version-94" },
    { connectionId: randomUUID() },
    { responders: ["UTEST0003"] },
  ]) {
    const changed = { ...f.config, ...patch };
    f.provider.currentRoute = async () => changed;
    assert.equal(await f.start().acknowledge(f.watch, "ref"), "refused");
    assert.equal(await incidentAdapter(changed, f.store, f.provider).deliver(f.watch), "refused");
  }
  assert.equal(f.posts.length, 1);
  assert.equal(f.acknowledged.size, 0);
});

test("only verified later human thread reply acknowledges once", async () => {
  const f = fixture();
  assert.equal(await f.start().deliver(f.watch), "recorded");
  for (const patch of [
    { signed: false },
    { member: false },
    { human: false },
    { edited: true },
    { bot: true },
    { sender: "UTEST0004" },
    { command: "yes" },
    { command: "ACK " + randomUUID() },
    { kind: "reaction_added" },
    { ts: f.ts },
    { threadTs: "1798600000.123455" },
    { route: { ...f.config, authorizationRevision: "1" } },
    { route: { ...f.config, subscriptionRevision: "version-94" } },
    { route: { ...f.config, subscriptionId: "subscription-2" } },
  ]) {
    f.provider.verifiedReply = async () => ({ ...f.reply(), ...patch });
    assert.equal(await f.start().acknowledge(f.watch, "ref"), "refused");
  }
  assert.equal(f.acknowledged.size, 0);
  f.provider.verifiedReply = async () => f.reply();
  assert.equal(await f.start().acknowledge(f.watch, "ref"), "acknowledged");
  assert.equal(await f.start().acknowledge(f.watch, "ref"), "duplicate");
  f.provider.verifiedReply = async () => ({ ...f.reply(), sender: "UTEST0003" });
  assert.equal(await f.start().acknowledge(f.watch, "ref"), "refused");
  assert.equal(f.acknowledged.size, 1);
  assert.equal(f.posts.length, 1);
});

test("a revoked watch before the post leaves the reservation inert", async () => {
  const f = fixture();
  let checks = 0;
  f.provider.eligible = async () => ++checks === 1;
  assert.equal(await f.start().deliver(f.watch), "refused");
  assert.equal(f.rows.size, 1);
  f.provider.eligible = async () => true;
  assert.equal(await f.start().deliver(f.watch), "uncertain");
  assert.equal(f.posts.length, 0);
});

test("revocation during the acknowledgment transaction is not a duplicate", async () => {
  const f = fixture();
  assert.equal(await f.start().deliver(f.watch), "recorded");
  f.store.acknowledge = async () => "refused";
  assert.equal(await f.start().acknowledge(f.watch, "ref"), "refused");
  assert.equal(f.acknowledged.size, 0);
});

test("missing or rotated subscription cannot inherit the original reservation", async () => {
  const f = fixture();
  assert.throws(() => incidentAdapter({ ...f.config, subscriptionRevision: "" }, f.store, f.provider));
  assert.equal(await f.start().deliver(f.watch), "recorded");
  const changed = { ...f.config, subscriptionRevision: "version-94" };
  f.provider.currentRoute = async () => changed;
  f.provider.verifiedReply = async () => ({ ...f.reply(), route: changed });
  const restarted = incidentAdapter(changed, f.store, f.provider);
  assert.equal(await restarted.acknowledge(f.watch, "ref"), "unconfirmed");
  assert.equal(await restarted.deliver(f.watch), "refused");
  assert.equal(f.acknowledged.size, 0);
  assert.equal(f.posts.length, 1);
});
