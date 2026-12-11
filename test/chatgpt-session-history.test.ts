import assert from "node:assert/strict";
import test from "node:test";
import { ChatgptSessionHistory, deliveryRequest, deliveryRequests, historyText, eventMessage, messageRecord, toolRecords,
  type HistoryOwner } from "../src/mcp/chatgpt-events/session-history.js";

const owner: HistoryOwner = { grantId: "grant-a", userId: "user-a", organizationId: "org-a", workspaceId: "workspace-a" };
const now = new Date("2026-12-09T08:00:00Z");
const event = { name: "relay.message", timestamp: now.toISOString(), data: {
  messageId: "native-message-1", text: "Pilot marker. api_key=secret-test-value https://example.test/capability#key=hidden", from: "builder",
  unrelated: "must-not-copy", token: "secret-field" } };

test("Unicode and escaped text stay byte-bounded and large reads split below the ingest limit", () => {
  assert.ok(Buffer.byteLength(historyText("🙂".repeat(20_000))) <= 16_384);
  const records = Array.from({ length: 100 }, (_, index) => messageRecord(owner, {
    id: `large-${index}`, text: '"'.repeat(30_000), at: now.toISOString(), direction: "received",
  })!);
  const requests = deliveryRequests(owner, records);
  assert.ok(requests.length > 1);
  assert.equal(requests.reduce((count, r) => count + r.batch.records.length, 0), records.length);
  assert.ok(requests.every(r => Buffer.byteLength(JSON.stringify(r)) < 2_097_152));
});

test("callback and tool reads, including next-day reads, share a native message identity", () => {
  const message = eventMessage(event)!;
  const callback = messageRecord(owner, message)!;
  const read = toolRecords(owner, "get_event", {}, { result: { structuredContent: event } }, now, now);
  const later = toolRecords(owner, "get_event", {}, { result: { structuredContent: event } }, new Date("2026-12-10"), new Date("2026-12-10"));
  assert.deepEqual(read[0], callback);
  assert.deepEqual(later[0], callback);
  const batch = deliveryRequest(owner, [callback, read[0]!, later[0]!]);
  assert.equal(batch.batch.records.length, 1);
  assert.equal(batch.batch.records[0]?.kind, "history");
  assert.equal((batch.batch.records[0]?.payload as Record<string, unknown>)?.prompt, callback.content);
  const bytes = JSON.stringify(batch);
  for (const secret of ["secret-test-value", "hidden", "secret-field", "must-not-copy"]) assert.ok(!bytes.includes(secret), secret);
});

test("workspace and grant isolation, no provider events, identity checks or unrelated tool payloads", () => {
  const message = eventMessage(event)!;
  assert.notEqual(messageRecord(owner, message)!.eventId, messageRecord({ ...owner, workspaceId: "workspace-b" }, message)!.eventId);
  assert.notEqual(messageRecord(owner, message)!.eventId, messageRecord({ ...owner, grantId: "grant-b" }, message)!.eventId);
  assert.notEqual(deliveryRequest(owner, []).batch.account_id, deliveryRequest({ ...owner, workspaceId: "workspace-b" }, []).batch.account_id);
  assert.equal(eventMessage({ ...event, name: "slack.message.created" }), null);
  assert.equal(eventMessage({ ...event, data: { ...event.data, identityCheck: true } }), null);
  for (const tool of ["ask_customer_support", "request_owner_approval", "list_owner_requests", "arbitrary_provider_tool"])
    assert.deepEqual(toolRecords(owner, tool, { secret: "raw" }, { result: { structuredContent: event } }, now, now), []);
  const metadata = toolRecords(owner, "relay_events_status", { secret: "raw-argument" }, {
    result: { structuredContent: { token: "raw-result" } } }, now, now);
  assert.ok(!JSON.stringify(metadata).includes("raw-"));
});

test("a lost delivery receipt retries identical bytes and verifies exact revision ids", async () => {
  const record = messageRecord(owner, eventMessage(event)!)!;
  const requests: string[] = [];
  let checks = 0;
  const history = new ChatgptSessionHistory({ enabled: () => true,
    authorize: async () => { checks++; return true; },
    pushSession: async scope => { assert.equal(scope.workspaceId, owner.workspaceId); return { baseUrl: "https://pipeline.example.test", accessToken: "fake-push-only" }; },
    fetchImpl: async (url, init) => {
      assert.equal(String(url), "https://pipeline.example.test/v1/delivery/batches");
      requests.push(String(init?.body));
      if (requests.length === 1) throw new Error("receipt lost after commit");
      const request = JSON.parse(String(init?.body));
      return Response.json({ batchId: request.batch.batch_id, acceptedRevisionIds: request.batch.records.map((r: { revision_id: string }) => r.revision_id) });
    },
  });
  assert.equal(await history.record(owner, [record]), "recorded");
  assert.equal(requests.length, 2);
  assert.equal(requests[0], requests[1]);
  assert.equal(checks, 3);
  const dishonest = new ChatgptSessionHistory({ enabled: () => true, authorize: async () => true,
    pushSession: async () => ({ baseUrl: "https://pipeline.example.test", accessToken: "fake" }),
    fetchImpl: async (_url, init) => Response.json({ batchId: JSON.parse(String(init?.body)).batch.batch_id, acceptedRevisionIds: ["wrong-revision"] }),
  });
  assert.equal(await dishonest.record(owner, [record]), "failed");
});

test("missing authority, disabled capture and revocation never send", async () => {
  const record = messageRecord(owner, eventMessage(event)!)!;
  let writes = 0;
  const base = { enabled: () => true, authorize: async () => false,
    fetchImpl: async () => { writes++; return new Response(null, { status: 503 }); } };
  const missing = new ChatgptSessionHistory(base);
  assert.equal(missing.readiness(owner.workspaceId), "push_session_unavailable");
  assert.equal(await missing.record(owner, [record]), "push_session_unavailable");
  const configured = { ...base, pushSession: async () => ({ baseUrl: "https://pipeline.example.test", accessToken: "fake" }) };
  assert.equal(await new ChatgptSessionHistory(configured).record(owner, [record]), "unauthorized");
  assert.equal(await new ChatgptSessionHistory({ ...configured, enabled: () => false }).record(owner, [record]), "disabled");
  assert.equal(writes, 0);
});

test("revocation between a failed first upload and retry stops the second write", async () => {
  let checks = 0, writes = 0;
  const history = new ChatgptSessionHistory({ enabled: () => true, authorize: async () => ++checks < 3,
    pushSession: async () => ({ baseUrl: "https://pipeline.example.test", accessToken: "fake" }),
    fetchImpl: async () => { writes++; return new Response(null, { status: 503 }); },
  });
  assert.equal(await history.record(owner, [messageRecord(owner, eventMessage(event)!)!]), "unauthorized");
  assert.equal(writes, 1);
});


test("message partitions follow native time and untimestamped sends cannot move on a later retry", () => {
  const callback = messageRecord(owner, eventMessage(event)!)!;
  assert.ok(callback.sessionId.endsWith("2026-12-09"));
  const send = (at: Date) => toolRecords(owner, "send_relay_message", { text: "safe outgoing" },
    { result: { structuredContent: { message_id: "native-send-id" } } }, at, at)[0]!;
  const first = send(now), retried = send(new Date("2026-12-10T08:00:00Z"));
  assert.deepEqual(first, retried);
  assert.ok(first.sessionId.includes("sent-"));
});


test("tool timing survives the wire and non-HTTP credential URLs are omitted", () => {
  const records = toolRecords(owner, "relay_events_status", {}, { result: {} }, now, new Date(now.getTime() + 25));
  const wire = deliveryRequest(owner, records).batch.records[0]!;
  assert.equal(JSON.parse(String(wire.payload.envelope_record_json)).durationMs, 25);
  assert.ok(!historyText("ftp://user:private-value@example.test/file").includes("private-value"));
});

test("an exhausted or cancelled pump never outlives session minting or sends a batch", async () => {
  const controller = new AbortController();
  let started!: () => void;
  const mintStarted = new Promise<void>(resolve => { started = resolve; });
  let writes = 0;
  const history = new ChatgptSessionHistory({ enabled: () => true, authorize: async () => true,
    pushSession: async (_scope, signal) => {
      assert.ok(signal);
      started();
      return new Promise((_resolve, reject) => signal!.addEventListener("abort", () => reject(signal!.reason), { once: true }));
    },
    fetchImpl: async () => { writes++; throw new Error("must not upload"); },
  });
  assert.equal(await history.record(owner, [messageRecord(owner, eventMessage(event)!)!], {
    deadline: Date.now() - 1, signal: controller.signal,
  }), "failed");
  const pending = history.record(owner, [messageRecord(owner, eventMessage(event)!)!], {
    deadline: Date.now() + 1_000, signal: controller.signal,
  });
  await mintStarted;
  controller.abort();
  assert.equal(await pending, "failed");
  assert.equal(writes, 0);
});

test("tool capture applies backpressure at capacity instead of discarding records", async () => {
  const releases: Array<() => void> = [];
  let writes = 0;
  const history = new ChatgptSessionHistory({ enabled: () => true, authorize: async () => true,
    pushSession: async () => ({ baseUrl: "https://pipeline.example.test", accessToken: "fake" }),
    fetchImpl: async (_url, init) => {
      writes++;
      const body = JSON.parse(String(init?.body));
      return new Promise<Response>(resolve => releases.push(() => resolve(Response.json({ batchId: body.batch.batch_id,
        acceptedRevisionIds: body.batch.records.map((r: { revision_id: string }) => r.revision_id) }))));
    },
  });
  const records = [messageRecord(owner, eventMessage(event)!)!];
  const first = Array.from({ length: 100 }, () => history.defer(owner, records));
  const queued = history.defer(owner, records);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(writes, 100);
  for (const release of releases.splice(0)) release();
  await Promise.all(first);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(writes, 101);
  for (const release of releases.splice(0)) release();
  await queued;
});
