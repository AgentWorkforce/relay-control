import assert from "node:assert/strict";
import test from "node:test";
import {
  deliveryRequest, eventRecord, historyReceiptId, historySessionId, historyText, noteRecord, toolRecords, validReceipt,
  type HistoryOwner,
} from "../src/shepherd/history-records.js";

const owner: HistoryOwner = {
  workspaceId: "workspace-id", organizationId: "organization-id", userId: "user-id", repoId: "123456789",
  identityId: "pinned-chat", participantId: "participant-id", grantId: "grant-id", agentName: "gpt-repo-pilot",
};
const now = new Date("2026-12-22T08:00:00.000Z");
const later = new Date(+now + 86_400_000);
const event = {
  name: "relay.message", trustedSender: true, timestamp: now.toISOString(),
  detail: { text: "private-detail" }, nextSteps: "private-instructions",
  data: { agent: owner.agentName, senderAgentId: "private-sender", messageId: "private-message-id",
    text: "Ready api_key=private-api-key https://example.test/token#private-capability", summary: "private-summary" },
};
const args = { as: owner.agentName, to: "other-agent", text: "Done token=private-key", reply_to: "7",
  automatic_event_id: "evt_" + "a".repeat(32), unrelated: "private-argument" };
const sent = { from: owner.agentName, to: args.to, message_id: "private-sent-id",
  delivery: "queued_unconfirmed", recipient_card: { name: "private-card" } };
const result = { result: { structuredContent: sent, content: [{ text: "private-result" }] } };
const received = eventRecord(owner, event)!;

test("session and event identities bind the primary chat, repository and authority across retries", () => {
  const session = historySessionId(owner, now);
  assert.equal(received.sessionId, session);
  assert.equal(historySessionId(owner,new Date("2026-12-22T23:59:59Z")),session);
  assert.notEqual(historySessionId(owner,later),session);
  assert.throws(() => deliveryRequest(owner,[{...received,ts:later.toISOString()}]), /binding/);
  assert.equal(received.eventId, eventRecord(owner, { ...event, timestamp: later.toISOString() })?.eventId);
  const alias = { ...owner, automationIdentityIds: ["second-chat"], hostSession: "private-host" };
  assert.equal(historySessionId(alias, now), session);
  for (const key of ["workspaceId", "organizationId", "userId", "repoId", "participantId", "grantId", "identityId"]) {
    const other = { ...owner, [key]: "other" };
    assert.notEqual(historySessionId(other, now), session);
    assert.notEqual(eventRecord(other, event)?.eventId, received.eventId);
    assert.throws(() => deliveryRequest(other, [received]), /binding/);
  }
  assert.doesNotMatch(JSON.stringify(received), /private-|workspace-id|pinned-chat|grant-id/);
  assert.match(received.content, /Ready/);
});

test("only an authenticated direct Relay message for the pinned recipient can supply incoming prose", () => {
  for (const patch of [{ trustedSender: false }, { trustedSender: "true" }, { timestamp: "invalid" },
    { name: "slack.message.created" }, { name: "relay.channel_message" }, { name: "github.pull_request" }]) {
    assert.equal(eventRecord(owner, { ...event, ...patch }), null);
  }
  for (const patch of [{ identityCheck: true }, { shepherdWake: true }, { channel: "any" }, { agent: "wrong" },
    { senderAgentId: "" }, { messageId: "" }, { text: "" }, { owner_approval: {} }]) {
    assert.equal(eventRecord(owner, { ...event, data: { ...event.data, ...patch } }), null);
  }
});

test("activity metadata excludes provider results, tool inputs and private operations", () => {
  const rpc = { id: "private-client-id", result: { structuredContent: { ...event, events: [event] } } };
  for (const tool of ["get_event", "get_recent_events", "shepherd_github", "shepherd_ledger", "relay_events_status"]) {
    const [record] = toolRecords(owner, tool, args, rpc, now, later, true);
    assert.equal(record?.type, "tool_result");
    assert.equal(record?.content, tool + ": ok");
    assert.doesNotMatch(JSON.stringify(deliveryRequest(owner, [record!])), /private-|Ready|other-agent/);
    assert.notEqual(record?.eventId, toolRecords(owner, tool, args, rpc, now, later)[0]?.eventId);
  }
  for (const tool of ["ask_customer_support", "ask_owner_question", "get_owner_question", "request_owner_approval",
    "post_relay_channel", "unknown", "save_shepherd_history"]) {
    assert.deepEqual(toolRecords(owner, tool, args, rpc, now, later, true), []);
  }
});

test("native send receipts are stable and only server-verified automatic replies include text", () => {
  const send = (patch = {}, reply: unknown = result, verified = true, at = now) =>
    toolRecords(owner, "send_relay_message", { ...args, ...patch }, reply, now, at, verified);
  const [automatic] = send();
  assert.deepEqual(send({to: " other-agent "}), [automatic]);
  assert.equal(automatic?.type, "relay_message");
  assert.match(automatic!.content, /Done/);
  assert.doesNotMatch(JSON.stringify(automatic), /private-|other-agent/);
  assert.equal(automatic?.eventId, send({}, result, true, later)[0]?.eventId);
  for (const metadata of [send({}, result, false), send({ automatic_event_id: undefined }), send({ reply_to: "bad" }),
    send({ as: "another" }), send({ to: "another" })]) {
    assert.equal(metadata[0]?.type, "tool_result");
    assert.equal(metadata[0]?.eventId, automatic?.eventId);
    assert.doesNotMatch(JSON.stringify(metadata), /Done|private-/);
  }
  for (const bad of [{ error: { message: "private" } }, { result: { ...result.result, isError: true } },
    { result: { structuredContent: { ...sent, from: "wrong" } } }, { result: { structuredContent: { ...sent, message_id: null } } }]) {
    assert.deepEqual(send({}, bad), []);
  }
  assert.deepEqual(send({ owner_approval: { quote: "private" } }), []);
});

test("handoffs, decisions and delivery retries preserve first capture and reject dishonest receipts", () => {
  const note = noteRecord(owner, "handoff", "Follow up password=private-password", "private-note-key", now);
  const retry = noteRecord(owner, "handoff", "changed text", "private-note-key", later);
  const decision = noteRecord(owner, "decision", "Use staging", "separate-key", now);
  // Frozen synthetic vector from Pipeline prepareDelivery v1, including canonical key ordering.
  const projected = deliveryRequest(owner, [decision]);
  const id = historyReceiptId(owner, projected);
  assert.equal(id, "rhr_258b2def747c78cc4f1199140623d183b128497aa68189f53bbc8e0111dae755");
  assert.notEqual(historyReceiptId({ ...owner, workspaceId: "other" }, projected), id);
  assert.notEqual(historyReceiptId({ ...owner, organizationId: "other" }, projected), id);
  assert.notEqual(historyReceiptId(owner, deliveryRequest(owner, [note])), id);
  assert.equal(note.eventId, retry.eventId);
  assert.notEqual(note.eventId, decision.eventId);
  assert.throws(() => noteRecord(owner, "decision", "hello", "", now));
  const request = deliveryRequest(owner, [note, retry]);
  assert.deepEqual(request, deliveryRequest(owner, JSON.parse(JSON.stringify([note]))));
  assert.equal(request.batch.records.length, 1);
  assert.equal(deliveryRequest(owner, [received]).batch.records[0]?.kind, "history");
  assert.equal(request.batch.records[0]?.kind, "session_event");
  assert.throws(() => deliveryRequest(owner, []), /batch size/);
  assert.throws(() => deliveryRequest(owner, [note, decision]), /batch size/);
  assert.doesNotMatch(JSON.stringify(request), /private-|changed text/);
  const ids = request.batch.records.map(r => r.revision_id);
  const receipt = { protocolVersion: 1, acceptanceLevel: "durable", receiptId: "rhr_" + "a".repeat(64),
    batchId: request.batch.batch_id, acceptedRevisionIds: ids, unsupportedRevisionIds: [] };
  assert.equal(validReceipt(request, { ...receipt, acceptedRevisionIds: [...ids].reverse() }), true);
  for (const acceptedRevisionIds of [undefined, [], [...ids, ids[0]], ["wrong"]]) {
    assert.equal(validReceipt(request, { ...receipt, acceptedRevisionIds }), false);
  }
  for (const patch of [{ protocolVersion: "1" }, { acceptanceLevel: "queued" }, { receiptId: "rhr_short" },
    { receiptId: "rhr_" + "g".repeat(64) }, { unsupportedRevisionIds: undefined },
    { unsupportedRevisionIds: ["extra"] }, { batchId: "wrong" }]) {
    assert.equal(validReceipt(request, { ...receipt, ...patch }), false);
  }
  assert.equal(validReceipt(request, null), false);
});

test("history scrubbing and request size bounds handle UTF-8, escaping, approval lines and secrets", () => {
  const scrubbed = historyText("a" + "🙂".repeat(10_000));
  assert.ok(Buffer.byteLength(scrubbed) <= 16_384 && !scrubbed.includes("�"));
  for (const secret of ["[delegate approval: private-value]", "owner_approval private-value", "https://test/?s=private-value",
    "sh_hb_private-value", "Bearer private-value", "password=private-value", "mailto:private-value@example.test"]) {
    assert.doesNotMatch(historyText(secret), /private-value/);
  }
  const large = noteRecord(owner, "handoff", '"'.repeat(16000), "key", now);
  assert.throws(() => deliveryRequest(owner, [{ ...large, content: '"'.repeat(1_100_000) }]), /batch size/);
});
