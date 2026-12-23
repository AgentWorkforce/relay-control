import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { createRelaycastClient, RelaycastCallError } from "../src/messaging/relaycast.js";

const captured = JSON.parse(readFileSync(new URL("./fixtures/message-deliveries.json", import.meta.url), "utf8"));
test("captured old-engine and sender-scoped #625 receipts match the MCP client contract", async () => {
  for (const sample of ["old_engine", "non_sender", "delivered", "replied"]) {
    const body = captured[sample];
    const client = createRelaycastClient({ internalOrigin: "https://cast.example.test", fetchImpl: async () => Response.json(body, { status: body.ok ? 200 : 404 }) });
    const receipts = await client.getMessageDeliveries("sender", "123");
    assert.deepEqual(receipts, body.ok ? body.data.deliveries : null);
  }
});

test("sender receipts use only the acting token and preserve acceptance, acknowledgement and explicit reads", async () => {
  for (const state of ["queued", "delivered", "consumed", "replied", "failed"]) {
    const client = createRelaycastClient({ internalOrigin: "https://cast.example.test", fetchImpl: async (url, init) => {
      assert.equal(String(url), "https://cast.example.test/v1/messages/123/deliveries");
      assert.equal(new Headers(init?.headers).get("authorization"), "Bearer acting-agent-token");
      return Response.json({ ok: true, data: { message_id: "123", deliveries: [{ id: "456", agent_id: "789", agent_name: "receiver",
        status: "delivered", state, accepted_at: state === "queued" ? null : "2026-11-14T00:00:00Z", read_at: null }] } });
    } });
    const [receipt] = (await client.getMessageDeliveries("acting-agent-token", "123"))!;
    assert.equal(receipt!.state, state);
    assert.equal(receipt!.read_at, null);
    if (state === "queued") assert.equal(receipt!.accepted_at, null);
  }
});

test("unsupported and invisible receipts remain unconfirmed; authorization and outages stay errors", async () => {
  for (const status of [404, 501, 401, 403, 503]) {
    const client = createRelaycastClient({ internalOrigin: "https://cast.example.test", fetchImpl: async () =>
      Response.json({ ok: false, error: { code: "not_found", message: "Route not found" } }, { status }) });
    if ([404, 501].includes(status)) assert.equal(await client.getMessageDeliveries("actor", "123"), null);
    else await assert.rejects(client.getMessageDeliveries("actor", "123"), RelaycastCallError);
  }
});

test("malformed or mismatched receipt data cannot produce a confirmation", async () => {
  for (const data of [{ message_id: "other", deliveries: [] }, { message_id: "123", deliveries: [{ id: "1", agent_id: "2", status: "acked", state: 42 }] },
    { message_id: "123", deliveries: [{ id: "1", agent_id: "2", status: "delivered", state: ["delivered"] }] }]) {
    const client = createRelaycastClient({ internalOrigin: "https://cast.example.test", fetchImpl: async () => Response.json({ ok: true, data }) });
    await assert.rejects(client.getMessageDeliveries("actor", "123"), RelaycastCallError);
  }
});

test("receipt errors never echo provider credentials or private URLs", async () => {
  const client = createRelaycastClient({ internalOrigin: "https://cast.example.test", fetchImpl: async () => Response.json({ ok: true,
    data: { message_id: "123", deliveries: [{ id: "1", agent_id: "2", status: "failed", state: "failed", error: "Bearer secret-token https://private.example.test/path" }] } }) });
  const data = await client.getMessageDeliveries("actor", "123");
  assert.equal(JSON.stringify(data).includes("secret-token"), false);
  assert.equal(JSON.stringify(data).includes("private.example.test"), false);
});

import { receiptSummary } from "../src/messaging/delivery-status.js";

test("sender status and DM send bind explicit consumption to the same message, delivery and recipient", async () => {
  const accepted = "2026-12-16T01:00:00Z";
  const read = "2026-12-16T01:01:00Z";
  const evidence = { message_id: "123", delivery_id: "456", recipient_agent_id: "789", evidence_id: "e",
    adapter: "private-adapter", session_id: "private-session", turn_id: "private-turn", consume_turn_id: "private-consume",
    source_at: accepted, source_authority: "private-source",
    observed_at: read, recorded_at: read, kind: "explicit_consume", extra: "withheld" };
  for (const consume of [evidence, undefined, { ...evidence, message_id: "other" }, { ...evidence, delivery_id: "other" },
    { ...evidence, session_id: "" }, { ...evidence, consume_turn_id: 42 }, { ...evidence, source_authority: null },
    { ...evidence, recipient_agent_id: "other" }, { ...evidence, kind: "native_accepted" }, { ...evidence, recorded_at: "bad" }]) {
    const delivery = { id: "456", agent_id: "789", status: "acked", state: "consumed", accepted_at: accepted,
      read_at: read, acked_at: read, settlement: { ...evidence, kind: "native_accepted", recorded_at: accepted }, explicit_consume: consume };
    const client = createRelaycastClient({ internalOrigin: "https://cast.example.test", fetchImpl: async url =>
      Response.json({ ok: true, data: String(url).endsWith("/dm") ? { conversation_id: "c", message: { id: "123" }, delivery }
        : String(url).endsWith("/replies") ? { id: "123", conversation_id: "c", delivery }
        : { message_id: "123", deliveries: [delivery] } }) });
    const [status] = (await client.getMessageDeliveries("sender", "123"))!;
    assert.deepEqual(status?.settlement, { kind: "native_accepted", recorded_at: accepted });
    const sent = await client.sendDirectMessage({ token: "sender", recipientId: "789", to: "receiver", text: "test", idempotencyKey: "key" });
    const reply = await client.replyToMessage({ token: "sender", recipientId: "789", parentId: "100", text: "reply", idempotencyKey: "reply-key" });
    for (const row of [sent.delivery, reply.delivery, status]) {
      assert.deepEqual(row?.explicit_consume, consume === evidence ? { kind: "explicit_consume", recorded_at: read }
        : consume === undefined ? undefined : null);
      assert.doesNotMatch(JSON.stringify(row ?? null), /private-|session_id|turn_id|source_authority|evidence_id|adapter/);
      assert.deepEqual(receiptSummary(row), { deliveredAt: accepted, readAt: consume === evidence ? read : null,
        readStatus: consume === evidence ? "read" : "unknown" });
      assert.equal(JSON.stringify(row ?? null).includes("withheld"), false);
    }
  }
  assert.deepEqual(receiptSummary(null), { deliveredAt: null, readAt: null, readStatus: "unknown" });
});

test("legacy and unknown states preserve acceptance but never imply Read or issue writes", async () => {
  const accepted = "2026-12-16T01:00:00Z";
  const calls: string[] = [];
  const client = createRelaycastClient({ internalOrigin: "https://cast.example.test", fetchImpl: async (url, init) => {
    calls.push(String(init?.method) + " " + new URL(String(url)).pathname);
    return Response.json({ ok: true, data: { message_id: "123",
      deliveries: [undefined, null, "read"].map((state, i) => ({
        id: String(i), agent_id: "789", status: "acked", state, accepted_at: accepted, read_at: accepted,
      })) } });
  } });
  const rows = await client.getMessageDeliveries("sender", "123");
  assert.equal(rows?.length, 3);
  for (const row of rows ?? []) {
    assert.equal(row.state, null);
    assert.deepEqual(receiptSummary(row), { deliveredAt: accepted, readAt: null, readStatus: "unknown" });
  }
  assert.deepEqual(calls, ["GET /v1/messages/123/deliveries"]);
});
