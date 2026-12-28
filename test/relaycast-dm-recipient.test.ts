import assert from "node:assert/strict";
import test from "node:test";
import { z } from "zod";
import { addressAgentNames, addressNamesAgent, createRelaycastClient, PERSON_AGENT_KIND, RelaycastCallError } from "../src/messaging/relaycast.js";

// Relaycast's direct-message endpoint selects exactly one recipient. An address
// binds the machine too; it must never be downgraded to a same-name agent.
const directRecipient = z.object({
  to: z.string().min(1).optional(),
  address: z.string().min(1).optional(),
  text: z.string().min(1),
}).refine((body) => (body.to === undefined) !== (body.address === undefined));

function fixture(status = 201) {
  const calls: Array<{ url: string; body: unknown; authorization: string | null; key: string | null }> = [];
  const fetchImpl = (async (url, init) => {
    const headers = new Headers(init?.headers);
    const body = JSON.parse(String(init?.body));
    calls.push({ url: String(url), body, authorization: headers.get("authorization"), key: headers.get("idempotency-key") });
    if (!directRecipient.safeParse(body).success) {
      return Response.json({ ok: false, error: { code: "invalid_request" } }, { status: 400 });
    }
    if (status !== 201) return Response.json({ ok: false, error: { code: status === 401 ? "unauthorized" : "address_not_found" } }, { status });
    return Response.json({ ok: true, data: { conversation_id: "conversation-1", message: { id: "message-1", agent_name: "sender", text: body.text } } }, { status });
  }) as typeof fetch;
  return { calls, client: createRelaycastClient({ internalOrigin: "http://cast.internal.example", fetchImpl }) };
}

test("an exact machine address is the sole recipient and preserves actor and idempotency", async () => {
  const f = fixture();
  const sent = await f.client.sendDirectMessage({ token: "fixture-actor", to: "builder", address: "builder@machine-a", text: "one addressed message", idempotencyKey: "stable-message-key" });
  assert.equal(sent.message.id, "message-1");
  assert.deepEqual(f.calls, [{ url: "http://cast.internal.example/v1/dm", body: { address: "builder@machine-a", text: "one addressed message" }, authorization: "Bearer fixture-actor", key: "stable-message-key" }]);
});

test("a send by name retains its previous request", async () => {
  const f = fixture();
  await f.client.sendDirectMessage({ token: "fixture-actor", to: "builder", text: "one named message", idempotencyKey: "stable-name-key" });
  assert.deepEqual(f.calls[0]?.body, { to: "builder", text: "one named message" });
});

test("a rejected or invalid address never retries by name or changes caller credentials", async () => {
  for (const status of [401, 404]) {
    const f = fixture(status);
    await assert.rejects(f.client.sendDirectMessage({ token: "fixture-actor", to: "builder", address: "builder@other-machine", text: "refuse", idempotencyKey: "stable-refused-key" }), (error: unknown) => error instanceof RelaycastCallError && error.status === status && !error.outcomeUnknown);
    assert.equal(f.calls.length, 1);
    assert.deepEqual(f.calls[0]?.body, { address: "builder@other-machine", text: "refuse" });
    assert.equal(f.calls[0]?.authorization, "Bearer fixture-actor");
    assert.equal(f.calls[0]?.key, "stable-refused-key");
  }
  const f = fixture();
  await assert.rejects(f.client.sendDirectMessage({ token: "fixture-actor", to: "builder", address: "", text: "refuse", idempotencyKey: "stable-invalid-key" }), (error: unknown) => error instanceof RelaycastCallError && error.status === 400);
  assert.equal(f.calls.length, 1);
  assert.deepEqual(f.calls[0]?.body, { address: "", text: "refuse" });
});

// Relaycast engine 15 sends a person agent's messages as <person>@<device id>,
// or <person>@direct for an unknown device, and resolves any machine part to
// the person (engine address.ts machineMatches). Other agents match exactly.
test("an address names a person agent on any machine and any other agent only at its roster address", () => {
  const person = { name: "pat", kind: PERSON_AGENT_KIND, address: "pat@node-1" };
  for (const target of ["pat@node-1", "pat@dev_7f3a91c2", "pat@direct", "pat@web"]) {
    assert.equal(addressNamesAgent(person, target), true, target);
  }
  for (const target of ["pat@", "pat", "@direct", "Pat@direct", "pa@direct", "other@direct"]) {
    assert.equal(addressNamesAgent(person, target), false, target);
  }
  // A person with no node has no address and nothing to deliver to.
  assert.equal(addressNamesAgent({ ...person, address: null }, "pat@direct"), false);
  const agent = { name: "builder", kind: "agent", address: "builder@machine-a" };
  assert.equal(addressNamesAgent(agent, "builder@machine-a"), true);
  for (const target of ["builder@machine-b", "builder@direct", "builder@dev_7f3a91c2"]) {
    assert.equal(addressNamesAgent(agent, target), false, target);
  }
});

test("every agent@machine reading of an address is a candidate, as the engine splits it", () => {
  assert.deepEqual(addressAgentNames("pat@dev_1"), ["pat"]);
  assert.deepEqual(addressAgentNames("pat@home@direct"), ["pat", "pat@home"]);
  assert.deepEqual(addressAgentNames("@pat@"), []);
  assert.deepEqual(addressAgentNames("pat"), []);
  // A person named by an earlier reading matches through the rest as its machine.
  assert.equal(addressNamesAgent({ name: "pat", kind: PERSON_AGENT_KIND, address: "pat@node-1" }, "pat@home@direct"), true);
  assert.equal(addressNamesAgent({ name: "pat@home", kind: PERSON_AGENT_KIND, address: "pat@home@node-1" }, "pat@home@direct"), true);
});

test("private evidence uses one guarded route, preserves application keys, and never downgrades", async () => {
  const { calls, client } = fixture();
  const payload = { v: 1, owner_id: "user", actions: [{ class: "merge", target: "acme/web#7" }] };
  const input = { token: "test", to: "bot", text: "review", recipientId: "agent_1", idempotencyKey: "send-1",
    ownerApproval: { ...payload, quote: "signed off" }, approvalTransport: "private_evidence" as const };
  await client.sendDirectMessage(input);
  assert.ok(calls[0]!.url.endsWith("/v1/dm/with-evidence"));
  assert.deepEqual(calls[0]!.body, { to: "bot", text: "review", expected_recipient_id: "agent_1",
    private_evidence: { kind: "agentrelay.owner_approval", version: 1, payload, excerpt: "signed off" } });
  await assert.rejects(client.sendDirectMessage({ ...input, recipientId: undefined }));
  await assert.rejects(client.sendDirectMessage({ ...input, ownerApproval: { ...payload, actions: [] } }));
  assert.equal(calls.length, 1);
  const old = fixture(404);
  await assert.rejects(old.client.sendDirectMessage(input));
  assert.equal(old.calls.length, 1);
});
