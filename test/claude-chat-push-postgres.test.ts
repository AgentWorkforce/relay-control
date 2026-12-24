import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { ClaudeChatPushCredentials } from "../src/messaging/claude-chat-push-credentials.js";
import { decryptSecret, encryptSecret } from "../src/crypto.js";
import { KEYRING } from "./chatgpt-events.fixture.js";
import { deliveryFixture } from "./claude-chat-delivery-attempts.fixture.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
test("PostgreSQL push servers share an encrypted credential and one revocable stream lease", {
  skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false, timeout: 60_000,
}, async t => {
  const f = await deliveryFixture(t, postgresUrl);
  let mints = 0;
  const cache = () => new ClaudeChatPushCredentials({ ...f.options,
    encrypt: async token => encryptSecret(token, KEYRING.active),
    decrypt: async envelope => decryptSecret(envelope, KEYRING),
  });
  const mint = async () => ({ nodeId: `node_direct_${f.scope.relayAgentId}`, nodeName: "direct", token: `nt_test_${++mints}` });
  const answers = await Promise.all(Array.from({ length: 20 }, () => cache().get(f.scope, "agent-test", mint)));
  assert.equal(mints, 1);
  assert.ok(answers.every(value => value.token === "nt_test_1"));
  const stored = (await f.database.query<{ credential_ciphertext: string }>(
    "SELECT credential_ciphertext FROM claude_chat_push_credentials WHERE participant_id=$1", [f.scope.participantId])).rows[0]!;
  assert.ok(!stored.credential_ciphertext.includes("nt_test_1"));
  const leases = await Promise.all([cache().acquire(f.scope), cache().acquire(f.scope)]);
  assert.equal(leases.filter(Boolean).length, 1);
  const lease = leases.find(Boolean)!;
  await cache().release(f.scope, randomUUID());
  assert.equal(await cache().acquire(f.scope), null);
  assert.equal(await cache().renew(f.scope, lease), true);
  assert.equal((await cache().get(f.scope, "agent-test", mint, "nt_test_1")).token, "nt_test_2");
  assert.equal((await cache().get(f.scope, "agent-test", mint, "nt_test_1")).token, "nt_test_2");
  assert.equal(mints, 2);
  f.revokeAssociation();
  await assert.rejects(cache().renew(f.scope, lease), /refused/);
  await assert.rejects(cache().get(f.scope, "agent-test", mint), /refused/);
  await cache().release(f.scope, lease);
});
