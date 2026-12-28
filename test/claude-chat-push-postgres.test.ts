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
  const contenders=await Promise.all(Array.from({length:20},()=>cache().acquire(f.scope)));
  assert.equal(contenders.filter(Boolean).length,1);const lease=contenders.find(Boolean)!;
  assert.equal((await cache().get(f.scope,lease,"agent-test",mint)).token,"nt_test_1");
  assert.equal(mints,1);
  const stored = (await f.database.query<{ credential_ciphertext: string }>(
    "SELECT credential_ciphertext FROM claude_chat_push_credentials WHERE participant_id=$1", [f.scope.participantId])).rows[0]!;
  assert.ok(!stored.credential_ciphertext.includes("nt_test_1"));
  await cache().release(f.scope,randomUUID());assert.equal(await cache().acquire(f.scope),null);
  assert.equal(await cache().renew(f.scope,lease),true);
  await assert.rejects(cache().get(f.scope,randomUUID(),"changed-agent",mint),/lease changed/);
  assert.equal(mints,1);
  assert.equal((await cache().get(f.scope,lease,"agent-test",mint,"nt_test_1")).token,"nt_test_2");
  assert.equal((await cache().get(f.scope,lease,"agent-test",mint,"nt_test_1")).token,"nt_test_2");
  assert.equal(mints,2);
  await f.database.query("UPDATE claude_chat_push_credentials SET credential_ciphertext=NULL WHERE participant_id=$1", [f.scope.participantId]);
  await assert.rejects(cache().get(f.scope, lease, "agent-test", async () => {
    const node = await mint();
    // Simulate the database clock passing the TTL during an upstream call.
    await f.database.query("UPDATE claude_chat_push_credentials SET stream_until=clock_timestamp()-interval '1 second' WHERE participant_id=$1", [f.scope.participantId]);
    return node;
  }), /lease changed/);
  assert.equal((await f.database.query<{ credential_ciphertext: string | null }>(
    "SELECT credential_ciphertext FROM claude_chat_push_credentials WHERE participant_id=$1", [f.scope.participantId])).rows[0]!.credential_ciphertext, null);
  const replacement = await cache().acquire(f.scope);
  assert.ok(replacement);
  assert.equal(await cache().renew(f.scope, lease), false);
  await cache().release(f.scope, lease);
  assert.equal(await cache().acquire(f.scope), null, "late cleanup cannot clear the replacement's lease");
  assert.equal((await cache().get(f.scope, replacement, "agent-test", mint)).token, "nt_test_4");
  f.revokeAssociation();
  await assert.rejects(cache().renew(f.scope, replacement), /refused/);
  await assert.rejects(cache().get(f.scope, replacement, "agent-test", mint), /refused/);
  await cache().release(f.scope, replacement);
});
