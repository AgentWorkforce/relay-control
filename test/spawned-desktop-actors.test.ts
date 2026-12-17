import assert from "node:assert/strict";
import test from "node:test";
import type { SqlExecutor } from "../src/database.js";
import { encryptSecret } from "../src/crypto.js";
import { resolveSpawnedDesktopActor, verifySpawnedDesktopActor, verifySpawnedDesktopActorInTransaction } from "../src/messaging/spawned-desktop-actors.js";
import type { RelaycastClient } from "../src/messaging/relaycast.js";

const actor = { agentId: "agent-1", name: "worker", address: "worker@desktop", token: "worker-token" };
const keyring = { active: { id: "test-key", key: Buffer.alloc(32, 9) } };
const workspace = "relay-1";
const node = "node-1";

function clientFixture() {
  const token = { id: actor.agentId, workspaceId: workspace };
  const roster = { id: actor.agentId, name: actor.name, address: actor.address, originNodeId: node, status: "active" };
  const client = { authenticatedAgent: async () => token, getSpawnedAgent: async () => roster } as unknown as RelaycastClient;
  return { client, token, roster };
}

test("spawn proof requires the immutable token actor, workspace and server-stamped node", async () => {
  const { client, token, roster } = clientFixture();
  const verify = () => verifySpawnedDesktopActor(client, "workspace-key", workspace, node, actor);
  assert.equal(await verify(), true);
  token.workspaceId = "another-workspace";
  assert.equal(await verify(), false);
  token.workspaceId = workspace;
  token.id = "another-agent";
  assert.equal(await verify(), false);
  token.id = actor.agentId;
  roster.originNodeId = "another-node";
  assert.equal(await verify(), false);
  roster.originNodeId = node;
  roster.status = "released";
  assert.equal(await verify(), false);
});

test("spawn resolution refuses duplicates, missing claims and bindings cleared during verification", async () => {
  const { client } = clientFixture();
  const row = { node_claim_id: "claim", source_id: "desktop", agent_id: actor.agentId, name: actor.name, address: actor.address,
    token_ciphertext: encryptSecret(actor.token, keyring.active), node_id: node };
  const scope = { workspaceId: "workspace-1", userId: "owner", relayWorkspaceId: workspace, threadId: "thread-1" };
  function resolve(first: object[], live: object[]) {
    const results = [first, live];
    const database = { query: async (sql: string, parameters: unknown[]) => {
      assert.match(sql, /JOIN fleet_node_owners n ON n\.id=s\.node_claim_id/);
      assert.deepEqual(parameters, [scope.workspaceId, scope.userId, scope.relayWorkspaceId, scope.threadId, null]);
      return { rows: results.shift() };
    } } as SqlExecutor;
    return resolveSpawnedDesktopActor({ ...scope, client, keyring, database, workspaceKey: "workspace-key" });
  }
  assert.deepEqual(await resolve([row], [row]), { ...actor, proof: { nodeClaimId: row.node_claim_id,
    sourceId: row.source_id, nodeId: row.node_id, address: row.address, tokenCiphertext: row.token_ciphertext } });
  assert.equal(await resolve([row, { ...row, source_id: "other-desktop" }], []), null);
  assert.equal(await resolve([], []), null);
  assert.equal(await resolve([row], []), null);
  assert.equal(await resolve([row], [{ ...row, node_claim_id: "new-claim" }]), null);
});


test("locked custody checks source and takes the parent claim before the binding", async () => {
  const scope = { workspaceId: "workspace", userId: "owner", relayWorkspaceId: "relay", threadId: "thread", sourceId: "source" };
  const expected = { agentId: "agent", name: "worker", proof: { nodeClaimId: "claim", nodeId: "node",
    sourceId: "source", address: "worker@node", tokenCiphertext: "encrypted-test-value" } };
  const binding = { name: expected.name, address: expected.proof.address, token_ciphertext: expected.proof.tokenCiphertext };
  async function verify(results: object[][], request = scope, proof = expected) {
    const calls: Array<{ sql: string; parameters: unknown[] }> = [];
    const tx = { query: async (sql: string, parameters: unknown[]) => {
      calls.push({ sql, parameters }); return { rows: results.shift() ?? [] };
    } } as unknown as SqlExecutor;
    return { ok: await verifySpawnedDesktopActorInTransaction(request, proof, tx), calls };
  }
  const valid = await verify([[{ node_claim_id: "claim" }], [{ node_id: "node" }], [binding]]);
  assert.equal(valid.ok, true);
  assert.match(valid.calls[0]!.sql, /LIMIT 2/);
  assert.doesNotMatch(valid.calls[0]!.sql, /FOR SHARE/);
  assert.match(valid.calls[1]!.sql, /FROM fleet_node_owners[\s\S]*FOR SHARE/);
  assert.match(valid.calls[2]!.sql, /FROM spawned_desktop_actors[\s\S]*FOR SHARE/);
  assert.deepEqual(valid.calls.map(call => call.parameters), [
    ["workspace", "owner", "relay", "thread", "source"],
    ["claim", "workspace", "owner", "relay"],
    ["workspace", "owner", "relay", "thread", "claim", "agent", "source"],
  ]);
  assert.deepEqual(await verify([], { ...scope, sourceId: "another-source" }), { ok: false, calls: [] });
  assert.equal((await verify([[{ node_claim_id: "claim" }], []])).ok, false);
  assert.equal((await verify([[{ node_claim_id: "claim" }], [{ node_id: "other-node" }]])).ok, false);
  assert.equal((await verify([[{ node_claim_id: "claim" }], [{ node_id: "node" }], [{ ...binding, token_ciphertext: "replaced" }]])).ok, false);
  assert.equal((await verify([[{ node_claim_id: "claim" }], [{ node_id: "node" }], [binding, binding]])).ok, false);
});
