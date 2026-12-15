import assert from "node:assert/strict";
import test from "node:test";
import type { SqlExecutor } from "../src/database.js";
import { encryptSecret } from "../src/crypto.js";
import { resolveSpawnedDesktopActor, verifySpawnedDesktopActor } from "../src/messaging/spawned-desktop-actors.js";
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
      assert.deepEqual(parameters, [scope.workspaceId, scope.userId, scope.relayWorkspaceId, scope.threadId]);
      return { rows: results.shift() };
    } } as SqlExecutor;
    return resolveSpawnedDesktopActor({ ...scope, client, keyring, database, workspaceKey: "workspace-key" });
  }
  assert.deepEqual(await resolve([row], [row]), actor);
  assert.equal(await resolve([row, { ...row, source_id: "other-desktop" }], []), null);
  assert.equal(await resolve([], []), null);
  assert.equal(await resolve([row], []), null);
  assert.equal(await resolve([row], [{ ...row, node_claim_id: "new-claim" }]), null);
});
