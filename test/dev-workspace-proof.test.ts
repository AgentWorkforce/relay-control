// Fake-backed HTTP contract checks, not a live Engine or native consumption proof.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { readWorkspaceProof, verifyWorkspaceProof } from "../scripts/verify-dev-workspace.js";

const credentials = () => ({ engineWorkspaceKey: randomBytes(32).toString("hex"), controlBootstrapToken: randomBytes(32).toString("hex") });
const binding = { engineWorkspaceId: "engine-issued-workspace", organizationId: "control-organization", controlWorkspaceId: "control-workspace" };

test("proof configuration refuses partial input and shared/non-origin destinations before HTTP", { skip: process.platform === "win32" }, () => {
  const directory = mkdtempSync(join(tmpdir(), "control-workspace-proof-"));
  const file = join(directory, "proof.json");
  const valid = { ...credentials(), ...binding, engineOrigin: "http://127.0.0.1:55810", controlOrigin: "http://127.0.0.1:3101" };
  try {
    for (const input of [
      { ...valid, engineWorkspaceKey: "" }, { ...valid, engineWorkspaceId: undefined },
      { ...valid, engineOrigin: "https://cast.agentrelay.com" }, { ...valid, controlOrigin: "https://relay.dev.company" },
      { ...valid, engineOrigin: "http://127.0.0.1:55810/path" }, { ...valid, engineOrigin: "http://user:secret@127.0.0.1:55810" },
    ]) {
      writeFileSync(file, JSON.stringify(input), { mode: 0o600 });
      assert.throws(() => readWorkspaceProof(file), error => {
        assert.ok(error instanceof Error);
        assert.ok(!error.message.includes(valid.engineWorkspaceKey));
        assert.ok(!error.message.includes(valid.controlBootstrapToken));
        return true;
      });
    }
    writeFileSync(file, JSON.stringify(valid));
    assert.deepEqual(readWorkspaceProof(file), valid);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

async function fixture(t: test.TestContext) {
  const secrets = credentials();
  const calls: { path: string; auth?: string }[] = [];
  const state = { engineStatus: 200, engineId: binding.engineWorkspaceId, controlEngineId: binding.engineWorkspaceId };
  const server = createServer((request, response) => {
    calls.push({ path: request.url!, auth: request.headers.authorization });
    response.setHeader("Content-Type", "application/json");
    if (request.url === "/v1/workspace") {
      response.statusCode = state.engineStatus;
      if (state.engineStatus === 302) response.setHeader("Location", "/must-not-follow");
      response.end(JSON.stringify({ data: { id: state.engineId } }));
    } else {
      response.end(JSON.stringify({ workspaces: [{ id: binding.controlWorkspaceId, relaycastWorkspaceId: state.controlEngineId }] }));
    }
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())));
  const address = server.address(); assert.ok(address && typeof address !== "string");
  const origin = `http://127.0.0.1:${address.port}`;
  return { config: { ...secrets, ...binding, engineOrigin: origin, controlOrigin: origin }, calls, state };
}

test("HTTP proof sends the supplied Engine key only to Engine and binds Control's readback to its issued ID", async t => {
  const { config, calls } = await fixture(t);
  assert.deepEqual(await verifyWorkspaceProof(config), { engine_workspace_binding: "verified", control_workspace_binding: "verified", native_proof: false, device_proof: false });
  assert.deepEqual(calls, [
    { path: "/v1/workspace", auth: `Bearer ${config.engineWorkspaceKey}` },
    { path: `/api/v1/organizations/${binding.organizationId}/workspaces`, auth: `Bearer ${config.controlBootstrapToken}` },
  ]);
});

test("mismatched Engine key/ID refuses before reaching Control", async t => {
  const { config, calls, state } = await fixture(t); state.engineId = "another-workspace";
  await assert.rejects(verifyWorkspaceProof(config), /Engine-issued key and workspace ID do not match/);
  assert.equal(calls.length, 1);
});

test("a mismatched Control binding is refused", async t => {
  const { config, state } = await fixture(t); state.controlEngineId = "another-workspace";
  await assert.rejects(verifyWorkspaceProof(config), /Control workspace does not match/);
});

test("Engine credential refusal and redirects never fall back or forward the credential", async t => {
  const { config, calls, state } = await fixture(t);
  for (const status of [401, 302]) {
    state.engineStatus = status;
    await assert.rejects(verifyWorkspaceProof(config), new RegExp(`Engine proof request returned HTTP ${status}`));
  }
  assert.deepEqual(calls.map(call => call.path), ["/v1/workspace", "/v1/workspace"]);
});
