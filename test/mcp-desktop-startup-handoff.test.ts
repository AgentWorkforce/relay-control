import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { copilotDesktopSetup, identitiesPath, MCP_PATH } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";

// Captured by executing Desktop's actual sync_payload/native::identities,
// public Setup status and Codex SessionStart handlers; see fixture provenance.
type Identity = { name: string; address: string; agent_id: string; token: string;
  native_session: { kind: "codex"; id: string } };
type Capture = { producer: { desktop_commit: string; relay_core_commit: string; test: string };
  sync: { source_id: string; identities: Identity[] };
  setup_status: { session: { id: string; name: string; address: string; link_address: string } };
  session_start_response: { hookSpecificOutput: { hookEventName: string; additionalContext: string } }; original: Omit<Identity, "native_session">; alias: Omit<Identity, "native_session"> };
const capture = JSON.parse(readFileSync(process.env.CONTROL_STARTUP_CAPTURE ?? new URL("./fixtures/desktop-startup/handoff.json", import.meta.url), "utf8")) as Capture;

function value(result: Awaited<ReturnType<Client["callTool"]>>): Record<string, any> {
  assert.notEqual(result.isError, true, JSON.stringify(result.content));
  return result.structuredContent as Record<string, any>;
}

test("actual Desktop startup with an unsynced display alias links its emitted registration address and files an owner question", async t => {
  const env = await copilotDesktopSetup(t, {}, undefined, { approvalsPageEnabled: true });
  const parent = await env.desktopSignIn({ hostName: "producer-contract" });
  assert.equal(capture.sync.identities.length, 1);
  const registration = capture.sync.identities[0]!;
  const startup = capture.setup_status.session;
  const original = capture.original;
  for (const key of ["name", "agent_id", "address", "token"] as const) assert.equal(registration[key], original[key]);
  assert.equal(registration.native_session.kind, "codex");
  assert.equal(registration.native_session.id, startup.id);
  assert.equal(startup.address, capture.alias.address);
  assert.notEqual(startup.address, startup.link_address);
  assert.equal(startup.link_address, registration.address);
  assert.equal(capture.sync.identities.some(row => row.address === startup.address), false);
  assert.equal(capture.session_start_response.hookSpecificOutput.hookEventName, "SessionStart");
  const emittedAddress = /join_relay desktop_address="([^"]+)"/.exec(capture.session_start_response.hookSpecificOutput.additionalContext)?.[1];
  assert.equal(emittedAddress, startup.link_address);

  // Relaycast remains an injected test boundary. Its token proofs return the
  // exact addresses produced by Desktop instead of the world's default host.
  const owned = { source: "relay-desktop", owner_hash: createHash("sha256").update(env.ownerId).digest("hex") };
  const addresses = new Map<string, string>();
  for (const row of [original, capture.alias]) {
    const agent = env.world.addAgent(row.name, { ...owned,
      ...(row === original ? { renamed_to: capture.alias.name } : { alias_of: registration.name }) });
    agent.id = row.agent_id;
    agent.token = row.token;
    addresses.set(row.token, row.address);
  }
  const handle = env.world.handle;
  t.mock.method(env.world, "handle", async (...args: Parameters<typeof handle>) => {
    const result = await handle(...args);
    if (args[0] !== "GET" || args[1] !== "/v1/agent" || !addresses.has(args[3]) || !result) return result;
    const body = result.body as { ok: boolean; data: Record<string, unknown> };
    return { ...result, body: { ...body, data: { ...body.data, address: addresses.get(args[3]) } } };
  });
  const synced = await request(env.origin, identitiesPath(env.workspaceId), {
    method: "PUT", token: parent.accessToken, body: capture.sync,
  });
  assert.equal(synced.status, 200, synced.raw);
  assert.equal(synced.body.synced, 1);
  assert.equal((await env.database.query("SELECT 1 FROM desktop_relay_identities WHERE address=$1", [startup.address])).rows.length, 0);

  const client = new Client({ name: "desktop-startup-handoff", version: "1.0.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${await env.deviceLogin()}` } } }));
  t.after(() => client.close());
  // The display address is unsynced; it never selects an identity by name.
  assert.equal((await client.callTool({ name: "join_relay", arguments: { desktop_address: startup.address } })).isError, true);
  // Pass the actual startup argument unchanged, not an independently invented address.
  const joined = value(await client.callTool({ name: "join_relay", arguments: { desktop_address: emittedAddress } }));
  assert.equal(joined.linked, "desktop");
  assert.equal(joined.address, registration.address);
  const bound = (await env.database.query<{ agent_remote_id: string }>(`SELECT i.agent_remote_id
    FROM desktop_relay_session_bindings b JOIN desktop_relay_identities i ON i.id=b.desktop_identity_id`)).rows;
  assert.deepEqual(bound.map(row => row.agent_remote_id), [original.agent_id]);
  const question = value(await client.callTool({ name: "ask_owner_question", arguments: {
    question: "Which handoff should I verify?", severity: "blocking", idempotency_key: "desktop-startup-handoff",
  } }));
  assert.equal(question.requester.agent_id, original.agent_id);
  assert.equal((await env.database.query("SELECT 1 FROM hosted_relay_participants")).rows.length, 0);

  // A missing original cannot be recovered from the display name or alias marker.
  const cleared = await request(env.origin, identitiesPath(env.workspaceId), {
    method: "PUT", token: parent.accessToken, body: { source_id: capture.sync.source_id, identities: [] },
  });
  assert.equal(cleared.status, 200, cleared.raw);
  assert.equal((await client.callTool({ name: "join_relay", arguments: { desktop_address: emittedAddress } })).isError, true);
  assert.equal((await env.database.query("SELECT 1 FROM desktop_relay_session_bindings")).rows.length, 0);
});
