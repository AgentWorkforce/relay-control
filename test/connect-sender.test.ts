import assert from "node:assert/strict";
import test from "node:test";
import type { Database } from "../src/database.js";
import { sendAsConnect } from "../src/connect/sender.js";
import { createConnectWake } from "../src/connect/wake.js";
import { createRelaycastClient } from "../src/messaging/relaycast.js";
import { isListedRelayAgent } from "../src/mcp/team-activity.js";
import { createRelaycastWorld } from "./support/relaycast-world.js";

test("Connect wakes use their own sender and an exact Desktop address", async () => {
  const world = createRelaycastWorld([]);
  const desktop = world.addAgent("desktop-owner", { source: "relay-desktop" });
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const headers = new Headers(init?.headers);
    const result = await world.handle(init?.method ?? "GET", url.pathname, url.searchParams,
      (headers.get("authorization") ?? "").replace(/^Bearer /, ""),
      init?.body ? JSON.parse(String(init.body)) : null, headers.get("idempotency-key"));
    return Response.json(result?.body ?? { ok: false }, { status: result?.status ?? 404 });
  };
  const database = { transaction: async () => { throw new Error("wake held a database transaction"); },
    query: async () => ({ rows: [] }) } as unknown as Database;
  const relaycast = createRelaycastClient({ internalOrigin: "http://relaycast.test", fetchImpl });
  const workspace = { id: "22222222-2222-4222-8222-222222222222", relaycastApiKey: "rk_live_connect_test" };
  const input = { to: desktop.name, address: `${desktop.name}@cloud-${desktop.id}`,
    text: "New Relay Connect message in room 11111111-1111-4111-8111-111111111111. Call connect_inbox.",
    idempotencyKey: "connect-wake-test" };
  const result = await sendAsConnect({ database, relaycast, gateOnly: false }, workspace, input, async () => true);
  assert.deepEqual(result, { from: "agent-relay-connect" });
  const agent = world.agents.get("agent-relay-connect")!;
  assert.equal(agent.metadata.source, "control-connect-notice");
  assert.equal(isListedRelayAgent(agent), false);
  const register = world.bodies.find(call => call.method === "POST" && call.path === "/v1/agents")!;
  assert.equal(register.body!.persona, "Relay Connect");
  const dm = world.bodies.find(call => call.path === "/v1/dm")!;
  assert.equal(dm.body!.address, input.address);
  assert.equal(dm.body!.to, undefined);
  assert.equal([...world.messages.values()][0]?.agent_name, "agent-relay-connect");
});

test("Connect wake has a five-second bound without a checked-out database transaction", async () => {
  const store = { workspaceForUser: async () => new Promise(() => undefined) } as unknown as
    Parameters<typeof createConnectWake>[0];
  const deps = { relaycastUrl: "http://relaycast.test", fetchImpl: fetch } as unknown as
    Parameters<typeof createConnectWake>[1];
  const wake = createConnectWake(store, deps);
  const started = Date.now();
  await assert.rejects(wake({ roomId: "room", seatId: "seat", userId: "user",
    workspaceId: "workspace", address: "address", generation: 1 }), /connect_wake_timeout/);
  assert.ok(Date.now() - started < 6_000);
});
