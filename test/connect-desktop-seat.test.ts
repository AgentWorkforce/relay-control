import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { ConnectStore } from "../src/connect/store.js";
import { copilotDesktopSetup, identitiesPath } from "./support/copilot-desktop.js";
import { testFeatures } from "./support/features.js";
import { request } from "./support/harness.js";

const PATH = "/cloud/api/v1/connect/desktop-seats";

async function setup(t: TestContext) {
  const env = await copilotDesktopSetup(t, { features: testFeatures("connect") });
  const desktop = await env.desktopSignIn({ hostName: "owner-box" });
  const sourceId = `desktop-source-${randomUUID()}`;
  const chat = env.world.addAgent("connect-chat", { source: "relay-desktop",
    owner_hash: createHash("sha256").update(env.ownerId).digest("hex") });
  const address = `connect-chat@cloud-${chat.id}`;
  const synced = await request(env.origin, identitiesPath(env.workspaceId), { method: "PUT", token: desktop.accessToken,
    body: { source_id: sourceId, identities: [{ name: "connect-chat", address, agent_id: chat.id, token: chat.token,
      native_session: { kind: "claude", id: randomUUID() } }] } });
  assert.equal(synced.status, 200, synced.raw);
  // The MCP tools' store: same database, no wake sender needed for a handoff.
  const rooms = new ConnectStore(env.database);
  const claim = (body: Record<string, unknown>, token = desktop.accessToken) =>
    request(env.origin, PATH, { method: "POST", token, body });
  return { ...env, desktop, sourceId, address, rooms, claim };
}

test("Desktop takes over the MCP seat that wakes its chat and reads the room with the bearer", async t => {
  const e = await setup(t);
  const host = await e.rooms.create({ organizationId: e.orgId, workspaceId: e.workspaceId, userId: e.ownerId,
    binding: "mcp-host", wakeAddress: e.address, task: "Pair", name: "host", minutes: 60, origin: e.origin });
  const guest = await e.rooms.join({ roomId: host.connect_id, name: "guest", joinKey: randomBytes(32).toString("base64url") });
  await e.rooms.send(host.connect_id, { token: guest.token }, "hello host");

  const claimed = await e.claim({ connect_id: host.connect_id, address: e.address, source_id: e.sourceId });
  assert.equal(claimed.status, 200, claimed.raw);
  assert.equal(claimed.headers.get("cache-control"), "no-store");
  assert.equal(claimed.body.role, "host");
  assert.equal(claimed.body.agent_name, "host");
  assert.equal(claimed.body.protocol, "control-room-v1");
  assert.equal(claimed.body.link, `${new URL(e.origin).origin}/connect/${host.connect_id}`);
  assert.match(claimed.body.seat_token, /^rc_seat_/);
  assert.equal(claimed.body.notice_sender_id, null, "no Connect notice was ever sent in this workspace");

  const inbox = await request(e.origin, `/cloud/connect/${host.connect_id}/inbox`,
    { method: "POST", token: claimed.body.seat_token, body: {} });
  assert.equal(inbox.status, 200, inbox.raw);
  assert.equal(inbox.body.messages[0]?.text, "hello host");
  // The chat's MCP binding still holds the same seat.
  assert.equal((await e.rooms.status(host.connect_id, { binding: "mcp-host" })).role, "host");

  // Once Control's Connect sender exists, the claim names its exact agent id; a look-alike name does not count.
  e.world.addAgent("agent-relay-connect-impostor", { source: "control-connect-notice", workspace_id: "another-workspace" });
  const sender = e.world.addAgent("agent-relay-connect", { source: "control-connect-notice", role: "connect",
    workspace_id: e.workspaceId });
  // A second claim rotates the bearer; the first stops working.
  const again = await e.claim({ connect_id: host.connect_id, address: e.address, source_id: e.sourceId });
  assert.equal(again.status, 200, again.raw);
  assert.notEqual(again.body.seat_token, claimed.body.seat_token);
  assert.equal(again.body.notice_sender_id, sender.id);
  assert.notEqual((await request(e.origin, `/cloud/connect/${host.connect_id}/status`,
    { token: claimed.body.seat_token })).status, 200);
  assert.equal((await request(e.origin, `/cloud/connect/${host.connect_id}/status`,
    { token: again.body.seat_token })).status, 200);
});

test("a seat claim needs this chat's wake address, this installation and the Desktop sign-in", async t => {
  const e = await setup(t);
  const woken = await e.rooms.create({ organizationId: e.orgId, workspaceId: e.workspaceId, userId: e.ownerId,
    binding: "mcp-woken", wakeAddress: e.address, task: "Woken", name: "host", minutes: 60, origin: e.origin });
  const pollOnly = await e.rooms.create({ organizationId: e.orgId, workspaceId: e.workspaceId, userId: e.ownerId,
    binding: "mcp-poll", task: "Poll only", name: "host", minutes: 60, origin: e.origin });
  const body = { connect_id: woken.connect_id, address: e.address, source_id: e.sourceId };

  assert.equal((await e.claim({ ...body, connect_id: pollOnly.connect_id })).status, 404, "no wake address, no seat");
  assert.equal((await e.claim({ ...body, source_id: randomUUID() })).status, 404, "another installation");
  assert.equal((await e.claim({ ...body, address: "someone-else@owner-box" })).status, 404, "not this chat");
  assert.equal((await e.claim({ ...body, extra: true })).status, 400);
  assert.equal((await e.claim(body, "")).status, 401);
  const unexchanged = await e.desktopSignIn({ hostName: "owner-box", exchange: false });
  assert.equal((await e.claim(body, unexchanged.handoffToken)).status, 403);
  assert.equal((await request(e.origin, PATH, { method: "GET", token: e.desktop.accessToken })).status, 405);

  // Another member's Desktop cannot take the owner's seat, even naming the owner's chat.
  const memberId = await e.addMember("member@acme.test");
  const member = await e.desktopSignIn({ hostName: "member-box", userId: memberId });
  assert.equal((await e.claim(body, member.accessToken)).status, 404);

  await e.rooms.end(woken.connect_id, { binding: "mcp-woken" }, true);
  assert.equal((await e.claim(body)).status, 410, "an ended room hands out nothing");
});
