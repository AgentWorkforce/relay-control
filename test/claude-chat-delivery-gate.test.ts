import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { IncomingMessage, ServerResponse } from "node:http";
import { Socket } from "node:net";
import test from "node:test";
import { encryptSecret, decryptSecret } from "../src/crypto.js";
import { handleClaudeChatDeliveryRoutes } from "../src/messaging/claude-chat-delivery-http.js";
import { relayHostedCredentials } from "../src/mcp/relay-hosted-credentials.js";
import { KEYRING } from "./chatgpt-events.fixture.js";
import { routesFixture } from "./claude-chat-routes.fixture.js";

test("Claude delivery selects the participant transport and renews an expired gate token as MCP", async t => {
  const f = await routesFixture(t);
  const session = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const principal = await f.controlStore.authenticateAccessToken(session.accessToken);
  assert.ok(principal);
  const route = await f.routes.bind(f.owner, f.native);
  await f.dm("claude-delivery-test", "gate renewal proof");
  const agent = f.world.agents.get("claude-delivery-test")!;
  const gateId = "rga_claude_delivery";
  let valid = "rg_current", registrations = 0, wrongActor = false;
  const seen: string[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const token = new Headers(init?.headers).get("authorization")!.replace(/^Bearer /, "");
    const method = init?.method ?? "GET";
    seen.push(`${url.origin} ${method} ${url.pathname}`);
    if (url.origin === "https://gate.example.test") {
      if (method === "POST" && url.pathname === "/v1/register") {
        const credential = await relayHostedCredentials(f.database).peek(token);
        assert.equal(credential.state, "active");
        if (credential.state !== "active") throw new Error("missing test credential");
        assert.equal(credential.credential.client, "mcp", "Claude keeps the generic MCP gate policy");
        assert.equal(credential.credential.userId, f.owner.userId);
        await relayHostedCredentials(f.database).redeem(token);
        registrations++;
        valid = `rg_renewed_${registrations}`;
        return Response.json({ agent_id: gateId, token: valid, user_id: f.owner.userId });
      }
      if (token !== valid) return Response.json({ error: "relaygate_unauthenticated" }, { status: 401 });
      if (url.pathname === "/v1/whoami") return Response.json({ agent_id: wrongActor ? "rga_other" : gateId,
        name: agent.name, user_id: f.owner.userId });
    }
    const result = await f.world.handle(method, url.pathname, url.searchParams,
      url.origin === "https://gate.example.test" ? agent.token : token,
      init?.body ? JSON.parse(String(init.body)) : null, null);
    return Response.json(result?.body ?? {}, { status: result?.status ?? 404 });
  };
  const read = async () => {
    const req = new IncomingMessage(new Socket()), res = new ServerResponse(req);
    let result: { status: number; body: any } | undefined;
    await handleClaudeChatDeliveryRoutes(req, res,
      `/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}/deliveries`, "GET", {
        database: f.database, keyring: KEYRING, relaycastUrl: "https://upstream.example.test", relaygatePublicUrl: "https://gate.example.test",
        fetchImpl, workspaceAccess: async () => ({ principal, workspace: { id: f.owner.workspaceId } }),
        requestObject: async () => ({}), bearer: () => session.accessToken,
        json: (_response, status, body) => { result = { status, body }; },
      });
    return result!;
  };
  assert.equal((await read()).body.deliveries.length, 1);
  assert.ok(seen.every(path => !path.startsWith("https://gate.example.test")), "a direct participant's token stays on its own transport");
  await f.database.query("UPDATE hosted_relay_participants SET relaygate_agent_id=$2,token_ciphertext=$3,admitted_clients=ARRAY['mcp']::text[] WHERE id=$1",
    [route.participant_id, gateId, encryptSecret(valid, KEYRING.active)]);
  seen.length = 0;
  assert.equal((await read()).body.deliveries.length, 1);
  assert.equal(registrations, 0);
  assert.ok(seen.every(path => path.startsWith("https://gate.example.test")), "live gated traffic never bypasses policy");
  valid = "rg_expired_replacement";
  assert.equal((await read()).body.deliveries.length, 1);
  assert.equal(registrations, 1);
  const row = (await f.database.query<{ token_ciphertext: string }>("SELECT token_ciphertext FROM hosted_relay_participants WHERE id=$1", [route.participant_id])).rows[0]!;
  assert.equal(decryptSecret(row.token_ciphertext, KEYRING), valid);
  wrongActor = true;
  await assert.rejects(read(), /delivery identity is unavailable/);
  assert.equal(registrations, 1, "a valid credential naming another gate actor is not renewed or adopted");
});
