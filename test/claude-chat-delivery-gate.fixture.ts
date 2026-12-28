import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { IncomingMessage, ServerResponse } from "node:http";
import { Socket } from "node:net";
import type { TestContext } from "node:test";
import type { Database } from "../src/database.js";
import { decryptSecret } from "../src/crypto.js";
import { handleClaudeChatDeliveryRoutes } from "../src/messaging/claude-chat-delivery-http.js";
import { relayHostedCredentials } from "../src/mcp/relay-hosted-credentials.js";
import { KEYRING } from "./chatgpt-events.fixture.js";
import { routesFixture } from "./claude-chat-routes.fixture.js";

export async function verifyGateDelivery(t: TestContext, postgresUrl?: string) {
  const f = await routesFixture(t, postgresUrl);
  const session = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  if (postgresUrl) {
    // The isolated test schema is not public, where additive column detection
    // looks. Model the personal row the public-schema issuer writes. The API
    // still checks the real token hash, scopes, flags and membership in SQL.
    await f.database.query("UPDATE token_sessions SET non_personal_sign_in=false WHERE id=$1", [session.sessionId]);
  }
  const authenticated = await f.controlStore.authenticateAccessToken(session.accessToken);
  const principal = authenticated && { ...authenticated, ...(postgresUrl ? { nonPersonalSignIn: false } : {}) };
  assert.ok(principal);
  const route = await f.routes.bind(f.owner, f.native);
  await f.dm("claude-delivery-test", "gate renewal proof");
  const agent = f.world.agents.get("claude-delivery-test")!;
  const gateId = "rga_claude_delivery";
  let valid = "rg_current", registrations = 0, wrongActor = false, gateEnabled = false, gateUnavailable = false;
  const tokens = new Set([valid]);
  let afterRegistration = async () => {};
  const seen: string[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const token = new Headers(init?.headers).get("authorization")!.replace(/^Bearer /, "");
    const method = init?.method ?? "GET";
    seen.push(`${url.origin} ${method} ${url.pathname}`);
    if (url.origin === "https://gate.example.test") {
      if (gateUnavailable) return Response.json({ error: "unavailable" }, { status: 503 });
      if (method === "POST" && url.pathname === "/v1/register") {
        const credential = await relayHostedCredentials(f.database).peek(token);
        assert.equal(credential.state, "active");
        if (credential.state !== "active") throw new Error("missing test credential");
        assert.equal(credential.credential.client, "mcp", "Claude keeps the generic MCP gate policy");
        assert.equal(credential.credential.userId, f.owner.userId);
        await relayHostedCredentials(f.database).redeem(token);
        registrations++;
        valid = `rg_renewed_${registrations}`;
        const issued = valid;
        tokens.add(issued);
        await afterRegistration();
        return Response.json({ agent_id: gateId, token: issued, user_id: f.owner.userId });
      }
      if (!tokens.has(token)) return Response.json({ error: "relaygate_unauthenticated" }, { status: 401 });
      if (url.pathname === "/v1/whoami") return Response.json({ agent_id: wrongActor ? "rga_other" : gateId,
        name: agent.name, user_id: f.owner.userId });
    }
    const result = await f.world.handle(method, url.pathname, url.searchParams,
      url.origin === "https://gate.example.test" ? agent.token : token,
      init?.body ? JSON.parse(String(init.body)) : null, null);
    return Response.json(result?.body ?? {}, { status: result?.status ?? 404 });
  };
  const invoke = async (method = "GET", suffix = "/deliveries", body: Record<string, unknown> = {}, database: Database = f.database) => {
    const req = new IncomingMessage(new Socket()), res = new ServerResponse(req);
    let result: { status: number; body: any } | undefined;
    await handleClaudeChatDeliveryRoutes(req, res,
      `/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}${suffix}`, method, {
        database, keyring: KEYRING, relaycastUrl: "https://upstream.example.test", relaygatePublicUrl: gateEnabled ? "https://gate.example.test" : null,
        fetchImpl, workspaceAccess: async () => ({ principal, workspace: { id: f.owner.workspaceId } }),
        requestObject: async () => body, bearer: () => session.accessToken,
        json: (_response, status, body) => { result = { status, body }; },
      });
    return result!;
  };
  const read = () => invoke();
  assert.equal((await read()).body.deliveries.length, 1);
  assert.ok(seen.every(path => !path.startsWith("https://gate.example.test")), "a direct participant's token stays on its own transport");
  gateEnabled = true;
  assert.equal((await read()).body.deliveries.length, 1, "a pre-gate participant enrolls before gated inbox traffic");
  assert.equal(registrations, 1);
  seen.length = 0;
  assert.equal((await read()).body.deliveries.length, 1);
  assert.equal(registrations, 1);
  assert.ok(seen.every(path => path.startsWith("https://gate.example.test")), "live gated traffic never bypasses policy");
  tokens.clear();
  assert.equal((await read()).body.deliveries.length, 1);
  assert.equal(registrations, 2);
  const row = (await f.database.query<{ token_ciphertext: string }>("SELECT token_ciphertext FROM hosted_relay_participants WHERE id=$1", [route.participant_id])).rows[0]!;
  assert.equal(decryptSecret(row.token_ciphertext, KEYRING), valid);
  tokens.clear();
  const beforeShared = registrations;
  assert.ok((await Promise.all([read(), read()])).every(result => result.status === 200));
  assert.equal(registrations, beforeShared + 1, "one worker coalesces concurrent credential refreshes");
  if (postgresUrl) {
    const worker = (): Database => ({ query: f.database.query.bind(f.database), exec: f.database.exec.bind(f.database),
      transaction: f.database.transaction.bind(f.database), close: async () => {} });
    const workers = [worker(), worker()];
    for (let round = 0; round < 20; round++) {
      tokens.clear();
      let arrived = 0, release!: () => void;
      const both = new Promise<void>(resolve => { release = resolve; });
      afterRegistration = async () => {
        if (++arrived === 2) release();
        await new Promise<void>((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error("concurrent renewal did not reach the barrier")), 5_000);
          both.then(() => { clearTimeout(timer); resolve(); });
        });
      };
      const reads = await Promise.all(workers.map(database => invoke("GET", "/deliveries", {}, database)));
      assert.ok(reads.every(result => result.status === 200), `independent workers renew without deadlock or reconnect refusal: round ${round}`);
    }
    afterRegistration = async () => {};
  }
  const beforeWrongActor = registrations;
  wrongActor = true;
  await assert.rejects(read(), /delivery identity is unavailable/);
  assert.equal(registrations, beforeWrongActor, "a valid credential naming another actor is not renewed or adopted");
  wrongActor = false;
  const messageId = (await read()).body.deliveries[0].message_id;
  const claim = await invoke("POST", `/deliveries/${messageId}/claim`, { source_id: "desktop" });
  const attempt = { source_id: "desktop", attempt_id: claim.body.claim.attemptId };
  assert.equal((await invoke("POST", `/deliveries/${messageId}/begin`, attempt)).body.dispatch, true);
  gateUnavailable = true;
  assert.deepEqual((await invoke("POST", `/deliveries/${messageId}/settle`, { ...attempt, outcome: "delivered" })).body, { settled: true, acknowledged: false, acknowledgement: "pending" });
  assert.equal((await f.database.query<{ state: string }>("SELECT state FROM claude_chat_delivery_attempts WHERE message_id=$1", [messageId])).rows[0]!.state,
    "delivered", "a gate outage cannot prevent recording native success");
  gateUnavailable = false;
  assert.equal((await invoke("POST", `/deliveries/${messageId}/claim`, { source_id: "another-desktop" })).body.existing_state, "delivered");
  assert.equal(f.world.pending("claude-delivery-test").length, 0, "acknowledgement recovers without another dispatch");
}
