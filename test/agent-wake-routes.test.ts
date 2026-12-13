import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { createApp } from "../src/app.js";
import { cookieDeleteAllowed } from "../src/agent-wake/routes.js";
import type { SelfhostConfig } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { apiClient, BOOTSTRAP, close, listen, PGliteDatabase, type Api } from "./flows-helpers.js";

// Agent wake webhook routes (docs/agent-wake-webhooks.md) through the app:
// off answers 404 before authentication; on, owners and admins manage them.

const CALLBACK = "https://wake.example.test/cloud/api/v1/layered-agents/sales/wake";

async function start(t: TestContext, origins: string[] | null) {
  const database = new PGliteDatabase();
  await migrate(database);
  const config: SelfhostConfig = {
    databaseUrl: "unused",
    publicBaseUrl: "https://control.selfhosted.company",
    relaycastUrl: "http://relaycast.relay.svc.cluster.local",
    relaycastPublicUrl: "https://relaycast.selfhosted.company",
    relayhistoryUrl: "http://relayhistory.invalid",
    relayhistoryPublicUrl: "https://history.selfhosted.company",
    sessionReadApi: { url: "http://relayhistory.invalid", publicUrl: "https://history.selfhosted.company", secret: "session-read-secret-".repeat(2) },
    bootstrapToken: BOOTSTRAP,
    encryptionKeyring: { active: { id: "test-key", key: Buffer.alloc(32, 7) } },
    port: 3000,
    host: "127.0.0.1",
    internalServiceToken: "service-token-that-is-at-least-32-bytes",
    oauthRedirectUrl: "https://control.selfhosted.company/api/v1/integrations/oauth/callback",
    dashboardUrl: "https://control.selfhosted.company/",
    agentWakeCallbackOrigins: origins,
  };
  const subscriptions: Array<{ id: string; body: Record<string, unknown> }> = [];
  const deleted: string[] = [];
  const messagingFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    const method = init?.method ?? "GET";
    const json = (status: number, payload: unknown) => Response.json(payload, { status });
    if (method === "GET" && url.pathname === "/v1/agents/layered-sales") {
      return json(200, { ok: true, data: { id: "agent-sales", name: "layered-sales", metadata: {} } });
    }
    if (method === "POST" && url.pathname === "/v1/subscriptions") {
      const id = `sub_${subscriptions.length + 1}`;
      subscriptions.push({ id, body: JSON.parse(String(init!.body)) as Record<string, unknown> });
      return json(201, { ok: true, data: { id } });
    }
    if (method === "DELETE" && url.pathname.startsWith("/v1/subscriptions/")) {
      deleted.push(url.pathname.slice("/v1/subscriptions/".length));
      return json(200, { ok: true, data: {} });
    }
    return json(404, { ok: false, error: { code: "not_found" } });
  }) as typeof fetch;
  const store = new ControlPlaneStore(database, config.encryptionKeyring, 0);
  const server = createServer(createApp({ config, store, messagingFetch }));
  const api = apiClient(await listen(server));
  t.after(async () => {
    await close(server);
    await database.close();
  });
  return { api, subscriptions, deleted, ...await seed(api) };
}

async function seed(api: Api) {
  const org = await api("/api/v1/organizations", {
    method: "POST", token: BOOTSTRAP, body: { name: "Acme", ownerEmail: "owner@acme.test", ownerName: "Owner" },
  });
  assert.equal(org.status, 201);
  const organizationId = org.body.id as string;
  const created = await api(`/api/v1/organizations/${organizationId}/workspaces`, {
    method: "POST", token: BOOTSTRAP, body: { name: "primary", relaycastWorkspaceId: "rc-primary", relaycastApiKey: "rk_live_primary" },
  });
  assert.equal(created.status, 201);
  const workspaceId = created.body.id as string;
  const member = await api(`/api/v1/organizations/${organizationId}/memberships`, {
    method: "POST", token: BOOTSTRAP, body: { email: "member@acme.test", name: "member", role: "member" },
  });
  assert.equal(member.status, 200);
  const login = async (userId: string) => {
    const started = await api("/api/v1/auth/device/start", { method: "POST", body: {} });
    const approved = await api("/api/v1/auth/device/approve", {
      method: "POST", token: BOOTSTRAP,
      body: { action: "approve", user_code: started.body.user_code, user_id: userId, workspace_id: workspaceId },
    });
    assert.equal(approved.status, 200);
    const token = await api("/api/v1/auth/device/token", { method: "POST", body: { device_code: started.body.device_code } });
    assert.equal(token.status, 200);
    return token.body.access_token as string;
  };
  return {
    workspaceId,
    ownerToken: await login(org.body.owner.id as string),
    memberToken: await login(member.body.userId as string),
  };
}

test("agent wake webhooks are 404 before authentication while no callback origin is configured", async (t) => {
  const { api, workspaceId, ownerToken } = await start(t, null);
  const list = await api(`/api/v1/workspaces/${workspaceId}/agent-wake-webhooks`, { token: ownerToken });
  assert.equal(list.status, 404);
  const unauthenticated = await api(`/api/v1/workspaces/${workspaceId}/agent-wake-webhooks`, { method: "POST", body: {} });
  assert.equal(unauthenticated.status, 404);
  const events = await api("/api/v1/agent-wake/relay-events/00000000-0000-4000-8000-000000000000", { method: "POST", body: {} });
  assert.equal(events.status, 404);
});

test("an owner creates, lists and deletes an agent wake webhook over HTTP; a member cannot", async (t) => {
  const { api, workspaceId, ownerToken, memberToken, subscriptions, deleted } = await start(t, ["https://wake.example.test"]);
  const base = `/api/v1/workspaces/${workspaceId}/agent-wake-webhooks`;
  const body = { agent: "layered-sales", url: CALLBACK, secret: `whsec_${randomBytes(32).toString("base64")}`, channels: ["sales"] };
  assert.equal((await api(base, { method: "POST", token: memberToken, body })).status, 403);
  assert.equal((await api(base, { token: memberToken })).status, 403);
  assert.equal((await api(base, { method: "POST", body })).status, 401);
  const created = await api(base, { method: "POST", token: ownerToken, body });
  assert.equal(created.status, 201);
  const id = created.body.id as string;
  assert.equal(subscriptions.length, 3);
  for (const subscription of subscriptions) {
    assert.equal(subscription.body.url, `https://control.selfhosted.company/api/v1/agent-wake/relay-events/${id}`);
    assert.equal(subscription.body.signature_scheme, "standard-webhooks");
  }
  const listed = await api(base, { token: ownerToken });
  assert.equal(listed.status, 200);
  assert.deepEqual((listed.body.webhooks as Array<{ id: string }>).map(hook => hook.id), [id]);
  assert.equal(JSON.stringify(listed.body).includes(body.secret), false);
  // An unsigned delivery is refused before any work.
  const unsigned = await api(`/api/v1/agent-wake/relay-events/${id}`, { method: "POST", body: { type: "dm.received" } });
  assert.equal(unsigned.status, 401);
  const removed = await api(`${base}/${id}`, { method: "DELETE", token: ownerToken });
  assert.equal(removed.status, 200);
  assert.deepEqual(deleted.sort(), ["sub_1", "sub_2", "sub_3"]);
  assert.equal((await api(`${base}/${id}`, { method: "DELETE", token: ownerToken })).status, 404);
});

test("a cookie DELETE needs an allowed Origin or same-origin fetch metadata, not a JSON content type", () => {
  const request = (headers: Record<string, string>) => ({ headers }) as unknown as import("node:http").IncomingMessage;
  const origins = ["https://control.selfhosted.company"];
  assert.equal(cookieDeleteAllowed(request({ origin: "https://control.selfhosted.company" }), origins), true);
  assert.equal(cookieDeleteAllowed(request({ "sec-fetch-site": "same-origin" }), origins), true);
  assert.equal(cookieDeleteAllowed(request({ origin: "https://evil.example.test" }), origins), false);
  assert.equal(cookieDeleteAllowed(request({ origin: "null" }), origins), false);
  assert.equal(cookieDeleteAllowed(request({ "sec-fetch-site": "cross-site" }), origins), false);
});
