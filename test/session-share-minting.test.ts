import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { approveDeviceForWebSession } from "../src/auth/web-session-approval.js";
import { hashSecret } from "../src/crypto.js";
import { REFRESH_TOKEN_TTL_MS } from "../src/store.js";
import { copilotDesktopSetup, desktopSecret, installationId, MCP_PATH, tokensPath } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";

// No session minted from an enrolled, handoff or unmarked OAuth session may create a share.
const VERIFIER = "desktop-verifier-0123456789abcdefghijklmnopqrstuvwxyz0123456789";
const CHALLENGE = createHash("sha256").update(VERIFIER).digest("base64url");
const REFUSED = "403 personal_sign_in_required";

async function setup(t: TestContext) {
  const shareCheck = {
    async verify(identity: unknown) { return { outcome: "owned_live_readable", attested: identity }; },
    async events() { throw new Error("not used"); },
  };
  const env = await copilotDesktopSetup(t, { sessionSharesEnabled: true, shareCheck } as never);
  const enroll = async (mcpConsent: "admin" | null) => {
    const key = `sh_ek_${randomUUID().replaceAll("-", "")}${"a".repeat(11)}`;
    await env.database.query(`INSERT INTO workspace_api_tokens
      (id,workspace_id,label,purpose,scopes,token_hash,token_prefix,user_id,expires_at,mcp_consent)
      VALUES ($1,$2,'Enrollment','desktop-enrollment',ARRAY[]::text[],$3,'sh_ek_',$4,now()+interval '1 day',$5)`,
      [randomUUID(), env.workspaceId, hashSecret(key), env.ownerId, mcpConsent]);
    const issued = await request(env.origin, "/api/v1/auth/enrollment/token", { method: "POST",
      body: { enrollment_key: key, client_name: "Agent Relay Desktop", desktop_host_name: "build-01" } });
    assert.equal(issued.status, 200, issued.raw);
    return issued.body.access_token as string;
  };
  const create = async (token: string) => {
    const r = await request(env.origin, `/api/v1/workspaces/${env.workspaceId}/session-shares`,
      { method: "POST", token, body: { sessionId: "s1", source: "codex" } });
    return `${r.status} ${r.body.error ?? "created"}`;
  };
  const mcpCreate = async (token: string) => {
    const r = await fetch(`${env.origin}${MCP_PATH}`, { method: "POST",
      headers: { authorization: `Bearer ${token}`, accept: "application/json, text/event-stream", "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: "create_share", arguments: { sessionId: "s1", source: "codex" } } }) });
    const content = (await r.json() as any).result?.structuredContent;
    return content?.error ?? (content?.url ? "created" : `unexpected ${r.status}`);
  };
  const approve = (token: string, userCode: string) => request(env.origin, "/api/v1/auth/device/approve",
    { method: "POST", token, body: { action: "approve", user_code: userCode } });
  /** The token of a device this bearer approved. Approval remains available. */
  const deviceVia = async (token: string) => {
    const started = await request(env.origin, "/api/v1/auth/device/start", { method: "POST", body: { client_name: "probe" } });
    const approved = await approve(token, started.body.user_code);
    assert.equal(approved.status, 200, approved.raw);
    const polled = await request(env.origin, "/api/v1/auth/device/token", { method: "POST", body: { device_code: started.body.device_code } });
    assert.equal(polled.status, 200, polled.raw);
    return polled.body.access_token as string;
  };
  return { ...env, enroll, create, mcpCreate, approve, deviceVia };
}

for (const consent of ["admin", null] as const) {
  test(`enrolled session (mcp_consent ${consent}): direct creation is refused`, async t => {
    const env = await setup(t), token = await env.enroll(consent);
    assert.equal(await env.create(token), REFUSED);
    assert.equal(await env.mcpCreate(token), "personal_sign_in_required");
  });

  test(`enrolled session (mcp_consent ${consent}): a device it approves cannot create`, async t => {
    const env = await setup(t), device = await env.deviceVia(await env.enroll(consent));
    assert.equal(await env.create(device), REFUSED);
    assert.equal(await env.mcpCreate(device), "personal_sign_in_required");
  });

  test(`enrolled session (mcp_consent ${consent}): a /login browser it approves cannot create`, async t => {
    const env = await setup(t), token = await env.enroll(consent);
    const login = await fetch(`${env.origin}/login`);
    const code = (await login.text()).match(/<code>([A-Z0-9]{4}-[A-Z0-9]{4})<\/code>/)?.[1];
    assert(code);
    const approved = await env.approve(token, code);
    assert.equal(approved.status, 200, approved.raw);
    const poll = await request(env.origin, "/login/poll", { method: "POST", cookie: login.headers.get("set-cookie")!.split(";")[0]! });
    const session = poll.headers.get("set-cookie")?.match(/agent_relay_session=([^;]+)/)?.[1];
    assert(session);
    assert.equal(await env.create(decodeURIComponent(session)), REFUSED);
  });

  test(`enrolled session (mcp_consent ${consent}): its Desktop browser login cannot create`, async t => {
    const env = await setup(t), token = await env.enroll(consent);
    const query = new URLSearchParams({ redirect_uri: "http://127.0.0.1:5123/callback/S1", state: "S1", client: "desktop",
      workspace_selection: "desktop", code_challenge: CHALLENGE, code_challenge_method: "S256" });
    const login = await fetch(`${env.origin}/cloud/api/v1/cli/login?${query}`,
      { redirect: "manual", headers: { cookie: `agent_relay_session=${token}` } });
    const location = login.headers.get("location");
    const handoff = location ? new URL(location, env.origin).searchParams.get("access_token") : null;
    assert(handoff);
    assert.equal(await env.create(handoff), REFUSED);
    const exchanged = await request(env.origin, "/cloud/api/v1/auth/desktop/session",
      { method: "POST", token: handoff, body: { codeVerifier: VERIFIER } });
    assert.equal(exchanged.status, 200, exchanged.raw);
    assert.equal(await env.create(exchanged.body.accessToken), REFUSED);
  });
}

test("a Desktop MCP credential registered by an enrolled session cannot create", async t => {
  const env = await setup(t), parent = await env.enroll("admin"), secret = desktopSecret();
  const registered = await request(env.origin, tokensPath(env.workspaceId), { method: "POST", token: parent,
    body: { provider: "copilot", installationId: installationId(), accessToken: secret } });
  assert.equal(registered.status, 201, "ordinary MCP use on an enrolled device stays available");
  assert.equal(await env.mcpCreate(secret), "personal_sign_in_required");
});

test("a device approved by a pending handoff cannot create", async t => {
  const env = await setup(t);
  const { handoffToken } = await env.desktopSignIn({ hostName: "host", exchange: false });
  assert.equal(await env.create(handoffToken), REFUSED);
  const device = await env.deviceVia(handoffToken);
  assert.equal(await env.create(device), REFUSED);
});

test("a device approved through an OAuth grant without the mark cannot create", async t => {
  const env = await setup(t), webSessionId = "cse_01D7PTH7QDexampleSession";
  const clientId = `mcpc_${randomUUID()}`, grantId = randomUUID();
  await env.database.query("INSERT INTO mcp_oauth_clients(client_id,redirect_uris) VALUES ($1,$2)",
    [clientId, ["https://client.example.test/callback"]]);
  await env.database.query(`INSERT INTO mcp_oauth_grants
    (id,client_id,user_id,organization_id,workspace_id,agent_name,scopes,resource,token_family_id)
    VALUES ($1,$2,$3,$4,$5,'agent',$6,'https://control.test/api/v1/mcp/shared-sessions',$7)`,
    [grantId, clientId, env.ownerId, env.orgId, env.workspaceId, ["relay:mcp"], randomUUID()]);
  const started = await env.store.startDeviceAuthorization("probe", null, { webSessionId });
  const approved = await approveDeviceForWebSession(env.database, { userCode: started.userCode, webSessionId, userId: env.ownerId,
    organizationId: env.orgId, workspaceId: env.workspaceId, oauthGrantId: grantId, signedInWindowMs: REFRESH_TOKEN_TTL_MS });
  assert.equal(approved.kind, "approved");
  const polled = await env.store.pollDeviceAuthorization(started.deviceCode);
  assert.equal(polled.kind, "issued");
  if (polled.kind === "issued") assert.equal(await env.create(polled.tokens.accessToken), REFUSED);
});

test("the person's own Desktop sign-in, its MCP credential and a device it approves still create", async t => {
  const env = await setup(t), { accessToken } = await env.desktopSignIn({ hostName: "host" }), secret = desktopSecret();
  assert.equal(await env.create(accessToken), "201 created");
  const registered = await request(env.origin, tokensPath(env.workspaceId), { method: "POST", token: accessToken,
    body: { provider: "copilot", installationId: installationId(), accessToken: secret } });
  assert.equal(registered.status, 201);
  assert.equal(await env.mcpCreate(secret), "created");
  const device = await env.deviceVia(accessToken);
  assert(device);
  assert.equal(await env.create(device), "201 created");
});
