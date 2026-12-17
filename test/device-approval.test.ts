import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import test from "node:test";
import { createApp } from "../src/app.js";
import {
  clientIp,
  deviceApprovalPageUrl,
  limiterKey,
  normalizeForwardedAddress,
  RateLimiter,
  safeNextPath,
  sanitizeDesktopHostName,
} from "../src/auth/device-approval.js";
import type { SelfhostConfig } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

const BOOTSTRAP = "bootstrap-token-that-is-at-least-32-bytes";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const DASHBOARD = "https://dashboard.selfhosted.test/";
const DASHBOARD_ORIGIN = "https://dashboard.selfhosted.test";

async function setup(t: test.TestContext) {
  const database = new PGliteDatabase();
  await migrate(database);
  const control = createServer();
  const origin = await listen(control);
  const config: SelfhostConfig = {
    databaseUrl: "unused",
    publicBaseUrl: origin,
    relaycastUrl: "http://relaycast.invalid",
    relaycastPublicUrl: "https://relaycast.selfhosted.test",
    relayhistoryUrl: "http://relayhistory.invalid",
    relayhistoryPublicUrl: "https://history.selfhosted.test",
    sessionReadApi: { url: "http://relayhistory.invalid", publicUrl: "https://history.selfhosted.test", secret: "session-read-secret-".repeat(2) },
    bootstrapToken: BOOTSTRAP,
    encryptionKeyring: KEYRING,
    internalServiceToken: null,
    oauthRedirectUrl: `${origin}/api/v1/integrations/oauth/callback`,
    dashboardUrl: DASHBOARD,
    port: 0,
    host: "127.0.0.1",
  };
  const store = new ControlPlaneStore(database, KEYRING, 0);
  control.on("request", createApp({ config, store }));
  t.after(async () => {
    await close(control);
    await database.close();
  });

  const org = await request(origin, "/api/v1/organizations", {
    method: "POST",
    token: BOOTSTRAP,
    body: { name: "Acme", ownerEmail: "owner@acme.test", ownerName: "Owner" },
  });
  assert.equal(org.status, 201);
  const workspace = await request(origin, `/api/v1/organizations/${org.body.id}/workspaces`, {
    method: "POST",
    token: BOOTSTRAP,
    body: { name: "Primary", relaycastApiKey: "rk_primary" },
  });
  assert.equal(workspace.status, 201);
  const other = await request(origin, `/api/v1/organizations/${org.body.id}/workspaces`, {
    method: "POST",
    token: BOOTSTRAP,
    body: { name: "Other", relaycastApiKey: "rk_other" },
  });
  assert.equal(other.status, 201);
  return {
    origin,
    database,
    store,
    ownerId: org.body.owner.id as string,
    workspaceId: workspace.body.id as string,
    otherWorkspaceId: other.body.id as string,
  };
}

/** Signs a browser in through /login, approved by the bootstrap bearer. */
async function browserSession(
  origin: string,
  ownerId: string,
  workspaceId: string,
): Promise<string> {
  const login = await fetch(`${origin}/login`);
  const code = (await login.text()).match(/<code>([A-Z0-9]{4}-[A-Z0-9]{4})<\/code>/)?.[1];
  assert(code);
  const deviceCookie = login.headers.get("set-cookie")!.split(";")[0]!;
  const approved = await request(origin, "/api/v1/auth/device/approve", {
    method: "POST",
    token: BOOTSTRAP,
    body: { action: "approve", user_code: code, user_id: ownerId, workspace_id: workspaceId },
  });
  assert.equal(approved.status, 200);
  const poll = await request(origin, "/login/poll", { method: "POST", cookie: deviceCookie });
  assert.equal(poll.status, 200);
  const session = poll.headers.get("set-cookie")?.match(/agent_relay_session=[^;]+/)?.[0];
  assert(session);
  return session;
}

/** A dashboard fetch: JSON body, session cookie, browser Origin header. */
async function browserPost(
  origin: string,
  path: string,
  options: {
    cookie: string;
    body: unknown;
    origin?: string | null;
    secFetchSite?: string;
    contentType?: string;
  },
) {
  const headers: Record<string, string> = {
    cookie: options.cookie,
    "content-type": options.contentType ?? "application/json",
  };
  if (options.origin !== null) headers.origin = options.origin ?? DASHBOARD_ORIGIN;
  if (options.secFetchSite) headers["sec-fetch-site"] = options.secFetchSite;
  const response = await fetch(`${origin}${path}`, {
    method: "POST",
    headers,
    body: options.contentType === "application/x-www-form-urlencoded"
      ? new URLSearchParams(options.body as Record<string, string>).toString()
      : JSON.stringify(options.body),
  });
  const raw = await response.text();
  return {
    status: response.status,
    headers: response.headers,
    body: (raw ? JSON.parse(raw) : {}) as Record<string, any>,
  };
}

const APPROVE = "/cloud/api/v1/auth/device/approve";

test("a Desktop device sign-in is approved from the dashboard and returns hosted Cloud's token shape", async (t) => {
  const { origin, database, ownerId, workspaceId, otherWorkspaceId } = await setup(t);
  const verifier = Buffer.alloc(32, 7).toString("base64url");

  // Desktop starts the flow (cloud_login.rs device_start_body).
  const started = await request(origin, "/cloud/api/v1/auth/device/start", {
    method: "POST",
    body: {
      client_name: "Agent Relay for macOS",
      desktop_code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      desktop_code_challenge_method: "S256",
      desktop_host_name: "studio\nmini",
    },
  });
  assert.equal(started.status, 201);
  assert.equal(started.headers.get("cache-control"), "no-store");
  const userCode = started.body.user_code as string;
  assert.match(userCode, /^[A-Z0-9]{4}-[A-Z0-9]{4}$/);
  assert.equal(started.body.verification_uri, `${origin}/cloud/api/v1/auth/device/approve`);
  assert.equal(
    started.body.verification_uri_complete,
    `${origin}/cloud/api/v1/auth/device/approve?user_code=${encodeURIComponent(userCode)}`,
  );
  assert.equal(new URL(started.body.verification_uri).origin, origin, "Desktop requires the site origin");
  assert.equal(typeof started.body.expires_in, "number");
  assert.equal(typeof started.body.interval, "number");

  // Opening verification_uri(_complete) lands on the dashboard approval route.
  const opened = await request(origin, new URL(started.body.verification_uri_complete).pathname +
    new URL(started.body.verification_uri_complete).search);
  assert.equal(opened.status, 303);
  assert.equal(
    opened.headers.get("location"),
    `${DASHBOARD}#/device?user_code=${encodeURIComponent(userCode)}`,
  );
  assert.equal(opened.headers.get("cache-control"), "no-store");
  const bare = await request(origin, "/api/v1/auth/device/approve");
  assert.equal(bare.status, 303);
  assert.equal(bare.headers.get("location"), `${DASHBOARD}#/device`);
  const junk = await request(origin, "/cloud/api/v1/auth/device/approve?user_code=%3Cscript%3E");
  assert.equal(junk.headers.get("location"), `${DASHBOARD}#/device`, "an invalid code is dropped");

  const cookie = await browserSession(origin, ownerId, workspaceId);

  // CSRF: cookie-authenticated decisions must be JSON from the dashboard/API origin.
  for (const attempt of [
    { origin: null },
    { origin: "https://evil.example" },
    { origin: "null" },
    { origin: null, secFetchSite: "same-site" },
    { contentType: "application/x-www-form-urlencoded" },
    { contentType: "text/plain" },
  ]) {
    const refused = await browserPost(origin, APPROVE, {
      cookie,
      body: { action: "approve", user_code: userCode },
      ...attempt,
    });
    assert.equal(refused.status, 403, JSON.stringify(attempt));
    assert.equal(refused.body.error, "csrf_rejected");
  }
  const sameOrigin = await browserPost(origin, APPROVE, {
    cookie,
    origin: null,
    secFetchSite: "same-origin",
    body: { action: "lookup", user_code: userCode },
  });
  assert.equal(sameOrigin.status, 200, "a same-origin fetch without Origin is accepted");
  const apiOrigin = await browserPost(origin, APPROVE, {
    cookie,
    origin,
    body: { action: "lookup", user_code: userCode },
  });
  assert.equal(apiOrigin.status, 200, "the API's own origin is accepted");
  assert.equal((await browserPost(origin, "/api/v1/auth/device/approve", {
    cookie,
    body: { action: "lookup", user_code: userCode },
  })).status, 401, "the cookie is honoured only under /cloud");

  // Lookup names the client, the machine and the target workspace, never the device code.
  const lookup = await browserPost(origin, APPROVE, {
    cookie,
    body: { action: "lookup", user_code: userCode.toLowerCase().replace("-", "") },
  });
  assert.equal(lookup.status, 200);
  assert.equal(lookup.headers.get("cache-control"), "no-store");
  assert.deepEqual(lookup.body, {
    user_code: userCode,
    client_name: "Agent Relay for macOS",
    desktop_host_name: "studio mini",
    contested: false,
    status: "pending",
    expires_at: lookup.body.expires_at,
    current_workspace_id: workspaceId,
    // The browser account session lists every member workspace (DG-001).
    workspaces: [
      { id: workspaceId, name: "Primary", organization_name: "Acme" },
      { id: otherWorkspaceId, name: "Other", organization_name: "Acme" },
    ],
  });
  assert.doesNotMatch(JSON.stringify(lookup.body), /sh_dc_/);
  const missing = await browserPost(origin, APPROVE, {
    cookie,
    body: { action: "lookup", user_code: "ZZZZ-ZZZZ" },
  });
  assert.equal(missing.status, 404);

  const pending = await request(origin, "/cloud/api/v1/auth/device/token", {
    method: "POST",
    body: {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: started.body.device_code,
      desktop_code_verifier: verifier,
    },
  });
  assert.equal(pending.status, 400);
  assert.equal(pending.body.error, "authorization_pending");
  assert.match(pending.body.error_description, /keep polling/);

  const wrongWorkspace = await browserPost(origin, APPROVE, {
    cookie,
    body: { action: "approve", user_code: userCode, workspace_id: "00000000-0000-4000-8000-000000000000" },
  });
  assert.equal(wrongWorkspace.status, 404, "a session approves only for a workspace it is a member of");

  const approved = await browserPost(origin, APPROVE, {
    cookie,
    body: { action: "approve", user_code: userCode, desktop_consent: true, desktop_host_name: "studio mini" },
  });
  assert.equal(approved.status, 200);
  assert.deepEqual(approved.body, { status: "approved" });
  const again = await browserPost(origin, APPROVE, {
    cookie,
    body: { action: "deny", user_code: userCode },
  });
  assert.equal(again.status, 409);

  // Every field Desktop (relay cloud_login.rs poll) and the CLI read.
  const issued = await request(origin, "/cloud/api/v1/auth/device/token", {
    method: "POST",
    body: {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: started.body.device_code,
      desktop_code_verifier: verifier,
    },
  });
  assert.equal(issued.status, 200);
  assert.equal(issued.headers.get("cache-control"), "no-store");
  assert.equal(issued.body.api_url, `${origin}/cloud`);
  assert.equal(issued.body.token_type, "Bearer");
  assert.match(issued.body.access_token, /^sh_at_/);
  assert.match(issued.body.refresh_token, /^sh_rt_/);
  assert(Date.parse(issued.body.access_token_expires_at) > Date.now());
  assert(Date.parse(issued.body.refresh_token_expires_at) > Date.now());
  assert.equal(issued.body.scope, "cli:auth rth:read rth:sync rth:acquire");
  const consumed = await browserPost(origin, APPROVE, {
    cookie,
    body: { action: "lookup", user_code: userCode },
  });
  assert.equal(consumed.body.status, "consumed");

  const whoami = await request(origin, "/cloud/api/v1/auth/whoami", { token: issued.body.access_token });
  assert.equal(whoami.status, 200);
  assert.equal(whoami.body.currentWorkspace.id, workspaceId);
  const verified = await database.query<{ desktop_host_name: string; verified: boolean }>(
    `SELECT desktop_host_name, desktop_verified_at IS NOT NULL AS verified
     FROM token_sessions WHERE user_id=$1 AND label='Agent Relay for macOS'`, [ownerId]);
  assert.deepEqual(verified.rows, [{ desktop_host_name: "studio mini", verified: true }]);

  const refreshed = await request(origin, "/cloud/api/v1/auth/token/refresh", {
    method: "POST",
    body: { refreshToken: issued.body.refresh_token },
  });
  assert.equal(refreshed.status, 200);
  assert.equal(refreshed.body.apiUrl, `${origin}/cloud`);
  assert.equal(refreshed.body.tokenType, "Bearer");
  for (const field of ["accessToken", "accessTokenExpiresAt", "refreshToken", "refreshTokenExpiresAt"]) {
    assert.equal(typeof refreshed.body[field], "string", field);
  }

  // Deny: no credentials; the device sees access_denied.
  const second = await request(origin, "/api/v1/auth/device/start", {
    method: "POST",
    body: { client_name: "Agent Relay for Linux" },
  });
  const denied = await browserPost(origin, APPROVE, {
    cookie,
    body: { action: "deny", user_code: second.body.user_code },
  });
  assert.equal(denied.status, 200);
  assert.deepEqual(denied.body, { status: "denied" });
  const refused = await request(origin, "/api/v1/auth/device/token", {
    method: "POST",
    body: { device_code: second.body.device_code },
  });
  assert.equal(refused.status, 400);
  assert.equal(refused.body.error, "access_denied");
  const deniedLookup = await browserPost(origin, APPROVE, {
    cookie,
    body: { action: "lookup", user_code: second.body.user_code },
  });
  assert.equal(deniedLookup.body.status, "denied");
  assert.equal(deniedLookup.body.desktop_host_name, null);

  // A bearer client (CLI, bootstrap) needs no Origin and keeps workspace_id required.
  const third = await request(origin, "/api/v1/auth/device/start", { method: "POST", body: {} });
  const bootstrapLookup = await request(origin, "/api/v1/auth/device/approve", {
    method: "POST",
    token: BOOTSTRAP,
    body: { action: "lookup", user_code: third.body.user_code },
  });
  assert.equal(bootstrapLookup.status, 200);
  assert.deepEqual(bootstrapLookup.body.workspaces, []);
  const bootstrapMissingWorkspace = await request(origin, "/api/v1/auth/device/approve", {
    method: "POST",
    token: BOOTSTRAP,
    body: { action: "approve", user_code: third.body.user_code, user_id: ownerId },
  });
  assert.equal(bootstrapMissingWorkspace.status, 400);
});

test("/login returns to a safe same-origin next path after sign-in", async (t) => {
  const { origin } = await setup(t);
  const next = "/#/device?user_code=ABCD-EFGH";
  const page = await (await fetch(`${origin}/login?next=${encodeURIComponent(next)}`)).text();
  assert(page.includes(`const next=${JSON.stringify(next)};`));
  for (const unsafe of ["https://evil.example/", "//evil.example/x", "/\\evil.example", "javascript:alert(1)"]) {
    const html = await (await fetch(`${origin}/login?next=${encodeURIComponent(unsafe)}`)).text();
    assert(html.includes('const next="/";'), unsafe);
  }
  const authorizeNext = "/cloud/oauth/authorize?" + new URLSearchParams({
    client_id: "c".repeat(32),
    response_type: "code",
    redirect_uri: "https://client.example.test/cb",
    code_challenge: "v".repeat(43),
    code_challenge_method: "S256",
    resource: "https://control.example.test/mcp",
    state: "x".repeat(4096),
  });
  const authorizePage = await (await fetch(`${origin}/login?next=${encodeURIComponent(authorizeNext)}`)).text();
  assert(authorizePage.includes(`const next=${JSON.stringify(authorizeNext)};`), "MCP authorize handoff kept");
  for (const dropped of ["/x?s=" + "a".repeat(8188), "//evil.example/" + "a".repeat(4000)]) {
    const html = await (await fetch(`${origin}/login?next=${encodeURIComponent(dropped)}`)).text();
    assert(html.includes('const next="/";'), dropped.slice(0, 24));
  }
  const escaped = await (await fetch(`${origin}/login?next=${encodeURIComponent("/</script><script>x")}`)).text();
  assert.doesNotMatch(escaped, /<\/script><script>x/);
});

test("device routes apply hosted Cloud's rate limits", async (t) => {
  // One trusted proxy: the client address is the rightmost X-Forwarded-For entry.
  process.env.SELFHOST_TRUSTED_PROXIES = "1";
  t.after(() => { delete process.env.SELFHOST_TRUSTED_PROXIES; });
  const { origin, ownerId, workspaceId } = await setup(t);
  for (let index = 0; index < 10; index += 1) {
    const started = await request(origin, "/api/v1/auth/device/start", {
      method: "POST",
      body: {},
    });
    assert.equal(started.status, 201, `start ${index}`);
  }
  const limited = await request(origin, "/api/v1/auth/device/start", { method: "POST", body: {} });
  assert.equal(limited.status, 429);
  assert.equal(limited.body.error, "slow_down");
  assert(Number(limited.headers.get("retry-after")) > 0);
  const otherClient = await fetch(`${origin}/api/v1/auth/device/start`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-forwarded-for": "203.0.113.9" },
    body: "{}",
  });
  assert.equal(otherClient.status, 201, "limits are per client address");

  const cookie = await browserSession(origin, ownerId, workspaceId);
  let last = 0;
  for (let index = 0; index < 31; index += 1) {
    last = (await browserPost(origin, APPROVE, {
      cookie,
      body: { action: "lookup", user_code: "ZZZZ-ZZZZ" },
    })).status;
  }
  assert.equal(last, 429, "approvals are limited per approver");

  for (let index = 0; index < 120; index += 1) {
    await request(origin, "/api/v1/auth/device/token", {
      method: "POST",
      body: { device_code: "sh_dc_unknown" },
    });
  }
  const tokenLimited = await request(origin, "/api/v1/auth/device/token", {
    method: "POST",
    body: { device_code: "sh_dc_unknown" },
  });
  assert.equal(tokenLimited.status, 429);
});

test("device approval helpers", () => {
  assert.equal(
    deviceApprovalPageUrl("https://dash.test/app/?x=1", "bcdf ghjk"),
    "https://dash.test/app/#/device?user_code=BCDF-GHJK",
  );
  assert.equal(deviceApprovalPageUrl("https://dash.test/", null), "https://dash.test/#/device");
  assert.equal(safeNextPath("/settings?a=1#/x"), "/settings?a=1#/x");
  assert.equal(safeNextPath(null), "/");
  assert.equal(safeNextPath("relative"), "/");
  assert.equal(safeNextPath("/a\u0000b"), "/");
  const long = "/x?s=" + "a".repeat(8192 - 5);
  assert.equal(long.length, 8192);
  assert.equal(safeNextPath(long), long);
  assert.equal(safeNextPath(long + "a"), "/");
  for (const hostile of [
    "//evil.example/" + "a".repeat(4000),
    "/\\evil.example/" + "a".repeat(4000),
    "/ok?" + "a".repeat(4000) + "\u0000",
    "https://evil.example/" + "a".repeat(4000),
  ]) {
    assert.equal(safeNextPath(hostile), "/", hostile.slice(0, 24));
  }
  assert.equal(sanitizeDesktopHostName("  mini\tbox "), "mini box");
  assert.equal(sanitizeDesktopHostName("x".repeat(81)), null);
  assert.equal(sanitizeDesktopHostName(42), null);
  let now = 0;
  const limiter = new RateLimiter(() => now);
  assert(limiter.consume("k", 2, 1_000).allowed);
  assert(limiter.consume("k", 2, 1_000).allowed);
  const blocked = limiter.consume("k", 2, 1_000);
  assert(!blocked.allowed);
  assert.equal(blocked.retryAfterSeconds, 1);
  now = 1_001;
  assert(limiter.consume("k", 2, 1_000).allowed, "the window slides");
});

test("clientIp: forwarded entries are normalised to a bare IP", () => {
  assert.equal(normalizeForwardedAddress("[2001:db8::1]"), "2001:db8::1");
  assert.equal(normalizeForwardedAddress("[2001:DB8::1]:443"), "2001:db8::1");
  assert.equal(normalizeForwardedAddress("203.0.113.9:51234"), "203.0.113.9");
  assert.equal(normalizeForwardedAddress("::ffff:203.0.113.9"), "203.0.113.9");
  assert.equal(normalizeForwardedAddress("unknown"), null);
  assert.equal(normalizeForwardedAddress("_hidden"), null);
});

test("clientIp: a trusted entry that is not an IP falls back to the socket address", () => {
  const request = (xff: string) => ({ headers: { "x-forwarded-for": xff }, socket: { remoteAddress: "10.0.0.5" } }) as unknown as Parameters<typeof clientIp>[0];
  assert.equal(clientIp(request("198.51.100.1, ::ffff:192.0.2.7"), 1), "192.0.2.7");
  assert.equal(clientIp(request("198.51.100.1, 192.0.2.7:8080"), 1), "192.0.2.7");
  assert.equal(clientIp(request("198.51.100.1, garbage"), 1), "10.0.0.5");
  assert.equal(clientIp(request("[2001:db8::2]:80, 192.0.2.7"), 2), "2001:db8::2");
});

test("limiterKey: IPv6 is bucketed by /64, IPv4 stays whole", () => {
  assert.equal(limiterKey("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64");
  assert.equal(limiterKey("2001:db8:1:2::ffff"), "2001:db8:1:2::/64", "any host in the /64 shares a bucket");
  assert.equal(limiterKey("2001:0DB8:0001:0002:aaaa::1"), "2001:db8:1:2::/64", "case and leading zeros do not split it");
  assert.equal(limiterKey("fe80::1%eth0"), "fe80:0:0:0::/64", "a zone id is dropped");
  assert.notEqual(limiterKey("2001:db8:1:3::1"), limiterKey("2001:db8:1:2::1"), "the next /64 is another bucket");
  assert.equal(limiterKey("198.51.100.7"), "198.51.100.7");
  assert.equal(limiterKey("::ffff:198.51.100.7"), "198.51.100.7", "an IPv4-mapped address is its IPv4 bucket");
  assert.equal(limiterKey("unknown"), "unknown", "a value that is not an IP is kept as is");
});

test("device start binds a Claude Code on the web session and flags a collision on the lookup (approve_relay_device)", async (t) => {
  const { origin, database } = await setup(t);
  const bound = await request(origin, "/api/v1/auth/device/start", { method: "POST",
    body: { client_name: "agent-relay-probe", web_session_id: "  cse_01D7PTH7QDexample  " } });
  assert.equal(bound.status, 201);
  // The binding stays server-side; the response is unchanged.
  assert.doesNotMatch(JSON.stringify(bound.body), /cse_/);
  const stored = await database.query<{ web_session_id: string | null }>(
    "SELECT web_session_id FROM device_authorizations WHERE user_code = $1", [bound.body.user_code]);
  assert.equal(stored.rows[0]?.web_session_id, "cse_01D7PTH7QDexample");
  const lookup = (code: string) => request(origin, "/api/v1/auth/device/approve", { method: "POST", token: BOOTSTRAP,
    body: { action: "lookup", user_code: code } });
  assert.equal((await lookup(bound.body.user_code)).body.contested, false);
  const collided = await request(origin, "/api/v1/auth/device/start", { method: "POST",
    body: { client_name: "agent-relay-probe", web_session_id: "cse_01D7PTH7QDexample" } });
  assert.equal((await lookup(bound.body.user_code)).body.contested, true);
  assert.equal((await lookup(collided.body.user_code)).body.contested, true);
  for (const bad of [{ web_session_id: "session_123" }, { web_session_id: "" }, { web_session_id: 42 }, { workspace_id: "ws-1" }]) {
    const refused = await request(origin, "/api/v1/auth/device/start", { method: "POST", body: { client_name: "agent-relay-probe", ...bad } });
    assert.equal(refused.status, 400, JSON.stringify(bad));
    assert.equal(refused.body.error, "invalid_request");
  }
});


const desktopVerifier = Buffer.alloc(32, 11).toString("base64url");
const desktopChallenge = createHash("sha256").update(desktopVerifier).digest("base64url");
const desktopBody = { client_name: "Desktop proof fixture", desktop_host_name: "fixture-host",
  desktop_code_challenge: desktopChallenge, desktop_code_challenge_method: "S256" };
const pollDesktop = (origin: string, deviceCode: string, verifier: unknown = desktopVerifier) =>
  request(origin, "/cloud/api/v1/auth/device/token", { method: "POST",
    body: { device_code: deviceCode, ...(verifier === null ? {} : { desktop_code_verifier: verifier }) } });

test("Desktop start rejects incomplete, malformed and mixed native proof without creating grants", async (t) => {
  const e = await setup(t);
  for (const body of [
    { desktop_host_name: "host" },
    { ...desktopBody, desktop_code_challenge: null },
    { ...desktopBody, desktop_code_challenge: "short" },
    { ...desktopBody, desktop_code_challenge_method: "plain" },
    { ...desktopBody, desktop_host_name: "" },
    { ...desktopBody, client_kind: "ios_native" },
    { ...desktopBody, code_challenge: desktopChallenge },
  ]) {
    const result = await request(e.origin, "/cloud/api/v1/auth/device/start", { method: "POST", body });
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_request");
  }
  assert.equal(Number((await e.database.query<{ n: string }>("SELECT count(*) AS n FROM device_authorizations")).rows[0]!.n), 0);
});

test("proof-bound collection rejects absent/wrong proof, mints once and preserves verification on refresh", async (t) => {
  const e = await setup(t);
  const cookie = await browserSession(e.origin, e.ownerId, e.workspaceId);
  const started = await request(e.origin, "/cloud/api/v1/auth/device/start", { method: "POST", body: desktopBody });
  const decision = await browserPost(e.origin, APPROVE, { cookie, body: { action: "approve", user_code: started.body.user_code,
    desktop_consent: true, desktop_host_name: "fixture-host" } });
  assert.equal(decision.status, 200);
  for (const verifier of [null, "wrong", Buffer.alloc(32, 12).toString("base64url"), true]) {
    const result = await pollDesktop(e.origin, started.body.device_code, verifier);
    assert.equal(result.body.error, "invalid_grant");
  }
  const collected = await Promise.all([pollDesktop(e.origin, started.body.device_code), pollDesktop(e.origin, started.body.device_code)]);
  assert.deepEqual(collected.map(r => r.status).sort(), [200, 400]);
  const issued = collected.find(r => r.status === 200)!;
  assert.equal((await pollDesktop(e.origin, started.body.device_code)).body.error, "invalid_grant");
  const refreshed = await request(e.origin, "/cloud/api/v1/auth/token/refresh", { method: "POST", body: { refreshToken: issued.body.refresh_token } });
  assert.equal(refreshed.status, 200);
  const facts = await e.database.query<{ desktop_host_name: string; verified: boolean; challenge_absent: boolean; scopes: string[] }>(
    `SELECT desktop_host_name, desktop_verified_at IS NOT NULL AS verified,
       desktop_exchange_challenge IS NULL AS challenge_absent, scopes FROM token_sessions WHERE label=$1`, [desktopBody.client_name]);
  assert.equal(facts.rows.length, 1);
  assert.equal(facts.rows[0]!.desktop_host_name, "fixture-host");
  assert.equal(facts.rows[0]!.verified, true);
  assert.equal(facts.rows[0]!.challenge_absent, true);
  assert(facts.rows[0]!.scopes.includes("cli:auth"));
  assert(!facts.rows[0]!.scopes.includes("mcp:desktop"));
  await e.database.query("UPDATE delegation_policies SET delegation_enabled = false WHERE workspace_id = $1", [e.workspaceId]);
  const attested = await request(e.origin, `/cloud/api/v1/workspaces/${e.workspaceId}/messaging/delegation`, {
    method: "POST", token: refreshed.body.accessToken,
    body: { recipient_agent_id: "123456789012345678", recipient_token: "local-fixture-only",
      message_id: "234567890123456789", accept: "code_owners" } });
  assert.equal(attested.status, 200, "the verified Desktop bearer passes the unchanged recipient guard");
  assert.equal(attested.body.reason, "not_enabled", "no delegation is enabled or exercised by this fixture");
});

test("absent/wrong host consent and bearer/bootstrap consent issue ordinary sessions, still bound to PKCE", async (t) => {
  const e = await setup(t);
  const cookie = await browserSession(e.origin, e.ownerId, e.workspaceId);
  const browserToken = await e.store.startDeviceAuthorization("ordinary-cli");
  await e.store.decideDeviceAuthorization({ userCode: browserToken.userCode, approve: true, userId: e.ownerId, workspaceId: e.workspaceId });
  const cli = await e.store.pollDeviceAuthorization(browserToken.deviceCode);
  assert.equal(cli.kind, "issued");
  if (cli.kind !== "issued") return;
  for (const mode of ["none", "wrong-host", "normalized-mismatch", "bootstrap", "bearer"]) {
    const started = await request(e.origin, "/cloud/api/v1/auth/device/start", { method: "POST", body: desktopBody });
    const body = { action: "approve", user_code: started.body.user_code, workspace_id: e.workspaceId, user_id: e.ownerId,
      ...(mode === "none" ? {} : { desktop_consent: true, desktop_host_name: mode === "wrong-host" ? "other-host"
        : mode === "normalized-mismatch" ? " fixture-host " : "fixture-host" }) };
    const approved: Pick<Awaited<ReturnType<typeof request>>, "status" | "body"> = mode === "bootstrap" || mode === "bearer"
      ? await request(e.origin, APPROVE, { method: "POST", token: mode === "bootstrap" ? BOOTSTRAP : cli.tokens.accessToken, body })
      : await browserPost(e.origin, APPROVE, { cookie, body });
    assert.equal(approved.status, 200, mode);
    assert.equal((await pollDesktop(e.origin, started.body.device_code, null)).body.error, "invalid_grant");
    const issued = await pollDesktop(e.origin, started.body.device_code);
    assert.equal(issued.status, 200, mode);
  }
  const facts = await e.database.query<{ host: boolean; verified: boolean }>(
    `SELECT desktop_host_name IS NOT NULL AS host, desktop_verified_at IS NOT NULL AS verified
     FROM token_sessions WHERE label=$1`, [desktopBody.client_name]);
  assert.equal(facts.rows.length, 5);
  assert(facts.rows.every(r => !r.host && !r.verified));
});

test("legacy writers cannot approve or consume a bound grant; failed token insert transaction rolls back", async (t) => {
  const e = await setup(t);
  const started = await request(e.origin, "/cloud/api/v1/auth/device/start", { method: "POST", body: desktopBody });
  await assert.rejects(e.database.query(
    "UPDATE device_authorizations SET status='approved' WHERE user_code=$1", [started.body.user_code]), /desktop_exchange_check/);
  await assert.rejects(e.database.query(
    "UPDATE device_authorizations SET desktop_code_challenge=NULL WHERE user_code=$1", [started.body.user_code]), /desktop_binding_check/);
  const cookie = await browserSession(e.origin, e.ownerId, e.workspaceId);
  assert.equal((await browserPost(e.origin, APPROVE, { cookie, body: { action: "approve", user_code: started.body.user_code,
    desktop_consent: true, desktop_host_name: "fixture-host" } })).status, 200);
  const count = async () => Number((await e.database.query<{ n: string }>("SELECT count(*) AS n FROM token_sessions")).rows[0]!.n);
  const before = await count();
  await assert.rejects(e.database.transaction(async tx => {
    // Simulate the old writer copying a session before its consumed update.
    const id = "00000000-0000-4000-8000-000000000018";
    await tx.query(`INSERT INTO token_sessions
      (id,token_family_id,user_id,organization_id,workspace_id,scopes,access_token_hash,refresh_token_hash,access_token_expires_at,refresh_token_expires_at)
      SELECT $1,$1,user_id,organization_id,workspace_id,scopes,'fixture-old-access','fixture-old-refresh',access_token_expires_at,refresh_token_expires_at
      FROM token_sessions LIMIT 1`, [id]);
    await tx.query("UPDATE device_authorizations SET status='consumed',api_token_session_id=$2 WHERE user_code=$1", [started.body.user_code, id]);
  }), /desktop_exchange_check/);
  assert.equal(await count(), before);
  assert.equal((await e.store.findDeviceAuthorization(started.body.user_code))!.status, "approved");
  assert.equal((await pollDesktop(e.origin, started.body.device_code)).status, 200);
  await e.database.query("DELETE FROM token_sessions WHERE label=$1", [desktopBody.client_name]);
  const retired = (await e.database.query<{ status: string; api_token_session_id: string | null }>(
    "SELECT status,api_token_session_id FROM device_authorizations WHERE user_code=$1", [started.body.user_code])).rows[0];
  assert.deepEqual(retired, { status: "consumed", api_token_session_id: null },
    "the existing ON DELETE SET NULL retirement path is preserved");
  assert.equal((await pollDesktop(e.origin, started.body.device_code)).body.error, "invalid_grant");
  const unbound = await request(e.origin, "/cloud/api/v1/auth/device/start", { method: "POST", body: { client_name: "legacy fixture" } });
  assert.equal((await pollDesktop(e.origin, unbound.body.device_code)).body.error, "invalid_grant");
});

test("HTTP consent cannot use an old cookie after refresh rotates the same session row", async (t) => {
  const e = await setup(t);
  const workspace = (await e.database.query<{ organization_id: string }>(
    "SELECT organization_id FROM workspaces WHERE id=$1", [e.workspaceId])).rows[0]!;
  const browser = await e.database.transaction(tx => e.store.issueBrowserSession(tx, {
    userId: e.ownerId, organizationId: workspace.organization_id, workspaceId: e.workspaceId, label: "Rotation fixture browser" }));
  const started = await request(e.origin, "/cloud/api/v1/auth/device/start", { method: "POST", body: desktopBody });
  const decide = e.store.decideDeviceAuthorization.bind(e.store);
  e.store.decideDeviceAuthorization = async input => {
    // The route authenticated the presented cookie; rotate before the consent lock.
    const refreshed = await e.store.refresh(browser.refreshToken);
    assert.equal(refreshed?.sessionId, browser.sessionId);
    return decide(input);
  };
  const approved = await browserPost(e.origin, APPROVE, { cookie: `agent_relay_session=${browser.accessToken}`,
    body: { action: "approve", user_code: started.body.user_code, desktop_consent: true, desktop_host_name: "fixture-host" } });
  assert.equal(approved.status, 401);
  assert.equal(approved.body.error, "session_revoked");
  assert.equal((await e.store.findDeviceAuthorization(started.body.user_code))!.status, "pending");
});

test("denial, expiry and invalid workspace cannot become Desktop approval", async (t) => {
  const e = await setup(t);
  const cookie = await browserSession(e.origin, e.ownerId, e.workspaceId);
  const started = await request(e.origin, "/cloud/api/v1/auth/device/start", { method: "POST", body: { ...desktopBody, workspace_id: e.otherWorkspaceId } });
  const body = { action: "approve", user_code: started.body.user_code, desktop_consent: true, desktop_host_name: "fixture-host" };
  assert.equal((await browserPost(e.origin, APPROVE, { cookie, body })).status, 403);
  assert.equal((await browserPost(e.origin, APPROVE, { cookie, origin: "https://evil.test", body: { ...body, workspace_id: e.otherWorkspaceId } })).status, 403);
  assert.equal((await browserPost(e.origin, APPROVE, { cookie, body: { ...body, action: "deny", workspace_id: e.otherWorkspaceId } })).status, 200);
  assert.equal((await pollDesktop(e.origin, started.body.device_code)).body.error, "access_denied");
  const expired = await request(e.origin, "/cloud/api/v1/auth/device/start", { method: "POST", body: desktopBody });
  await e.database.query("UPDATE device_authorizations SET expires_at=now()-interval '1 second' WHERE user_code=$1", [expired.body.user_code]);
  assert.equal((await browserPost(e.origin, APPROVE, { cookie, body: { ...body, user_code: expired.body.user_code } })).status, 410);
  assert.equal((await pollDesktop(e.origin, expired.body.device_code)).body.error, "expired_token");
});
