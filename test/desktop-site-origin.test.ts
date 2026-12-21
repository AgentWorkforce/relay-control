import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import test from "node:test";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase } from "./support/harness.js";

// The GKE layout: the API host (SELFHOST_PUBLIC_URL) and the dashboard host
// both route /cloud/api here. Agent Relay Desktop requires
// api_url == <its site>/cloud, so every sign-in answer names the configured
// origin the request arrived on, and never an unconfigured Host.

const BOOTSTRAP = "bootstrap-token-that-is-at-least-32-bytes";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const VERIFIER = "desktop-verifier-0123456789abcdefghijklmnopqrstuvwxyz0123456789";
const CHALLENGE = createHash("sha256").update(VERIFIER).digest("base64url");
const API_SITE = "https://api.proof.test";
const DASHBOARD_SITE = "https://proof.test";

type Raw = { status: number; headers: Record<string, string | string[] | undefined>; body: any; text: string };

/** An HTTP request with an explicit Host header (fetch cannot set one). */
function raw(
  origin: string,
  path: string,
  options: {
    host: string;
    method?: string;
    token?: string;
    cookie?: string;
    body?: unknown;
    headers?: Record<string, string | string[]>;
  },
): Promise<Raw> {
  const target = new URL(origin);
  const payload = options.body === undefined ? undefined : JSON.stringify(options.body);
  return new Promise((resolve, reject) => {
    const req = httpRequest({
      hostname: target.hostname,
      port: target.port,
      path,
      method: options.method ?? "GET",
      headers: {
        ...options.headers,
        host: options.host,
        ...(options.token ? { authorization: `Bearer ${options.token}` } : {}),
        ...(options.cookie ? { cookie: options.cookie } : {}),
        ...(payload ? { "content-type": "application/json", "content-length": Buffer.byteLength(payload) } : {}),
      },
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let body: any = null;
        try {
          body = text ? JSON.parse(text) : null;
        } catch {
          body = null;
        }
        resolve({ status: res.statusCode ?? 0, headers: res.headers, body, text });
      });
    });
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function setup(t: test.TestContext, overrides: Partial<SelfhostConfig> = {}) {
  const database = new PGliteDatabase();
  await migrate(database);
  const control = createServer();
  const origin = await listen(control);
  const config: SelfhostConfig = {
    databaseUrl: "unused",
    publicBaseUrl: API_SITE,
    relaycastUrl: "http://relaycast.invalid",
    relaycastPublicUrl: "https://cast.proof.test",
    relayhistoryUrl: "http://relayhistory.invalid",
    relayhistoryPublicUrl: "https://history.proof.test",
    sessionReadApi: { url: "http://relayhistory.invalid", publicUrl: "https://history.proof.test", secret: "session-read-secret-".repeat(2) },
    bootstrapToken: BOOTSTRAP,
    encryptionKeyring: KEYRING,
    internalServiceToken: null,
    oauthRedirectUrl: `${API_SITE}/api/v1/integrations/oauth/callback`,
    dashboardUrl: `${DASHBOARD_SITE}/`,
    port: 0,
    host: "127.0.0.1",
    ...overrides,
  };
  const store = new ControlPlaneStore(database, KEYRING, 0);
  control.on("request", createApp({ config, store }));
  t.after(async () => {
    await close(control);
    await database.close();
  });
  const apiHost = new URL(API_SITE).host;
  const org = await raw(origin, "/api/v1/organizations", {
    host: apiHost,
    method: "POST",
    token: BOOTSTRAP,
    body: { name: "Acme", ownerEmail: "owner@acme.test", ownerName: "Owner" },
  });
  assert.equal(org.status, 201);
  const workspace = await raw(origin, `/api/v1/organizations/${org.body.id}/workspaces`, {
    host: apiHost,
    method: "POST",
    token: BOOTSTRAP,
    body: { name: "Primary", relaycastApiKey: "rk_primary", relaycastWorkspaceId: "rw_primary" },
  });
  assert.equal(workspace.status, 201);
  return { origin, ownerId: org.body.owner.id as string, workspaceId: workspace.body.id as string };
}

async function approve(origin: string, userCode: string, ownerId: string, workspaceId: string) {
  const approved = await raw(origin, "/api/v1/auth/device/approve", {
    host: new URL(API_SITE).host,
    method: "POST",
    token: BOOTSTRAP,
    body: { action: "approve", user_code: userCode, user_id: ownerId, workspace_id: workspaceId },
  });
  assert.equal(approved.status, 200);
}

/** A browser session on `host` through /login, approved by the bootstrap bearer. */
async function browserSession(origin: string, host: string, ownerId: string, workspaceId: string) {
  const login = await raw(origin, "/login", { host });
  const code = login.text.match(/<code>([A-Z0-9]{4}-[A-Z0-9]{4})<\/code>/)?.[1];
  assert(code);
  const setCookie = login.headers["set-cookie"];
  const deviceCookie = (Array.isArray(setCookie) ? setCookie[0]! : String(setCookie)).split(";")[0]!;
  await approve(origin, code, ownerId, workspaceId);
  const poll = await raw(origin, "/login/poll", { host, method: "POST", cookie: deviceCookie });
  assert.equal(poll.status, 200);
  const cookies = poll.headers["set-cookie"];
  const session = (Array.isArray(cookies) ? cookies : [String(cookies)])
    .map((value) => value.match(/agent_relay_session=[^;]+/)?.[0])
    .find(Boolean);
  assert(session);
  return session;
}

function loginPath(): string {
  const params = new URLSearchParams({
    redirect_uri: "http://127.0.0.1:5123/callback/STATE1",
    state: "STATE1",
    client: "desktop",
    workspace_selection: "desktop",
    code_challenge: CHALLENGE,
    code_challenge_method: "S256",
  });
  return `/cloud/api/v1/cli/login?${params}`;
}

for (const site of [DASHBOARD_SITE, API_SITE]) {
  test(`a Desktop signing in through ${site} gets api_url ${site}/cloud (browser flow)`, async (t) => {
    const { origin, ownerId, workspaceId } = await setup(t);
    const host = new URL(site).host;
    const session = await browserSession(origin, host, ownerId, workspaceId);
    const handoff = await raw(origin, loginPath(), { host, cookie: session });
    assert.equal(handoff.status, 307);
    const callback = new URL(String(handoff.headers.location));
    assert.equal(callback.searchParams.get("state"), "STATE1");
    assert.equal(callback.searchParams.get("api_url"), `${site}/cloud`);

    const exchanged = await raw(origin, "/cloud/api/v1/auth/desktop/session", {
      host,
      method: "POST",
      token: callback.searchParams.get("access_token")!,
      body: { codeVerifier: VERIFIER },
    });
    assert.equal(exchanged.status, 200);
    assert.equal(exchanged.body.apiUrl, `${site}/cloud`);

    const refreshed = await raw(origin, "/cloud/api/v1/auth/token/refresh", {
      host,
      method: "POST",
      body: { refreshToken: exchanged.body.refreshToken },
    });
    assert.equal(refreshed.status, 200);
    assert.equal(refreshed.body.apiUrl, `${site}/cloud`);
  });

  test(`a Desktop signing in through ${site} gets verification_uri and api_url on ${site} (device flow)`, async (t) => {
    const { origin, ownerId, workspaceId } = await setup(t);
    const host = new URL(site).host;
    const started = await raw(origin, "/cloud/api/v1/auth/device/start", {
      host,
      method: "POST",
      body: { client_name: "Agent Relay Desktop" },
    });
    assert.equal(started.status, 201);
    assert.equal(started.body.verification_uri, `${site}/cloud/api/v1/auth/device/approve`);
    assert(String(started.body.verification_uri_complete).startsWith(`${site}/cloud/api/v1/auth/device/approve?user_code=`));
    await approve(origin, started.body.user_code, ownerId, workspaceId);
    const tokens = await raw(origin, "/cloud/api/v1/auth/device/token", {
      host,
      method: "POST",
      body: { device_code: started.body.device_code },
    });
    assert.equal(tokens.status, 200);
    assert.equal(tokens.body.api_url, `${site}/cloud`);
  });
}

test("an unconfigured Host header falls back to SELFHOST_PUBLIC_URL, never the Host", async (t) => {
  const { origin, ownerId, workspaceId } = await setup(t);
  const started = await raw(origin, "/cloud/api/v1/auth/device/start", {
    host: "evil.example",
    method: "POST",
    body: { client_name: "Agent Relay Desktop" },
  });
  assert.equal(started.status, 201);
  assert.equal(started.body.verification_uri, `${API_SITE}/cloud/api/v1/auth/device/approve`);
  await approve(origin, started.body.user_code, ownerId, workspaceId);
  const tokens = await raw(origin, "/cloud/api/v1/auth/device/token", {
    host: "evil.example",
    method: "POST",
    body: { device_code: started.body.device_code },
  });
  assert.equal(tokens.status, 200);
  assert.equal(tokens.body.api_url, `${API_SITE}/cloud`);
  assert(!tokens.text.includes("evil.example"));
});

// SELFHOST_ROUTED_SITE_URL: an edge router on a third site origin forwards
// <site>/cloud/... here, so the request carries this service's own Host and
// the router's x-original-host. Only the Desktop/CLI API answers follow it,
// and only for one header value equal to the configured origin's host.
const ROUTED_SITE = "https://site.proof.test";
const ROUTED = { routedSiteOrigin: ROUTED_SITE };
const ROUTER = { "x-original-host": new URL(ROUTED_SITE).host };

type SignIn = {
  callbackApiUrl: string | null;
  exchangeApiUrl: unknown;
  refreshApiUrl: unknown;
  verificationUri: unknown;
  verificationUriComplete: unknown;
  deviceApiUrl: unknown;
  /** The device flow's session (cli:auth). */
  accessToken: string;
  /** The browser flow's exchanged Desktop session (desktop:workspaces). */
  desktopAccessToken: string;
  /** Every answer's headers and body, for "never echoed" checks. */
  seen: string;
};

/** Both Desktop sign-in flows and a refresh on `host`, each answer request carrying `headers`. */
async function signIn(
  origin: string,
  ownerId: string,
  workspaceId: string,
  host: string,
  headers: Record<string, string | string[]> = {},
): Promise<SignIn> {
  const session = await browserSession(origin, host, ownerId, workspaceId);
  const handoff = await raw(origin, loginPath(), { host, cookie: session, headers });
  assert.equal(handoff.status, 307);
  const callback = new URL(String(handoff.headers.location));
  // The redirect target is the stored loopback URI whatever the header says.
  assert.equal(`${callback.origin}${callback.pathname}`, "http://127.0.0.1:5123/callback/STATE1");
  const exchanged = await raw(origin, "/cloud/api/v1/auth/desktop/session", {
    host,
    method: "POST",
    token: callback.searchParams.get("access_token")!,
    body: { codeVerifier: VERIFIER },
    headers,
  });
  assert.equal(exchanged.status, 200);
  const refreshed = await raw(origin, "/cloud/api/v1/auth/token/refresh", {
    host,
    method: "POST",
    body: { refreshToken: exchanged.body.refreshToken },
    headers,
  });
  assert.equal(refreshed.status, 200);
  const started = await raw(origin, "/cloud/api/v1/auth/device/start", {
    host,
    method: "POST",
    body: { client_name: "Agent Relay Desktop" },
    headers,
  });
  assert.equal(started.status, 201);
  await approve(origin, started.body.user_code, ownerId, workspaceId);
  const tokens = await raw(origin, "/cloud/api/v1/auth/device/token", {
    host,
    method: "POST",
    body: { device_code: started.body.device_code },
    headers,
  });
  assert.equal(tokens.status, 200);
  return {
    callbackApiUrl: callback.searchParams.get("api_url"),
    exchangeApiUrl: exchanged.body.apiUrl,
    refreshApiUrl: refreshed.body.apiUrl,
    verificationUri: started.body.verification_uri,
    verificationUriComplete: started.body.verification_uri_complete,
    deviceApiUrl: tokens.body.api_url,
    accessToken: tokens.body.access_token,
    // The refresh above rotated the exchanged pair; this is the live one.
    desktopAccessToken: refreshed.body.accessToken,
    seen: [handoff, exchanged, refreshed, started, tokens]
      .map((answer) => `${JSON.stringify(answer.headers)}\n${answer.text}`)
      .join("\n"),
  };
}

function assertAnswersName(answers: SignIn, site: string, label: string) {
  assert.equal(answers.callbackApiUrl, `${site}/cloud`, label);
  assert.equal(answers.exchangeApiUrl, `${site}/cloud`, label);
  assert.equal(answers.refreshApiUrl, `${site}/cloud`, label);
  assert.equal(answers.verificationUri, `${site}/cloud/api/v1/auth/device/approve`, label);
  assert(String(answers.verificationUriComplete).startsWith(`${site}/cloud/api/v1/auth/device/approve?user_code=`), label);
  assert.equal(answers.deviceApiUrl, `${site}/cloud`, label);
}

test("a Desktop signing in through the edge router gets the routed site in every sign-in answer", async (t) => {
  const { origin, ownerId, workspaceId } = await setup(t, ROUTED);
  const answers = await signIn(origin, ownerId, workspaceId, new URL(API_SITE).host, ROUTER);
  assertAnswersName(answers, ROUTED_SITE, "through the router");
});

for (const site of [DASHBOARD_SITE, API_SITE]) {
  test(`with a routed site configured, a Desktop signing in directly through ${site} still gets ${site}`, async (t) => {
    const { origin, ownerId, workspaceId } = await setup(t, ROUTED);
    const answers = await signIn(origin, ownerId, workspaceId, new URL(site).host);
    assertAnswersName(answers, site, "no header");
    assert(!answers.seen.includes("site.proof.test"));
  });
}

test("only one x-original-host value equal to the routed host selects it, and the header is never echoed", async (t) => {
  const { origin, ownerId, workspaceId } = await setup(t, ROUTED);
  const host = new URL(API_SITE).host;
  const matching = await signIn(origin, ownerId, workspaceId, host, { "x-original-host": "  SITE.Proof.TEST  " });
  assertAnswersName(matching, ROUTED_SITE, "case variant with spaces");
  for (const value of [
    "evil.example",
    "site.proof.test, evil.example",
    ["site.proof.test", "evil.example"],
    ["site.proof.test", "site.proof.test"],
  ]) {
    const label = JSON.stringify(value);
    const answers = await signIn(origin, ownerId, workspaceId, host, { "x-original-host": value });
    assertAnswersName(answers, API_SITE, label);
    assert(!answers.seen.includes("evil.example"), label);
  }
});

test("without a routed site configured, x-original-host changes nothing", async (t) => {
  const { origin, ownerId, workspaceId } = await setup(t);
  const answers = await signIn(origin, ownerId, workspaceId, new URL(API_SITE).host, ROUTER);
  assertAnswersName(answers, API_SITE, "routed site unset");
  assert(!answers.seen.includes("site.proof.test"));
});

test("the MCP endpoint URL keeps the Host-selected origin through the edge router", async (t) => {
  const { origin, ownerId, workspaceId } = await setup(t, ROUTED);
  const host = new URL(API_SITE).host;
  const { accessToken } = await signIn(origin, ownerId, workspaceId, host, ROUTER);
  const described = await raw(origin, "/api/v1/mcp/shared-sessions", {
    host,
    method: "POST",
    token: accessToken,
    headers: { ...ROUTER, accept: "application/json, text/event-stream" },
    body: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "describe_capabilities", arguments: {} } },
  });
  assert.equal(described.status, 200);
  assert.equal(described.body.result.structuredContent.endpoint.url, `${API_SITE}/api/v1/mcp/shared-sessions`);
  assert(!described.text.includes("site.proof.test"));
});

test("a Desktop workspace switch through the edge router gets the routed site, and the Host-selected site without the header", async (t) => {
  const { origin, ownerId, workspaceId } = await setup(t, ROUTED);
  const host = new URL(API_SITE).host;
  // Each switch answers with a fresh pair and retires the one that asked.
  let { desktopAccessToken: token } = await signIn(origin, ownerId, workspaceId, host);
  for (const [headers, site] of [[ROUTER, ROUTED_SITE], [{}, API_SITE]] as const) {
    const switched = await raw(origin, "/cloud/api/v1/auth/desktop/workspaces", {
      host,
      method: "POST",
      token,
      body: { workspaceId },
      headers,
    });
    assert.equal(switched.status, 200, switched.text);
    assert.equal(switched.body.apiUrl, `${site}/cloud`);
    token = switched.body.accessToken;
  }
});

test("an enrollment key exchange through the edge router gets the routed site, and the Host-selected site without the header", async (t) => {
  const { origin, ownerId, workspaceId } = await setup(t, ROUTED);
  const host = new URL(API_SITE).host;
  // Member self-mint from the owner's device session: a single-use sh_ek_ key per exchange.
  const { accessToken } = await signIn(origin, ownerId, workspaceId, host);
  for (const [headers, site] of [[ROUTER, ROUTED_SITE], [{}, API_SITE]] as const) {
    const minted = await raw(origin, "/api/v1/me/enrollment-keys", { host, method: "POST", token: accessToken, body: {} });
    assert.equal(minted.status, 201, minted.text);
    const exchanged = await raw(origin, "/api/v1/auth/enrollment/token", {
      host,
      method: "POST",
      body: { enrollment_key: minted.body.accessToken, client_name: "Agent Relay Desktop", desktop_host_name: "build-01" },
      headers,
    });
    assert.equal(exchanged.status, 200, exchanged.text);
    assert.equal(exchanged.body.api_url, `${site}/cloud`);
  }
});


test("routed iOS consent uses the dashboard origin and redirects older API links before cookie checks", async t => {
  const { origin, ownerId, workspaceId } = await setup(t, ROUTED);
  const host = new URL(DASHBOARD_SITE).host;
  const browser = await browserSession(origin, host, ownerId, workspaceId);
  const challenge = createHash("sha256").update("v".repeat(43)).digest("base64url");
  const started = await raw(origin, "/cloud/api/v1/auth/device/start", { host: new URL(API_SITE).host, method: "POST",
    headers: ROUTER,
    body: { client_kind: "ios_native", code_challenge: challenge, code_challenge_method: "S256" } });
  const verification = new URL(started.body.verification_uri_complete);
  assert.equal(verification.origin, DASHBOARD_SITE);
  const path = verification.pathname + verification.search;
  const redirected = await raw(origin, path, { host: new URL(API_SITE).host, headers: ROUTER });
  assert.equal(redirected.status, 303, redirected.text);
  const destination = new URL(String(redirected.headers.location));
  assert.equal(destination.origin + destination.pathname, verification.origin + verification.pathname);
  assert.deepEqual(Object.fromEntries(destination.searchParams), Object.fromEntries(verification.searchParams));
  const page = await raw(origin, path, { host, cookie: browser });
  assert.equal(page.status, 200, page.text);
  assert.match(page.text, /Approve workspace and Owner Inbox access/);
  const approved = await raw(origin, verification.pathname, { host, method: "POST", cookie: browser,
    headers: { origin: DASHBOARD_SITE },
    body: { action: "approve_ios_native", user_code: started.body.user_code, workspace_id: workspaceId } });
  assert.equal(approved.status, 200, approved.text);
});
