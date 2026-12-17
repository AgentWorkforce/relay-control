import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import YAML from "yaml";
import { createApp } from "../src/app.js";
import { guestRouteAllowed } from "../src/auth/guest-access.js";
import type { SelfhostConfig } from "../src/config.js";
import { hashSecret } from "../src/crypto.js";
import { migrate } from "../src/migrations.js";
import type { SessionShareCheck } from "../src/sessions/share-check.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

// Guests are denied by default (docs/identity.md, "Guests"): no route that only
// asks for membership admits one, unless src/auth/guest-access.ts lists it.

const BOOTSTRAP = "bootstrap-secret-".repeat(3);
const INTROSPECT = "introspect-secret-".repeat(3);

async function setup(t: TestContext) {
  const readerCalls: string[] = [];
  const reader = createServer((incoming, response) => { readerCalls.push(incoming.url!); response.writeHead(500); response.end(); });
  const readerUrl = await listen(reader);
  const database = new PGliteDatabase();
  await migrate(database);
  const config: SelfhostConfig = {
    databaseUrl: "unused", publicBaseUrl: "https://control.test",
    relaycastUrl: "http://relaycast.invalid", relaycastPublicUrl: "https://relay.test",
    relayhistoryUrl: readerUrl, relayhistoryPublicUrl: "https://history.test",
    sessionReadApi: { url: readerUrl, publicUrl: "https://sessions.test", secret: "session-read-secret-".repeat(2) },
    bootstrapToken: BOOTSTRAP, introspectSecret: INTROSPECT, introspectAudiences: ["https://history.test"],
    encryptionKeyring: { active: { id: "test", key: Buffer.alloc(32, 5) } }, internalServiceToken: null,
    port: 3000, host: "127.0.0.1", oauthRedirectUrl: "https://control.test/callback", dashboardUrl: "https://app.test/",
  };
  const store = new ControlPlaneStore(database, config.encryptionKeyring, 0, { tenancy: "multi" });
  const org = await store.createOrganization({ name: "Tenant", ownerEmail: "owner@example.test", ownerName: "Owner" });
  const alpha = await store.createWorkspace({ organizationId: org.id, name: "Alpha", relaycastApiKey: "fake-alpha" });
  const beta = await store.createWorkspace({ organizationId: org.id, name: "Beta", relaycastApiKey: "fake-beta" });
  const person = async (email: string, role: "member" | "guest") =>
    String((await store.putMembership({ organizationId: org.id, email, name: email, role, operator: true })).userId);
  const session = async (userId: string) =>
    (await database.transaction((tx) => store.issueBrowserSession(tx, { userId, organizationId: org.id, workspaceId: alpha.id, label: "test" }))).accessToken;
  const verified: string[] = [];
  const shareCheck: SessionShareCheck = {
    async verify(identity) { verified.push(identity.ownerUserId); return { outcome: "owned_live_readable", attested: identity }; },
    async events(identity) { return { attested: identity, data: { error: false, events: [], nextCursor: null } }; },
  };
  const server = createServer(createApp({ config, store, sessionSharesEnabled: true, shareCheck }));
  const origin = await listen(server);
  t.after(async () => { await close(server); await close(reader); await database.close(); });
  return { database, store, org, alpha, beta, person, session, origin, readerCalls, ownerId: org.owner.id };
}

test("a guest is refused every membership-only route that a member may use", async (t) => {
  const env = await setup(t);
  const member = await env.session(await env.person("member@example.test", "member"));
  const guest = await env.session(await env.person("guest@example.test", "guest"));
  const ws = `/api/v1/workspaces/${env.alpha.id}`;
  const org = `/api/v1/organizations/${env.org.id}`;
  // These answer a member, so the refusal below is the guest's role and nothing else.
  for (const path of [`${org}/memberships`, `${org}/workspaces`, `${ws}/access/me`]) {
    assert.equal((await request(env.origin, path, { token: member })).status, 200, path);
  }
  const routes: [string, string, unknown?][] = [
    ["GET", `${org}/memberships`], ["GET", `${org}/workspaces`], ["GET", `${org}/fleet`],
    ["GET", `${ws}/access/me`], ["GET", `${ws}/resolve`], ["GET", `${ws}/runtime`], ["GET", `${ws}/session-agent-names`],
    ["GET", `${ws}/sessions`], ["GET", `${ws}/session-intel/work-groups`],
    ["POST", `${ws}/session-read/session`, {}], ["POST", `${ws}/session-read/refresh`, { refreshToken: "x" }],
    ["POST", `${ws}/relayhistory/session`, { mode: "read" }],
    ["GET", `${ws}/session-shares`], ["POST", `${ws}/session-shares`, { sessionId: "s", source: "codex" }],
    ["GET", "/api/v1/me/enrollment-keys"], ["POST", "/api/v1/me/enrollment-keys", {}],
  ];
  for (const [method, path, body] of routes) {
    const refused = await request(env.origin, path, { method, token: guest, ...(body ? { body } : {}) });
    assert.equal(refused.status, 403, `${method} ${path}: ${refused.raw}`);
    // The work-groups contract has its own error body ({error: {code}}).
    if (!path.endsWith("/work-groups")) assert.equal(refused.body.error, "guest_forbidden", `${method} ${path}`);
  }
  const mcp = await request(env.origin, "/api/v1/mcp/shared-sessions",
    { method: "POST", token: guest, body: { jsonrpc: "2.0", id: 1, method: "tools/list" } });
  assert.equal(mcp.status, 403, mcp.raw);
  assert.deepEqual(env.readerCalls, [], "nothing reached the session reader");
});

test("no documented workspace or organization read answers a guest", async (t) => {
  const env = await setup(t);
  const guest = await env.session(await env.person("guest@example.test", "guest"));
  const spec = YAML.parse(readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8")) as { paths: Record<string, Record<string, unknown>> };
  const paths = Object.entries(spec.paths).filter(([path, item]) => "get" in item && /^\/api\/v1\/(?:workspaces|organizations)\/\{/.test(path));
  assert(paths.length > 20, `expected the documented routes, got ${paths.length}`);
  for (const [template] of paths) {
    const path = template
      .replace(/^(\/api\/v1\/workspaces\/)\{[^}]+\}/, `$1${env.alpha.id}`)
      .replace(/^(\/api\/v1\/organizations\/)\{[^}]+\}/, `$1${env.org.id}`)
      .replace(/\{[^}]+\}/g, randomUUID());
    for (const prefix of ["", "/cloud"]) {
      const answer = await request(env.origin, prefix + path, { token: guest });
      assert(answer.status >= 400, `${prefix}${template} answered a guest ${answer.status}: ${answer.raw}`);
    }
  }
});

test("a guest reaches their own account, and only the first workspace is named to them", async (t) => {
  const env = await setup(t);
  const guestId = await env.person("guest@example.test", "guest");
  const guest = await env.session(guestId);
  const whoami = await request(env.origin, "/api/v1/auth/whoami", { token: guest });
  assert.equal(whoami.status, 200, whoami.raw);
  assert.equal(whoami.body.currentOrganization.role, "guest");
  assert.equal(whoami.body.workspaceCount, 1);
  assert.deepEqual((await request(env.origin, "/api/v1/organizations", { token: guest })).body.organizations,
    [{ id: env.org.id, name: "Tenant", role: "guest" }]);
  assert.deepEqual((await env.store.memberWorkspaces(guestId)).map((workspace) => workspace.id), [env.alpha.id]);
  assert.equal((await env.store.memberWorkspaces(env.ownerId)).length, 2);
});

test("a guest opens a session shared with them explicitly, and nothing before that", async (t) => {
  const env = await setup(t);
  const owner = await env.session(env.ownerId);
  const guest = await env.session(await env.person("guest@example.test", "guest"));
  assert.deepEqual((await request(env.origin, "/api/v1/session-shares/received", { token: guest })).body.shares ?? [], []);
  const shared = await request(env.origin, `/api/v1/workspaces/${env.alpha.id}/session-shares`,
    { method: "POST", token: owner, body: { sessionId: "one-session", source: "codex" } });
  assert.equal(shared.status, 201, shared.raw);
  const token = JSON.stringify(shared.body).match(/\/cloud\/shared\/([A-Za-z0-9_-]+)/)![1]!;
  const claimed = await request(env.origin, "/api/v1/session-shares/claim", { method: "POST", token: guest, body: { token } });
  assert.equal(claimed.status, 200, claimed.raw);
  const received = `/api/v1/session-shares/received/${claimed.body.received.id}`;
  assert.equal((await request(env.origin, received, { token: guest })).status, 200);
  assert.equal((await request(env.origin, `${received}/events`, { token: guest })).status, 200);
});

test("a guest's token has no scopes at another service; making someone a member restores them", async (t) => {
  const env = await setup(t);
  const guest = await env.session(await env.person("guest@example.test", "guest"));
  const introspect = () => request(env.origin, "/internal/v1/auth/introspect",
    { method: "POST", token: INTROSPECT, body: { token: guest, aud: "https://history.test" } });
  const asGuest = await introspect();
  assert.equal(asGuest.body.active, true, asGuest.raw);
  assert.equal(asGuest.body.role, "guest");
  assert.deepEqual(asGuest.body.scopes, []);
  await env.person("guest@example.test", "member");
  assert((await introspect()).body.scopes.includes("rth:read"));
});

test("making a member a guest ends the shares they created and their grants, at once", async (t) => {
  const env = await setup(t);
  const userId = await env.person("member@example.test", "member");
  const token = await env.session(userId);
  const shares = `/api/v1/workspaces/${env.alpha.id}/session-shares`;
  assert.equal((await request(env.origin, shares, { method: "POST", token, body: { sessionId: "mine", source: "codex" } })).status, 201);
  const minted = await request(env.origin, "/api/v1/me/enrollment-keys", { method: "POST", token, body: { label: "laptop" } });
  assert.equal(minted.status, 201, minted.raw);
  const demoted = await request(env.origin, `/api/v1/organizations/${env.org.id}/memberships`,
    { method: "POST", token: BOOTSTRAP, body: { email: "member@example.test", name: "M", role: "guest" } });
  assert.equal(demoted.status, 200, demoted.raw);
  assert.equal((await request(env.origin, `/api/v1/organizations/${env.org.id}/memberships`, { token })).status, 403);
  assert.equal((await env.database.query("SELECT 1 FROM session_shares WHERE owner_user_id = $1", [userId])).rows.length, 0);
  assert.equal((await env.database.query("SELECT 1 FROM workspace_api_tokens WHERE user_id = $1 AND revoked_at IS NULL", [userId])).rows.length, 0);
  // The default on the store itself: a caller that does not opt in sees no session.
  assert.equal(await env.store.authenticateAccessToken(token), null);
  assert.equal((await env.database.query("SELECT 1 FROM token_sessions WHERE access_token_hash = $1 AND revoked_at IS NULL", [hashSecret(token)])).rows.length, 1);
});

test("the guest allowlist is exact", () => {
  for (const [method, path] of [["GET", "/api/v1/auth/whoami"], ["GET", "/api/v1/organizations"], ["POST", "/api/v1/session-shares/claim"]]) {
    assert.equal(guestRouteAllowed(method!, path!), true, `${method} ${path}`);
  }
  for (const [method, path] of [["POST", "/api/v1/auth/whoami"], ["GET", "/api/v1/organizations/x"], ["GET", "/api/v1/auth/whoami/x"],
    ["GET", "/x/api/v1/auth/whoami"], ["POST", "/api/v1/session-shares/received/x"], ["GET", "/api/v1/new-route"]]) {
    assert.equal(guestRouteAllowed(method!, path!), false, `${method} ${path}`);
  }
});
