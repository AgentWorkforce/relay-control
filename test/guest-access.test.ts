import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import YAML from "yaml";
import { ApiTokenStore, type CreateApiTokenInput } from "../src/admin/api-tokens.js";
import { createApp } from "../src/app.js";
import { guestRouteAllowed } from "../src/auth/guest-access.js";
import type { SelfhostConfig } from "../src/config.js";
import { ConnectError, ConnectStore } from "../src/connect/store.js";
import { WorkspaceGroupDirectory } from "../src/group-directory/store.js";
import { isMember } from "../src/messaging/identity.js";
import { migrate } from "../src/migrations.js";
import type { SessionShareCheck } from "../src/sessions/share-check.js";
import { SessionShareStore, ShareOwnerGone } from "../src/sessions/share-store.js";
import { ControlPlaneStore } from "../src/store.js";
import { setWorkspaceAudienceSettings, syncTeamDirectory, teamGroupsFor } from "../src/teams/directory-sync.js";
import { OrganizationTeams } from "../src/teams/store.js";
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
  const hooks: { duringShareCheck?: () => Promise<unknown> } = {};
  const shareCheck: SessionShareCheck = {
    async verify(identity) { verified.push(identity.ownerUserId); await hooks.duringShareCheck?.(); return { outcome: "owned_live_readable", attested: identity }; },
    async events(identity) { return { attested: identity, data: { error: false, events: [], nextCursor: null } }; },
  };
  const server = createServer(createApp({ config, store, sessionSharesEnabled: true, shareCheck }));
  const origin = await listen(server);
  t.after(async () => { await close(server); await close(reader); await database.close(); });
  return { hooks, database, store, org, alpha, beta, person, session, origin, readerCalls, ownerId: org.owner.id };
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
  assert.equal((await request(env.origin, `/api/v1/organizations/${env.org.id}/memberships`, { token })).status, 401);
  assert.equal((await env.database.query("SELECT 1 FROM session_shares WHERE owner_user_id = $1", [userId])).rows.length, 0);
  assert.equal((await env.database.query("SELECT 1 FROM workspace_api_tokens WHERE user_id = $1 AND revoked_at IS NULL", [userId])).rows.length, 0);
  // Signed out everywhere, as on removal; they sign in again as a guest, and
  // a caller of the store that does not opt in sees no session.
  assert.equal((await env.database.query("SELECT 1 FROM token_sessions WHERE user_id = $1", [userId])).rows.length, 0);
  const again = await env.session(userId);
  assert.equal((await request(env.origin, "/api/v1/auth/whoami", { token: again })).status, 200);
  assert.equal(await env.store.authenticateAccessToken(again), null);
});

test("making a member a guest ends what is not checked by their sign-in", async (t) => {
  const env = await setup(t);
  const userId = await env.person("member@example.test", "member");
  const scope = { organizationId: env.org.id, workspaceId: env.alpha.id, userId };
  const joined = async () => (await env.database.query<{ at: string }>(
    "SELECT created_at::text AS at FROM organization_memberships WHERE user_id = $1", [userId])).rows[0]!.at;
  const before = await joined();
  const rooms = new ConnectStore(env.database);
  const room = await rooms.create({ ...scope, binding: "host-binding", task: "Room", name: "host", minutes: 60, origin: "https://app.test/" });
  await rooms.status(room.connect_id, { binding: "host-binding" });
  await env.store.claimNode({ ...scope, relaycastWorkspaceId: "rw_alpha", nodeId: "node-1", nodeName: "laptop" });
  const directory = new WorkspaceGroupDirectory(env.database, env.alpha.id);
  await directory.enable();
  const group = await directory.createGroup();
  await directory.addMembers(group, [userId]);
  assert.equal((await directory.snapshot()).members.length, 1);

  await env.person("member@example.test", "guest");

  assert.equal(await joined(), before, "the join date is kept");
  for (const call of [() => rooms.status(room.connect_id, { binding: "host-binding" }), () => rooms.inbox(room.connect_id, { binding: "host-binding" }),
    () => rooms.send(room.connect_id, { binding: "host-binding" }, "still here"), () => rooms.extend(room.connect_id, { binding: "host-binding" }, 5),
    () => rooms.create({ ...scope, binding: "new", task: "Room", name: "host", minutes: 60, origin: "https://app.test/" })]) {
    await assert.rejects(call, ConnectError);
  }
  assert.equal((await env.database.query("SELECT 1 FROM fleet_node_owners WHERE user_id = $1", [userId])).rows.length, 0);
  await assert.rejects(env.store.claimNode({ ...scope, relaycastWorkspaceId: "rw_alpha", nodeId: "node-1", nodeName: "laptop" }), /active member/);
  assert.deepEqual((await directory.snapshot()).members, []);
  await assert.rejects(directory.addMembers(group, [userId]), /member of this workspace/);
});

test("making a member a guest removes them from manual and team groups in every workspace, and a later member starts with none", async (t) => {
  const env = await setup(t);
  const userId = await env.person("member@example.test", "member");
  const actor = { kind: "bootstrap" } as const;
  const teams = new OrganizationTeams(env.database);
  const design = await teams.create({ organizationId: env.org.id, name: "Design", actor });
  await teams.assign({ organizationId: env.org.id, teamId: design.id, userId, actor });
  const alpha = new WorkspaceGroupDirectory(env.database, env.alpha.id);
  const beta = new WorkspaceGroupDirectory(env.database, env.beta.id);
  await setWorkspaceAudienceSettings(env.database, env.alpha.id, { teamSync: true });
  const synced = await syncTeamDirectory(env.database, env.alpha.id);
  const teamGroup = (await teamGroupsFor(env.database, env.alpha.id)).get(design.id)!;
  const founders = await alpha.createNamedGroup("Founders", [userId]);
  const betaFounders = await beta.createNamedGroup("Founders", [userId]);
  const refs = async (directory: WorkspaceGroupDirectory) =>
    (await directory.snapshot()).members.find((m) => m.userId === userId)?.groupRefs ?? null;
  assert.deepEqual(await refs(alpha), [founders.id, teamGroup, synced.memberGroupId!].sort());
  assert.deepEqual(await refs(beta), [betaFounders.id]);
  const versions = async () => Object.fromEntries((await env.database.query<{ workspace_id: string; version: string }>(
    "SELECT workspace_id, version FROM workspace_directory_heads")).rows.map((row) => [row.workspace_id, Number(row.version)]));
  const before = await versions();
  const rows = async () => (await env.database.query(
    "SELECT 1 FROM workspace_directory_members WHERE user_id = $1 UNION ALL SELECT 1 FROM workspace_directory_assignments WHERE user_id = $1",
    [userId])).rows.length;

  const demoted = await request(env.origin, `/api/v1/organizations/${env.org.id}/memberships`,
    { method: "POST", token: BOOTSTRAP, body: { email: "member@example.test", name: "M", role: "guest" } });
  assert.equal(demoted.status, 200, demoted.raw);

  assert.equal(await rows(), 0);
  const after = await versions();
  assert.ok(after[env.alpha.id]! > before[env.alpha.id]!, "alpha's directory version advances");
  assert.ok(after[env.beta.id]! > before[env.beta.id]!, "beta's directory version advances");
  assert.equal(await refs(alpha), null);
  assert.equal(await refs(beta), null);
  await syncTeamDirectory(env.database, env.alpha.id);
  assert.equal(await refs(alpha), null, "team sync does not enroll the guest");
  assert.deepEqual(await alpha.listMembers(founders.id), []);

  // Made a member again: no group comes back on its own. Team sync enrolls them
  // as an internal member only (their team assignment ended with the demotion),
  // and an administrator re-adds them to a manual group.
  const promoted = await request(env.origin, `/api/v1/organizations/${env.org.id}/memberships`,
    { method: "POST", token: BOOTSTRAP, body: { email: "member@example.test", name: "M", role: "member" } });
  assert.equal(promoted.status, 200, promoted.raw);
  assert.equal(await rows(), 0);
  assert.equal(await refs(beta), null);
  await syncTeamDirectory(env.database, env.alpha.id);
  assert.deepEqual(await refs(alpha), [synced.memberGroupId!]);
  await alpha.addMembers(founders.id, [userId]);
  assert.deepEqual(await refs(alpha), [founders.id, synced.memberGroupId!].sort());
});

test("a snapshot never publishes a guest, and removing a stray guest row advances the version", async (t) => {
  const env = await setup(t);
  const userId = await env.person("member@example.test", "member");
  const directory = new WorkspaceGroupDirectory(env.database, env.alpha.id);
  const founders = await directory.createNamedGroup("Founders", [userId]);
  const first = await directory.snapshot();
  assert.deepEqual(first.members.map((m) => m.userId), [userId]);
  // A row that slipped past every write path: the role changes with no directory write.
  await env.database.query("UPDATE organization_memberships SET role = 'guest' WHERE organization_id = $1 AND user_id = $2", [env.org.id, userId]);
  const second = await directory.snapshot();
  assert.deepEqual(second.members, []);
  assert.ok(second.directoryVersion > first.directoryVersion, "different content is never published at the same version");
  assert.deepEqual(await directory.snapshot(), second, "and the next read is byte-stable");
  assert.deepEqual(await directory.listMembers(founders.id), []);
  assert.equal((await env.database.query("SELECT 1 FROM workspace_directory_members WHERE user_id = $1", [userId])).rows.length, 0);
  // No write path enrolls a guest.
  await assert.rejects(directory.setMemberGroups(userId, [founders.id]), /guest/);
  await assert.rejects(directory.addMembers(founders.id, [userId]), /member of this workspace/);
  assert.deepEqual((await directory.snapshot()).members, []);
});

test("a request already past sign-in cannot create a grant for someone who has become a guest", async (t) => {
  const env = await setup(t);
  const userId = await env.person("guest@example.test", "guest");
  assert.equal(await isMember(env.database, env.org.id, userId), false);
  assert.equal(await env.store.workspaceForUser(env.alpha.id, userId), null);
  assert.equal(await env.store.workspaceMembershipForUser(env.alpha.id, userId), null);
  await assert.rejects(new SessionShareStore(env.database).create({ ownerUserId: userId, ownerOrganizationId: env.org.id,
    ownerWorkspaceId: env.alpha.id, sessionId: "late", source: "codex", expiresInDays: 1, preview: true }), ShareOwnerGone);
  await assert.rejects(new ApiTokenStore(env.database).create({ organizationId: env.org.id, workspaceId: env.alpha.id,
    purpose: "desktop-enrollment", email: "guest@example.test", label: "laptop", actor: { kind: "user", userId: env.ownerId } } as CreateApiTokenInput),
  { status: 409, code: "guest_not_allowed" });
});

test("sessions shared with a member stay readable when they become a guest, whichever workspace they used", async (t) => {
  const env = await setup(t);
  const userId = await env.person("member@example.test", "member");
  const sessionIn = async (workspaceId: string) => (await env.database.transaction((tx) =>
    env.store.issueBrowserSession(tx, { userId, organizationId: env.org.id, workspaceId, label: "test" })));
  const shared = await request(env.origin, `/api/v1/workspaces/${env.alpha.id}/session-shares`,
    { method: "POST", token: await env.session(env.ownerId), body: { sessionId: "one-session", source: "codex" } });
  const token = JSON.stringify(shared.body).match(/\/cloud\/shared\/([A-Za-z0-9_-]+)/)![1]!;
  const claimed = await request(env.origin, "/api/v1/session-shares/claim",
    { method: "POST", token: (await sessionIn(env.beta.id)).accessToken, body: { token } });
  assert.equal(claimed.status, 200, claimed.raw);

  await env.person("member@example.test", "guest");
  const guest = await sessionIn(env.alpha.id);
  assert.equal((await request(env.origin, `/api/v1/session-shares/received/${claimed.body.received.id}`, { token: guest.accessToken })).status, 200);
  // And they cannot switch to a workspace they are not told about.
  const sessionId = (await env.store.authenticateAccessToken(guest.accessToken, { allowGuest: true }))!.sessionId;
  assert.equal(await env.store.switchAccountSession({ sessionId, userId, workspaceId: env.beta.id }), null);
});

test("becoming a guest moves saved shares once; setting guest again does not bring back one they removed", async (t) => {
  const env = await setup(t);
  const userId = await env.person("member@example.test", "member");
  const sessionIn = async (workspaceId: string) => (await env.database.transaction((tx) =>
    env.store.issueBrowserSession(tx, { userId, organizationId: env.org.id, workspaceId, label: "test" }))).accessToken;
  const shared = await request(env.origin, `/api/v1/workspaces/${env.alpha.id}/session-shares`,
    { method: "POST", token: await env.session(env.ownerId), body: { sessionId: "one-session", source: "codex" } });
  const token = JSON.stringify(shared.body).match(/\/cloud\/shared\/([A-Za-z0-9_-]+)/)![1]!;
  const claimed = await request(env.origin, "/api/v1/session-shares/claim",
    { method: "POST", token: await sessionIn(env.beta.id), body: { token } });
  assert.equal(claimed.status, 200, claimed.raw);
  const shareId = String(claimed.body.received.id);
  const shares = new SessionShareStore(env.database);

  await env.person("member@example.test", "guest");
  // One row, so the sharer sees one name.
  assert.deepEqual((await shares.savedBy(shareId)).map((row) => row.userId), [userId]);
  assert.deepEqual((await shares.createdListExtras([shareId])).savedBy.get(shareId)?.map((row) => row.userId), [userId]);

  const guest = await sessionIn(env.alpha.id);
  const removed = await request(env.origin, `/api/v1/session-shares/received/${shareId}`, { method: "DELETE", token: guest });
  assert.ok(removed.status < 300, removed.raw);
  await env.person("member@example.test", "guest");
  assert.deepEqual((await request(env.origin, "/api/v1/session-shares/received", { token: guest })).body.shares, []);
  assert.deepEqual(await shares.savedBy(shareId), []);
});

test("a share link being created while its owner becomes a guest is not created", async (t) => {
  const env = await setup(t);
  const token = await env.session(await env.person("member@example.test", "member"));
  env.hooks.duringShareCheck = () => env.person("member@example.test", "guest");
  const created = await request(env.origin, `/api/v1/workspaces/${env.alpha.id}/session-shares`,
    { method: "POST", token, body: { sessionId: "mine", source: "codex" } });
  assert(created.status >= 400, created.raw);
  assert.doesNotMatch(created.raw, /\/cloud\/shared\//);
  assert.equal((await env.database.query("SELECT 1 FROM session_shares")).rows.length, 0);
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
