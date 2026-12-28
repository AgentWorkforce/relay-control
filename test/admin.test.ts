import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";
import test from "node:test";
import { parse as parseYaml } from "yaml";
import { createApp } from "../src/app.js";
import { createAdminModule } from "../src/admin/routes.js";
import { publishWorkspaceDirectory } from "../src/sessions/group-share.js";
import { renewWorkspaceDirectories } from "../src/sessions/directory-renewal.js";
import type { WorkspaceDirectory } from "../src/group-directory/store.js";
import {
  DEFAULT_PROVIDERS,
  ProviderTokenError,
  type OAuthProvider,
  type ProviderDefinition,
} from "../src/admin/providers.js";
import { maskValue, envKeyReachesRuntime } from "../src/admin/env-policy.js";
import type { SelfhostConfig } from "../src/config.js";
import { loadConfig, loadOperatorOAuthApps } from "../src/config.js";
import { decryptSecret, encryptSecret } from "../src/crypto.js";
import type { FetchLike } from "../src/admin/connections.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";
import { WorkspaceGroupDirectory } from "../src/group-directory/store.js";

const BOOTSTRAP = "bootstrap-token-that-is-at-least-32-bytes";
const SERVICE = "internal-service-token-that-is-at-least-32-bytes";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 9) } };

type MockOAuth = {
  origin: string;
  server: Server;
  tokenRequests: Array<Record<string, string>>;
  nextRefreshError: string | null;
  issued: number;
};

/** Minimal RFC 6749 + PKCE authorization server. */
async function startMockOAuth(): Promise<MockOAuth> {
  const codes = new Map<string, { challenge: string | null; redirectUri: string }>();
  const mock: MockOAuth = {
    origin: "",
    server: createServer(),
    tokenRequests: [],
    nextRefreshError: null,
    issued: 0,
  };
  mock.server.on("request", async (req, res) => {
    const url = new URL(req.url!, mock.origin);
    if (url.pathname === "/authorize") {
      if (url.searchParams.get("client_id") !== "mock-client") {
        res.writeHead(400).end("bad client");
        return;
      }
      const code = `code-${codes.size + 1}`;
      codes.set(code, {
        challenge: url.searchParams.get("code_challenge"),
        redirectUri: url.searchParams.get("redirect_uri")!,
      });
      const back = new URL(url.searchParams.get("redirect_uri")!);
      back.searchParams.set("code", code);
      back.searchParams.set("state", url.searchParams.get("state")!);
      res.writeHead(302, { location: back.toString() }).end();
      return;
    }
    if (url.pathname === "/token" && req.method === "POST") {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const params = Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString()));
      mock.tokenRequests.push(params);
      res.setHeader("content-type", "application/json");
      if (params.client_id !== "mock-client" || params.client_secret !== "mock-secret-value-123") {
        res.writeHead(401).end(JSON.stringify({ error: "invalid_client" }));
        return;
      }
      if (params.grant_type === "authorization_code") {
        const issued = codes.get(params.code!);
        codes.delete(params.code!);
        const verifierOk = issued?.challenge
          ? createHash("sha256").update(params.code_verifier ?? "").digest("base64url") === issued.challenge
          : true;
        if (!issued || !verifierOk || issued.redirectUri !== params.redirect_uri) {
          res.writeHead(400).end(JSON.stringify({ error: "invalid_grant" }));
          return;
        }
      } else if (params.grant_type === "refresh_token") {
        if (mock.nextRefreshError) {
          const error = mock.nextRefreshError;
          mock.nextRefreshError = null;
          res.writeHead(400).end(JSON.stringify({ error }));
          return;
        }
        if (params.refresh_token !== `rt-${mock.issued}`) {
          res.writeHead(400).end(JSON.stringify({ error: "invalid_grant" }));
          return;
        }
      } else {
        res.writeHead(400).end(JSON.stringify({ error: "unsupported_grant_type" }));
        return;
      }
      mock.issued += 1;
      res.end(JSON.stringify({
        access_token: `at-${mock.issued}-secret-access`,
        refresh_token: `rt-${mock.issued}`,
        token_type: "bearer",
        expires_in: 3600,
        scope: "read write",
      }));
      return;
    }
    res.writeHead(404).end();
  });
  mock.origin = await listen(mock.server);
  return mock;
}

function mockProvider(origin: string): OAuthProvider {
  return {
    id: "mockhub",
    displayName: "MockHub",
    description: "Test provider",
    configKey: "mockhub-relay",
    vfsRoot: "/mockhub",
    categories: ["test"],
    docs: "https://docs.mockhub.test",
    envName: "MOCKHUB",
    authMode: "oauth2",
    authorizeUrl: `${origin}/authorize`,
    tokenUrl: `${origin}/token`,
    defaultScopes: ["read", "write"],
    scopeSeparator: " ",
    clientAuth: "body",
    tokenBody: "form",
    pkce: true,
    appSetupUrl: "https://mockhub.test/apps",
  };
}

async function deviceToken(
  origin: string,
  userId: string,
  workspaceId: string,
): Promise<string> {
  const started = await request(origin, "/api/v1/auth/device/start", { method: "POST", body: {} });
  const approved = await request(origin, "/api/v1/auth/device/approve", {
    method: "POST",
    token: BOOTSTRAP,
    body: { action: "approve", user_code: started.body.user_code, user_id: userId, workspace_id: workspaceId },
  });
  assert.equal(approved.status, 200);
  const issued = await request(origin, "/api/v1/auth/device/token", {
    method: "POST",
    body: { device_code: started.body.device_code },
  });
  assert.equal(issued.status, 200);
  return issued.body.access_token as string;
}

async function setup(t: test.TestContext, extra: Partial<SelfhostConfig> = {}, fetchImpl?: FetchLike) {
  const mock = await startMockOAuth();
  const database = new PGliteDatabase();
  await migrate(database);
  let controlOrigin = "";
  const providers: ProviderDefinition[] = [...DEFAULT_PROVIDERS, mockProvider(mock.origin)];
  const control = createServer();
  controlOrigin = await listen(control);
  const config: SelfhostConfig = {
    databaseUrl: "unused",
    publicBaseUrl: controlOrigin,
    relaycastUrl: "http://relaycast.invalid",
    relaycastPublicUrl: "https://relaycast.selfhosted.company",
    relayhistoryUrl: "http://relayhistory.invalid",
    relayhistoryPublicUrl: "https://history.selfhosted.company",
    sessionReadApi: { url: "http://relayhistory.invalid", publicUrl: "https://history.selfhosted.company", secret: "session-read-secret-".repeat(2) },
    bootstrapToken: BOOTSTRAP,
    encryptionKeyring: KEYRING,
    internalServiceToken: SERVICE,
    oauthRedirectUrl: `${controlOrigin}/api/v1/integrations/oauth/callback`,
    dashboardUrl: `${controlOrigin}/dashboard/`,
    port: 0,
    host: "127.0.0.1",
    ...extra,
  };
  const store = new ControlPlaneStore(database, KEYRING, 0);
  const admin = createAdminModule({ flowMembership:(workspaceId,userId)=>store.workspaceMembershipForUser(workspaceId,userId), config, database, keyring: KEYRING, providers, ...(fetchImpl ? {fetchImpl} : {}) });
  control.on("request", createApp({ config, store, admin }));
  t.after(async () => {
    await close(control);
    await close(mock.server);
    await database.close();
  });

  const org = await request(controlOrigin, "/api/v1/organizations", {
    method: "POST",
    token: BOOTSTRAP,
    body: { name: "Acme", ownerEmail: "owner@acme.test", ownerName: "Owner" },
  });
  assert.equal(org.status, 201);
  const workspaces = [];
  for (const name of ["Primary", "Other"]) {
    const workspace = await request(controlOrigin, `/api/v1/organizations/${org.body.id}/workspaces`, {
      method: "POST",
      token: BOOTSTRAP,
      body: { name, relaycastApiKey: `rk_${name}` },
    });
    assert.equal(workspace.status, 201);
    workspaces.push(workspace.body.id as string);
  }
  const member = await request(controlOrigin, `/api/v1/organizations/${org.body.id}/memberships`, {
    method: "POST",
    token: BOOTSTRAP,
    body: { email: "member@acme.test", name: "Member", role: "member" },
  });
  assert.equal(member.status, 200);
  const workspaceId = workspaces[0]!;
  return {
    config,
    database,
    connections: admin.connections,
    mock,
    origin: controlOrigin,
    organizationId: org.body.id as string,
    workspaceId,
    otherWorkspaceId: workspaces[1]!,
    ownerId: org.body.owner.id as string,
    memberId: member.body.userId as string,
    owner: await deviceToken(controlOrigin, org.body.owner.id, workspaceId),
    member: await deviceToken(controlOrigin, member.body.userId, workspaceId),
  };
}

const ANTHROPIC = "sk-ant-api03-very-secret-plaintext-value";

test("distributed directory OpenAPI references resolve from the served specification", async t => {
  const ctx = await setup(t);
  const primary = await request(ctx.origin, "/openapi.yaml");
  const fragment = await request(ctx.origin, "/docs/directory-groups-openapi.yaml");
  assert.equal(primary.status, 200);
  assert.equal(fragment.status, 200);
  const spec = parseYaml(primary.raw) as { paths: Record<string, { $ref?: string }> };
  const directory = parseYaml(fragment.raw) as Record<string, any>;
  const paths = Object.entries(spec.paths).filter(([path]) => path.startsWith("/cloud/api/v1/workspaces/{workspaceId}/directory/groups"));
  assert.equal(paths.length, 4);
  for (const [, item] of paths) {
    const [file, pointer] = (item.$ref ?? "").split("#");
    assert.equal(file, "./docs/directory-groups-openapi.yaml");
    const target = pointer?.split("/").slice(1).reduce<any>((value, segment) =>
      value?.[segment.replace(/~1/g, "/").replace(/~0/g, "~")], directory);
    assert.ok(target, `unresolved directory reference: ${item.$ref}`);
  }
});

for (const ordering of ["renewal after commit", "renewal before commit, delivered first", "renewal before commit, delivered last"] as const) {
  test(`directory admin writes publish their committed contents: ${ordering}`, async t => {
    const ctx = await setup(t, { sessionReadApi: undefined });
    const directory = new WorkspaceGroupDirectory(ctx.database, ctx.workspaceId);
    await directory.enable();
    let older: WorkspaceDirectory;
    let accepted: WorkspaceDirectory | undefined;
    let racePending = false;
    const received: WorkspaceDirectory[] = [];
    const gateErrors: unknown[] = [];
    const log = t.mock.method(console, "error", () => {});
    const renew = () => renewWorkspaceDirectories({
      workspaceIds: [ctx.workspaceId],
      snapshot: async () => {
        if (ordering !== "renewal after commit") return older;
        // Cross the 30s renewal boundary after the admin snapshot was read.
        await ctx.database.query("UPDATE workspace_directory_heads SET issued_at=now()-interval '35 seconds' WHERE workspace_id=$1", [ctx.workspaceId]);
        return directory.snapshot();
      },
      publish: snapshot => publishWorkspaceDirectory(ctx.config, snapshot, { leaseOnly: true }),
    });
    const gate = createServer(async (incoming, response) => {
      try {
        assert.equal(incoming.method, "PUT", "admin and renewal must not read the gid map");
        assert.equal(incoming.url, "/internal/v1/directory");
        const chunks: Buffer[] = [];
        for await (const chunk of incoming) chunks.push(Buffer.from(chunk));
        const snapshot = JSON.parse(Buffer.concat(chunks).toString("utf8")) as WorkspaceDirectory;
        received.push(snapshot);
        const racing = racePending;
        racePending = false;
        if (racing && ordering !== "renewal before commit, delivered last") {
          assert.deepEqual(await renew(), { renewed: [ctx.workspaceId], failed: [] });
        }
        const stale = accepted && (snapshot.directoryVersion < accepted.directoryVersion
          || (snapshot.directoryVersion === accepted.directoryVersion
            && JSON.stringify([snapshot.groups, snapshot.members]) !== JSON.stringify([accepted.groups, accepted.members])));
        const outcome = stale ? "stale" : accepted?.directoryVersion === snapshot.directoryVersion ? "unchanged" : "applied";
        if (!stale) accepted = snapshot;
        if (racing && ordering === "renewal before commit, delivered last") {
          assert.deepEqual(await renew(), { renewed: [], failed: [ctx.workspaceId] });
        }
        response.writeHead(stale ? 409 : 200, { "content-type": "application/json" });
        response.end(JSON.stringify({ outcome, ...(stale ? { directoryVersion: accepted!.directoryVersion } : {}) }));
      } catch (error) {
        gateErrors.push(error);
        response.writeHead(500).end();
      }
    });
    const gateOrigin = await listen(gate);
    t.after(() => close(gate));
    ctx.config.sessionReadApi = { url: gateOrigin, publicUrl: gateOrigin, secret: "test-read-secret" };
    const base = `/api/v1/workspaces/${ctx.workspaceId}/directory/groups`;
    let groupId = "";
    for (const action of ["create", "add member", "remove member", "retire"] as const) {
      older = await directory.snapshot();
      const start = received.length;
      racePending = true;
      const path = action === "create" ? base : action === "add member" ? `${base}/${groupId}/members`
        : action === "remove member" ? `${base}/${groupId}/members/${ctx.ownerId}` : `${base}/${groupId}`;
      const result = await request(ctx.origin, path, {
        method: action === "create" || action === "add member" ? "POST" : "DELETE",
        token: ctx.owner,
        ...(action === "create" ? { body: { display_name: "Readers", user_ids: [ctx.ownerId] } }
          : action === "add member" ? { body: { user_id: ctx.memberId } } : {}),
      });
      assert.deepEqual(gateErrors, []);
      assert.equal(result.status, action === "create" ? 201 : action === "add member" ? 200 : 204, result.raw);
      if (action === "create") groupId = result.body.group.id;
      const current = await directory.snapshot();
      assert.deepEqual(accepted, current, `${action} is published before the admin response succeeds`);
      assert.ok(current.directoryVersion > older.directoryVersion, "the pre-commit snapshot is always older");
      assert.equal(received.length - start, ordering === "renewal after commit" ? 3 : 2,
        "only a stale admin PUT takes one retry");
      if (ordering === "renewal after commit") {
        assert.ok(received[start + 1]!.directoryVersion > received[start]!.directoryVersion);
        assert.deepEqual(received[start + 2], received[start + 1], "retry re-snapshots the newer revision");
      }
      const group = current.groups.find(row => row.groupId === groupId);
      assert.equal(group?.state, action === "retire" ? "tombstoned" : "active");
      const refs = (userId: string) => current.members.find(row => row.userId === userId)?.groupRefs ?? [];
      assert.equal(refs(ctx.ownerId).includes(groupId), action === "create" || action === "add member");
      assert.equal(refs(ctx.memberId).includes(groupId), action === "add member" || action === "remove member");
    }
    assert.equal((await directory.listGroups()).length, 0);
    assert.equal((await directory.snapshot()).groups.length, 1, "the DB mutation was never replayed");
    assert.equal(log.mock.callCount(), ordering === "renewal before commit, delivered first" ? 0 : 4);
  });
}

test("directory admin publication failures preserve the write and only retry stale responses once", async t => {
  const ctx = await setup(t, { sessionReadApi: undefined });
  let attempts = 0;
  let failures: Array<{ status: number; body: unknown }> = [];
  const gate = createServer(async (incoming, response) => {
    for await (const _chunk of incoming) { /* drain the snapshot */ }
    attempts += 1;
    const failure = failures.shift();
    response.writeHead(failure?.status ?? 200, { "content-type": "application/json" });
    response.end(JSON.stringify(failure?.body ?? { outcome: "applied" }));
  });
  const gateOrigin = await listen(gate);
  t.after(() => close(gate));
  ctx.config.sessionReadApi = { url: gateOrigin, publicUrl: gateOrigin, secret: "test-read-secret" };
  const log = t.mock.method(console, "error", () => {});
  const base = `/api/v1/workspaces/${ctx.workspaceId}/directory/groups`;
  const cases = [
    [{ status: 401, body: { error: "relaygate_unauthenticated" } }],
    [{ status: 400, body: { error: "relaygate_bad_request", detail: "groups must be a list of at most 512" } }],
    [{ status: 503, body: { error: "relaygate_unavailable" } }],
    [{ status: 409, body: { outcome: "stale", directoryVersion: 900 } }, { status: 409, body: { outcome: "stale", directoryVersion: 901 } }],
    [{ status: 409, body: { outcome: "stale", directoryVersion: 900 } }, { status: 401, body: { error: "relaygate_unauthenticated" } }],
  ];
  for (const [index, responses] of cases.entries()) {
    failures = [...responses];
    const before = attempts;
    const result = await request(ctx.origin, base, { method: "POST", token: ctx.owner, body: { display_name: `Saved ${index}` } });
    assert.equal(result.status, 503, result.raw);
    assert.equal(result.body.error, "directory_publish_failed");
    assert.equal(attempts - before, responses.length);
    const groups = (await request(ctx.origin, base, { token: ctx.owner })).body.groups;
    assert.equal(groups.length, index + 1, "a failed publish saves exactly one change");
    assert.ok(groups.some((group: { display_name: string }) => group.display_name === `Saved ${index}`));
  }
  assert.equal(log.mock.callCount(), cases.flat().length);
});

test("directory group list is member-readable; administration validates names and revokes membership on retirement", async t => {
  const ctx = await setup(t, { sessionReadApi: undefined });
  const published: Array<{ directoryVersion: number; groups: Array<{ groupId: string; state: string }>; members: Array<{ userId: string; groupRefs: string[] }> }> = [];
  const gate = createServer(async (incoming, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of incoming) chunks.push(Buffer.from(chunk));
    published.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ outcome: "applied" }));
  });
  const gateOrigin = await listen(gate);
  t.after(() => close(gate));
  ctx.config.sessionReadApi = { url: gateOrigin, publicUrl: gateOrigin, secret: "test-read-secret" };
  const base = `/api/v1/workspaces/${ctx.workspaceId}/directory/groups`;
  const memberList = await request(ctx.origin, base, { token: ctx.member });
  assert.equal(memberList.status, 200);
  assert.deepEqual(memberList.body, { groups: [] });
  assert.equal((await request(ctx.origin, base)).status, 401);
  assert.equal((await request(ctx.origin,
    `/api/v1/workspaces/${ctx.otherWorkspaceId}/directory/groups`, { token: ctx.member })).status, 404);
  const memberCreate = await request(ctx.origin, base, { method: "POST", token: ctx.member, body: { display_name: "Readers" } });
  assert.equal(memberCreate.status, 403);
  const unknownGroup = randomUUID();
  assert.equal((await request(ctx.origin, `${base}/${unknownGroup}`, { method: "PATCH", token: ctx.owner,
    body: { display_name: "Missing" } })).status, 404);
  assert.equal((await request(ctx.origin, `${base}/${unknownGroup}`, { method: "DELETE", token: ctx.owner })).status, 404);
  assert.equal((await request(ctx.origin, `${base}/${unknownGroup}/members`, { method: "POST", token: ctx.owner,
    body: { user_id: ctx.ownerId } })).status, 404);
  assert.equal((await request(ctx.origin, `${base}/${unknownGroup}/members/${ctx.ownerId}`, { method: "DELETE", token: ctx.owner })).status, 404);
  for (const name of [" Readers", "", "x".repeat(81), "😀".repeat(81), "A\nB"]) {
    const bad = await request(ctx.origin, base, { method: "POST", token: ctx.owner, body: { display_name: name } });
    assert.equal(bad.status, 400, bad.raw);
  }
  const unknownMember = await request(ctx.origin, base, { method: "POST", token: ctx.owner,
    body: { display_name: "Readers", user_ids: [randomUUID()] } });
  assert.equal(unknownMember.status, 404, unknownMember.raw);
  const absentHead = await ctx.database.query("SELECT 1 FROM workspace_directory_heads WHERE workspace_id = $1", [ctx.workspaceId]);
  assert.equal(absentHead.rows.length, 0, "invalid first writes do not enable the directory");
  const directory = new WorkspaceGroupDirectory(ctx.database, ctx.workspaceId);
  const before = await request(ctx.origin, base, { token: ctx.owner });
  assert.deepEqual(before.body.groups, []);
  const unicode = await request(ctx.origin, base, { method: "POST", token: ctx.owner,
    body: { display_name: "😀".repeat(41) } });
  assert.equal(unicode.status, 201, unicode.raw);
  assert.equal((await request(ctx.origin, `${base}/${unicode.body.group.id}`, { method: "DELETE", token: ctx.owner })).status, 204);
  const created = await request(ctx.origin, base, { method: "POST", token: ctx.owner,
    body: { display_name: "Readers", user_ids: [ctx.ownerId] } });
  assert.equal(created.status, 201, created.raw);
  const groupId = created.body.group.id as string;
  assert.equal(created.body.group.member_count, 1);
  const first = await directory.snapshot();
  assert.ok(first.members.find(m => m.userId === ctx.ownerId)?.groupRefs.includes(groupId));
  const duplicate = await request(ctx.origin, base, { method: "POST", token: ctx.owner, body: { display_name: "READERS" } });
  assert.equal(duplicate.status, 409, duplicate.raw);
  const list = await request(ctx.origin, base, { token: ctx.owner });
  assert.equal(list.body.groups[0].display_name, "Readers");
  assert.equal(list.body.groups[0].id, groupId);
  assert.equal(list.body.groups[0].state, "active");
  const memberGroups = await request(ctx.origin, base, { token: ctx.member });
  assert.equal(memberGroups.status, 200);
  assert.deepEqual(memberGroups.body, list.body);
  assert.equal((await request(ctx.origin, `${base}/${groupId}`, { token: ctx.member })).status, 403);
  assert.equal((await request(ctx.origin, `${base}/${groupId}/members`, { token: ctx.member })).status, 403);
  assert.equal((await request(ctx.origin, `${base}/${groupId}`, { method: "PATCH", token: ctx.member,
    body: { display_name: "Forbidden" } })).status, 403);
  assert.equal((await request(ctx.origin, `${base}/${groupId}`, { method: "DELETE", token: ctx.member })).status, 403);
  assert.equal((await request(ctx.origin, `${base}/${groupId}/members`, { method: "POST", token: ctx.member,
    body: { user_id: ctx.memberId } })).status, 403);
  assert.equal((await request(ctx.origin, `${base}/${groupId}/members/${ctx.ownerId}`, {
    method: "DELETE", token: ctx.member })).status, 403);
  const detail = await request(ctx.origin, `${base}/${groupId}`, { token: ctx.owner });
  assert.deepEqual(detail.body.group.members, [{ user_id: ctx.ownerId }]);
  const renamed = await request(ctx.origin, `${base}/${groupId}`, { method: "PATCH", token: ctx.owner,
    body: { display_name: "Editors" } });
  assert.equal(renamed.status, 200, renamed.raw);
  assert.deepEqual(await directory.snapshot(), first, "a name-only rename does not change Gate bytes or version");
  assert.equal(published.length, 3, "a name-only rename is not published to Gate");
  const added = await request(ctx.origin, `${base}/${groupId}/members`, { method: "POST", token: ctx.owner,
    body: { user_id: ctx.memberId } });
  assert.equal(added.status, 200, added.raw);
  const members = await request(ctx.origin, `${base}/${groupId}/members`, { token: ctx.owner });
  assert.deepEqual(members.body, { members: [{ user_id: ctx.ownerId }, { user_id: ctx.memberId }].sort((a, b) => a.user_id.localeCompare(b.user_id)),
    user_ids: [ctx.ownerId, ctx.memberId].sort() });
  const second = await directory.snapshot();
  assert.ok(second.directoryVersion > first.directoryVersion);
  assert.ok(second.members.find(m => m.userId === ctx.memberId)?.groupRefs.includes(groupId));
  const removed = await request(ctx.origin, `${base}/${groupId}/members/${ctx.memberId}`, { method: "DELETE", token: ctx.owner });
  assert.equal(removed.status, 204, removed.raw);
  const third = await directory.snapshot();
  assert.ok(third.directoryVersion > second.directoryVersion);
  assert.ok(!third.members.find(m => m.userId === ctx.memberId)?.groupRefs.includes(groupId));
  const retired = await request(ctx.origin, `${base}/${groupId}`, { method: "DELETE", token: ctx.owner });
  assert.equal(retired.status, 204, retired.raw);
  const last = await directory.snapshot();
  assert.ok(last.directoryVersion > third.directoryVersion);
  assert.equal(last.groups.find(g => g.groupId === groupId)?.state, "tombstoned");
  assert.ok(!last.members.find(m => m.userId === ctx.ownerId)?.groupRefs.includes(groupId));
  const tombstone = await request(ctx.origin, `${base}/${groupId}`, { token: ctx.owner });
  assert.equal(tombstone.status, 200);
  assert.equal(tombstone.body.group.state, "tombstoned");
  assert.equal(tombstone.body.group.display_name, "Editors");
  assert.deepEqual(tombstone.body.group.members, []);
  assert.deepEqual((await request(ctx.origin, base, { token: ctx.owner })).body.groups, []);
  assert.equal(published.length, 6);
  assert.ok(published.every((item, index) => index === 0 || item.directoryVersion > published[index - 1]!.directoryVersion));
  assert.equal(published.at(-1)?.groups.find(group => group.groupId === groupId)?.state, "tombstoned");
  assert.ok(!published.at(-1)?.members.some(member => member.groupRefs.includes(groupId)));
  const departed = await request(ctx.origin, `/api/v1/organizations/${ctx.organizationId}/memberships/${ctx.memberId}`, {
    method: "DELETE", token: BOOTSTRAP,
  });
  assert.equal(departed.status, 204, departed.raw);
  assert.ok([401, 404].includes((await request(ctx.origin, base, { token: ctx.member })).status),
    "a token bound to this workspace does not survive removal from its organization");
});

test("GitLab OAuth is broker-only and cannot escape through token exports or runtime environment", async t => {
  const ctx = await setup(t); const secret = "fixture-broad-gitlab-token";
  await ctx.database.query(`INSERT INTO integration_connections(id,workspace_id,provider,auth_mode,status,credentials_ciphertext,token_type,metadata)
    VALUES(gen_random_uuid(),$1,'gitlab','oauth2','ready',$2,'Bearer','{}')`, [ctx.workspaceId, encryptSecret(JSON.stringify({ accessToken: secret }), KEYRING.active)]);
  const token = await request(ctx.origin, `/internal/v1/workspaces/${ctx.workspaceId}/integrations/gitlab/token`, { method: "POST", token: SERVICE, body: {} });
  assert.equal(token.status, 403); assert.equal(token.body.error, "repository_grant_required"); assert.ok(!token.raw.includes(secret));
  const environment = await request(ctx.origin, `/internal/v1/workspaces/${ctx.workspaceId}/environment?includeIntegrations=1`, { token: SERVICE });
  assert.equal(environment.status, 200); assert.ok(!environment.raw.includes(secret)); assert.ok(!("WORKFORCE_INTEGRATION_GITLAB_TOKEN" in environment.body.env));
});

test("env vars: admin-only writes, write-only values, encryption at rest, runtime read", async (t) => {
  const ctx = await setup(t);
  const base = `/api/v1/workspaces/${ctx.workspaceId}/secrets`;

  const memberList = await request(ctx.origin, base, { token: ctx.member });
  assert.equal(memberList.status, 200);
  assert.deepEqual(memberList.body, { ok: true, data: { items: [] } });

  const memberWrite = await request(ctx.origin, base, {
    method: "POST",
    token: ctx.member,
    body: { name: "ANTHROPIC_API_KEY", value: ANTHROPIC },
  });
  assert.equal(memberWrite.status, 403, "members cannot write env vars");

  const created = await request(ctx.origin, base, {
    method: "POST",
    token: ctx.owner,
    body: { name: "ANTHROPIC_API_KEY", envVar: "ANTHROPIC_API_KEY", value: ANTHROPIC, kind: "environment" },
  });
  assert.equal(created.status, 201);
  assert.equal(created.body.name, "ANTHROPIC_API_KEY");
  assert.equal(created.body.kind, "environment");
  assert.equal(created.body.maskedValue, maskValue(ANTHROPIC));
  assert.match(created.body.maskedValue, /^sk\*+ue$/);
  assert.equal(created.body.deliveredToFlowRuns, true);
  assert.equal(created.body.createdBy, ctx.ownerId);
  assert.equal(created.body.setBy, ctx.ownerId);
  assert(!created.raw.includes(ANTHROPIC), "create response never echoes the value");
  assert(!("value" in created.body));

  const replaced = await request(ctx.origin, base, {
    method: "POST",
    token: ctx.owner,
    body: { name: "ANTHROPIC_API_KEY", value: `${ANTHROPIC}-rotated` },
  });
  assert.equal(replaced.status, 200, "replacing an existing name returns 200");
  assert.equal(replaced.body.createdAt, created.body.createdAt);

  for (const [name, value] of [
    ["SHORT", "abc"],
    ["RELAY_INTERNAL_THING", "launcher owned"],
  ]) {
    const response = await request(ctx.origin, base, { method: "POST", token: ctx.owner, body: { name, value } });
    assert.equal(response.status, 201, name);
  }

  for (const [name, value, why] of [
    ["PATH", "/evil", "reserved"],
    ["LD_PRELOAD", "x", "reserved"],
    ["DYLD_FOO", "x", "reserved"],
    ["E2B_API_KEY", "x", "sandbox credential"],
    ["1BAD", "x", "pattern"],
    ["has-dash", "x", "pattern"],
    ["EMPTY", "", "empty value"],
    ["NUL", "a\u0000b", "nul"],
    ["BIG", "x".repeat(32 * 1024 + 1), "size"],
  ] as const) {
    const response = await request(ctx.origin, base, { method: "POST", token: ctx.owner, body: { name, value } });
    assert.equal(response.status, 400, `${name} rejected (${why})`);
    assert.equal(response.body.error, "invalid_workspace_secret");
  }
  const wrongKind = await request(ctx.origin, base, {
    method: "POST",
    token: ctx.owner,
    body: { name: "X", value: "y", kind: "provider" },
  });
  assert.equal(wrongKind.status, 400);

  // Cookie-authenticated writes must be JSON (blocks cross-site form posts).
  const formPost = await request(ctx.origin, `/cloud${base}`, {
    method: "POST",
    cookie: `agent_relay_session=${ctx.owner}`,
    rawBody: "name=FOO&value=bar",
    contentType: "application/x-www-form-urlencoded",
  });
  assert.equal(formPost.status, 415);
  const cookiePost = await request(ctx.origin, `/cloud${base}`, {
    method: "POST",
    cookie: `agent_relay_session=${ctx.owner}`,
    headers: { origin: ctx.origin },
    body: { name: "VIA_COOKIE", value: "cookie-value-123456" },
  });
  assert.equal(cookiePost.status, 201, "dashboard cookie path works");

  // Encryption at rest: ciphertext only, decryptable with the keyring.
  const rows = await ctx.database.query<{ name: string; value_ciphertext: string; masked_value: string }>(
    "SELECT name, value_ciphertext, masked_value FROM workspace_env_vars WHERE name = 'ANTHROPIC_API_KEY'",
  );
  const stored = rows.rows[0]!;
  assert.match(stored.value_ciphertext, /^v2\.test-key\./);
  assert(!stored.value_ciphertext.includes(ANTHROPIC));
  assert(!JSON.stringify(rows.rows).includes(ANTHROPIC), "no plaintext in any column");
  assert.equal(decryptSecret(stored.value_ciphertext, KEYRING), `${ANTHROPIC}-rotated`);
  const dump = await ctx.database.query("SELECT * FROM workspace_env_vars");
  assert(!JSON.stringify(dump.rows).includes("cookie-value-123456"));

  // No user-facing read returns plaintext.
  for (const path of [base, `${base}/ANTHROPIC_API_KEY`, `/api/v1/workspaces/${ctx.workspaceId}/admin/audit`]) {
    const response = await request(ctx.origin, path, { token: ctx.owner });
    assert.equal(response.status, 200, path);
    assert(!response.raw.includes(ANTHROPIC), `${path} leaks no plaintext`);
  }
  const listed = await request(ctx.origin, base, { token: ctx.owner });
  const relayRow = listed.body.data.items.find((item: any) => item.name === "RELAY_INTERNAL_THING");
  assert.equal(relayRow.deliveredToFlowRuns, false);
  assert.equal(listed.body.data.items.find((item: any) => item.name === "SHORT").maskedValue, "****");

  // Internal runtime read: never with user credentials.
  const internal = `/internal/v1/workspaces/${ctx.workspaceId}/environment`;
  assert.equal((await request(ctx.origin, internal)).status, 401);
  assert.equal((await request(ctx.origin, internal, { token: ctx.owner })).status, 401);
  assert.equal((await request(ctx.origin, internal, { token: BOOTSTRAP })).status, 401);
  assert.equal((await request(ctx.origin, internal, { token: `${SERVICE}x` })).status, 401);
  const runtime = await request(ctx.origin, internal, { token: SERVICE });
  assert.equal(runtime.status, 200);
  assert.equal(runtime.body.env.ANTHROPIC_API_KEY, `${ANTHROPIC}-rotated`);
  assert.equal(runtime.body.env.SHORT, "abc");
  assert.equal(runtime.body.env.RELAY_INTERNAL_THING, undefined);
  assert.deepEqual(runtime.body.skipped, [{ name: "RELAY_INTERNAL_THING", reason: "reserved" }]);
  assert.deepEqual(runtime.body.secretEnvNames, ["ANTHROPIC_API_KEY", "SHORT", "VIA_COOKIE"]);
  assert.equal(runtime.headers.get("cache-control"), "no-store");
  const unknownWorkspace = await request(
    ctx.origin,
    "/internal/v1/workspaces/00000000-0000-4000-8000-00000000dead/environment",
    { token: SERVICE },
  );
  assert.equal(unknownWorkspace.status, 404);
  const isolated = await request(ctx.origin, `/internal/v1/workspaces/${ctx.otherWorkspaceId}/environment`, {
    token: SERVICE,
  });
  assert.deepEqual(isolated.body.env, {}, "workspace scope isolates variables");

  // An undecryptable value is skipped and reported, never fatal.
  await ctx.database.query(
    `INSERT INTO workspace_env_vars (workspace_id, name, value_ciphertext, masked_value, value_bytes)
     VALUES ($1, 'BROKEN', 'v2.retired-key.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA.AAAA', '****', 4)`,
    [ctx.workspaceId],
  );
  const withBroken = await request(ctx.origin, internal, { token: SERVICE });
  assert.equal(withBroken.status, 200);
  assert.deepEqual(withBroken.body.skipped.find((item: any) => item.name === "BROKEN"), {
    name: "BROKEN",
    reason: "undecryptable",
  });

  // Delete: admin-only, then 404.
  const del = `${base}/SHORT`;
  assert.equal((await request(ctx.origin, del, { method: "DELETE", token: ctx.member })).status, 403);
  const deleted = await request(ctx.origin, del, { method: "DELETE", token: ctx.owner });
  assert.equal(deleted.status, 200);
  assert.equal(deleted.body.name, "SHORT");
  assert.equal((await request(ctx.origin, del, { method: "DELETE", token: ctx.owner })).status, 404);
  assert.equal((await request(ctx.origin, del, { token: ctx.owner })).status, 404);

  const audit = await request(ctx.origin, `/api/v1/workspaces/${ctx.workspaceId}/admin/audit`, { token: ctx.owner });
  const actions = audit.body.events.map((event: any) => event.action);
  for (const action of ["env_var.create", "env_var.update", "env_var.delete", "env_var.runtime_read"]) {
    assert(actions.includes(action), action);
  }
  assert.equal(
    (await request(ctx.origin, `/api/v1/workspaces/${ctx.workspaceId}/admin/audit`, { token: ctx.member })).status,
    403,
  );
});

test("workspace API tokens: owner-only, shown once, scoped runtime credentials", async (t) => {
  const ctx = await setup(t);
  const base = `/api/v1/workspaces/${ctx.workspaceId}/deployment-api-tokens`;
  await request(ctx.origin, `/api/v1/workspaces/${ctx.workspaceId}/secrets`, {
    method: "POST",
    token: ctx.owner,
    body: { name: "OPENAI_API_KEY", value: "sk-openai-plaintext-123" },
  });
  assert.equal((await request(ctx.origin, base, { token: ctx.member })).status, 403);
  assert.equal(
    (await request(ctx.origin, base, { method: "POST", token: ctx.member, body: { label: "x" } })).status,
    403,
  );
  const badExpiry = await request(ctx.origin, base, {
    method: "POST",
    token: ctx.owner,
    body: { label: "runtime", purpose: "agent-runtime", neverExpires: true },
  });
  assert.equal(badExpiry.status, 400, "only workflow tokens may never expire");

  const created = await request(ctx.origin, base, {
    method: "POST",
    token: ctx.owner,
    body: { label: "flows worker", purpose: "agent-runtime", expiryDays: 30 },
  });
  assert.equal(created.status, 201);
  const accessToken = created.body.accessToken as string;
  assert.match(accessToken, /^sh_wk_/);
  assert.deepEqual(created.body.scopes, ["runtime:env:read", "runtime:integrations:read"]);
  const listed = await request(ctx.origin, base, { token: ctx.owner });
  assert.equal(listed.body.tokens.length, 1);
  assert(!listed.raw.includes(accessToken), "token is never listed again");
  assert.equal(listed.body.tokens[0].status, "active");
  const hashes = await ctx.database.query("SELECT * FROM workspace_api_tokens");
  assert(!JSON.stringify(hashes.rows).includes(accessToken), "only the hash is stored");

  const env = await request(ctx.origin, `/internal/v1/workspaces/${ctx.workspaceId}/environment`, {
    token: accessToken,
  });
  assert.equal(env.status, 200);
  assert.equal(env.body.env.OPENAI_API_KEY, "sk-openai-plaintext-123");
  const otherWorkspace = await request(ctx.origin, `/internal/v1/workspaces/${ctx.otherWorkspaceId}/environment`, {
    token: accessToken,
  });
  assert.equal(otherWorkspace.status, 404, "API tokens are bound to their workspace");
  const userRoute = await request(ctx.origin, `/api/v1/workspaces/${ctx.workspaceId}/secrets`, {
    token: accessToken,
  });
  assert.equal(userRoute.status, 401, "API tokens do not authenticate user routes");

  const deployment = await request(ctx.origin, base, {
    method: "POST",
    token: ctx.owner,
    body: { label: "ci", purpose: "deployment" },
  });
  const insufficient = await request(ctx.origin, `/internal/v1/workspaces/${ctx.workspaceId}/environment`, {
    token: deployment.body.accessToken,
  });
  assert.equal(insufficient.status, 403);

  const revoke = await request(ctx.origin, `${base}/${created.body.id}`, { method: "DELETE", token: ctx.owner });
  assert.equal(revoke.status, 204);
  const afterRevoke = await request(ctx.origin, `/internal/v1/workspaces/${ctx.workspaceId}/environment`, {
    token: accessToken,
  });
  assert.equal(afterRevoke.status, 401);
  const statuses = (await request(ctx.origin, base, { token: ctx.owner })).body.tokens.map((token: any) => token.status);
  assert.deepEqual(statuses.sort(), ["active", "revoked"]);
});

test("provider connections: BYO OAuth round trip, encrypted tokens, refresh, disconnect", async (t) => {
  const ctx = await setup(t);
  const ws = `/api/v1/workspaces/${ctx.workspaceId}`;

  const catalog = await request(ctx.origin, "/api/v1/integrations/catalog");
  assert.equal(catalog.status, 200);
  const ids = catalog.body.providers.map((provider: any) => provider.id);
  for (const id of ["github", "slack", "linear", "notion", "posthog"]) assert(ids.includes(id), id);
  assert.equal(catalog.body.providers.find((p: any) => p.id === "posthog").authMode, "API_KEY");

  const notConfigured = await request(ctx.origin, `${ws}/integrations/connect-session`, {
    method: "POST",
    token: ctx.owner,
    body: { allowedIntegrations: ["mockhub"] },
  });
  assert.equal(notConfigured.status, 409);
  assert.equal(notConfigured.body.error, "oauth_app_not_configured");
  assert.equal(notConfigured.body.message, "Your administrator needs to configure the MockHub app before it can be connected.");
  const unknown = await request(ctx.origin, `${ws}/integrations/connect-session`, {
    method: "POST",
    token: ctx.owner,
    body: { allowedIntegrations: ["nope"] },
  });
  assert.equal(unknown.status, 409);
  assert.equal(unknown.body.error, "unknown_provider");

  const secret = "mock-secret-value-123";
  assert.equal((await request(ctx.origin, `${ws}/integrations/mockhub/oauth-app`, {
    method: "PUT",
    token: ctx.member,
    body: { clientId: "mock-client", clientSecret: secret },
  })).status, 403);
  const app = await request(ctx.origin, `${ws}/integrations/mockhub/oauth-app`, {
    method: "PUT",
    token: ctx.owner,
    body: { clientId: "mock-client", clientSecret: secret },
  });
  assert.equal(app.status, 200);
  assert.equal(app.body.clientId, "mock-client");
  assert.equal(app.body.redirectUri, `${ctx.origin}/api/v1/integrations/oauth/callback`);
  assert(!app.raw.includes(secret));
  const appRows = await ctx.database.query<{ client_secret_ciphertext: string }>(
    "SELECT * FROM integration_oauth_apps",
  );
  assert(!JSON.stringify(appRows.rows).includes(secret), "client secret encrypted at rest");
  assert.equal(decryptSecret(appRows.rows[0]!.client_secret_ciphertext, KEYRING), secret);
  // Updating without a secret keeps the stored secret.
  const scoped = await request(ctx.origin, `${ws}/integrations/mockhub/oauth-app`, {
    method: "PUT",
    token: ctx.owner,
    body: { clientId: "mock-client", scopes: ["read", "write"] },
  });
  assert.equal(scoped.status, 200);
  assert.equal(scoped.body.scopesOverridden, true);

  const providersView = await request(ctx.origin, `${ws}/integrations/providers`, { token: ctx.member });
  assert.equal(providersView.status, 200);
  assert.equal(providersView.body.canManage, false);
  assert.equal(providersView.body.providers.find((p: any) => p.id === "mockhub").configured, true);
  assert(!providersView.raw.includes(secret));

  assert.equal((await request(ctx.origin, `${ws}/integrations/connect-session`, {
    method: "POST",
    token: ctx.member,
    body: { allowedIntegrations: ["mockhub"] },
  })).status, 200, "members connect just in time (the OAuth app is operator configuration)");

  // Full authorization-code round trip with PKCE through the mock server.
  const session = await request(ctx.origin, `${ws}/integrations/connect-session`, {
    method: "POST",
    token: ctx.owner,
    body: { allowedIntegrations: ["mockhub-relay"] },
  });
  assert.equal(session.status, 200);
  assert.equal(session.body.backend, "selfhost");
  const link = new URL(session.body.connectLink);
  assert.equal(link.origin, ctx.mock.origin);
  assert.equal(link.searchParams.get("code_challenge_method"), "S256");
  assert.equal(link.searchParams.get("scope"), "read write");
  const authorize = await fetch(link, { redirect: "manual" });
  assert.equal(authorize.status, 302);
  const callbackUrl = authorize.headers.get("location")!;
  assert(callbackUrl.startsWith(`${ctx.origin}/api/v1/integrations/oauth/callback?`));
  const callback = await fetch(callbackUrl);
  assert.equal(callback.status, 200);
  const page = await callback.text();
  assert.match(page, /MockHub connected/);
  assert(!page.includes("secret-access"));
  const replay = await fetch(callbackUrl);
  assert.equal(replay.status, 400, "state is single-use");
  assert.equal(ctx.mock.tokenRequests[0]!.grant_type, "authorization_code");
  assert(ctx.mock.tokenRequests[0]!.code_verifier, "PKCE verifier sent");

  const list = await request(ctx.origin, `${ws}/integrations`, { token: ctx.member });
  assert.equal(list.status, 200);
  assert(Array.isArray(list.body), "hosted-compatible bare array");
  const entry = (list.body as unknown as any[])[0];
  assert.equal(entry.provider, "mockhub");
  assert.equal(entry.status, "ready");
  assert.equal(entry.refreshable, true);
  assert.deepEqual(entry.scopes, ["read", "write"]);
  assert(!list.raw.includes("secret-access") && !list.raw.includes("rt-1"));
  const status = await request(ctx.origin, `${ws}/integrations/mockhub/status?connectionId=${entry.connectionId}`, {
    token: ctx.owner,
  });
  assert.equal(status.body.ready, true);
  assert.equal(status.body.connectionMatched, true);

  const connectionRows = await ctx.database.query<{ credentials_ciphertext: string }>(
    "SELECT * FROM integration_connections",
  );
  const dumped = JSON.stringify(connectionRows.rows);
  assert(!dumped.includes("at-1-secret-access") && !dumped.includes("rt-1"), "tokens encrypted at rest");
  assert.deepEqual(
    JSON.parse(decryptSecret(connectionRows.rows[0]!.credentials_ciphertext, KEYRING)),
    { accessToken: "at-1-secret-access", refreshToken: "rt-1" },
  );
  const stateRows = await ctx.database.query("SELECT * FROM integration_oauth_states");
  assert(!JSON.stringify(stateRows.rows).includes(link.searchParams.get("state")!), "state stored hashed");

  // Runtime token fetch: service credential only.
  const tokenPath = `/internal/v1/workspaces/${ctx.workspaceId}/integrations/mockhub/token`;
  assert.equal((await request(ctx.origin, tokenPath, { method: "POST", token: ctx.owner, body: {} })).status, 401);
  const fresh = await request(ctx.origin, tokenPath, { method: "POST", token: SERVICE, body: {} });
  assert.equal(fresh.status, 200);
  assert.equal(fresh.body.accessToken, "at-1-secret-access");
  assert.equal(fresh.body.provider, "mockhub");
  assert(!("refreshToken" in fresh.body), "refresh tokens never leave the control plane");

  // Near expiry -> refreshed transparently, rotated refresh token stored.
  await ctx.database.query(
    "UPDATE integration_connections SET access_token_expires_at = now() + interval '30 seconds'",
  );
  const refreshed = await request(ctx.origin, tokenPath, { method: "POST", token: SERVICE, body: {} });
  assert.equal(refreshed.status, 200);
  assert.equal(refreshed.body.accessToken, "at-2-secret-access");
  assert.equal(ctx.mock.tokenRequests.at(-1)!.grant_type, "refresh_token");
  assert.equal(ctx.mock.tokenRequests.at(-1)!.refresh_token, "rt-1");
  const forced = await request(ctx.origin, tokenPath, { method: "POST", token: SERVICE, body: { forceRefresh: true } });
  assert.equal(forced.body.accessToken, "at-3-secret-access");

  // Refresh failure marks the connection errored and surfaces it.
  ctx.mock.nextRefreshError = "invalid_grant";
  const failed = await request(ctx.origin, tokenPath, { method: "POST", token: SERVICE, body: { forceRefresh: true } });
  assert.equal(failed.status, 409);
  assert.equal(failed.body.error, "refresh_failed");
  const errored = await request(ctx.origin, `${ws}/integrations/mockhub`, { token: ctx.owner });
  assert.equal(errored.body.status, "error");
  assert.match(errored.body.lastError, /invalid_grant/);
  // The next successful refresh recovers it.
  const recovered = await request(ctx.origin, tokenPath, { method: "POST", token: SERVICE, body: {} });
  assert.equal(recovered.status, 200);
  assert.equal(recovered.body.accessToken, "at-4-secret-access");

  // API-key provider.
  const apiKey = "phx_posthog_plaintext_key";
  const missing = await request(ctx.origin, `${ws}/integrations/posthog`, {
    method: "POST",
    token: ctx.owner,
    body: { credentials: { host: "https://eu.posthog.com" } },
  });
  assert.equal(missing.status, 400);
  const posthog = await request(ctx.origin, `${ws}/integrations/posthog`, {
    method: "POST",
    token: ctx.owner,
    body: { credentials: { apiKey, host: "https://eu.posthog.com" } },
  });
  assert.equal(posthog.status, 201);
  assert.equal(posthog.body.authMode, "api_key");
  assert.deepEqual(posthog.body.metadata, { config: { host: "https://eu.posthog.com" } });
  assert(!posthog.raw.includes(apiKey));
  const settingsPath = `${ws}/integrations/posthog/settings`;
  const label = { connectionId: posthog.body.connectionId, displayName: "Production analytics" };
  assert.equal((await request(ctx.origin, settingsPath, { method: "PATCH", token: ctx.member, body: label })).status, 403);
  assert.equal((await request(ctx.origin, settingsPath, { method: "PATCH", token: ctx.owner, body: { ...label, credentials: { apiKey: "must-not-overwrite" } } })).status, 400);
  assert.equal((await request(ctx.origin, settingsPath, { method: "PATCH", token: ctx.owner, body: { ...label, connectionId: "stale" } })).status, 409);
  const renamed = await request(ctx.origin, settingsPath, { method: "PATCH", token: ctx.owner, body: label });
  assert.equal(renamed.status, 200); assert.deepEqual(renamed.body, label); assert(!renamed.raw.includes(apiKey));
  const named = await request(ctx.origin, `${ws}/integrations/posthog`, { token: ctx.owner });
  assert.equal(named.body.metadata.displayName, "Production analytics");
  assert.equal(named.body.metadata.config.host, "https://eu.posthog.com");
  assert.equal((await request(ctx.origin, `${ws}/integrations/posthog?connectionId=stale`, { method: "DELETE", token: ctx.owner })).status, 409);
  assert.match(named.body.version, /^[a-f0-9]{64}$/);
  assert.notEqual(named.body.version, posthog.body.version, "renaming changes the edit token");
  const replacement = await request(ctx.origin, `${ws}/integrations/posthog`, {
    method: "POST", token: ctx.owner, body: { credentials: { apiKey: "replacement-test-key", host: "https://eu.posthog.com" } },
  });
  assert.equal(replacement.status, 201);
  assert.equal(replacement.body.metadata.displayName, "Production analytics", "credential rotation preserves the saved presentation name");
  assert.equal(replacement.body.metadata.config.host, "https://eu.posthog.com");
  assert.equal(replacement.body.connectionId, posthog.body.connectionId, "native reconnect retains the row id");
  assert.notEqual(replacement.body.version, named.body.version);
  assert.equal((await request(ctx.origin, settingsPath, { method: "PATCH", token: ctx.owner, body: { ...label, version: named.body.version } })).status, 409);
  assert.equal((await request(ctx.origin, `${ws}/integrations/posthog?connectionId=${label.connectionId}&version=${named.body.version}`, { method: "DELETE", token: ctx.owner })).status, 409);
  assert.equal((await request(ctx.origin, `${ws}/integrations/posthog`, { token: ctx.owner })).body.version, replacement.body.version, "stale edits leave the replacement intact");
  assert.equal((await request(ctx.origin, settingsPath, { method: "PATCH", token: ctx.owner, body: { ...label, version: replacement.body.version } })).status, 200);
  assert.equal((await request(ctx.origin, `${ws}/integrations/github`, {
    method: "POST",
    token: ctx.owner,
    body: { credentials: { apiKey: "x" } },
  })).status, 400, "OAuth providers cannot be connected with a pasted key");

  const env = await request(
    ctx.origin,
    `/internal/v1/workspaces/${ctx.workspaceId}/environment?includeIntegrations=1`,
    { token: SERVICE },
  );
  assert.equal(env.status, 200);
  assert.equal(env.body.env.WORKFORCE_INTEGRATION_POSTHOG_TOKEN, "replacement-test-key");
  assert.equal(env.body.env.WORKFORCE_INTEGRATION_POSTHOG_HOST, "https://eu.posthog.com");
  assert.equal(env.body.env.WORKFORCE_INTEGRATION_MOCKHUB_TOKEN, "at-4-secret-access");

  const internalList = await request(ctx.origin, `/internal/v1/workspaces/${ctx.workspaceId}/integrations`, {
    token: SERVICE,
  });
  assert.equal(internalList.body.integrations.length, 2);
  assert(!internalList.raw.includes(apiKey) && !internalList.raw.includes("replacement-test-key") && !internalList.raw.includes("secret-access"));

  // Disconnect: admin-only, idempotent, then token fetch 404.
  assert.equal((await request(ctx.origin, `${ws}/integrations/mockhub`, { method: "DELETE", token: ctx.member })).status, 403);
  const disconnected = await request(ctx.origin, `${ws}/integrations/mockhub`, { method: "DELETE", token: ctx.owner });
  assert.equal(disconnected.status, 200);
  assert.equal(disconnected.body.localDeleted, true);
  const again = await request(ctx.origin, `${ws}/integrations/mockhub/status`, { method: "DELETE", token: ctx.owner });
  assert.equal(again.body.localDeleted, false);
  assert.equal((await request(ctx.origin, tokenPath, { method: "POST", token: SERVICE, body: {} })).status, 404);

  // Provider-denied authorization renders a failure page.
  const denied = await request(ctx.origin, `${ws}/integrations/connect-session`, {
    method: "POST",
    token: ctx.owner,
    body: { allowedIntegrations: ["mockhub"] },
  });
  const deniedState = new URL(denied.body.connectLink).searchParams.get("state")!;
  const deniedPage = await fetch(
    `${ctx.origin}/api/v1/integrations/oauth/callback?error=access_denied&state=${deniedState}`,
  );
  assert.equal(deniedPage.status, 400);
  assert.match(await deniedPage.text(), /did not authorize/);

  const audit = await request(ctx.origin, `${ws}/admin/audit`, { token: ctx.owner });
  const actions = audit.body.events.map((event: any) => event.action);
  for (const action of [
    "integration.oauth_app.put", "integration.connect", "integration.refresh",
    "integration.token_read", "integration.disconnect",
  ]) {
    assert(actions.includes(action), action);
  }
  assert(!audit.raw.includes("secret-access") && !audit.raw.includes(apiKey));
});

test("real provider authorize URLs carry the registered redirect, scopes, and PKCE", async (t) => {
  const ctx = await setup(t);
  const ws = `/api/v1/workspaces/${ctx.workspaceId}`;
  const expectations: Record<string, (url: URL) => void> = {
    github: (url) => {
      assert.equal(url.origin + url.pathname, "https://github.com/login/oauth/authorize");
      assert.equal(url.searchParams.get("scope"), "repo read:org read:user");
      assert.equal(url.searchParams.get("code_challenge_method"), "S256");
    },
    slack: (url) => {
      assert.equal(url.origin + url.pathname, "https://slack.com/oauth/v2/authorize");
      assert.match(url.searchParams.get("scope")!, /^app_mentions:read,channels:history,/);
    },
    linear: (url) => {
      assert.equal(url.origin + url.pathname, "https://linear.app/oauth/authorize");
      assert.equal(url.searchParams.get("actor"), "app");
      assert.equal(url.searchParams.get("scope"), "read,write,app:assignable,app:mentionable");
    },
    notion: (url) => {
      assert.equal(url.origin + url.pathname, "https://api.notion.com/v1/oauth/authorize");
      assert.equal(url.searchParams.get("owner"), "user");
      assert.equal(url.searchParams.get("scope"), null);
    },
  };
  for (const [provider, check] of Object.entries(expectations)) {
    const put = await request(ctx.origin, `${ws}/integrations/${provider}/oauth-app`, {
      method: "PUT",
      token: ctx.owner,
      body: { clientId: `${provider}-client`, clientSecret: `${provider}-secret-value` },
    });
    assert.equal(put.status, 200, provider);
    const session = await request(ctx.origin, `${ws}/integrations/connect-session`, {
      method: "POST",
      token: ctx.owner,
      body: { allowedIntegrations: [provider] },
    });
    assert.equal(session.status, 200, provider);
    const url = new URL(session.body.connectLink);
    assert.equal(url.searchParams.get("client_id"), `${provider}-client`);
    assert.equal(url.searchParams.get("redirect_uri"), `${ctx.origin}/api/v1/integrations/oauth/callback`);
    assert.equal(url.searchParams.get("response_type"), "code");
    assert(url.searchParams.get("state")!.length >= 40);
    assert(!session.raw.includes(`${provider}-secret-value`));
    check(url);
  }
  const apiKeyConnect = await request(ctx.origin, `${ws}/integrations/connect-session`, {
    method: "POST",
    token: ctx.owner,
    body: { allowedIntegrations: ["posthog"] },
  });
  assert.equal(apiKeyConnect.status, 400);
});

test("organization rename is admin-only and normalized", async (t) => {
  const ctx = await setup(t);
  const path = `/api/v1/organizations/${ctx.organizationId}`;
  assert.equal((await request(ctx.origin, path, { method: "PATCH", token: ctx.member, body: { name: "x" } })).status, 403);
  const renamed = await request(ctx.origin, path, {
    method: "PATCH",
    token: ctx.owner,
    body: { name: "  Acme\u0007  Robotics " },
  });
  assert.equal(renamed.status, 200);
  assert.equal(renamed.body.organization.name, "Acme Robotics");
  assert.equal((await request(ctx.origin, path, { method: "PATCH", token: ctx.owner, body: { name: "x".repeat(81) } })).status, 400);
});

test("provider token parsers handle provider-specific envelopes", () => {
  const slack = DEFAULT_PROVIDERS.find((provider) => provider.id === "slack") as OAuthProvider;
  assert.throws(() => slack.parseTokenResponse!({ ok: false, error: "invalid_code" }), ProviderTokenError);
  const parsed = slack.parseTokenResponse!({
    ok: true,
    access_token: "xoxb-1",
    token_type: "bot",
    scope: "chat:write,channels:read",
    team: { id: "T1", name: "Acme" },
    bot_user_id: "U1",
  });
  assert.equal(parsed.accountLabel, "Acme");
  assert.deepEqual(parsed.scopes, ["chat:write", "channels:read"]);
  const notion = DEFAULT_PROVIDERS.find((provider) => provider.id === "notion") as OAuthProvider;
  assert.equal(notion.clientAuth, "basic");
  assert.equal(notion.parseTokenResponse!({
    access_token: "secret_1",
    workspace_id: "w1",
    workspace_name: "Docs",
    bot_id: "b1",
  }).accountLabel, "Docs");
  assert(envKeyReachesRuntime("ANTHROPIC_API_KEY"), "self-host delivers model provider keys");
  assert(!envKeyReachesRuntime("RELAYFILE_TOKEN"));
});

test("admin configuration is optional and validated", () => {
  const env = {
    DATABASE_URL: "postgres://runtime@db/selfhost",
    SELFHOST_PUBLIC_URL: "https://api.selfhosted.company",
    RELAYCAST_URL: "http://relaycast",
    RELAYCAST_PUBLIC_URL: "https://cast.selfhosted.company",
    SESSION_READ_API_URL: "http://relayhistory",
    SESSION_READ_API_PUBLIC_URL: "https://history.selfhosted.company",
    SESSION_READ_API_SECRET: "r".repeat(32),
    RELAYCONTROL_INTROSPECT_SECRET: "i".repeat(32),
    SELFHOST_BOOTSTRAP_TOKEN: "b".repeat(32),
    SELFHOST_ENCRYPTION_KEY_ID: "k1",
    SELFHOST_ENCRYPTION_KEY: "00".repeat(32),
  };
  const defaults = loadConfig(env);
  assert.equal(defaults.internalServiceToken, null);
  assert.equal(defaults.oauthRedirectUrl, "https://api.selfhosted.company/api/v1/integrations/oauth/callback");
  assert.equal(defaults.dashboardUrl, "https://api.selfhosted.company/");
  assert.throws(() => loadConfig({ ...env, SELFHOST_INTERNAL_TOKEN: "short" }), /at least 32 bytes/);
  assert.throws(
    () => loadConfig({ ...env, SELFHOST_OAUTH_REDIRECT_URL: "https://api.selfhosted.company/cb?x=1" }),
    /query string/,
  );
  const custom = loadConfig({
    ...env,
    SELFHOST_INTERNAL_TOKEN: "s".repeat(40),
    SELFHOST_DASHBOARD_URL: "https://selfhosted.company/dashboard/",
  });
  assert.equal(custom.internalServiceToken, "s".repeat(40));
  assert.equal(custom.dashboardUrl, "https://selfhosted.company/dashboard/");
});

test("every admin operation is documented in openapi.yaml", async () => {
  const { readFile } = await import("node:fs/promises");
  const spec = await readFile(new URL("../openapi.yaml", import.meta.url), "utf8");
  for (const path of [
    "/api/v1/organizations/{organizationId}:",
    "/api/v1/workspaces/{workspaceId}/secrets:",
    "/api/v1/workspaces/{workspaceId}/secrets/{name}:",
    "/api/v1/integrations/catalog:",
    "/api/v1/integrations/oauth/callback:",
    "/api/v1/workspaces/{workspaceId}/integrations:",
    "/api/v1/workspaces/{workspaceId}/integrations/providers:",
    "/api/v1/workspaces/{workspaceId}/integrations/connect-session:",
    "/api/v1/workspaces/{workspaceId}/integrations/{provider}/oauth-app:",
    "/api/v1/workspaces/{workspaceId}/integrations/{provider}:",
    "/api/v1/workspaces/{workspaceId}/integrations/{provider}/status:",
    "/api/v1/workspaces/{workspaceId}/integrations/{provider}/settings:",
    "/api/v1/workspaces/{workspaceId}/deployment-api-tokens:",
    "/api/v1/workspaces/{workspaceId}/deployment-api-tokens/{tokenId}:",
    "/api/v1/workspaces/{workspaceId}/relay-node/self-tokens:",
    "/api/v1/workspaces/{workspaceId}/relay-node/self-tokens/{tokenId}:",
    "/api/v1/workspaces/{workspaceId}/admin/audit:",
    "/api/v1/workspaces/{workspaceId}/cloud-agents:",
    "/api/v1/workspaces/{workspaceId}/cloud-agents/{agentId}:",
    "/api/v1/workspaces/{workspaceId}/cloud-agents/{agentId}/activate:",
    "/api/v1/workspaces/{workspaceId}/cloud-agents/{agentId}/check:",
    "/api/v1/workspaces/{workspaceId}/provider-credentials/byok:",
    "/api/v1/workspaces/{workspaceId}/provider-credentials/setup-token:",
    "/api/v1/workspaces/{workspaceId}/provider-credentials/openai-device/start:",
    "/api/v1/workspaces/{workspaceId}/provider-credentials/openai-device/status:",
    "/api/v1/workspaces/{workspaceId}/provider-credentials/xai-device/start:",
    "/api/v1/workspaces/{workspaceId}/provider-credentials/xai-device/status:",
    "/internal/v1/workspaces/{workspaceId}/environment:",
    "/internal/v1/workspaces/{workspaceId}/integrations:",
    "/internal/v1/workspaces/{workspaceId}/integrations/{provider}/token:",
  ]) {
    assert(spec.includes(`\n  ${path}\n`), path);
  }
});

test("just-in-time connect: operator OAuth app from config, admin message, return to the page, CLI shape", async (t) => {
  const ctx = await setup(t, {
    operatorOAuthApps: { mockhub: { clientId: "mock-client", clientSecret: "mock-secret-value-123", scopes: null } },
  });
  const ws = `/api/v1/workspaces/${ctx.workspaceId}`;
  const providers = await request(ctx.origin, `${ws}/integrations/providers`, { token: ctx.member });
  const mockhub = providers.body.providers.find((p: any) => p.id === "mockhub");
  assert.equal(mockhub.configured, true);
  assert.equal(mockhub.configuredBy, "operator");
  assert.equal(mockhub.oauthApp, null, "operator apps are not shown as a workspace app");
  assert(!providers.raw.includes("mock-secret-value-123"));
  const github = providers.body.providers.find((p: any) => p.id === "github");
  assert.equal(github.configured, false);
  assert.equal(github.adminMessage, "Your administrator needs to configure the GitHub app before it can be connected.");

  const unconfigured = await request(ctx.origin, `${ws}/integrations/connect-session`, {
    method: "POST",
    token: ctx.member,
    body: { allowedIntegrations: ["github"] },
  });
  assert.equal(unconfigured.status, 409);
  assert.equal(unconfigured.body.message, "Your administrator needs to configure the GitHub app before it can be connected.");

  // A member connects just in time from a flow page and comes back to it.
  const returnTo = `${ctx.origin}/dashboard/#/flows/f1`;
  const session = await request(ctx.origin, `${ws}/integrations/connect-session`, {
    method: "POST",
    token: ctx.member,
    body: { allowedIntegrations: ["mockhub"], returnTo },
  });
  assert.equal(session.status, 200);
  assert.equal(typeof session.body.relayWorkspaceId, "string");
  const link = new URL(session.body.connectLink);
  assert.equal(link.origin + link.pathname, `${ctx.mock.origin}/authorize`, "reaches the provider authorize URL");
  assert.equal(link.searchParams.get("client_id"), "mock-client");
  assert.equal(link.searchParams.get("redirect_uri"), `${ctx.origin}/api/v1/integrations/oauth/callback`);
  const authorize = await fetch(link, { redirect: "manual" });
  const callback = await fetch(authorize.headers.get("location")!);
  const page = await callback.text();
  assert.equal(callback.status, 200);
  assert(page.includes(`href="${returnTo}"`), "the callback page returns to where the user was");
  assert(page.includes("Return to where you were"));
  const status = await request(ctx.origin, `${ws}/integrations/mockhub/status`, { token: ctx.member });
  assert.equal(status.body.ready, true);

  // A returnTo on another origin is ignored.
  const offsite = await request(ctx.origin, `${ws}/integrations/connect-session`, {
    method: "POST",
    token: ctx.member,
    body: { allowedIntegrations: ["mockhub"], returnTo: "https://evil.example/phish" },
  });
  const offsiteCallback = await fetch((await fetch(new URL(offsite.body.connectLink), { redirect: "manual" })).headers.get("location")!);
  const offsitePage = await offsiteCallback.text();
  assert(!offsitePage.includes("evil.example"));
  assert(offsitePage.includes(`href="${ctx.origin}/dashboard/"`));
});

test("connect-session returnTo accepts an extra site's dashboard origin, and only dashboard origins", async (t) => {
  const extraDashboard = "https://app.public.example.com";
  const ctx = await setup(t, {
    operatorOAuthApps: { mockhub: { clientId: "mock-client", clientSecret: "mock-secret-value-123", scopes: null } },
    extraSites: [{ dashboardOrigin: extraDashboard, apiOrigin: "https://api.public.example.com" }],
  });
  const ws = `/api/v1/workspaces/${ctx.workspaceId}`;
  async function callbackPage(returnTo: string): Promise<string> {
    const session = await request(ctx.origin, `${ws}/integrations/connect-session`, {
      method: "POST",
      token: ctx.member,
      body: { allowedIntegrations: ["mockhub"], returnTo },
    });
    assert.equal(session.status, 200);
    const authorize = await fetch(new URL(session.body.connectLink), { redirect: "manual" });
    return (await fetch(authorize.headers.get("location")!)).text();
  }
  const extra = `${extraDashboard}/dashboard/#/flows/f1`;
  assert((await callbackPage(extra)).includes(`href="${extra}"`), "an extra site's dashboard");
  const primary = `${ctx.origin}/dashboard/#/flows/f1`;
  assert((await callbackPage(primary)).includes(`href="${primary}"`), "the primary dashboard");
  // An extra site's API origin is not a dashboard; neither is an unconfigured origin.
  for (const refused of ["https://api.public.example.com/dashboard/", "https://evil.example.com/phish"]) {
    const page = await callbackPage(refused);
    assert(!page.includes(new URL(refused).host), refused);
    assert(page.includes(`href="${ctx.origin}/dashboard/"`), refused);
  }
});

test("operator OAuth apps load from env and mounted Secret files", async () => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = await mkdtemp(join(tmpdir(), "rc-oauth-"));
  try {
    await writeFile(join(dir, "secret"), "gh-secret-from-file\n");
    const apps = loadOperatorOAuthApps({
      SELFHOST_OAUTH_GITHUB_CLIENT_ID: "gh-client",
      SELFHOST_OAUTH_GITHUB_CLIENT_SECRET_FILE: join(dir, "secret"),
      SELFHOST_OAUTH_GOOGLE_MAIL_CLIENT_ID: "gm-client",
      SELFHOST_OAUTH_GOOGLE_MAIL_CLIENT_SECRET: "gm-secret",
      SELFHOST_OAUTH_GOOGLE_MAIL_SCOPES: "a b,c",
      SELFHOST_OAUTH_REDIRECT_URL: "https://x.test/cb",
    });
    assert.deepEqual(apps, {
      github: { clientId: "gh-client", clientSecret: "gh-secret-from-file", scopes: null },
      "google-mail": { clientId: "gm-client", clientSecret: "gm-secret", scopes: ["a", "b", "c"] },
    });
    assert.throws(() => loadOperatorOAuthApps({ SELFHOST_OAUTH_SLACK_CLIENT_ID: "s" }), /CLIENT_SECRET/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("connection health: catalog and listing verify API keys, preserve refusal vs outage, and retry", async t => {
  let providerStatus=200;
  const requests: Array<{url:string;authorization:string|null}> = [];
  const ctx=await setup(t,{},async(url,init)=>{
    requests.push({url,authorization:new Headers(init.headers).get("authorization")});
    return Response.json({id:"neon-user",email:"bot@example.test"}, {status:providerStatus});
  });
  const ws=`/api/v1/workspaces/${ctx.workspaceId}`;
  const saved=await request(ctx.origin,`${ws}/integrations/neon`,{method:"POST",token:ctx.owner,body:{credentials:{apiKey:"health-secret-sentinel"}}});
  assert.equal(saved.status,201);
  const catalog=await request(ctx.origin,`${ws}/integrations/providers`,{token:ctx.member});
  const connection=catalog.body.providers.find((p:any)=>p.id === "neon").connection;
  assert.equal(connection.authorizationStatus,"active");
  assert.equal(connection.authorizationReason,"provider_verified");
  assert.equal(requests[0]?.url,"https://console.neon.tech/api/v2/users/me");
  assert.equal(requests[0]?.authorization,"Bearer health-secret-sentinel");
  assert(!catalog.raw.includes("health-secret-sentinel"));
  await request(ctx.origin,`${ws}/integrations`,{token:ctx.member});
  assert.equal(requests.length,1,"repeated listings reuse the revision-bound proof");
  const internal=await request(ctx.origin,`/internal/v1/workspaces/${ctx.workspaceId}/integrations`,{token:SERVICE});
  assert.equal(internal.status,200);
  assert.equal(internal.body.integrations[0].upstreamConnected,true,"internal local readiness contract is unchanged");
  providerStatus=429;
  const limited=await request(ctx.origin,`${ws}/integrations?refreshAuthorization=true`,{token:ctx.member});
  assert.equal(limited.body[0].authorizationStatus,"unknown");
  assert.equal(limited.body[0].authorizationReason,"rate_limited");
  assert.equal(limited.body[0].upstreamConnected,true);
  providerStatus=401;
  const rejected=await request(ctx.origin,`${ws}/integrations?refreshAuthorization=true`,{token:ctx.member});
  assert.equal(rejected.body[0].authorizationStatus,"inactive");
  providerStatus=200;
  const retried=await request(ctx.origin,`${ws}/integrations?refreshAuthorization=true`,{token:ctx.member});
  assert.equal(retried.body[0].authorizationStatus,"active");
  const other=await request(ctx.origin,`/api/v1/workspaces/${ctx.otherWorkspaceId}/integrations`,{token:ctx.owner});
  assert.notEqual(other.status,200);
});

test("expired unrefreshable credentials stay inactive despite the committed error-marker version", async t => {
  const ctx=await setup(t);
  await ctx.database.query(`INSERT INTO integration_connections
    (id,workspace_id,provider,auth_mode,status,credentials_ciphertext,token_type,access_token_expires_at)
    VALUES (gen_random_uuid(),$1,'mockhub','oauth2','ready',$2,'bearer',now()-interval '1 hour')`,
    [ctx.workspaceId,encryptSecret(JSON.stringify({accessToken:"expired-secret",refreshToken:null}),KEYRING.active)]);
  const ws=`/api/v1/workspaces/${ctx.workspaceId}`;
  for(let attempt=0;attempt<2;attempt++){
    const listed=await request(ctx.origin,`${ws}/integrations`,{token:ctx.member});
    assert.equal(listed.status,200);
    assert.equal(listed.body[0].authorizationStatus,"inactive");
    assert.equal(listed.body[0].authorizationReason,"credentials_rejected");
    assert(!listed.raw.includes("expired-secret"));
  }
});

test("authorization proof is bound atomically to the token version across same-id reconnects", async t => {
  const ctx=await setup(t,{},async()=>Response.json({id:"neon-user",email:"bot@example.test"}));
  const ws=`/api/v1/workspaces/${ctx.workspaceId}`;
  const saved=await request(ctx.origin,`${ws}/integrations/neon`,{method:"POST",token:ctx.owner,body:{credentials:{apiKey:"old-key"}}});
  assert.equal(saved.status,201);
  const original=ctx.connections.runtimeToken.bind(ctx.connections);
  ctx.connections.runtimeToken=async input=>{
    const token=await original(input);
    await ctx.database.query(`UPDATE integration_connections SET credentials_ciphertext=$2,updated_at=now()
      WHERE workspace_id=$1 AND provider='neon'`,
      [ctx.workspaceId,encryptSecret(JSON.stringify({fields:{apiKey:"replacement-key"}}),KEYRING.active)]);
    return token;
  };
  const listed=await request(ctx.origin,`${ws}/integrations`,{token:ctx.member});
  assert.equal(listed.status,200);
  assert.equal(listed.body[0].connectionId,saved.body.connectionId,"reconnect retained the binding id");
  assert.equal(listed.body[0].authorizationStatus,"unknown","old credentials cannot verify a replacement");
  assert.equal(listed.body[0].authorizationReason,"connection_changed");
  assert(!listed.raw.includes("old-key") && !listed.raw.includes("replacement-key"));
});

test("cookie writes to secrets and coding agents apply the same origin check as the other cookie writes", async t => {
  const ctx = await setup(t, {}, async () => new Response("{}", { status: 200 }));
  const base = `/api/v1/workspaces/${ctx.workspaceId}`;
  const cookie = `agent_relay_session=${ctx.owner}`;
  const names = async () => (await ctx.database.query<{ name: string }>(
    "SELECT name FROM workspace_env_vars WHERE workspace_id = $1 ORDER BY name", [ctx.workspaceId])).rows.map(row => row.name);
  const agents = async () => (await ctx.database.query<{ id: string }>(
    "SELECT id FROM coding_agent_credentials WHERE workspace_id = $1 ORDER BY id", [ctx.workspaceId])).rows.map(row => row.id);

  const seeded = await request(ctx.origin, `${base}/secrets`, {
    method: "POST", token: ctx.owner, body: { name: "KEEP_ME", value: "seeded-value-123456" },
  });
  assert.equal(seeded.status, 201);
  const agent = await request(ctx.origin, `${base}/provider-credentials/byok`, {
    method: "POST", token: ctx.owner, body: { modelProvider: "anthropic", key: "sk-ant-api03-origin-check-plaintext-0001" },
  });
  assert.equal(agent.status, 201);
  const agentId = agent.body.id as string;

  for (const headers of [{ origin: "https://elsewhere.example" }, {}] as Array<Record<string, string>>) {
    const label = headers.origin ? "foreign Origin" : "no Origin";
    const post = await request(ctx.origin, `/cloud${base}/secrets`, {
      method: "POST", cookie, headers, body: { name: "REFUSED", value: "refused-value-123456" },
    });
    assert.equal(post.status, 403, `secret POST, ${label}`);
    assert.equal(post.body.error, "csrf_rejected");
    const del = await request(ctx.origin, `/cloud${base}/secrets/KEEP_ME`, { method: "DELETE", cookie, headers });
    assert.equal(del.status, 403, `secret DELETE, ${label}`);
    assert.equal(del.body.error, "csrf_rejected");
    const agentDelete = await request(ctx.origin, `/cloud${base}/cloud-agents/${agentId}`, { method: "DELETE", cookie, headers });
    assert.equal(agentDelete.status, 403, `coding agent DELETE, ${label}`);
    assert.equal(agentDelete.body.error, "csrf_rejected");
  }
  assert.deepEqual(await names(), ["KEEP_ME"], "refused cookie writes change no secret");
  assert.deepEqual(await agents(), [agentId], "refused cookie deletes keep the credential");

  const allowed = { origin: ctx.origin };
  const post = await request(ctx.origin, `/cloud${base}/secrets`, {
    method: "POST", cookie, headers: allowed, body: { name: "VIA_COOKIE", value: "cookie-value-123456" },
  });
  assert.equal(post.status, 201);
  const del = await request(ctx.origin, `/cloud${base}/secrets/VIA_COOKIE`, { method: "DELETE", cookie, headers: allowed });
  assert.equal(del.status, 200);
  const agentDelete = await request(ctx.origin, `/cloud${base}/cloud-agents/${agentId}`, { method: "DELETE", cookie, headers: allowed });
  assert.equal(agentDelete.status, 200);
  assert.deepEqual(await agents(), []);

  // Bearer callers send no Origin and are unaffected.
  const bearerPost = await request(ctx.origin, `${base}/secrets`, {
    method: "POST", token: ctx.owner, body: { name: "VIA_BEARER", value: "bearer-value-123456" },
  });
  assert.equal(bearerPost.status, 201);
  assert.equal((await request(ctx.origin, `${base}/secrets/VIA_BEARER`, { method: "DELETE", token: ctx.owner })).status, 200);
  assert.equal((await request(ctx.origin, `${base}/secrets/KEEP_ME`, { method: "DELETE", token: ctx.owner })).status, 200);
  assert.deepEqual(await names(), []);
  const bearerAgent = await request(ctx.origin, `${base}/provider-credentials/byok`, {
    method: "POST", token: ctx.owner, body: { modelProvider: "anthropic", key: "sk-ant-api03-origin-check-plaintext-0002" },
  });
  assert.equal(bearerAgent.status, 201);
  assert.equal((await request(ctx.origin, `${base}/cloud-agents/${bearerAgent.body.id}`, { method: "DELETE", token: ctx.owner })).status, 200);
});


test("Flow repository approval DELETE checks cookie Origin before mutating policy", async t => {
  const ctx=await setup(t,{},async()=>new Response("{}",{status:200}));
  const route=`/api/v1/workspaces/${ctx.workspaceId}/integrations/github/flow-repositories`;
  for (const headers of [{origin:"https://elsewhere.example"},{}] as Array<Record<string,string>>) {
    const result=await request(ctx.origin,route,{method:"DELETE",cookie:`agent_relay_session=${ctx.owner}`,headers,body:{owner:"example",repo:"project"}});
    assert.equal(result.status,403); assert.equal(result.body.error,"csrf_rejected");
  }
});


test("Flow repository policy requires canonical membership and is disabled without its resolver", async t=>{
  const ctx=await setup(t);const route=`/api/v1/workspaces/${ctx.workspaceId}/integrations/github/flow-repositories`;
  assert.equal((await request(ctx.origin,route,{method:"DELETE",token:ctx.member,body:{owner:"example",repo:"project"}})).status,403);
  assert.equal((await request(ctx.origin,route,{method:"DELETE",token:ctx.owner,body:{owner:"example",repo:"project"}})).status,200);
  assert.equal(createAdminModule({config:ctx.config,database:ctx.database,keyring:KEYRING}).flowProviders,undefined);
});
