import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { hashSecret } from "../src/crypto.js";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { NO_FEATURES } from "../src/features.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import {
  bumpMessagingGeneration, bumpOrganizationMessagingGenerations, effectiveScope, messagingPolicy, messagingPolicySnapshot,
  type MessagingDefaultScope, type MessagingScope,
} from "../src/messaging/messaging-scope.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

/**
 * "Who can message my agents" settings (docs/messaging-scope.md): the routes'
 * access rules, validation, the narrowing math, the generation, the snapshot
 * Control will push to the engine, and the audit rows. Nothing enforces them.
 */

const BOOTSTRAP = "bootstrap-token-that-is-at-least-32-bytes";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };

type Role = "owner" | "admin" | "member" | "guest";

async function setup(t: TestContext) {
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
    sessionReadApi: { url: "http://relayhistory.invalid", publicUrl: "https://history.selfhosted.test", secret: "r".repeat(32) },
    bootstrapToken: BOOTSTRAP,
    encryptionKeyring: KEYRING,
    internalServiceToken: null,
    oauthRedirectUrl: `${origin}/api/v1/integrations/oauth/callback`,
    dashboardUrl: `${origin}/`,
    port: 0,
    host: "127.0.0.1",
  };
  const store = new ControlPlaneStore(database, KEYRING, 0, { tenancy: "multi" });
  control.on("request", createApp({ config, store, features: { ...NO_FEATURES, teams: true } }));
  t.after(async () => {
    await close(control);
    await database.close();
  });

  const organization = async (name: string) => {
    const created = await request(origin, "/api/v1/organizations", {
      method: "POST", token: BOOTSTRAP, body: { name, ownerEmail: `owner@${name}.test`, ownerName: "Owner" },
    });
    assert.equal(created.status, 201, created.raw);
    const id = created.body.id as string;
    const workspace = await request(origin, `/api/v1/organizations/${id}/workspaces`, {
      method: "POST", token: BOOTSTRAP, body: { name: `${name}-ws`, relaycastApiKey: `rk_${name}`, relaycastWorkspaceId: `rw_${name}` },
    });
    assert.equal(workspace.status, 201, workspace.raw);
    return { id, ownerId: created.body.owner.id as string, workspaceId: workspace.body.id as string };
  };
  const addMember = async (organizationId: string, email: string, role: Role = "member") => {
    const added = await request(origin, `/api/v1/organizations/${organizationId}/memberships`, {
      method: "POST", token: BOOTSTRAP, body: { email, name: email, role },
    });
    assert.equal(added.status, 200, added.raw);
    return added.body.userId as string;
  };
  const tokenFor = async (userId: string, organizationId: string, workspaceId: string) =>
    (await database.transaction((tx) => store.issueBrowserSession(tx, { userId, organizationId, workspaceId, label: "messaging-scope-test" }))).accessToken;

  const a = await organization("acme");
  const b = await organization("globex");
  const adminId = await addMember(a.id, "admin@acme.test", "admin");
  const memberId = await addMember(a.id, "member@acme.test");
  const otherId = await addMember(a.id, "other@acme.test");
  const guestId = await addMember(a.id, "guest@acme.test", "guest");
  const outsiderId = await addMember(b.id, "member@globex.test");
  const tokens = {
    owner: await tokenFor(a.ownerId, a.id, a.workspaceId),
    admin: await tokenFor(adminId, a.id, a.workspaceId),
    member: await tokenFor(memberId, a.id, a.workspaceId),
    guest: await tokenFor(guestId, a.id, a.workspaceId),
    outsider: await tokenFor(outsiderId, b.id, b.workspaceId),
    operator: BOOTSTRAP,
  };
  const ws = (suffix: string, workspaceId = a.workspaceId) => `/api/v1/workspaces/${workspaceId}${suffix}`;
  const call = (token: string, method: string, path: string, body?: unknown) =>
    request(origin, path, { method, token, ...(body === undefined ? {} : { body }) });
  const audit = async (prefix = "messaging_") => (await database.query<{ action: string; actor_kind: string; actor_id: string | null; target: string; workspace_id: string | null }>(
    `SELECT action, actor_kind, actor_id::text AS actor_id, target, workspace_id::text AS workspace_id
       FROM admin_audit_events WHERE action LIKE $1 ORDER BY created_at, id`,
    [`${prefix}%`],
  )).rows;
  const generation = async (workspaceId = a.workspaceId) => (await messagingPolicy(database, workspaceId)).generation;
  /** A browser session cookie for a person, for the cookie CSRF checks. */
  const cookieFor = async (userId: string, organizationId = a.id, workspaceId = a.workspaceId) =>
    `agent_relay_session=${(await database.transaction((tx) => store.issueBrowserSession(tx, { userId, organizationId, workspaceId, label: "cookie" }))).accessToken}`;
  /** Organization routes, as the operator. */
  const org = (method: string, suffix: string, body?: unknown, organizationId = a.id) =>
    call(BOOTSTRAP, method, `/api/v1/organizations/${organizationId}${suffix}`, body);
  /** Moves every open team window back an hour, so the next close keeps the row (closed, not deleted). */
  const age = () => database.query("UPDATE organization_team_assignments SET starts_at = starts_at - interval '1 hour' WHERE ends_at IS NULL");
  return { database, store, origin, a, b, adminId, memberId, otherId, guestId, outsiderId, tokens, ws, call, audit, generation,
    addMember, tokenFor, cookieFor, org, age };
}

test("effectiveScope: the narrower of the person's setting and the workspace default", () => {
  const matrix: [MessagingScope | undefined | null, MessagingDefaultScope, MessagingScope][] = [
    [undefined, "everyone", "everyone"],
    [null, "everyone", "everyone"],
    ["everyone", "everyone", "everyone"],
    ["teams", "everyone", "teams"],
    ["only", "everyone", "only"],
    [undefined, "teams", "teams"],
    [null, "teams", "teams"],
    ["everyone", "teams", "teams"],
    ["teams", "teams", "teams"],
    ["only", "teams", "only"],
  ];
  for (const [own, workspaceDefault, expected] of matrix) {
    assert.equal(effectiveScope(own, workspaceDefault), expected, `${own} with default ${workspaceDefault}`);
  }
});

test("messaging-scope/me: members, admins and owners read and set their own; guests, the operator and another organization are refused", async (t) => {
  const env = await setup(t);
  const me = env.ws("/messaging-scope/me");

  for (const token of [env.tokens.member, env.tokens.admin, env.tokens.owner]) {
    const read = await env.call(token, "GET", me);
    assert.equal(read.status, 200, read.raw);
    assert.deepEqual(read.body, { scope: "everyone", allow: [], effectiveScope: "everyone", defaultScope: "everyone", updatedAt: null });
  }
  for (const method of ["GET", "PUT"]) {
    const guest = await env.call(env.tokens.guest, method, me, method === "PUT" ? { scope: "teams" } : undefined);
    assert.equal(guest.status, 403, guest.raw);
    assert.equal(guest.body.error, "guest_forbidden");
    const operator = await env.call(env.tokens.operator, method, me, method === "PUT" ? { scope: "teams" } : undefined);
    assert.equal(operator.status, 401, operator.raw);
    const outsider = await env.call(env.tokens.outsider, method, me, method === "PUT" ? { scope: "teams" } : undefined);
    assert.equal(outsider.status, 404, outsider.raw);
    assert.equal(outsider.body.error, "workspace_not_found");
  }

  const set = await env.call(env.tokens.member, "PUT", me, { scope: "only", allow: [env.otherId, env.adminId] });
  assert.equal(set.status, 200, set.raw);
  assert.equal(set.body.scope, "only");
  assert.deepEqual(set.body.allow, [env.otherId, env.adminId].sort());
  assert.equal(set.body.effectiveScope, "only");
  // Settings are per person: the admin's own setting is untouched.
  assert.equal((await env.call(env.tokens.admin, "GET", me)).body.scope, "everyone");

  // A cookie write needs an allowed Origin.
  const pair = await env.database.transaction((tx) => env.store.issueBrowserSession(tx, {
    userId: env.memberId, organizationId: env.a.id, workspaceId: env.a.workspaceId, label: "cookie",
  }));
  const cookie = `agent_relay_session=${pair.accessToken}`;
  const cookiePath = `/cloud${me}`;
  for (const headers of [{ origin: "https://attacker.example" }, {} as Record<string, string>]) {
    const refused = await request(env.origin, cookiePath, { method: "PUT", cookie, headers, body: { scope: "teams" } });
    assert.equal(refused.status, 403, refused.raw);
    assert.equal(refused.body.error, "csrf_rejected");
  }
  const allowed = await request(env.origin, cookiePath, { method: "PUT", cookie, headers: { origin: env.origin }, body: { scope: "teams" } });
  assert.equal(allowed.status, 200, allowed.raw);
  assert.equal(allowed.body.scope, "teams");
});

test("messaging-scope/me validation: only names deduplicated internal members of the same organization, at most 50", async (t) => {
  const env = await setup(t);
  const me = env.ws("/messaging-scope/me");
  const before = await env.generation();
  const refuse = async (body: unknown, code: string) => {
    const refused = await env.call(env.tokens.member, "PUT", me, body);
    assert.equal(refused.status, 400, `${JSON.stringify(body)}: ${refused.raw}`);
    assert.equal(refused.body.error, code, JSON.stringify(body));
  };
  await refuse({}, "invalid_request");
  await refuse({ scope: "nobody" }, "invalid_request");
  await refuse({ scope: "only", other: 1 }, "invalid_request");
  await refuse({ scope: "only", allow: "x" }, "invalid_request");
  await refuse({ scope: "only", allow: ["not-a-uuid"] }, "invalid_request");
  await refuse({ scope: "only", allow: [42] }, "invalid_request");
  await refuse({ scope: "everyone", allow: [env.otherId] }, "invalid_request");
  await refuse({ scope: "teams", allow: [env.otherId] }, "invalid_request");
  await refuse({ scope: "only", allow: Array.from({ length: 51 }, () => randomUUID()) }, "invalid_request");
  await refuse({ scope: "only", allow: Array.from({ length: 201 }, () => env.otherId) }, "invalid_request");
  // Guests, another organization's members and unknown ids.
  await refuse({ scope: "only", allow: [env.guestId] }, "invalid_allow");
  await refuse({ scope: "only", allow: [env.outsiderId] }, "invalid_allow");
  await refuse({ scope: "only", allow: [env.otherId, randomUUID()] }, "invalid_allow");
  // Nothing was stored.
  assert.equal((await env.call(env.tokens.member, "GET", me)).body.scope, "everyone");
  assert.equal(await env.generation(), before);

  // Deduplicated, case-insensitively; the caller is always on their own list.
  const deduped = await env.call(env.tokens.member, "PUT", me, {
    scope: "only", allow: [env.otherId, env.otherId.toUpperCase(), env.memberId, env.otherId],
  });
  assert.equal(deduped.status, 200, deduped.raw);
  assert.deepEqual(deduped.body.allow, [env.otherId]);
  // Many repeats of one person still count as one.
  const repeated = await env.call(env.tokens.member, "PUT", me, { scope: "only", allow: Array.from({ length: 60 }, () => env.adminId) });
  assert.equal(repeated.status, 200, repeated.raw);
  assert.deepEqual(repeated.body.allow, [env.adminId]);
  // `only` with nobody named: only me.
  const alone = await env.call(env.tokens.member, "PUT", me, { scope: "only", allow: [] });
  assert.equal(alone.status, 200, alone.raw);
  assert.deepEqual(alone.body.allow, []);
  // Leaving `only` clears the list.
  const wide = await env.call(env.tokens.member, "PUT", me, { scope: "everyone" });
  assert.deepEqual([wide.status, wide.body.scope, wide.body.allow], [200, "everyone", []]);

  // Exactly 50 internal members is accepted.
  const fifty: string[] = [];
  for (let index = 0; index < 50; index++) fifty.push(await env.addMember(env.a.id, `p${index}@acme.test`));
  const full = await env.call(env.tokens.member, "PUT", me, { scope: "only", allow: fifty });
  assert.equal(full.status, 200, full.raw);
  assert.equal(full.body.allow.length, 50);
  await refuse({ scope: "only", allow: [...fifty, env.otherId] }, "invalid_request");
});

test("messaging-policy: any member reads, owner/admin set defaultScope, only the operator sets mode", async (t) => {
  const env = await setup(t);
  const policy = env.ws("/messaging-policy");
  // Adding the members already bumped the generation (the membership trigger).
  const initial = (await env.call(env.tokens.member, "GET", policy)).body;
  assert.deepEqual([initial.mode, initial.defaultScope], ["off", "everyone"]);
  assert.ok(initial.generation > 0);

  assert.equal(initial.sync, undefined, "members never see the sync state");
  for (const token of [env.tokens.admin, env.tokens.owner, env.tokens.operator]) {
    const read = await env.call(token, "GET", policy);
    assert.equal(read.status, 200, read.raw);
    // Owners, admins and the operator also see the engine sync state (off here).
    const { sync, ...rest } = read.body;
    assert.deepEqual(rest, initial);
    assert.equal(sync.enabled, false);
  }
  const guest = await env.call(env.tokens.guest, "GET", policy);
  assert.deepEqual([guest.status, guest.body.error], [403, "guest_forbidden"]);
  const outsider = await env.call(env.tokens.outsider, "GET", policy);
  assert.deepEqual([outsider.status, outsider.body.error], [404, "workspace_not_found"]);
  // The operator bearer is bound to no workspace, but an unknown one is still 404.
  for (const id of [randomUUID(), "not-a-uuid"]) {
    const unknown = await env.call(env.tokens.operator, "GET", env.ws("/messaging-policy", id));
    assert.equal(unknown.status, 404, unknown.raw);
  }

  // Writes.
  const member = await env.call(env.tokens.member, "PATCH", policy, { defaultScope: "teams" });
  assert.deepEqual([member.status, member.body.error], [403, "forbidden"]);
  const memberMode = await env.call(env.tokens.member, "PATCH", policy, { mode: "audit" });
  assert.equal(memberMode.status, 403);
  for (const token of [env.tokens.admin, env.tokens.owner]) {
    const mode = await env.call(token, "PATCH", policy, { mode: "enforce" });
    assert.deepEqual([mode.status, mode.body.error], [403, "operator_only"]);
    // A mixed body is refused whole.
    const mixed = await env.call(token, "PATCH", policy, { mode: "audit", defaultScope: "teams" });
    assert.deepEqual([mixed.status, mixed.body.error], [403, "operator_only"]);
  }
  const guestWrite = await env.call(env.tokens.guest, "PATCH", policy, { defaultScope: "teams" });
  assert.deepEqual([guestWrite.status, guestWrite.body.error], [403, "guest_forbidden"]);
  const outsiderWrite = await env.call(env.tokens.outsider, "PATCH", policy, { defaultScope: "teams" });
  assert.equal(outsiderWrite.status, 404);
  assert.deepEqual((await env.call(env.tokens.member, "GET", policy)).body, initial);

  const admin = await env.call(env.tokens.admin, "PATCH", policy, { defaultScope: "teams" });
  assert.equal(admin.status, 200, admin.raw);
  assert.equal(admin.body.defaultScope, "teams");
  assert.equal(admin.body.mode, "off");
  const owner = await env.call(env.tokens.owner, "PATCH", policy, { defaultScope: "everyone" });
  assert.equal(owner.body.defaultScope, "everyone");
  const operator = await env.call(env.tokens.operator, "PATCH", policy, { mode: "audit", defaultScope: "teams" });
  assert.equal(operator.status, 200, operator.raw);
  assert.deepEqual([operator.body.mode, operator.body.defaultScope], ["audit", "teams"]);
  // Another organization's workspace is not touched.
  const otherOrg = (await env.call(env.tokens.outsider, "GET", env.ws("/messaging-policy", env.b.workspaceId))).body;
  assert.deepEqual([otherOrg.mode, otherOrg.defaultScope], ["off", "everyone"]);

  // Validation.
  for (const body of [{}, { other: 1 }, { defaultScope: "only" }, { defaultScope: "nobody" }, { mode: "on" }, { mode: true }]) {
    const refused = await env.call(env.tokens.operator, "PATCH", policy, body);
    assert.deepEqual([refused.status, refused.body.error], [400, "invalid_request"], JSON.stringify(body));
  }
  // Owner/admin validation of defaultScope happens after the role check.
  assert.equal((await env.call(env.tokens.admin, "PATCH", policy, { defaultScope: "only" })).status, 400);
});

test("guest grants: owner/admin list, grant and revoke; validation; refusals", async (t) => {
  const env = await setup(t);
  const grants = env.ws("/messaging-policy/guest-grants");
  const grant = (guestId: string, personId: string, workspaceId?: string) =>
    env.ws(`/messaging-policy/guest-grants/${guestId}/${personId}`, workspaceId);

  for (const [token, status] of [[env.tokens.member, 403], [env.tokens.guest, 403], [env.tokens.operator, 401], [env.tokens.outsider, 404]] as const) {
    for (const [method, path] of [["GET", grants], ["PUT", grant(env.guestId, env.memberId)], ["DELETE", grant(env.guestId, env.memberId)]] as const) {
      const refused = await env.call(token, method, path);
      assert.equal(refused.status, status, `${method} ${path}: ${refused.raw}`);
    }
  }

  const created = await env.call(env.tokens.admin, "PUT", grant(env.guestId, env.memberId));
  assert.equal(created.status, 200, created.raw);
  assert.equal(created.body.created, true);
  assert.deepEqual([created.body.grant.guestId, created.body.grant.personId, created.body.grant.grantedBy],
    [env.guestId, env.memberId, env.adminId]);
  const again = await env.call(env.tokens.owner, "PUT", grant(env.guestId.toUpperCase(), env.memberId));
  assert.equal(again.body.created, false);
  assert.equal(again.body.grant.grantedBy, env.adminId);
  const listed = await env.call(env.tokens.owner, "GET", grants);
  assert.equal(listed.status, 200);
  assert.deepEqual(listed.body.grants.map((g: { guestId: string; personId: string }) => [g.guestId, g.personId]), [[env.guestId, env.memberId]]);

  // The guest must be a guest, the person internal, both in this organization.
  for (const [guestId, personId] of [
    [env.otherId, env.memberId],
    [env.guestId, env.guestId],
    [env.guestId, env.outsiderId],
    [randomUUID(), env.memberId],
    [env.guestId, randomUUID()],
  ]) {
    const refused = await env.call(env.tokens.owner, "PUT", grant(guestId!, personId!));
    assert.deepEqual([refused.status, refused.body.error], [400, "invalid_grant"], `${guestId} ${personId}`);
  }
  const malformed = await env.call(env.tokens.owner, "PUT", grant("x", env.memberId));
  assert.deepEqual([malformed.status, malformed.body.error], [400, "invalid_request"]);

  const revoked = await env.call(env.tokens.owner, "DELETE", grant(env.guestId, env.memberId));
  assert.deepEqual([revoked.status, revoked.body], [200, { revoked: true }]);
  const twice = await env.call(env.tokens.owner, "DELETE", grant(env.guestId, env.memberId));
  assert.deepEqual(twice.body, { revoked: false });
  assert.deepEqual((await env.call(env.tokens.owner, "GET", grants)).body.grants, []);
});

test("generation: advances by one on each effective change, never on a no-op or refusal, and never goes down", async (t) => {
  const env = await setup(t);
  const seen: number[] = [await env.generation()];
  const step = async (expectChange: boolean, run: () => Promise<{ status: number; raw: string }>) => {
    const result = await run();
    assert.ok(result.status < 500, result.raw);
    const now = await env.generation();
    assert.equal(now, seen.at(-1)! + (expectChange ? 1 : 0), result.raw);
    seen.push(now);
  };
  const me = env.ws("/messaging-scope/me");
  const policy = env.ws("/messaging-policy");
  const grant = env.ws(`/messaging-policy/guest-grants/${env.guestId}/${env.memberId}`);
  const base = seen[0]!;
  await step(false, () => env.call(env.tokens.member, "PUT", me, { scope: "everyone" }));
  await step(true, () => env.call(env.tokens.member, "PUT", me, { scope: "teams" }));
  await step(false, () => env.call(env.tokens.member, "PUT", me, { scope: "teams" }));
  await step(true, () => env.call(env.tokens.member, "PUT", me, { scope: "only", allow: [env.otherId] }));
  await step(false, () => env.call(env.tokens.member, "PUT", me, { scope: "only", allow: [env.otherId, env.otherId] }));
  await step(true, () => env.call(env.tokens.member, "PUT", me, { scope: "only", allow: [env.otherId, env.adminId] }));
  await step(false, () => env.call(env.tokens.member, "PUT", me, { scope: "only", allow: [env.guestId] }));
  await step(true, () => env.call(env.tokens.admin, "PATCH", policy, { defaultScope: "teams" }));
  await step(false, () => env.call(env.tokens.admin, "PATCH", policy, { defaultScope: "teams" }));
  await step(false, () => env.call(env.tokens.admin, "PATCH", policy, { mode: "audit" }));
  await step(true, () => env.call(env.tokens.operator, "PATCH", policy, { mode: "audit" }));
  // One request that changes both fields is one change.
  await step(true, () => env.call(env.tokens.operator, "PATCH", policy, { mode: "enforce", defaultScope: "everyone" }));
  await step(true, () => env.call(env.tokens.owner, "PUT", grant));
  await step(false, () => env.call(env.tokens.owner, "PUT", grant));
  await step(true, () => env.call(env.tokens.owner, "DELETE", grant));
  await step(false, () => env.call(env.tokens.owner, "DELETE", grant));
  assert.deepEqual([...seen].sort((x, y) => x - y), seen);
  assert.equal(seen.at(-1), base + 8);
  // The API answers carry the same generation.
  assert.equal((await env.call(env.tokens.member, "GET", policy)).body.generation, base + 8);

  // The bump functions.
  assert.equal(await bumpMessagingGeneration(env.database, env.a.workspaceId), base + 9);
  const second = await env.call(env.tokens.operator, "POST", `/api/v1/organizations/${env.a.id}/workspaces`, {
    name: "acme-second", relaycastApiKey: "rk_acme_2", relaycastWorkspaceId: "rw_acme_2",
  });
  assert.equal(second.status, 201, second.raw);
  const otherBefore = await env.generation(env.b.workspaceId);
  const secondBefore = await env.generation(second.body.id);
  assert.equal(await bumpOrganizationMessagingGenerations(env.database, env.a.id), 2);
  assert.equal(await env.generation(), base + 10);
  assert.equal(await env.generation(second.body.id), secondBefore + 1);
  // Another organization's workspaces are not bumped.
  assert.equal(await env.generation(env.b.workspaceId), otherBefore);
  // Concurrent bumps each count.
  await Promise.all(Array.from({ length: 5 }, () => bumpMessagingGeneration(env.database, env.a.workspaceId)));
  assert.equal(await env.generation(), base + 15);
});

test("messagingPolicySnapshot: effective scopes, allow lists, teams, admin and guest flags, guest grants; removed members drop out", async (t) => {
  const env = await setup(t);
  const { org } = env;
  const platform = (await org("POST", "/teams", { name: "Platform" })).body.id as string;
  const design = (await org("POST", "/teams", { name: "Design" })).body.id as string;
  const archived = (await org("POST", "/teams", { name: "Old" })).body.id as string;
  const moved = (await org("POST", "/teams", { name: "Moved from" })).body.id as string;
  // The other person starts in "Moved from", then moves to Design: the ended
  // assignment (ends_at set, the row kept) no longer counts.
  assert.equal((await org("PUT", `/teams/${moved}/members/${env.otherId}`)).status, 200);
  await env.age();
  assert.equal((await org("PUT", `/teams/${design}/members/${env.otherId}`)).status, 200);
  const ended = await env.database.query<{ team_id: string; ended: boolean }>(
    "SELECT team_id::text AS team_id, ends_at IS NOT NULL AS ended FROM organization_team_assignments WHERE user_id = $1 ORDER BY starts_at",
    [env.otherId],
  );
  assert.deepEqual(ended.rows, [{ team_id: moved, ended: true }, { team_id: design, ended: false }]);
  assert.equal((await org("PUT", `/teams/${platform}/members/${env.memberId}`)).status, 200);
  assert.equal((await org("PUT", `/teams/${design}/access-members/${env.memberId}`)).status, 200);
  assert.equal((await org("PUT", `/teams/${archived}/access-members/${env.adminId}`)).status, 200);
  assert.equal((await org("DELETE", `/teams/${archived}`)).status, 200);
  // A guest's stray team rows (the API refuses to make them) never give the guest teams.
  await env.database.query(
    `INSERT INTO organization_team_assignments (id, organization_id, team_id, user_id, starts_at)
     VALUES ($1, $2, $3, $4, now() - interval '1 hour')`,
    [randomUUID(), env.a.id, platform, env.guestId],
  );
  await env.database.query(
    "INSERT INTO organization_team_access_members (organization_id, team_id, user_id) VALUES ($1, $2, $3)",
    [env.a.id, design, env.guestId],
  );

  const me = env.ws("/messaging-scope/me");
  assert.equal((await env.call(env.tokens.member, "PUT", me, { scope: "only", allow: [env.otherId, env.adminId] })).status, 200);
  assert.equal((await env.call(env.tokens.admin, "PUT", me, { scope: "everyone" })).status, 200);
  assert.equal((await env.call(env.tokens.operator, "PATCH", env.ws("/messaging-policy"), { defaultScope: "teams", mode: "audit" })).status, 200);
  assert.equal((await env.call(env.tokens.owner, "PUT", env.ws(`/messaging-policy/guest-grants/${env.guestId}/${env.otherId}`))).status, 200);
  assert.equal((await env.call(env.tokens.owner, "PUT", env.ws(`/messaging-policy/guest-grants/${env.guestId}/${env.memberId}`))).status, 200);

  const snapshot = await messagingPolicySnapshot(env.database, env.a.workspaceId);
  assert.ok(snapshot);
  const people = [
    { personId: env.a.ownerId, scope: "teams", allow: [], teams: [], admin: true, guest: false },
    { personId: env.adminId, scope: "teams", allow: [], teams: [], admin: true, guest: false },
    { personId: env.memberId, scope: "only", allow: [env.otherId, env.adminId].sort(), teams: [platform, design].sort(), admin: false, guest: false },
    { personId: env.otherId, scope: "teams", allow: [], teams: [design], admin: false, guest: false },
    { personId: env.guestId, scope: "teams", allow: [], teams: [], admin: false, guest: true },
  ].sort((x, y) => x.personId.localeCompare(y.personId));
  assert.deepEqual(snapshot, {
    workspaceId: env.a.workspaceId,
    relaycastWorkspaceId: "rw_acme",
    generation: await env.generation(),
    mode: "audit",
    defaultScope: "teams",
    people,
    guestGrants: [{ guestId: env.guestId, personId: env.memberId }, { guestId: env.guestId, personId: env.otherId }]
      .sort((x, y) => x.personId.localeCompare(y.personId)),
  });
  // The other organization's people never appear.
  assert.ok(!JSON.stringify(snapshot).includes(env.outsiderId));

  // Removing a member drops them from people, from allow lists (the stored
  // list too) and from grants.
  const removed = await env.call(BOOTSTRAP, "DELETE", `/api/v1/organizations/${env.a.id}/memberships/${env.otherId}`);
  assert.equal(removed.status, 204, removed.raw);
  const after = (await messagingPolicySnapshot(env.database, env.a.workspaceId))!;
  assert.ok(!after.people.some((person) => person.personId === env.otherId));
  assert.deepEqual(after.people.find((person) => person.personId === env.memberId)!.allow, [env.adminId]);
  assert.deepEqual(after.guestGrants, [{ guestId: env.guestId, personId: env.memberId }]);
  assert.deepEqual((await env.call(env.tokens.member, "GET", me)).body.allow, [env.adminId]);
  // Added back, they do not regain their place on the old list.
  assert.equal(await env.addMember(env.a.id, "other@acme.test"), env.otherId);
  const readded = (await messagingPolicySnapshot(env.database, env.a.workspaceId))!;
  assert.deepEqual(readded.people.find((person) => person.personId === env.memberId)!.allow, [env.adminId]);
  assert.deepEqual(readded.people.find((person) => person.personId === env.otherId)!.teams, []);

  // A member made a guest loses their own setting and teams, and leaves allow lists.
  // The admin narrows first, so the demotion has a setting to remove.
  assert.equal((await env.call(env.tokens.admin, "PUT", me, { scope: "only", allow: [env.memberId] })).status, 200);
  const beforeDemotion = (await messagingPolicySnapshot(env.database, env.a.workspaceId))!;
  assert.deepEqual(beforeDemotion.people.find((person) => person.personId === env.adminId),
    { personId: env.adminId, scope: "only", allow: [env.memberId], teams: [], admin: true, guest: false });
  const demoted = await env.call(BOOTSTRAP, "POST", `/api/v1/organizations/${env.a.id}/memberships`, {
    email: "admin@acme.test", name: "admin@acme.test", role: "guest",
  });
  assert.equal(demoted.status, 200, demoted.raw);
  const demotedSnapshot = (await messagingPolicySnapshot(env.database, env.a.workspaceId))!;
  assert.deepEqual(demotedSnapshot.people.find((person) => person.personId === env.adminId),
    { personId: env.adminId, scope: "teams", allow: [], teams: [], admin: false, guest: true });
  assert.deepEqual(demotedSnapshot.people.find((person) => person.personId === env.memberId)!.allow, []);
  const stored = await env.database.query(
    "SELECT 1 FROM workspace_messaging_scopes WHERE user_id = $1", [env.adminId],
  );
  assert.equal(stored.rows.length, 0);
  assert.deepEqual((await env.call(env.tokens.member, "GET", me)).body.allow, []);

  // A guest made a member again: their old grants no longer count.
  const promoted = await env.call(BOOTSTRAP, "POST", `/api/v1/organizations/${env.a.id}/memberships`, {
    email: "guest@acme.test", name: "guest@acme.test", role: "member",
  });
  assert.equal(promoted.status, 200, promoted.raw);
  const promotedSnapshot = (await messagingPolicySnapshot(env.database, env.a.workspaceId))!;
  assert.deepEqual(promotedSnapshot.guestGrants, []);
  assert.equal(promotedSnapshot.people.find((person) => person.personId === env.guestId)!.guest, false);

  // An unset workspace: everyone, off, no grants; unknown workspaces are null.
  const other = (await messagingPolicySnapshot(env.database, env.b.workspaceId))!;
  assert.deepEqual([other.mode, other.defaultScope, other.guestGrants], ["off", "everyone", []]);
  assert.ok(other.people.every((person) => person.scope === "everyone" && person.allow.length === 0));
  assert.equal(await messagingPolicySnapshot(env.database, randomUUID()), null);
  assert.equal(await messagingPolicySnapshot(env.database, "nope"), null);
});

test("triggers: every team, membership and role change bumps every workspace of the organization; other changes do not", async (t) => {
  const env = await setup(t);
  const { org } = env;
  const second = await org("POST", "/workspaces", { name: "acme-second", relaycastApiKey: "rk_acme_2", relaycastWorkspaceId: "rw_acme_2" });
  assert.equal(second.status, 201, second.raw);
  const workspaces = [env.a.workspaceId, second.body.id as string];
  const generations = async () => Promise.all(workspaces.map((id) => env.generation(id)));
  const elsewhere = () => env.generation(env.b.workspaceId);
  const step = async (label: string, bumps: boolean, run: () => Promise<unknown>) => {
    const before = await generations();
    const otherBefore = await elsewhere();
    await run();
    const now = await generations();
    for (const [index, generation] of now.entries()) {
      if (bumps) assert.ok(generation > before[index]!, `${label}: workspace ${index} ${before[index]} -> ${generation}`);
      else assert.equal(generation, before[index], `${label}: workspace ${index}`);
    }
    assert.equal(await elsewhere(), otherBefore, `${label}: another organization`);
  };
  const ok = (status: number) => (response: { status: number; raw: string }) => assert.equal(response.status, status, response.raw);
  const team = (await org("POST", "/teams", { name: "Platform" })).body.id as string;
  const other = (await org("POST", "/teams", { name: "Design" })).body.id as string;

  await step("creating a team", false, async () => ok(201)(await org("POST", "/teams", { name: "Empty" })));
  await step("renaming a team", false, async () => ok(200)(await org("PATCH", `/teams/${team}`, { name: "Platform 2" })));
  await step("assignment insert", true, async () => ok(200)(await org("PUT", `/teams/${team}/members/${env.memberId}`)));
  await env.age();
  await step("an unrelated assignment column", false, () => env.age());
  await step("assignment move (ends_at, then insert)", true, async () => ok(200)(await org("PUT", `/teams/${other}/members/${env.memberId}`)));
  await env.age();
  await step("assignment end", true, async () => ok(200)(await org("DELETE", `/teams/${other}/members/${env.memberId}`)));
  await step("assignment delete", true, () => env.database.query(
    "DELETE FROM organization_team_assignments WHERE organization_id = $1 AND user_id = $2", [env.a.id, env.memberId]));
  await step("access member insert", true, async () => ok(200)(await org("PUT", `/teams/${team}/access-members/${env.otherId}`)));
  await step("access member delete", true, async () => ok(200)(await org("DELETE", `/teams/${team}/access-members/${env.otherId}`)));
  await step("membership insert", true, () => env.addMember(env.a.id, "new@acme.test"));
  await step("role update", true, () => env.addMember(env.a.id, "new@acme.test", "admin"));
  await step("same role", false, () => env.database.query(
    "UPDATE organization_memberships SET role = role WHERE organization_id = $1 AND user_id = $2", [env.a.id, env.memberId]));
  await step("membership delete", true, async () => ok(204)(await env.call(BOOTSTRAP, "DELETE", `/api/v1/organizations/${env.a.id}/memberships/${env.memberId}`)));
  await step("team archive", true, async () => ok(200)(await org("DELETE", `/teams/${team}`)));
  await step("archived team stays archived", false, () => env.database.query(
    "UPDATE organization_teams SET archived_at = archived_at - interval '1 second' WHERE id = $1", [team]));
  await step("team restore", true, () => env.database.query("UPDATE organization_teams SET archived_at = NULL WHERE id = $1", [team]));

  // The snapshot carries the Relaycast id: binding it (null to an id on first
  // provisioning) or changing it bumps that workspace only; other columns do not.
  const [main, secondId] = workspaces as [string, string];
  const binding = async (label: string, bumps: boolean, sql: string, params: unknown[]) => {
    const [mainBefore, secondBefore] = [await env.generation(main), await env.generation(secondId)];
    await env.database.query(sql, params);
    assert.equal(await env.generation(main), mainBefore + (bumps ? 1 : 0), label);
    assert.equal(await env.generation(secondId), secondBefore, `${label}: the other workspace`);
  };
  const { rows: [key] } = await env.database.query<{ ciphertext: string }>(
    "SELECT relaycast_api_key_ciphertext AS ciphertext FROM workspaces WHERE id = $1", [main]);
  await binding("unbound", true,
    "UPDATE workspaces SET relaycast_workspace_id = NULL, relaycast_api_key_ciphertext = NULL WHERE id = $1", [main]);
  await binding("first provisioning", true,
    "UPDATE workspaces SET relaycast_workspace_id = 'rw_bound', relaycast_api_key_ciphertext = $2 WHERE id = $1", [main, key!.ciphertext]);
  await binding("same id", false, "UPDATE workspaces SET relaycast_workspace_id = 'rw_bound' WHERE id = $1", [main]);
  await binding("another column", false, "UPDATE workspaces SET name = 'renamed' WHERE id = $1", [main]);
  assert.equal((await messagingPolicySnapshot(env.database, main))!.relaycastWorkspaceId, "rw_bound");

  // A role update straight to guest (not the API's delete-and-insert) also
  // removes the person's own setting, the grants to them and their place on lists.
  const me = env.ws("/messaging-scope/me");
  assert.equal((await env.call(env.tokens.admin, "PUT", me, { scope: "only", allow: [env.otherId] })).status, 200);
  const otherToken = await env.tokenFor(env.otherId, env.a.id, env.a.workspaceId);
  assert.equal((await env.call(otherToken, "PUT", me, { scope: "only", allow: [env.adminId] })).status, 200);
  assert.equal((await env.call(env.tokens.owner, "PUT", env.ws(`/messaging-policy/guest-grants/${env.guestId}/${env.otherId}`))).status, 200);
  await step("role update to guest", true, () => env.database.query(
    "UPDATE organization_memberships SET role = 'guest' WHERE organization_id = $1 AND user_id = $2", [env.a.id, env.otherId]));
  const rows = await env.database.query<{ user_id: string; allow: string[] }>(
    "SELECT user_id::text AS user_id, allow_user_ids::text[] AS allow FROM workspace_messaging_scopes ORDER BY user_id");
  assert.deepEqual(rows.rows, [{ user_id: env.adminId, allow: [] }]);
  assert.equal((await env.database.query("SELECT 1 FROM workspace_messaging_guest_grants")).rows.length, 0);

  // Deleting the whole organization still works with settings in place.
  assert.equal((await env.call(env.tokens.admin, "PUT", me, { scope: "only", allow: [env.a.ownerId] })).status, 200);
  await env.database.query("DELETE FROM organizations WHERE id = $1", [env.a.id]);
  assert.equal((await env.database.query("SELECT 1 FROM workspace_messaging_policy WHERE workspace_id = ANY($1::uuid[])", [workspaces])).rows.length, 0);
  assert.equal((await env.database.query("SELECT 1 FROM workspace_messaging_scopes")).rows.length, 0);
});

test("isolation: another workspace's or organization's grants and settings never show in this workspace", async (t) => {
  const env = await setup(t);
  // A second workspace in organization A, and settings and grants in it.
  const second = await env.org("POST", "/workspaces", { name: "acme-second", relaycastApiKey: "rk_acme_2", relaycastWorkspaceId: "rw_acme_2" });
  assert.equal(second.status, 201, second.raw);
  const secondId = second.body.id as string;
  const ownerSecond = await env.tokenFor(env.a.ownerId, env.a.id, secondId);
  const memberSecond = await env.tokenFor(env.memberId, env.a.id, secondId);
  assert.equal((await env.call(memberSecond, "PUT", env.ws("/messaging-scope/me", secondId), { scope: "only", allow: [env.otherId] })).status, 200);
  assert.equal((await env.call(ownerSecond, "PUT", env.ws(`/messaging-policy/guest-grants/${env.guestId}/${env.memberId}`, secondId))).status, 200);
  // Organization B: a guest, a grant and a setting there.
  const guestB = await env.addMember(env.b.id, "guest@globex.test", "guest");
  const ownerB = await env.tokenFor(env.b.ownerId, env.b.id, env.b.workspaceId);
  assert.equal((await env.call(ownerB, "PUT", env.ws(`/messaging-policy/guest-grants/${guestB}/${env.outsiderId}`, env.b.workspaceId))).status, 200);
  assert.equal((await env.call(env.tokens.outsider, "PUT", env.ws("/messaging-scope/me", env.b.workspaceId), { scope: "teams" })).status, 200);

  // Workspace A sees none of them.
  assert.deepEqual((await env.call(env.tokens.owner, "GET", env.ws("/messaging-policy/guest-grants"))).body.grants, []);
  const snapshot = (await messagingPolicySnapshot(env.database, env.a.workspaceId))!;
  assert.deepEqual(snapshot.guestGrants, []);
  assert.deepEqual(snapshot.people.find((person) => person.personId === env.memberId), {
    personId: env.memberId, scope: "everyone", allow: [], teams: [], admin: false, guest: false,
  });
  assert.equal((await env.call(env.tokens.member, "GET", env.ws("/messaging-scope/me"))).body.scope, "everyone");

  // Revoking them from A changes nothing anywhere.
  const fromA = await env.call(env.tokens.owner, "DELETE", env.ws(`/messaging-policy/guest-grants/${env.guestId}/${env.memberId}`));
  assert.deepEqual([fromA.status, fromA.body], [200, { revoked: false }]);
  const foreign = await env.call(env.tokens.owner, "DELETE", env.ws(`/messaging-policy/guest-grants/${guestB}/${env.outsiderId}`));
  assert.deepEqual([foreign.status, foreign.body], [200, { revoked: false }]);
  assert.equal((await env.call(ownerSecond, "GET", env.ws("/messaging-policy/guest-grants", secondId))).body.grants.length, 1);
  assert.equal((await env.call(ownerB, "GET", env.ws("/messaging-policy/guest-grants", env.b.workspaceId))).body.grants.length, 1);
  const secondSnapshot = (await messagingPolicySnapshot(env.database, secondId))!;
  assert.deepEqual(secondSnapshot.people.find((person) => person.personId === env.memberId)!.allow, [env.otherId]);
  assert.equal(secondSnapshot.guestGrants.length, 1);
});

test("cookie writes need an allowed Origin, and an unexchanged sign-in handoff is refused", async (t) => {
  const env = await setup(t);
  const cookie = await env.cookieFor(env.a.ownerId);
  const grant = `/messaging-policy/guest-grants/${env.guestId}/${env.memberId}`;
  const cloud = (suffix: string) => `/cloud${env.ws(suffix)}`;
  const writes = [
    ["PATCH", "/messaging-policy", { defaultScope: "teams" }],
    ["PUT", grant, undefined],
    ["DELETE", grant, undefined],
  ] as const;
  const before = { policy: await messagingPolicy(env.database, env.a.workspaceId), audit: (await env.audit()).length };
  for (const [method, suffix, body] of writes) {
    for (const headers of [{ origin: "https://attacker.example" }, {} as Record<string, string>]) {
      const refused = await request(env.origin, cloud(suffix), { method, cookie, headers, ...(body ? { body } : {}) });
      assert.equal(refused.status, 403, `${method} ${suffix} ${JSON.stringify(headers)}: ${refused.raw}`);
      assert.equal(refused.body.error, "csrf_rejected");
    }
  }
  assert.deepEqual({ policy: await messagingPolicy(env.database, env.a.workspaceId), audit: (await env.audit()).length }, before);
  for (const [method, suffix, body] of writes) {
    const allowed = await request(env.origin, cloud(suffix), { method, cookie, headers: { origin: env.origin }, ...(body ? { body } : {}) });
    assert.equal(allowed.status, 200, `${method} ${suffix}: ${allowed.raw}`);
  }

  // An unexchanged Desktop sign-in handoff: refused on every route, even as owner.
  const pending = await env.tokenFor(env.a.ownerId, env.a.id, env.a.workspaceId);
  await env.database.query(
    "UPDATE token_sessions SET desktop_exchange_challenge = 'fake-challenge' WHERE access_token_hash = $1", [hashSecret(pending)]);
  for (const [method, suffix, body] of [
    ["GET", "/messaging-policy/guest-grants", undefined],
    ["PUT", grant, undefined],
    ["DELETE", grant, undefined],
    ["GET", "/messaging-policy", undefined],
    ["PATCH", "/messaging-policy", { defaultScope: "everyone" }],
    ["GET", "/messaging-scope/me", undefined],
    ["PUT", "/messaging-scope/me", { scope: "teams" }],
  ] as const) {
    const refused = await env.call(pending, method, env.ws(suffix), body);
    assert.deepEqual([refused.status, refused.body.error], [403, "handoff_not_exchanged"], `${method} ${suffix}: ${refused.raw}`);
  }
});

test("audit: one row per effective write, with the actor; none for a no-op or a refusal", async (t) => {
  const env = await setup(t);
  const me = env.ws("/messaging-scope/me");
  const policy = env.ws("/messaging-policy");
  const grant = env.ws(`/messaging-policy/guest-grants/${env.guestId}/${env.memberId}`);
  await env.call(env.tokens.member, "PUT", me, { scope: "only", allow: [env.otherId] });
  await env.call(env.tokens.member, "PUT", me, { scope: "only", allow: [env.otherId] });
  await env.call(env.tokens.member, "PUT", me, { scope: "only", allow: [env.guestId] });
  await env.call(env.tokens.admin, "PATCH", policy, { defaultScope: "teams" });
  await env.call(env.tokens.admin, "PATCH", policy, { defaultScope: "teams" });
  await env.call(env.tokens.admin, "PATCH", policy, { mode: "audit" });
  await env.call(env.tokens.operator, "PATCH", policy, { mode: "enforce" });
  await env.call(env.tokens.owner, "PUT", grant);
  await env.call(env.tokens.owner, "PUT", grant);
  await env.call(env.tokens.admin, "DELETE", grant);
  await env.call(env.tokens.admin, "DELETE", grant);
  const ws = env.a.workspaceId;
  assert.deepEqual(await env.audit(), [
    { action: "messaging_scope.set", actor_kind: "user", actor_id: env.memberId, workspace_id: ws,
      target: `${env.memberId} scope=only allow=1 ${JSON.stringify([env.otherId])}` },
    { action: "messaging_policy.default_scope.set", actor_kind: "user", actor_id: env.adminId, workspace_id: ws,
      target: `${ws} defaultScope=teams was=everyone` },
    { action: "messaging_policy.mode.set", actor_kind: "bootstrap", actor_id: null, workspace_id: ws,
      target: `${ws} mode=enforce was=off` },
    { action: "messaging_guest_grant.add", actor_kind: "user", actor_id: env.a.ownerId, workspace_id: ws,
      target: `guest=${env.guestId} person=${env.memberId}` },
    { action: "messaging_guest_grant.revoke", actor_kind: "user", actor_id: env.adminId, workspace_id: ws,
      target: `guest=${env.guestId} person=${env.memberId}` },
  ]);
  // The operator's reads and writes leave a bootstrap.access trail in the workspace (multi tenancy).
  const trail = (await env.audit("bootstrap.access")).filter((row) => row.workspace_id === ws);
  assert.deepEqual(trail.map((row) => row.target), [`PATCH ${policy}`]);
});
