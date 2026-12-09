import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { hashSecret } from "../src/crypto.js";
import {
  API,
  auditActions,
  BOOTSTRAP,
  call,
  login,
  PASSWORD,
  session,
  sessionCookie,
  setup,
  type Ctx,
} from "./support/password.js";

// A signed-in person changes their own password from the dashboard
// (POST /api/v1/me/password). No email is involved, so it works on a
// self-hosted install without working SMTP.

const SETUP_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ADMIN = "admin@acme.test";
const NEW = "violet harbor lantern ninety";
const PATH = "/cloud/api/v1/me/password";

async function ctxWith(t: test.TestContext, smtp: boolean): Promise<Ctx> {
  return setup(t, { ...(smtp ? {} : { smtp: false }), env: { SELFHOST_SETUP_KEY: SETUP_KEY } });
}

/** The bootstrap admin, who sets PASSWORD with the setup key and is signed in. */
async function owner(ctx: Ctx): Promise<string> {
  const res = await call(ctx.origin, `${API}/setup-key`, { json: { setupKey: SETUP_KEY, password: PASSWORD }, ip: "198.51.100.20" });
  assert.equal(res.status, 200, res.text);
  return sessionCookie(res);
}

async function change(ctx: Ctx, cookie: string, currentPassword: string, newPassword: string, extra: Record<string, unknown> = {}) {
  return call(ctx.origin, PATH, { cookie, json: { currentPassword, newPassword }, ...extra });
}

test("without SMTP: a signed-in person changes their password; this session stays, every other one ends", async (t) => {
  const ctx = await ctxWith(t, false);
  const mine = await owner(ctx);
  const other = sessionCookie(await login(ctx, ADMIN, PASSWORD, "198.51.100.21"));
  const userId = (await ctx.database.query<{ id: string }>("SELECT id FROM users WHERE email = $1", [ADMIN])).rows[0]!.id;
  // An outstanding temporary password set for the account stops working too.
  const temporary = await call(ctx.origin, `/api/v1/organizations/${await ctx.identityStore.bootstrapOrganizationId()}/memberships/${userId}/temporary-password`, { bearer: BOOTSTRAP, json: {} });

  const changed = await change(ctx, mine, PASSWORD, NEW);
  assert.equal(changed.status, 200, changed.text);
  assert.equal(changed.body.status, "password_changed");
  assert.ok(changed.body.revoked.sessions >= 1);
  assert.equal((await session(ctx, mine)).status, 200, "the session that changed it stays signed in");
  assert.equal((await session(ctx, other)).status, 401, "every other session is revoked");
  assert.equal((await login(ctx, ADMIN, PASSWORD, "198.51.100.22")).status, 401, "the old password no longer works");
  assert.equal((await login(ctx, ADMIN, NEW, "198.51.100.23")).status, 200);
  assert.equal(temporary.status, 201, temporary.text);
  const tried = await login(ctx, ADMIN, temporary.body.temporaryPassword, "198.51.100.24");
  assert.notEqual(tried.status, 200);
  assert.notEqual(tried.body?.error, "password_change_required", "the temporary password was revoked");
  const audit = await auditActions(ctx);
  const row = audit.find((item) => item.action === "password.changed");
  assert.ok(row, "audited");
  assert.ok(!row.target?.includes(NEW) && !row.target?.includes(PASSWORD), "never a password in the audit");
});

test("with SMTP: the change works the same and the address is told", async (t) => {
  const ctx = await ctxWith(t, true);
  const mine = await owner(ctx);
  const before = ctx.mailer.sent.length;
  assert.equal((await change(ctx, mine, PASSWORD, NEW)).status, 200);
  await ctx.identity.idle();
  const sent = ctx.mailer.sent.slice(before);
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.to, ADMIN);
  assert.ok(!sent[0]!.text.includes(NEW));
});

test("a wrong current password is refused with 403 (not 401) and audited; nothing changes", async (t) => {
  const ctx = await ctxWith(t, false);
  const mine = await owner(ctx);
  const wrong = await change(ctx, mine, "not the current password", NEW);
  assert.equal(wrong.status, 403, wrong.text);
  assert.equal(wrong.body.error, "invalid_credentials");
  assert.equal((await session(ctx, mine)).status, 200, "the session is not affected");
  assert.equal((await login(ctx, ADMIN, PASSWORD, "198.51.100.25")).status, 200);
  assert.ok((await auditActions(ctx)).some((row) => row.action === "login.password.failure" && row.target?.includes("reason=change_wrong_password")));
});

test("the same password, or one the policy rejects, is refused and the current one keeps working", async (t) => {
  const ctx = await ctxWith(t, false);
  const mine = await owner(ctx);
  const same = await change(ctx, mine, PASSWORD, PASSWORD);
  assert.equal(same.status, 400, same.text);
  assert.equal(same.body.error, "password_unchanged");
  const short = await change(ctx, mine, PASSWORD, "short");
  assert.equal(short.status, 400, short.text);
  assert.match(short.body.error, /^password_/);
  assert.equal((await login(ctx, ADMIN, PASSWORD, "198.51.100.26")).status, 200);
});

test("needs the dashboard account session: anonymous, cross-origin, the bootstrap bearer and CLI, Desktop and handoff tokens are refused", async (t) => {
  const ctx = await ctxWith(t, false);
  const mine = await owner(ctx);
  const ids = (await ctx.database.query<{ user_id: string; organization_id: string; workspace_id: string }>(
    `SELECT u.id AS user_id, w.organization_id, w.id AS workspace_id
       FROM users u JOIN organization_memberships m ON m.user_id = u.id JOIN workspaces w ON w.organization_id = m.organization_id
      WHERE u.email = $1 LIMIT 1`, [ADMIN])).rows[0]!;
  const person = { userId: ids.user_id, organizationId: ids.organization_id, workspaceId: ids.workspace_id };
  // A CLI token: a device authorization the person approved, collected by polling.
  const started = await ctx.store.startDeviceAuthorization("agent-relay-cli");
  await ctx.database.query(
    `UPDATE device_authorizations SET status = 'approved', approved_by_user_id = $2, organization_id = $3, workspace_id = $4 WHERE user_code = $1`,
    [started.userCode, person.userId, person.organizationId, person.workspaceId]);
  const cli = await ctx.store.pollDeviceAuthorization(started.deviceCode);
  assert.equal(cli.kind, "issued");
  // A Desktop handoff token, and the Desktop session it exchanges for.
  const handoff = await ctx.store.issueDesktopHandoff({ ...person, codeChallenge: "challenge" });
  const desktop = await ctx.store.exchangeDesktopHandoff(handoff.accessToken, (c) => c === "challenge");
  assert.ok(desktop);
  const pendingHandoff = await ctx.store.issueDesktopHandoff({ ...person, codeChallenge: "other" });
  for (const [name, token] of [
    ["CLI", cli.kind === "issued" ? cli.tokens.accessToken : ""],
    ["Desktop", desktop.accessToken],
    ["handoff", pendingHandoff.accessToken],
  ] as const) {
    const refused = await call(ctx.origin, "/api/v1/me/password", { bearer: token, json: { currentPassword: PASSWORD, newPassword: NEW } });
    assert.ok(refused.status === 401 || refused.status === 403, `${name} token: ${refused.status} ${refused.text}`);
  }
  assert.equal((await call(ctx.origin, PATH, { json: { currentPassword: PASSWORD, newPassword: NEW } })).status, 401);
  const csrf = await change(ctx, mine, PASSWORD, NEW, { originHeader: "https://evil.test" });
  assert.equal(csrf.status, 403);
  assert.equal(csrf.body.error, "csrf_rejected");
  const bearer = await call(ctx.origin, "/api/v1/me/password", { bearer: BOOTSTRAP, json: { currentPassword: PASSWORD, newPassword: NEW } });
  assert.notEqual(bearer.status, 200);
  assert.equal((await call(ctx.origin, PATH, { cookie: mine, json: { currentPassword: PASSWORD, newPassword: NEW, extra: 1 } })).status, 400);
  assert.equal((await login(ctx, ADMIN, PASSWORD, "198.51.100.27")).status, 200, "nothing changed");
});

test("rate-limited per person; /auth/methods advertises passwordChange; openapi documents the route", async (t) => {
  const ctx = await ctxWith(t, false);
  const mine = await owner(ctx);
  const methods = await call(ctx.origin, "/cloud/api/v1/auth/methods", { cookie: mine });
  assert.equal(methods.body.passwordChange, true);
  const statuses: number[] = [];
  for (let i = 0; i < 11; i += 1) {
    statuses.push((await change(ctx, mine, PASSWORD, PASSWORD, { ip: `198.51.100.${100 + i}` })).status);
  }
  // Ten attempts reach validation (400 password_unchanged); the eleventh is limited.
  assert.deepEqual(statuses, [...Array(10).fill(400), 429]);
  const { readFile } = await import("node:fs/promises");
  const { parse } = await import("yaml");
  const spec = parse(await readFile(new URL("../openapi.yaml", import.meta.url), "utf8"));
  assert.ok(spec.paths["/api/v1/me/password"]?.post);
});

test("outstanding emailed sign-in links stop working; a differently spelled but equal password counts as unchanged", async (t) => {
  const ctx = await ctxWith(t, true);
  const mine = await owner(ctx);
  // A real emailed sign-in link, requested before the change.
  const before = ctx.mailer.sent.length;
  assert.equal((await call(ctx.origin, "/login/email", { method: "POST", form: { email: ADMIN, next: "/" } })).status, 200);
  assert.equal(ctx.mailer.sent.length, before + 1);
  const link = new URL(/Sign in: (\S+)/.exec(ctx.mailer.sent.at(-1)!.text)![1]!);
  const composed = "café harbor lantern ninety";
  assert.equal((await change(ctx, mine, PASSWORD, composed)).status, 200);
  const redeemed = await call(ctx.origin, "/login/email/verify", { method: "POST", form: { token: link.searchParams.get("token")! } });
  assert.notEqual(redeemed.status, 303, "the link no longer signs anyone in");
  assert.deepEqual(Object.keys(redeemed.cookies), [], "no session cookie");
  // The same password with a decomposed accent: the hasher normalizes both to NFC.
  const same = await change(ctx, mine, composed, "café harbor lantern ninety", { ip: "198.51.100.90" });
  assert.equal(same.status, 400, same.text);
  assert.equal(same.body.error, "password_unchanged");
});

test("revokes every Desktop enrollment key bound to the person; other people's keys and workspace tokens stay", async (t) => {
  const ctx = await ctxWith(t, false);
  const mine = await owner(ctx);
  const ids = (await ctx.database.query<{ user_id: string; workspace_id: string }>(
    `SELECT u.id AS user_id, w.id AS workspace_id
       FROM users u JOIN organization_memberships m ON m.user_id = u.id JOIN workspaces w ON w.organization_id = m.organization_id
      WHERE u.email = $1 LIMIT 1`, [ADMIN])).rows[0]!;
  const otherUser = randomUUID();
  await ctx.database.query("INSERT INTO users (id, email, name) VALUES ($1, 'other@acme.test', 'Other')", [otherUser]);
  await ctx.database.query(
    "INSERT INTO organization_memberships (organization_id, user_id, role) SELECT organization_id, $1, 'member' FROM workspaces WHERE id = $2",
    [otherUser, ids.workspace_id]);
  /** A workspace token row; a desktop-enrollment key when userId is set. Returns [id, secret]. */
  async function token(userId: string | null, purpose: string): Promise<[string, string]> {
    const id = randomUUID();
    const secret = `sh_ek_${randomUUID().replaceAll("-", "")}`;
    await ctx.database.query(
      `INSERT INTO workspace_api_tokens (id, workspace_id, label, purpose, scopes, token_hash, token_prefix, created_by_user_id, expires_at, user_id, max_uses)
       VALUES ($1, $2, 'k', $3, $4, $5, $6, $7, now() + interval '1 day', $8, $9)`,
      [id, ids.workspace_id, purpose, [], hashSecret(secret), secret.slice(0, 10), ids.user_id, userId, purpose === "desktop-enrollment" ? 5 : 1]);
    return [id, secret];
  }
  const [selfKey, selfSecret] = await token(ids.user_id, "desktop-enrollment");
  const [adminMintedKey] = await token(ids.user_id, "desktop-enrollment");
  const [othersKey, othersSecret] = await token(otherUser, "desktop-enrollment");
  const [workspaceToken] = await token(null, "deployment");
  const exchange = (key: string) => ctx.store.exchangeEnrollmentKey({ key, clientName: "Desktop", desktopHostName: "host", clientIp: "198.51.100.60" });
  // A session minted from the key before the change.
  const before = await exchange(selfSecret);
  assert.equal(before.ok, true);

  const changed = await change(ctx, mine, PASSWORD, NEW);
  assert.equal(changed.status, 200, changed.text);
  assert.equal(changed.body.revoked.enrollmentKeys, 2);
  const revoked = async (id: string) => (await ctx.database.query<{ revoked_at: Date | null }>(
    "SELECT revoked_at FROM workspace_api_tokens WHERE id = $1", [id])).rows[0]!.revoked_at !== null;
  assert.equal(await revoked(selfKey), true);
  assert.equal(await revoked(adminMintedKey), true, "admin-minted keys bound to the person are revoked too");
  assert.equal(await revoked(othersKey), false, "another person's key is untouched");
  assert.equal(await revoked(workspaceToken), false, "a workspace token (not a person's) is untouched");
  assert.equal((await exchange(selfSecret)).ok, false, "the key can no longer mint a session");
  assert.equal((await exchange(othersSecret)).ok, true, "another person's key still works");
  if (before.ok) {
    const live = await ctx.database.query("SELECT 1 FROM token_sessions WHERE id = $1 AND revoked_at IS NULL", [before.tokens.sessionId]);
    assert.equal(live.rows.length, 0, "the session the key minted earlier ends too");
  }
  assert.ok((await auditActions(ctx)).some((row) => row.action === "password.changed" && row.target?.includes("enrollment_keys_revoked=2")));
});
