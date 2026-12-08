import assert from "node:assert/strict";
import test from "node:test";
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

test("needs the dashboard account session: anonymous, cross-origin and the bootstrap bearer are refused", async (t) => {
  const ctx = await ctxWith(t, false);
  const mine = await owner(ctx);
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
  let last = 0;
  for (let i = 0; i < 11; i += 1) {
    last = (await change(ctx, mine, PASSWORD, PASSWORD, { ip: `198.51.100.${100 + i}` })).status;
  }
  assert.equal(last, 429);
  const { readFile } = await import("node:fs/promises");
  const { parse } = await import("yaml");
  const spec = parse(await readFile(new URL("../openapi.yaml", import.meta.url), "utf8"));
  assert.ok(spec.paths["/api/v1/me/password"]?.post);
});

test("outstanding emailed sign-in links stop working; a differently spelled but equal password counts as unchanged", async (t) => {
  const ctx = await ctxWith(t, true);
  const mine = await owner(ctx);
  await ctx.database.query(
    `INSERT INTO email_login_tokens (id, email, token_hash, expires_at)
     VALUES ('00000000-0000-4000-8000-0000000000e1', $1, 'hash-of-an-old-link', now() + interval '10 minutes')`,
    [ADMIN],
  );
  const composed = "café harbor lantern ninety";
  assert.equal((await change(ctx, mine, PASSWORD, composed)).status, 200);
  const link = await ctx.database.query<{ consumed_at: Date | null }>("SELECT consumed_at FROM email_login_tokens WHERE id = '00000000-0000-4000-8000-0000000000e1'");
  assert.ok(link.rows[0]!.consumed_at, "the emailed sign-in link is spent");
  // The same password with a decomposed accent: the hasher normalizes both to NFC.
  const same = await change(ctx, mine, composed, "café harbor lantern ninety", { ip: "198.51.100.90" });
  assert.equal(same.status, 400, same.text);
  assert.equal(same.body.error, "password_unchanged");
});
