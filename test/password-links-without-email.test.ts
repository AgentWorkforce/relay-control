import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { hashSecret } from "../src/crypto.js";
import { PasswordStore, ResetLinkRefused, RESET_TTL_MS } from "../src/identity/password/store.js";
import {
  API,
  auditActions,
  BOOTSTRAP,
  call,
  linkToken,
  login,
  PASSWORD,
  registerVerified,
  session,
  sessionCookie,
  setup,
  type Ctx,
} from "./support/password.js";

// A self-hosted install without working SMTP (none configured, or every send
// failing): an invite link lets its address choose a first password on the
// spot, and an owner or admin can hand a member a single-use reset link.

const SETUP_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ADMIN = "admin@acme.test";
const CHOSEN = "violet harbor lantern ninety";

async function noSmtp(t: test.TestContext, env: Record<string, string> = {}): Promise<Ctx> {
  return setup(t, { smtp: false, env: { SELFHOST_SETUP_KEY: SETUP_KEY, ...env } });
}

async function failingSmtp(t: test.TestContext): Promise<Ctx> {
  return setup(t, { smtpFailing: true, env: { SELFHOST_SETUP_KEY: SETUP_KEY } });
}

async function organizationId(ctx: Ctx): Promise<string> {
  return (await ctx.identityStore.bootstrapOrganizationId())!;
}

/** The bootstrap admin (owner), signed in through the setup key. */
async function ownerCookie(ctx: Ctx): Promise<string> {
  const res = await call(ctx.origin, `${API}/setup-key`, { json: { setupKey: SETUP_KEY, password: PASSWORD }, ip: "198.51.100.20" });
  assert.equal(res.status, 200, res.text);
  return sessionCookie(res);
}

async function invite(ctx: Ctx, cookie: string, email: string, role = "member") {
  const res = await call(ctx.origin, `/cloud/api/v1/organizations/${await organizationId(ctx)}/invitations`, { cookie, json: { email, role } });
  assert.equal(res.status, 201, res.text);
  return res;
}

function inviteToken(res: { body: { inviteUrl: string } }): string {
  const token = new URL(res.body.inviteUrl).searchParams.get("invite");
  assert.ok(token?.startsWith("sh_inv_"));
  return token!;
}

async function setFromInvite(ctx: Ctx, token: string, password = CHOSEN, email?: string, ip = "198.51.100.30") {
  return call(ctx.origin, `${API}/invite`, { json: { invite: token, password, ...(email === undefined ? {} : { email }) }, ip });
}

async function userId(ctx: Ctx, email: string): Promise<string> {
  return (await ctx.database.query<{ id: string }>("SELECT id FROM users WHERE email = $1", [email])).rows[0]!.id;
}

/** Invites `email` and has them choose CHOSEN from the link; returns their session cookie. */
async function join(ctx: Ctx, owner: string, email: string, role = "member"): Promise<string> {
  const res = await setFromInvite(ctx, inviteToken(await invite(ctx, owner, email, role)));
  assert.equal(res.status, 200, res.text);
  return sessionCookie(res);
}

function resetLinkPath(org: string, user: string): string {
  return `/cloud/api/v1/organizations/${org}/memberships/${user}/password-reset-link`;
}

function resetToken(url: string): string {
  const parsed = new URL(url);
  assert.equal(parsed.pathname, "/login/password/reset");
  assert.equal(parsed.search, "", "the token must not be in the query string");
  const token = new URLSearchParams(parsed.hash.slice(1)).get("token");
  assert.ok(token?.startsWith("sh_pr_"));
  return token!;
}

// ---- invite link -> choose a password ---------------------------------------------------

test("invite link without SMTP: /login offers a password form; setting it signs in to the invited workspace with the invited role", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const invited = await invite(ctx, owner, "new@acme.test", "admin");
  assert.equal(invited.body.emailDelivery, "not_configured");
  const token = inviteToken(invited);

  const page = await call(ctx.origin, `/login?invite=${encodeURIComponent(token)}`);
  assert.equal(page.status, 200);
  assert.match(page.text, /action="\/login\/password\/invite"/);
  assert.match(page.text, /Set password and join/);
  assert.ok(!page.text.includes('action="/login/password"'), "no sign-in form for an address without a password");

  const set = await setFromInvite(ctx, token);
  assert.equal(set.status, 200, set.text);
  assert.equal(set.body.email, "new@acme.test");
  assert.equal(set.body.organizationId, await organizationId(ctx));
  assert.ok(set.body.workspaceId);
  const me = await session(ctx, sessionCookie(set));
  assert.equal(me.status, 200, me.text);
  const membership = await ctx.database.query<{ role: string }>(
    "SELECT role FROM organization_memberships WHERE organization_id = $1 AND user_id = $2",
    [await organizationId(ctx), await userId(ctx, "new@acme.test")],
  );
  assert.equal(membership.rows[0]?.role, "admin", "the invited role");
  const accepted = await ctx.database.query<{ accepted_at: Date | null }>("SELECT accepted_at FROM organization_invitations WHERE id = $1", [invited.body.invitation.id]);
  assert.ok(accepted.rows[0]!.accepted_at, "the invite is spent");

  // The chosen password signs in from now on.
  assert.equal((await login(ctx, "new@acme.test", CHOSEN)).status, 200);
  const audit = await auditActions(ctx);
  assert.ok(audit.some((row) => row.action === "password.invite.completed" && row.target?.includes("email=new@acme.test")));
  assert.ok(audit.some((row) => row.action === "invitation.accept" && row.target?.includes("via=password")));
  assert.ok(audit.every((row) => !row.target?.includes(token)), "never the invite token");
  const stored = await ctx.database.query<{ password_hash: string }>("SELECT password_hash FROM password_credentials c JOIN users u ON u.id = c.user_id WHERE u.email = 'new@acme.test'");
  assert.match(stored.rows[0]!.password_hash, /^\$argon2id\$/);
});

test("invite link: single use; a second use (JSON or form) is refused and changes nothing", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const token = inviteToken(await invite(ctx, owner, "once@acme.test"));
  assert.equal((await setFromInvite(ctx, token)).status, 200);
  const again = await setFromInvite(ctx, token, "an attacker passphrase here", undefined, "198.51.100.31");
  assert.equal(again.status, 410, again.text);
  assert.equal(again.body.error, "invite_invalid");
  assert.equal(again.cookies.agent_relay_session, undefined);
  const form = await call(ctx.origin, "/login/password/invite", { form: { invite: token, password: "an attacker passphrase here", next: "/" } });
  assert.equal(form.status, 410);
  assert.match(form.text, /expired, was canceled or was already used/);
  assert.equal((await login(ctx, "once@acme.test", CHOSEN)).status, 200, "the first password stands");
  assert.equal((await login(ctx, "once@acme.test", "an attacker passphrase here", "198.51.100.32")).status, 401);
  // And /login no longer offers to set one.
  assert.ok(!(await call(ctx.origin, `/login?invite=${encodeURIComponent(token)}`)).text.includes("/login/password/invite"));
});

test("invite link: concurrent uses race; exactly one sets the password", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const token = inviteToken(await invite(ctx, owner, "race@acme.test"));
  const results = await Promise.all([
    setFromInvite(ctx, token, "first racing passphrase", undefined, "198.51.100.33"),
    setFromInvite(ctx, token, "second racing passphrase", undefined, "198.51.100.34"),
  ]);
  assert.deepEqual(results.map((res) => res.status).sort(), [200, 410], results.map((res) => res.text).join(" | "));
  const credentials = await ctx.database.query("SELECT 1 FROM password_credentials c JOIN users u ON u.id = c.user_id WHERE u.email = 'race@acme.test'");
  assert.equal(credentials.rows.length, 1);
});

test("invite link: honours the invite's expiry and cancellation", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const expiring = inviteToken(await invite(ctx, owner, "late@acme.test"));
  // The identity store reads the wall clock: move the expiry instead.
  await ctx.database.query("UPDATE organization_invitations SET expires_at = $2 WHERE email = $1", ["late@acme.test", new Date(Date.now() - 1_000)]);
  const expired = await setFromInvite(ctx, expiring);
  assert.equal(expired.status, 410, expired.text);
  assert.equal(expired.body.error, "invite_invalid");
  assert.match((await call(ctx.origin, `/login?invite=${encodeURIComponent(expiring)}`)).text, /This invite has expired/);

  const canceled = await invite(ctx, owner, "canceled@acme.test");
  const revoke = await call(ctx.origin, `/cloud/api/v1/organizations/${await organizationId(ctx)}/invitations/${canceled.body.invitation.id}`, { method: "DELETE", cookie: owner });
  assert.equal(revoke.status, 200, revoke.text);
  assert.equal((await setFromInvite(ctx, inviteToken(canceled))).status, 410);

  // A replaced link (Copy link rotates it) stops working too.
  const rotated = await invite(ctx, owner, "rotated@acme.test");
  const fresh = await call(ctx.origin, `/cloud/api/v1/organizations/${await organizationId(ctx)}/invitations/${rotated.body.invitation.id}/link`, { cookie: owner, json: {} });
  assert.equal(fresh.status, 200, fresh.text);
  assert.equal((await setFromInvite(ctx, inviteToken(rotated))).status, 410);
  assert.equal((await setFromInvite(ctx, inviteToken(fresh), CHOSEN, undefined, "198.51.100.35")).status, 200);

  // A made-up token.
  assert.equal((await setFromInvite(ctx, `sh_inv_${"x".repeat(43)}`)).status, 410);
});

test("invite link: bound to the invited address; a different email is refused and the invite stays usable", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const token = inviteToken(await invite(ctx, owner, "bound@acme.test"));
  const wrong = await setFromInvite(ctx, token, CHOSEN, "someone-else@acme.test");
  assert.equal(wrong.status, 403, wrong.text);
  assert.equal(wrong.body.error, "invite_email_mismatch");
  assert.equal((await ctx.database.query("SELECT 1 FROM users WHERE email = 'someone-else@acme.test'")).rows.length, 0, "no account for the other address");
  // The same address, differently cased, is the invited one.
  const right = await setFromInvite(ctx, token, CHOSEN, "Bound@ACME.test");
  assert.equal(right.status, 200, right.text);
  assert.equal(right.body.email, "bound@acme.test");
});

test("invite link: an address that already has a password signs in instead", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  await join(ctx, owner, "back@acme.test");
  // Removed from the organization, then invited again: the account keeps its password.
  await ctx.database.query("DELETE FROM organization_memberships WHERE user_id = $1", [await userId(ctx, "back@acme.test")]);
  const token = inviteToken(await invite(ctx, owner, "back@acme.test"));
  const page = await call(ctx.origin, `/login?invite=${encodeURIComponent(token)}`);
  assert.ok(!page.text.includes("/login/password/invite"), "no set-password form");
  assert.match(page.text, /action="\/login\/password"/, "the sign-in form instead");
  const refused = await setFromInvite(ctx, token, "a takeover passphrase");
  assert.equal(refused.status, 409, refused.text);
  assert.equal(refused.body.error, "password_already_set");
  assert.equal((await login(ctx, "back@acme.test", "a takeover passphrase")).status, 401, "the password is untouched");
  // Signing in with the existing password through the invite form accepts it.
  const signIn = await call(ctx.origin, "/login/password", { form: { email: "back@acme.test", password: CHOSEN, invite: token, next: "/" } });
  assert.equal(signIn.status, 303, signIn.text);
  assert.equal((await session(ctx, sessionCookie(signIn))).status, 200);
});

test("invite link: refused for an account that belongs to another organization", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  // Someone with no password (single sign-on, say) who belongs elsewhere.
  const other = "00000000-0000-4000-8000-000000000077";
  const person = "00000000-0000-4000-8000-000000000078";
  await ctx.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [other]);
  await ctx.database.query("INSERT INTO users (id, email, name) VALUES ($1, 'elsewhere@acme.test', 'Elsewhere')", [person]);
  await ctx.database.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'owner')", [other, person]);
  const token = inviteToken(await invite(ctx, owner, "elsewhere@acme.test"));
  const refused = await setFromInvite(ctx, token);
  assert.equal(refused.status, 409, refused.text);
  assert.equal(refused.body.error, "member_of_other_organizations");
  assert.equal((await ctx.database.query("SELECT 1 FROM password_credentials WHERE user_id = $1", [person])).rows.length, 0);
  const open = await ctx.database.query<{ accepted_at: Date | null }>("SELECT accepted_at FROM organization_invitations WHERE email = 'elsewhere@acme.test'");
  assert.equal(open.rows[0]!.accepted_at, null, "the invite stays open for a normal sign-in");
  assert.ok((await auditActions(ctx)).some((row) => row.action === "password.invite.refused" && row.target?.includes("reason=other_organization")), "refusals before the transaction are audited too");
  // /login does not offer a form it would refuse.
  const page = await call(ctx.origin, `/login?invite=${encodeURIComponent(token)}`);
  assert.doesNotMatch(page.text, /Set password and join/);
});

test("invite link: refused while another organization has an open invite for the address (a later sign-in would accept it)", async (t) => {
  const ctx = await noSmtp(t, { SELFHOST_TENANCY: "multi", SELFHOST_AUTO_JOIN_DOMAINS: "" });
  const owner = await ownerCookie(ctx);
  const other = "00000000-0000-4000-8000-000000000081";
  await ctx.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [other]);
  await ctx.database.query(
    `INSERT INTO organization_invitations (id, organization_id, email, role, token_hash, expires_at)
     VALUES ('00000000-0000-4000-8000-000000000082', $1, 'twice@acme.test', 'owner', 'hash-of-the-other-invite', now() + interval '1 day')`,
    [other],
  );
  const token = inviteToken(await invite(ctx, owner, "twice@acme.test"));
  assert.doesNotMatch((await call(ctx.origin, `/login?invite=${encodeURIComponent(token)}`)).text, /Set password and join/);
  const refused = await setFromInvite(ctx, token);
  assert.equal(refused.status, 409, refused.text);
  assert.equal(refused.body.error, "member_of_other_organizations");
  assert.equal((await ctx.database.query("SELECT 1 FROM password_credentials c JOIN users u ON u.id = c.user_id WHERE u.email = 'twice@acme.test'")).rows.length, 0);
  // Once the other invite is gone, the link works.
  await ctx.database.query("UPDATE organization_invitations SET revoked_at = now() WHERE id = '00000000-0000-4000-8000-000000000082'");
  assert.match((await call(ctx.origin, `/login?invite=${encodeURIComponent(token)}`)).text, /Set password and join/);
  const set = await setFromInvite(ctx, token);
  assert.equal(set.status, 200, set.text);
});

test("invite link: a rejected password keeps the invite usable; the /login form signs in and lands on next", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const token = inviteToken(await invite(ctx, owner, "form@acme.test"));
  const weak = await call(ctx.origin, "/login/password/invite", { form: { invite: token, email: "form@acme.test", password: "short", next: "/settings" } });
  assert.equal(weak.status, 400);
  assert.match(weak.text, /at least 12 characters/);
  assert.match(weak.text, /action="\/login\/password\/invite"/, "the form again, with the invite");
  assert.equal(weak.cookies.agent_relay_session, undefined);
  const cross = await call(ctx.origin, "/login/password/invite", { form: { invite: token, password: CHOSEN, next: "/" }, originHeader: "https://evil.test" });
  assert.equal(cross.status, 403);
  const done = await call(ctx.origin, "/login/password/invite", { form: { invite: token, email: "form@acme.test", password: CHOSEN, next: "/settings" } });
  assert.equal(done.status, 303, done.text);
  assert.equal(done.location, "/settings");
  assert.equal((await session(ctx, sessionCookie(done))).status, 200);
});

test("invite link: an outstanding temporary password for the invite stops working once the person chooses their own", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const invited = await call(ctx.origin, `/cloud/api/v1/organizations/${await organizationId(ctx)}/invitations`, { cookie: owner, json: { email: "both@acme.test", temporaryPassword: true } });
  assert.equal(invited.status, 201, invited.text);
  assert.equal((await setFromInvite(ctx, inviteToken(invited))).status, 200);
  assert.equal((await login(ctx, "both@acme.test", invited.body.temporaryPassword)).status, 401);
});

test("invite link with SMTP failing: the invite reports failed, the link still sets a password, the failed notice does not break sign-in", async (t) => {
  const ctx = await failingSmtp(t);
  const owner = await ownerCookie(ctx);
  const invited = await invite(ctx, owner, "nomail@acme.test");
  assert.equal(invited.body.emailDelivery, "failed");
  const set = await setFromInvite(ctx, inviteToken(invited));
  assert.equal(set.status, 200, set.text);
  await ctx.identity.idle();
  assert.equal((await session(ctx, sessionCookie(set))).status, 200);
});

test("invite link with SMTP working: invites and registration are still emailed; the link also lets the person choose a password", async (t) => {
  const ctx = await setup(t);
  const owner = sessionCookie(await registerVerified(ctx, ADMIN));
  const before = ctx.mailer.sent.length;
  const invited = await invite(ctx, owner, "mailed@acme.test");
  assert.equal(invited.body.emailDelivery, "sent");
  assert.equal(ctx.mailer.sent.length, before + 1);
  assert.match(ctx.mailer.sent.at(-1)!.text, /\/login\?invite=sh_inv_/);
  const page = await call(ctx.origin, `/login?invite=${encodeURIComponent(inviteToken(invited))}`);
  assert.match(page.text, /\/login\/password\/invite/);
  assert.ok((await call(ctx.origin, "/login")).text.includes("Forgot password?"), "the emailed links stay on offer");
  const register = await call(ctx.origin, `${API}/register`, { json: { email: "self@acme.test" } });
  assert.equal(register.status, 202);
  await ctx.identity.idle();
  assert.match(ctx.mailer.sent.at(-1)!.text, /\/login\/password\/verify#token=/);
  const set = await setFromInvite(ctx, inviteToken(invited));
  assert.equal(set.status, 200, set.text);
  await ctx.identity.idle();
  assert.match(ctx.mailer.sent.at(-1)!.subject, /password/i, "the usual password-added notice");
});

// ---- owner-generated reset links ------------------------------------------------------------

test("a dashboard session can create a reset link before the Share sign-in migration", async t => {
  const ctx = await noSmtp(t);
  for (const table of ["mcp_oauth_authorization_codes", "mcp_oauth_sessions"]) {
    await ctx.database.query(`ALTER TABLE ${table} DROP COLUMN personal_sign_in`);
  }
  await ctx.database.query("ALTER TABLE device_authorizations DROP COLUMN approved_by_personal_sign_in");
  await ctx.database.query("ALTER TABLE token_sessions DROP COLUMN non_personal_sign_in");
  const owner = await ownerCookie(ctx);
  const org = await organizationId(ctx);
  await join(ctx, owner, "before-share-migration@acme.test");
  const memberId = await userId(ctx, "before-share-migration@acme.test");
  const created = await call(ctx.origin, resetLinkPath(org, memberId), { cookie: owner, json: {} });
  assert.equal(created.status, 201, created.text);
  assert.ok(resetToken(created.body.resetUrl));
});

test("reset link without SMTP: an owner creates one; the member sets a new password; every session is revoked; single use", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const org = await organizationId(ctx);
  const memberSession = await join(ctx, owner, "member@acme.test");
  const memberId = await userId(ctx, "member@acme.test");

  const created = await call(ctx.origin, resetLinkPath(org, memberId), { cookie: owner, json: {} });
  assert.equal(created.status, 201, created.text);
  assert.equal(created.body.email, "member@acme.test");
  assert.equal(Date.parse(created.body.expiresAt) - ctx.clock.now, RESET_TTL_MS, "30 minutes, like an emailed reset");
  const token = resetToken(created.body.resetUrl);
  const stored = await ctx.database.query<{ token_hash: string }>("SELECT token_hash FROM password_reset_tokens WHERE user_id = $1", [memberId]);
  assert.equal(stored.rows.length, 1);
  assert.notEqual(stored.rows[0]!.token_hash, token, "only a hash is stored");
  // Until it is used, the member's password and session still work.
  assert.equal((await session(ctx, memberSession)).status, 200);

  // The reset page serves the form; the member chooses their own password.
  assert.equal((await call(ctx.origin, "/login/password/reset")).status, 200);
  const done = await call(ctx.origin, "/login/password/reset", { form: { token, password: "quiet orchard copper forty" } });
  assert.equal(done.status, 200, done.text);
  assert.match(done.text, /every session was signed out/);
  assert.equal((await session(ctx, memberSession)).status, 401, "sessions revoked");
  assert.equal((await login(ctx, "member@acme.test", CHOSEN)).status, 401, "the old password is gone");
  assert.equal((await login(ctx, "member@acme.test", "quiet orchard copper forty", "198.51.100.50")).status, 200);
  const again = await call(ctx.origin, `${API}/reset/complete`, { json: { token, password: "a second reset passphrase" } });
  assert.equal(again.status, 410, "single use");

  const audit = await auditActions(ctx);
  assert.ok(audit.some((row) => row.action === "password.reset_link.create" && row.target?.includes(`user=${memberId}`)));
  assert.ok(audit.some((row) => row.action === "password.reset.completed" && /sessions_revoked=[1-9]/.test(row.target ?? "")));
  assert.ok(audit.every((row) => !row.target?.includes(token)), "never the token");
});

test("reset link: expires after 30 minutes", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  await join(ctx, owner, "slow@acme.test");
  const created = await call(ctx.origin, resetLinkPath(await organizationId(ctx), await userId(ctx, "slow@acme.test")), { cookie: owner, json: {} });
  assert.equal(created.status, 201, created.text);
  ctx.clock.now += RESET_TTL_MS + 1_000;
  const late = await call(ctx.origin, `${API}/reset/complete`, { json: { token: resetToken(created.body.resetUrl), password: "too late passphrase" } });
  assert.equal(late.status, 410);
  assert.equal(late.body.error, "token_invalid");
  assert.equal((await login(ctx, "slow@acme.test", CHOSEN)).status, 200);
});

test("reset link: owners and admins only; admins only for members; account session; not across organizations; rate-limited", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const org = await organizationId(ctx);
  const member = await join(ctx, owner, "m@acme.test");
  const admin = await join(ctx, owner, "a@acme.test", "admin");
  const ownerId = await userId(ctx, ADMIN);
  const memberId = await userId(ctx, "m@acme.test");
  const adminId = await userId(ctx, "a@acme.test");

  assert.equal((await call(ctx.origin, resetLinkPath(org, ownerId), { cookie: member, json: {} })).status, 403, "a member cannot");
  assert.equal((await call(ctx.origin, resetLinkPath(org, adminId), { cookie: member, json: {} })).status, 403);
  const adminOnOwner = await call(ctx.origin, resetLinkPath(org, ownerId), { cookie: admin, json: {} });
  assert.equal(adminOnOwner.status, 403, "an admin cannot reset an owner");
  assert.equal(adminOnOwner.body.error, "forbidden");
  assert.equal((await call(ctx.origin, resetLinkPath(org, memberId), { cookie: admin, json: {} })).status, 201, "an admin may reset a member");
  const guest = await join(ctx, owner, "g@acme.test", "guest");
  assert.equal((await call(ctx.origin, resetLinkPath(org, await userId(ctx, "g@acme.test")), { cookie: admin, json: {} })).status, 201, "and a guest");
  assert.equal((await call(ctx.origin, resetLinkPath(org, memberId), { cookie: guest, json: {} })).status, 403, "a guest cannot");
  assert.equal((await call(ctx.origin, resetLinkPath(org, adminId), { cookie: owner, json: {} })).status, 201, "an owner may reset an admin");
  assert.equal((await call(ctx.origin, resetLinkPath(org, memberId), { json: {}, originHeader: null })).status, 401, "anonymous");
  assert.equal((await call(ctx.origin, resetLinkPath(org, memberId), { cookie: owner, json: {}, originHeader: "https://evil.test" })).status, 403, "CSRF");
  assert.equal((await call(ctx.origin, resetLinkPath(org, "00000000-0000-4000-8000-000000000042"), { cookie: owner, json: {} })).status, 404);
  assert.equal((await call(ctx.origin, resetLinkPath(org, memberId), { method: "GET", cookie: owner })).status, 405);

  // The operator's bootstrap bearer may create one too.
  assert.equal((await call(ctx.origin, `/api/v1/organizations/${org}/memberships/${adminId}/password-reset-link`, { bearer: BOOTSTRAP, json: {} })).status, 201);

  // Per address: the emailed reset's bucket size (3 per 10 minutes).
  const limited = await call(ctx.origin, resetLinkPath(org, memberId), { cookie: owner, json: {} });
  assert.equal(limited.status, 201, "the second link for this member");
  assert.equal((await call(ctx.origin, resetLinkPath(org, memberId), { cookie: owner, json: {} })).status, 201, "the third");
  const fourth = await call(ctx.origin, resetLinkPath(org, memberId), { cookie: owner, json: {} });
  assert.equal(fourth.status, 429);
  assert.equal(fourth.body.error, "rate_limited");

  // Someone who also belongs to another organization resets their own password.
  const otherOrg = "00000000-0000-4000-8000-000000000099";
  await ctx.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [otherOrg]);
  await ctx.database.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'owner')", [otherOrg, adminId]);
  const cross = await call(ctx.origin, resetLinkPath(org, adminId), { cookie: owner, json: {} });
  assert.equal(cross.status, 409);
  assert.equal(cross.body.error, "member_of_other_organizations");
});

test("a non-personal account session cannot issue either kind of password link", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const org = await organizationId(ctx);
  await join(ctx, owner, "marked-member@acme.test");
  const memberId = await userId(ctx, "marked-member@acme.test");
  const ownerToken = decodeURIComponent(owner.slice("agent_relay_session=".length));
  await ctx.database.query("UPDATE token_sessions SET non_personal_sign_in=true WHERE access_token_hash=$1", [hashSecret(ownerToken)]);
  const reset = await call(ctx.origin, resetLinkPath(org, memberId), { cookie: owner, json: {} });
  assert.equal(reset.status, 403);
  assert.equal(reset.body.error, "reauthentication_required");
  const temporary = await call(ctx.origin, `/cloud/api/v1/organizations/${org}/memberships/${memberId}/temporary-password`,
    { cookie: owner, json: {} });
  assert.equal(temporary.status, 403);
  assert.equal(temporary.body.error, "reauthentication_required");
});

test("reset link: belongs to its organization; refused at creation and at use when the person is (or is invited) elsewhere or has left", async (t) => {
  const ctx = await noSmtp(t, { SELFHOST_TENANCY: "multi", SELFHOST_AUTO_JOIN_DOMAINS: "" });
  const owner = await ownerCookie(ctx);
  const org = await organizationId(ctx);
  await join(ctx, owner, "moves@acme.test");
  const id = await userId(ctx, "moves@acme.test");
  const other = "00000000-0000-4000-8000-000000000091";
  const hash = async () => (await ctx.database.query<{ password_hash: string }>("SELECT password_hash FROM password_credentials WHERE user_id = $1", [id])).rows[0]?.password_hash ?? null;
  const original = await hash();
  await ctx.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [other]);
  const stored = await ctx.database.query<{ organization_id: string | null }>("SELECT organization_id FROM password_reset_tokens");
  assert.equal(stored.rows.length, 0);

  // Created, then the person is invited to another organization: the link no longer applies.
  const first = await call(ctx.origin, resetLinkPath(org, id), { cookie: owner, json: {} });
  assert.equal(first.status, 201, first.text);
  assert.equal((await ctx.database.query<{ organization_id: string }>("SELECT organization_id FROM password_reset_tokens")).rows[0]!.organization_id, org);
  await ctx.database.query(
    `INSERT INTO organization_invitations (id, organization_id, email, role, token_hash, expires_at)
     VALUES ('00000000-0000-4000-8000-000000000092', $1, 'moves@acme.test', 'member', 'hash-of-an-invite-elsewhere', now() + interval '1 day')`,
    [other],
  );
  const late = await call(ctx.origin, `${API}/reset/complete`, { json: { token: resetToken(first.body.resetUrl), password: "a takeover passphrase" } });
  assert.equal(late.status, 409, late.text);
  assert.equal(late.body.error, "reset_link_not_applicable");
  assert.equal(await hash(), original, "the password is unchanged");
  assert.ok((await auditActions(ctx)).some((row) => row.action === "password.reset.refused" && row.target?.includes("reason=other_organization")));
  // ...and no new one is created while that invite is open.
  const refused = await call(ctx.origin, resetLinkPath(org, id), { cookie: owner, json: {} });
  assert.equal(refused.status, 409, refused.text);
  assert.equal(refused.body.error, "member_of_other_organizations");

  // Joined another organization after the link was created.
  await ctx.database.query("UPDATE organization_invitations SET revoked_at = now() WHERE id = '00000000-0000-4000-8000-000000000092'");
  const second = await call(ctx.origin, resetLinkPath(org, id), { cookie: owner, json: {} });
  assert.equal(second.status, 201, second.text);
  await ctx.database.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'member')", [other, id]);
  // Joining another organization also ends the invite-set (confined) password.
  assert.equal(await hash(), null, "the confined password is gone once the person joins another organization");
  assert.equal((await call(ctx.origin, `${API}/reset/complete`, { json: { token: resetToken(second.body.resetUrl), password: "a takeover passphrase" } })).body.error, "reset_link_not_applicable");

  // Removed from the organization that created it.
  await ctx.database.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [other, id]);
  ctx.clock.now += 11 * 60 * 1_000; // past the 3-per-10-minutes bucket for this member
  const third = await call(ctx.origin, resetLinkPath(org, id), { cookie: owner, json: {} });
  assert.equal(third.status, 201, third.text);
  await ctx.database.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [org, id]);
  assert.equal((await call(ctx.origin, `${API}/reset/complete`, { json: { token: resetToken(third.body.resetUrl), password: "a takeover passphrase" } })).body.error, "reset_link_not_applicable");
  assert.equal(await hash(), null, "no refused link set a password");
});

test("an emailed reset (no organization) still completes for a person who belongs to several organizations", async (t) => {
  const ctx = await setup(t, { env: { SELFHOST_SETUP_KEY: SETUP_KEY, SELFHOST_TENANCY: "multi", SELFHOST_AUTO_JOIN_DOMAINS: "" } });
  const owner = await ownerCookie(ctx);
  await join(ctx, owner, "multi@acme.test");
  const id = await userId(ctx, "multi@acme.test");
  await ctx.identity.idle();
  const before = ctx.mailer.sent.length;
  assert.equal((await call(ctx.origin, `${API}/reset`, { json: { email: "multi@acme.test" } })).status, 202);
  await ctx.identity.idle();
  assert.equal(ctx.mailer.sent.length, before + 1);
  const token = /#token=(sh_pr_[A-Za-z0-9_-]+)/.exec(ctx.mailer.sent.at(-1)!.text)![1]!;
  const stored = await ctx.database.query<{ organization_id: string | null }>("SELECT organization_id FROM password_reset_tokens WHERE user_id = $1 AND used_at IS NULL", [id]);
  assert.deepEqual(stored.rows.map((row) => row.organization_id), [null], "an emailed reset is bound to no organization");
  // The person joins (and is invited to) other organizations before completing it.
  const other = "00000000-0000-4000-8000-000000000093";
  await ctx.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [other]);
  await ctx.database.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'member')", [other, id]);
  const done = await call(ctx.origin, `${API}/reset/complete`, { json: { token, password: "an emailed reset passphrase" } });
  assert.equal(done.status, 200, done.text);
  const proven = await ctx.database.query<{ address_proven: boolean }>("SELECT address_proven FROM password_credentials WHERE user_id = $1", [id]);
  assert.equal(proven.rows[0]!.address_proven, true, "an emailed reset proves the mailbox again");
});

test("reset link with SMTP failing: works the same; with SMTP working the emailed reset is unchanged", async (t) => {
  const failing = await failingSmtp(t);
  const owner = await ownerCookie(failing);
  const member = await join(failing, owner, "fails@acme.test");
  const created = await call(failing.origin, resetLinkPath(await organizationId(failing), await userId(failing, "fails@acme.test")), { cookie: owner, json: {} });
  assert.equal(created.status, 201, created.text);
  const done = await call(failing.origin, `${API}/reset/complete`, { json: { token: resetToken(created.body.resetUrl), password: "a passphrase without mail" } });
  assert.equal(done.status, 200, done.text);
  await failing.identity.idle();
  assert.equal((await session(failing, member)).status, 401);
  assert.equal((await login(failing, "fails@acme.test", "a passphrase without mail")).status, 200);

  const mailed = await setup(t);
  await registerVerified(mailed, "self@acme.test");
  await mailed.identity.idle();
  const before = mailed.mailer.sent.length;
  assert.equal((await call(mailed.origin, `${API}/reset`, { json: { email: "self@acme.test" } })).status, 202);
  await mailed.identity.idle();
  assert.equal(mailed.mailer.sent.length, before + 1);
  assert.match(mailed.mailer.sent.at(-1)!.text, /\/login\/password\/reset#token=sh_pr_/);
  // With SMTP the reset page still emails, and says whom to ask if nothing arrives.
  const page = await call(mailed.origin, "/login/password/reset");
  assert.match(page.text, /Email me a reset link/);
  assert.match(page.text, /No email arriving\? Ask an owner or admin/);
  const asked = await call(mailed.origin, "/login/password/reset", { form: { email: "self@acme.test" } });
  assert.match(asked.text, /If no email arrives, ask an owner or admin/);
});

test("without SMTP: /login and the reset page point people to an owner or admin; /auth/methods advertises both features", async (t) => {
  const ctx = await noSmtp(t);
  const page = await call(ctx.origin, "/login");
  assert.match(page.text, /Ask an owner or admin of your organization for a password reset link/);
  const resetPage = await call(ctx.origin, "/login/password/reset");
  assert.doesNotMatch(resetPage.text, /Email me a reset link/, "no email form when nothing can be emailed");
  assert.match(resetPage.text, /cannot email reset links\. Ask an owner or admin/);
  const reset = await call(ctx.origin, "/login/password/reset", { form: { email: "x@acme.test" } });
  assert.equal(reset.status, 404);
  assert.match(reset.text, /password reset link/);
  const api = await call(ctx.origin, `${API}/reset`, { json: { email: "x@acme.test" } });
  assert.equal(api.body.error, "email_not_configured");
  const owner = await ownerCookie(ctx);
  const methods = await call(ctx.origin, "/cloud/api/v1/auth/methods", { cookie: owner });
  assert.equal(methods.status, 200, methods.text);
  assert.equal(methods.body.invitePasswordSetup, true);
  assert.equal(methods.body.passwordResetLinks, true);
  assert.equal(methods.body.passwordSelfService, false);
});

test("openapi.yaml documents the invite set-password and reset-link routes", async () => {
  const { readFile } = await import("node:fs/promises");
  const { parse } = await import("yaml");
  const spec = parse(await readFile(new URL("../openapi.yaml", import.meta.url), "utf8"));
  for (const path of [
    "/api/v1/auth/password/invite",
    "/api/v1/organizations/{organizationId}/memberships/{userId}/password-reset-link",
  ]) {
    assert.ok(spec.paths[path]?.post, path);
  }
});

test("an invite-chosen password stays scoped: a later invite from another organization is not accepted by password sign-in", async (t) => {
  const ctx = await noSmtp(t, { SELFHOST_TENANCY: "multi", SELFHOST_AUTO_JOIN_DOMAINS: "" });
  const owner = await ownerCookie(ctx);
  await join(ctx, owner, "scoped@acme.test");
  const id = await userId(ctx, "scoped@acme.test");
  const proven = async () => (await ctx.database.query<{ address_proven: boolean }>("SELECT address_proven FROM password_credentials WHERE user_id = $1", [id])).rows[0]!.address_proven;
  assert.equal(await proven(), false, "an invite link does not prove the mailbox");

  // Another organization invites the address afterwards.
  const other = "00000000-0000-4000-8000-0000000000a1";
  await ctx.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [other]);
  await ctx.database.query(
    `INSERT INTO organization_invitations (id, organization_id, email, role, token_hash, expires_at)
     VALUES ('00000000-0000-4000-8000-0000000000a2', $1, 'scoped@acme.test', 'owner', 'hash-of-a-later-invite', now() + interval '1 day')`,
    [other],
  );
  const signedIn = await login(ctx, "scoped@acme.test", CHOSEN, "198.51.100.80");
  assert.equal(signedIn.status, 200, signedIn.text);
  const memberships = await ctx.database.query<{ organization_id: string }>("SELECT organization_id FROM organization_memberships WHERE user_id = $1", [id]);
  assert.deepEqual(memberships.rows.map((row) => row.organization_id), [await organizationId(ctx)], "only the inviting organization");
  const later = await ctx.database.query<{ accepted_at: Date | null }>("SELECT accepted_at FROM organization_invitations WHERE id = '00000000-0000-4000-8000-0000000000a2'");
  assert.equal(later.rows[0]!.accepted_at, null, "the other organization's invite still needs its own link");

  // An owner's reset link marks even a proven password unproven (as if an
  // emailed registration had proven it earlier).
  await ctx.database.query("UPDATE organization_invitations SET revoked_at = now() WHERE id = '00000000-0000-4000-8000-0000000000a2'");
  await ctx.database.query("UPDATE password_credentials SET address_proven = true, confined_organization_id = NULL WHERE user_id = $1", [id]);
  assert.equal(await proven(), true);
  const link = await call(ctx.origin, resetLinkPath(await organizationId(ctx), id), { cookie: owner, json: {} });
  assert.equal(link.status, 201, link.text);
  assert.equal((await call(ctx.origin, `${API}/reset/complete`, { json: { token: resetToken(link.body.resetUrl), password: "quiet orchard copper forty" } })).status, 200);
  assert.equal(await proven(), false);
});

test("a confined (invite-set) password never reaches another organization: joining one ends it and every session", async (t) => {
  const ctx = await setup(t, { env: { SELFHOST_SETUP_KEY: SETUP_KEY, SELFHOST_TENANCY: "multi", SELFHOST_AUTO_JOIN_DOMAINS: "" } });
  const owner = await ownerCookie(ctx);
  const orgA = await organizationId(ctx);
  const fromInvite = await join(ctx, owner, "e@acme.test");
  const id = await userId(ctx, "e@acme.test");
  const confined = async () => (await ctx.database.query<{ confined_organization_id: string | null }>(
    "SELECT confined_organization_id FROM password_credentials WHERE user_id = $1", [id])).rows[0]?.confined_organization_id;
  assert.equal(await confined(), orgA, "the invite-set password is confined to the inviting organization");
  // Organization A's side can sign in with P while E belongs only to A.
  const asP = await login(ctx, "e@acme.test", CHOSEN, "198.51.100.81");
  assert.equal(asP.status, 200, asP.text);
  const pSession = sessionCookie(asP);
  // The person's shared web device credential (session_id NULL).
  const webDevice = randomUUID();
  await ctx.database.query(`INSERT INTO person_device_credentials (id, workspace_id, user_id, device_id, device_name, device_kind, session_id,
      relaycast_workspace_id, agent_name, agent_remote_id, token_ciphertext, expires_at)
    SELECT $1, w.id, $2, 'web', 'Web', 'web', NULL, w.relaycast_workspace_id, 'e', 'r', 'x', now() + interval '1 day'
      FROM workspaces w WHERE w.organization_id = $3 LIMIT 1`, [webDevice, id, orgA]);

  // Organization B invites E; E joins B through an emailed sign-in link (mailbox proof).
  const orgB = randomUUID();
  const workspaceB = randomUUID();
  await ctx.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'B')", [orgB]);
  await ctx.database.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'B', $3, 'x')`, [workspaceB, orgB, `rc-${workspaceB}`]);
  const inviteB = `sh_inv_${randomUUID().replaceAll("-", "")}`;
  await ctx.database.query(`INSERT INTO organization_invitations (id, organization_id, email, role, token_hash, expires_at)
    VALUES ($1, $2, 'e@acme.test', 'member', $3, now() + interval '1 day')`, [randomUUID(), orgB, hashSecret(inviteB)]);
  await ctx.identity.idle();
  assert.equal((await call(ctx.origin, "/login/email", { method: "POST", form: { email: "e@acme.test", next: "/", invite: inviteB } })).status, 200);
  await ctx.identity.idle();
  const link = new URL(/Sign in: (\S+)/.exec(ctx.mailer.sent.at(-1)!.text)![1]!);
  const joined = await call(ctx.origin, "/login/email/verify", { method: "POST", form: { token: link.searchParams.get("token")! } });
  assert.equal(joined.status, 303, joined.text);
  const memberB = await ctx.database.query("SELECT 1 FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [orgB, id]);
  assert.equal(memberB.rows.length, 1, "E is in B");

  // P is gone, and so is every session that could have switched into B.
  assert.equal(await confined(), undefined, "the confined password is deleted");
  assert.equal((await login(ctx, "e@acme.test", CHOSEN, "198.51.100.82")).status, 401, "P no longer signs in anywhere");
  assert.equal((await session(ctx, pSession)).status, 401, "the session P started is revoked");
  assert.equal((await session(ctx, fromInvite)).status, 401, "the invite-link session is revoked");
  const live = await ctx.database.query<{ organization_id: string }>(
    "SELECT organization_id FROM token_sessions WHERE user_id = $1 AND revoked_at IS NULL", [id]);
  assert.deepEqual(live.rows.map((row) => row.organization_id), [orgB], "only the mailbox-proven sign-in to B is live");
  const device = await ctx.database.query<{ revoked_at: Date | null }>("SELECT revoked_at FROM person_device_credentials WHERE id = $1", [webDevice]);
  assert.ok(device.rows[0]!.revoked_at, "the shared web device credential is revoked too");
});

test("a confined password does not sign in once the person has left its organization (personal organizations enabled)", async (t) => {
  // A working provisioner, so a sign-in with no membership would create a
  // personal organization: the refusal must come from the confinement, not
  // from a missing provisioner.
  let provisioned = 0;
  const ctx = await setup(t, {
    smtp: false,
    env: { SELFHOST_SETUP_KEY: SETUP_KEY, SELFHOST_TENANCY: "multi", SELFHOST_AUTO_JOIN_DOMAINS: "" },
    provisioner: { async create() { provisioned += 1; return { id: `rc-${randomUUID()}`, apiKey: "rk_live_test" }; }, async remove() {} },
  });
  const owner = await ownerCookie(ctx);
  await join(ctx, owner, "left@acme.test");
  const id = await userId(ctx, "left@acme.test");
  // Control: a proven password with no membership does get a personal organization here.
  await join(ctx, owner, "proven@acme.test");
  const provenId = await userId(ctx, "proven@acme.test");
  await ctx.database.query("UPDATE password_credentials SET address_proven = true, confined_organization_id = NULL WHERE user_id = $1", [provenId]);
  await ctx.database.query("DELETE FROM organization_memberships WHERE user_id = ANY($1::uuid[])", [[id, provenId]]);
  assert.equal((await login(ctx, "proven@acme.test", CHOSEN, "198.51.100.84")).status, 200, "personal organizations work on this fixture");

  const tried = await login(ctx, "left@acme.test", CHOSEN, "198.51.100.83");
  assert.equal(tried.status, 401, tried.text);
  assert.ok(provisioned >= 2, "the confined sign-in got as far as provisioning a personal organization");
  const orgs = await ctx.database.query("SELECT 1 FROM organization_memberships WHERE user_id = $1", [id]);
  assert.equal(orgs.rows.length, 0, "the personal organization was rolled back");
  assert.ok((await auditActions(ctx)).some((row) => row.action === "login.password.failure" && row.target?.includes("left@acme.test") && row.target?.includes("reason=credential_changed")),
    "refused because joining the personal organization ended the confined password");
  const kept = await ctx.database.query("SELECT 1 FROM password_credentials WHERE user_id = $1", [id]);
  assert.equal(kept.rows.length, 1, "the refused sign-in rolled back, so nothing else changed");
});

test("changing a confined password (POST /api/v1/me/password) keeps it confined: knowing it does not prove the mailbox", async (t) => {
  const ctx = await noSmtp(t, { SELFHOST_TENANCY: "multi", SELFHOST_AUTO_JOIN_DOMAINS: "" });
  const owner = await ownerCookie(ctx);
  const member = await join(ctx, owner, "changes@acme.test");
  const id = await userId(ctx, "changes@acme.test");
  const changed = await call(ctx.origin, "/cloud/api/v1/me/password", { cookie: member, json: { currentPassword: CHOSEN, newPassword: "a brand new passphrase here" } });
  assert.equal(changed.status, 200, changed.text);
  const row = await ctx.database.query<{ address_proven: boolean; confined_organization_id: string | null }>(
    "SELECT address_proven, confined_organization_id FROM password_credentials WHERE user_id = $1", [id]);
  assert.equal(row.rows[0]!.address_proven, false);
  assert.equal(row.rows[0]!.confined_organization_id, await organizationId(ctx));
});

test("reset link: the issuer's and the person's roles are read again when the link is created", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const org = await organizationId(ctx);
  await join(ctx, owner, "promoted@acme.test");
  await join(ctx, owner, "issuer@acme.test", "admin");
  const target = await userId(ctx, "promoted@acme.test");
  const issuer = await userId(ctx, "issuer@acme.test");
  const passwords = new PasswordStore(ctx.database);
  // The route checked "admin resets a member"; a promotion commits before the link is written.
  await ctx.database.query("UPDATE organization_memberships SET role = 'admin' WHERE organization_id = $1 AND user_id = $2", [org, target]);
  await assert.rejects(passwords.createResetForUser(target, org, issuer), (error) => error instanceof ResetLinkRefused && error.reason === "forbidden");
  // The issuer demoted to member meanwhile: refused too, even for a member.
  await ctx.database.query("UPDATE organization_memberships SET role = 'member' WHERE organization_id = $1 AND user_id = ANY($2::uuid[])", [org, [target, issuer]]);
  await assert.rejects(passwords.createResetForUser(target, org, issuer), (error) => error instanceof ResetLinkRefused && error.reason === "forbidden");
  assert.equal((await ctx.database.query("SELECT 1 FROM password_reset_tokens WHERE user_id = $1", [target])).rows.length, 0, "no link was written");
  // An admin for a member, an owner for anyone and the operator (no issuer) still work.
  await ctx.database.query("UPDATE organization_memberships SET role = 'admin' WHERE organization_id = $1 AND user_id = $2", [org, issuer]);
  assert.ok(await passwords.createResetForUser(target, org, issuer));
  await ctx.database.query("UPDATE organization_memberships SET role = 'owner' WHERE organization_id = $1 AND user_id = $2", [org, target]);
  assert.ok(await passwords.createResetForUser(target, org, await userId(ctx, ADMIN)));
  assert.ok(await passwords.createResetForUser(target, org));
});

test("reset link: a malformed id in the path is a client error, not a server error", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  const org = await organizationId(ctx);
  const res = await call(ctx.origin, resetLinkPath(org, "%E0%A4%A"), { cookie: owner, json: {} });
  assert.equal(res.status, 400, res.text);
  assert.equal(res.body.error, "invalid_request");
  // Hex digits and hyphens in the wrong shape: not a UUID, so a 404 rather than a database error.
  const notUuid = await call(ctx.origin, resetLinkPath(org, "-".repeat(36)), { cookie: owner, json: {} });
  assert.equal(notUuid.status, 404, notUuid.text);
  assert.equal(notUuid.body.error, "membership_not_found");
  const encoded = await call(ctx.origin, resetLinkPath(encodeURIComponent(org), encodeURIComponent(await userId(ctx, ADMIN))), { cookie: owner, json: {} });
  assert.equal(encoded.status, 201, "valid encoded ids still work");
});

test("a confined password cannot create another organization (self-serve) until an emailed reset lifts it; an emailed sign-in link does not", async (t) => {
  let provisioned = 0;
  const ctx = await setup(t, {
    env: { SELFHOST_SETUP_KEY: SETUP_KEY, SELFHOST_TENANCY: "multi", SELFHOST_AUTO_JOIN_DOMAINS: "" },
    provisioner: { async create() { provisioned += 1; return { id: `rc-${randomUUID()}`, apiKey: "rk_live_test" }; }, async remove() {} },
  });
  const owner = await ownerCookie(ctx);
  const member = await join(ctx, owner, "maker@acme.test");
  const id = await userId(ctx, "maker@acme.test");
  const create = (cookie: string) => call(ctx.origin, "/cloud/api/v1/organizations", { method: "POST", cookie, json: { name: "Side Project" } });
  const refused = await create(member);
  assert.equal(refused.status, 409, refused.text);
  assert.equal(refused.body.error, "password_confined");
  assert.match(refused.body.message, /Reset it from the emailed link/);
  assert.equal((await ctx.database.query("SELECT 1 FROM organization_memberships WHERE user_id = $1", [id])).rows.length, 1, "no new membership");
  assert.equal((await ctx.database.query("SELECT 1 FROM password_credentials WHERE user_id = $1", [id])).rows.length, 1, "the password is kept");
  assert.equal((await session(ctx, member)).status, 200, "the session is kept");

  // An emailed sign-in link proves the mailbox for its session only: still refused.
  await ctx.identity.idle();
  assert.equal((await call(ctx.origin, "/login/email", { method: "POST", form: { email: "maker@acme.test", next: "/" } })).status, 200);
  await ctx.identity.idle();
  const link = new URL(/Sign in: (\S+)/.exec(ctx.mailer.sent.at(-1)!.text)![1]!);
  const byLink = await call(ctx.origin, "/login/email/verify", { method: "POST", form: { token: link.searchParams.get("token")! } });
  assert.equal(byLink.status, 303, byLink.text);
  assert.equal((await create(sessionCookie(byLink))).body.error, "password_confined");

  // The advertised path: an emailed password reset, then a password sign-in.
  assert.equal((await call(ctx.origin, `${API}/reset`, { json: { email: "maker@acme.test" } })).status, 202);
  await ctx.identity.idle();
  const token = linkToken(ctx.mailer.sent.at(-1)!, "/login/password/reset");
  const reset = await call(ctx.origin, `${API}/reset/complete`, { json: { token, password: "a mailbox proven passphrase" } });
  assert.equal(reset.status, 200, reset.text);
  const proven = await ctx.database.query<{ address_proven: boolean; confined_organization_id: string | null }>(
    "SELECT address_proven, confined_organization_id FROM password_credentials WHERE user_id = $1", [id]);
  assert.deepEqual(proven.rows[0], { address_proven: true, confined_organization_id: null }, "the reset lifted the confinement");
  const signedIn = await login(ctx, "maker@acme.test", "a mailbox proven passphrase", "198.51.100.95");
  assert.equal(signedIn.status, 200, signedIn.text);
  const created = await create(sessionCookie(signedIn));
  assert.equal(created.status, 201, created.text);
  assert.ok(provisioned >= 1);
  assert.equal((await login(ctx, "maker@acme.test", "a mailbox proven passphrase", "198.51.100.96")).status, 200, "the password still signs in");
});

test("a confined password does not rejoin by domain (SELFHOST_AUTO_JOIN_DOMAINS) once its person was removed", async (t) => {
  const ctx = await noSmtp(t, { SELFHOST_AUTO_JOIN_DOMAINS: "acme.test" });
  const owner = await ownerCookie(ctx);
  const org = await organizationId(ctx);
  await join(ctx, owner, "removed@acme.test");
  await join(ctx, owner, "proven@acme.test");
  const id = await userId(ctx, "removed@acme.test");
  const provenId = await userId(ctx, "proven@acme.test");
  await ctx.database.query("UPDATE password_credentials SET address_proven = true, confined_organization_id = NULL WHERE user_id = $1", [provenId]);
  await ctx.database.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = ANY($2::uuid[])", [org, [id, provenId]]);
  // Control: a proven password on this domain auto-joins as before.
  assert.equal((await login(ctx, "proven@acme.test", CHOSEN, "198.51.100.91")).status, 200, "domain auto-join works on this fixture");

  const tried = await login(ctx, "removed@acme.test", CHOSEN, "198.51.100.92");
  assert.equal(tried.status, 403, tried.text);
  assert.equal(tried.body.error, "not_invited");
  assert.equal((await ctx.database.query("SELECT 1 FROM organization_memberships WHERE user_id = $1", [id])).rows.length, 0, "not rejoined");
  // A new invitation's link still brings them back.
  const back = await call(ctx.origin, "/login/password", { form: { email: "removed@acme.test", password: CHOSEN, invite: inviteToken(await invite(ctx, owner, "removed@acme.test")), next: "/" }, ip: "198.51.100.93" });
  assert.equal(back.status, 303, back.text);
  assert.equal((await ctx.database.query("SELECT 1 FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [org, id])).rows.length, 1, "rejoined through the invitation");
});

test("device approval: refused once the approving session has ended", async (t) => {
  const ctx = await noSmtp(t);
  const owner = await ownerCookie(ctx);
  await join(ctx, owner, "approver@acme.test");
  const id = await userId(ctx, "approver@acme.test");
  const live = (await ctx.database.query<{ id: string; workspace_id: string }>(
    "SELECT id, workspace_id FROM token_sessions WHERE user_id = $1 AND revoked_at IS NULL LIMIT 1", [id])).rows[0]!;
  const started = await ctx.store.startDeviceAuthorization("relay-cli");
  await ctx.database.query("UPDATE token_sessions SET revoked_at = now() WHERE id = $1", [live.id]);
  assert.equal(await ctx.store.decideDeviceAuthorization({ userCode: started.userCode, approve: true, userId: id, workspaceId: live.workspace_id, sessionId: live.id }), "session_revoked");
  const row = await ctx.database.query<{ status: string }>("SELECT status FROM device_authorizations WHERE user_code = $1", [started.userCode]);
  assert.equal(row.rows[0]!.status, "pending", "nothing was approved");
});

test("a confined password does not accept an open invitation without its link once its person was removed (single tenancy)", async (t) => {
  const ctx = await noSmtp(t, { SELFHOST_AUTO_JOIN_DOMAINS: "" });
  const owner = await ownerCookie(ctx);
  const org = await organizationId(ctx);
  await join(ctx, owner, "removed@acme.test");
  const id = await userId(ctx, "removed@acme.test");
  await ctx.database.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [org, id]);
  const pending = inviteToken(await invite(ctx, owner, "removed@acme.test"));

  // Signing in with the confined password, without the invitation's link.
  const tried = await login(ctx, "removed@acme.test", CHOSEN, "198.51.100.94");
  assert.equal(tried.status, 403, tried.text);
  assert.equal(tried.body.error, "not_invited");
  assert.equal((await ctx.database.query("SELECT 1 FROM organization_memberships WHERE user_id = $1", [id])).rows.length, 0, "not rejoined");
  assert.equal((await ctx.database.query(
    "SELECT 1 FROM organization_invitations WHERE email = $1 AND accepted_at IS NULL", ["removed@acme.test"])).rows.length, 1, "the invitation stays open");
  // The invitation's own link still brings them back.
  const back = await call(ctx.origin, "/login/password", { form: { email: "removed@acme.test", password: CHOSEN, invite: pending, next: "/" }, ip: "198.51.100.95" });
  assert.equal(back.status, 303, back.text);
  assert.equal((await ctx.database.query("SELECT 1 FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [org, id])).rows.length, 1, "rejoined through the link");
});
