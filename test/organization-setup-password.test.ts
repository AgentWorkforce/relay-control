import assert from "node:assert/strict";
import test from "node:test";
import { API, auditActions, call, login, PASSWORD, registerVerified, session, sessionCookie, setup, verifyLink, type Ctx, type Res } from "./support/password.js";
import type { RelaycastProvisioner } from "../src/identity/bootstrap.js";

/** SELFHOST_ORGANIZATION_SETUP_STEP with password sign-in (docs/identity.md, "Setting up a new organization"). */

const TICKET = "agent_relay_organization_setup";
let created = 0;
const provisioner: RelaycastProvisioner = {
  async create() { created += 1; return { id: `rw_setup_${created}`, apiKey: `rk_setup_${created}` }; },
  async remove() {},
};
const ENV = { SELFHOST_TENANCY: "multi", SELFHOST_AUTO_JOIN_DOMAINS: "", SELFHOST_ORGANIZATION_SETUP_STEP: "true" };
const ticket = (res: Res) => `${TICKET}=${encodeURIComponent(res.cookies[TICKET]!)}`;
const create = async (ctx: Ctx, cookie: string, form: Record<string, string>) => {
  const page = await call(ctx.origin, "/login/organization", { cookie });
  return call(ctx.origin, "/login/organization", { cookie, form: { ...form, ticket: /name="ticket" value="([^"]+)"/.exec(page.text)?.[1] ?? "" } });
};
const names = async (ctx: Ctx) => (await ctx.database.query<{ name: string }>("SELECT name FROM organizations ORDER BY created_at")).rows.map((row) => row.name);

const owners = new WeakMap<Ctx, string>();
async function ownerCookie(ctx: Ctx): Promise<string> {
  if (!owners.has(ctx)) owners.set(ctx, sessionCookie(await registerVerified(ctx, "admin@acme.test")));
  return owners.get(ctx)!;
}

/** Someone with a mailbox-proven password whose membership was removed. */
async function removedMember(ctx: Ctx, email: string): Promise<void> {
  await invite(ctx, email);
  await registerVerified(ctx, email);
  await ctx.database.query("DELETE FROM organization_memberships WHERE user_id = (SELECT id FROM users WHERE email = $1)", [email]);
}

async function invite(ctx: Ctx, email: string): Promise<{ organizationId: string; inviteUrl: string }> {
  const owner = await ownerCookie(ctx);
  const organizationId = (await session(ctx, owner)).body.currentOrganization.id;
  const invited = await call(ctx.origin, `/cloud/api/v1/organizations/${organizationId}/invitations`, { cookie: owner, json: { email, role: "member" } });
  assert.equal(invited.status, 201, invited.text);
  return { organizationId, inviteUrl: invited.body.inviteUrl };
}

test("password login: 409 organization_required with a ticket, not a failed attempt; the page finishes it", async (t) => {
  const ctx = await setup(t, { env: ENV, provisioner });
  await removedMember(ctx, "gus@elsewhere.test");
  // More right passwords than the lockout allows wrong ones.
  let asked!: Res;
  for (let i = 0; i < 8; i += 1) asked = await login(ctx, "gus@elsewhere.test", PASSWORD, `198.51.100.${i}`);
  assert.equal(asked.status, 409, asked.text);
  assert.equal(asked.body.error, "organization_required");
  assert.equal(asked.body.url, "/login/organization");
  assert.match(asked.body.message, /gus@elsewhere\.test isn't in an organization here yet/);
  assert.equal(asked.cookies.agent_relay_session, undefined);
  assert.equal((await ctx.database.query("SELECT 1 FROM login_attempts WHERE subject LIKE 'account%' AND subject LIKE '%gus%'")).rows.length, 0);
  assert(!(await auditActions(ctx)).some((row) => row.action === "login.password.failure"));
  assert.equal((await login(ctx, "gus@elsewhere.test", "the wrong passphrase")).status, 401);

  // A JSON client passes its own next.
  assert.match((await call(ctx.origin, "/login/organization?next=%2Fflows", { cookie: ticket(asked) })).text, /name="next" value="\/flows"/);
  assert.equal((await call(ctx.origin, "/login/organization?restart=1&next=%2Fflows", { cookie: ticket(asked) })).location, "/login?next=%2Fflows");
  const evil = await call(ctx.origin, "/login/organization?next=https%3A%2F%2Fevil.example", { cookie: ticket(asked) });
  assert(!evil.text.includes("evil.example"));
  const done = await create(ctx, ticket(asked), { name: "Gus Co", next: "/flows" });
  assert.equal(done.status, 303, done.text);
  assert.equal(done.location, "/flows");
  assert.equal((await session(ctx, sessionCookie(done))).body.currentOrganization.name, "Gus Co");
  assert.equal((await login(ctx, "gus@elsewhere.test", PASSWORD, "198.51.100.77")).status, 200, "the password still works");
  const replay = await create(ctx, ticket(asked), { name: "Again" });
  assert.equal(replay.cookies.agent_relay_session, undefined);
  assert.deepEqual(await names(ctx), ["Acme", "Gus Co"]);
});

test("password form: redirects to the step and keeps next; a password changed meanwhile ends the ticket", async (t) => {
  const ctx = await setup(t, { env: ENV, provisioner });
  await removedMember(ctx, "hal@elsewhere.test");
  const form = () => call(ctx.origin, "/login/password", { form: { email: "hal@elsewhere.test", password: PASSWORD, next: "/flows" } });
  const asked = await form();
  assert.equal(asked.location, "/login/organization", asked.text);
  await ctx.database.query("UPDATE password_credentials SET password_hash = password_hash || 'x' WHERE user_id = (SELECT id FROM users WHERE email = 'hal@elsewhere.test')");
  const stale = await create(ctx, ticket(asked), { name: "Stale" });
  assert.equal(stale.status, 303);
  assert.equal(stale.cookies.agent_relay_session, undefined);
  assert.deepEqual(await names(ctx), ["Acme"]);
});

test("invites, registration, temporary and invite-set passwords: join, or are told to ask for an invite, spending nothing", async (t) => {
  const ctx = await setup(t, { env: ENV, provisioner });
  // An invite set password joins without being asked.
  const { organizationId, inviteUrl } = await invite(ctx, "ivy@elsewhere.test");
  const joined = await call(ctx.origin, `${API}/invite`, { json: { invite: new URL(inviteUrl).searchParams.get("invite"), password: PASSWORD } });
  assert.equal(joined.status, 200, joined.text);
  assert.equal(joined.body.organizationId, organizationId);
  // That password belongs to that organization only: no new one with it.
  await ctx.database.query("DELETE FROM organization_memberships WHERE user_id = (SELECT id FROM users WHERE email = 'ivy@elsewhere.test')");
  const confined = await login(ctx, "ivy@elsewhere.test", PASSWORD);
  assert.equal(confined.status, 403, confined.text);
  assert.equal(confined.body.error, "no_organization");
  assert.equal((await ctx.database.query("SELECT 1 FROM password_credentials WHERE confined_organization_id = $1", [organizationId])).rows.length, 1);

  // The invite was canceled between registering and setting the password.
  await invite(ctx, "jo@elsewhere.test");
  const token = await verifyLink(ctx, "jo@elsewhere.test");
  const verified = await call(ctx.origin, `${API}/verify`, { json: { token } });
  await ctx.database.query("UPDATE organization_invitations SET revoked_at = now() WHERE email = 'jo@elsewhere.test'");
  const set = { json: { token: verified.body.setupToken, password: PASSWORD } };
  const refused = await call(ctx.origin, `${API}/set`, set);
  assert.equal(refused.status, 403, refused.text);
  assert.equal(refused.body.error, "no_organization");
  // Invited again, the same set-password token still works.
  await invite(ctx, "jo@elsewhere.test");
  assert.equal((await call(ctx.origin, `${API}/set`, set)).status, 200);

  // The emailed page's link is not spent by the refusal either.
  await invite(ctx, "lee@elsewhere.test");
  const link = { form: { token: await verifyLink(ctx, "lee@elsewhere.test"), password: PASSWORD } };
  await ctx.database.query("UPDATE organization_invitations SET revoked_at = now() WHERE email = 'lee@elsewhere.test'");
  assert.equal((await call(ctx.origin, "/login/password/verify", link)).status, 403);
  await invite(ctx, "lee@elsewhere.test");
  const finished = await call(ctx.origin, "/login/password/verify", link);
  assert.equal(finished.status, 303, finished.text);
  assert.ok(finished.cookies.agent_relay_session);

  // A live temporary password of someone removed meanwhile is not spent.
  const user = (await ctx.database.query<{ id: string }>("SELECT id FROM users WHERE email = 'jo@elsewhere.test'")).rows[0]!.id;
  const owner = await ownerCookie(ctx);
  const issued = await call(ctx.origin, `/cloud/api/v1/organizations/${organizationId}/memberships/${user}/temporary-password`, { cookie: owner, json: {} });
  assert.equal(issued.status, 201, issued.text);
  await ctx.database.query("DELETE FROM organization_memberships WHERE user_id = $1", [user]);
  const change = await call(ctx.origin, `${API}/change`, { json: { email: "jo@elsewhere.test", currentPassword: issued.body.temporaryPassword, newPassword: "another long passphrase" } });
  assert.equal(change.status, 403, change.text);
  assert.equal((await ctx.database.query("SELECT 1 FROM temporary_passwords WHERE used_at IS NULL AND revoked_at IS NULL")).rows.length, 1);
  assert.deepEqual(await names(ctx), ["Acme"]);
});

test("step off (the default): a right password still makes a personal organization", async (t) => {
  const ctx = await setup(t, { env: { ...ENV, SELFHOST_ORGANIZATION_SETUP_STEP: "false" }, provisioner });
  await removedMember(ctx, "kim@elsewhere.test");
  assert.equal((await login(ctx, "kim@elsewhere.test", PASSWORD)).status, 200);
  assert.deepEqual(await names(ctx), ["Acme", "kim's Workspace"]);
});
