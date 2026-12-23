import assert from "node:assert/strict";
import test from "node:test";
import { sendNotices } from "../src/assistants/notices.js";
import type { OutgoingEmail } from "../src/identity/mailer.js";
import { assistantSetup, deadline } from "./support/assistants.js";

test("a waiting question emails its owner once, says nothing about it, and stays invisible to the partner", { timeout: 60_000 }, async t => {
  const { env, cookie, call, newApp, assistant, start, draft } = await assistantSetup(t);
  const app = await newApp("SECRET CRM"), bot = await assistant("grok-bot"), made = await start(app);
  const link = (await call(`/assistant-connect/${made.id}/claim`, { cookie, body: { secret: made.secret } })).linkId;
  const me = await call(`/assistant-connect/${made.id}/v1/me`, { cookie });
  const connection = await call(`/assistant-connect/${made.id}/v1/me/connections`, { cookie, body: me.choices[0] }, 201);
  const base = "/assistants/organizations/acme/users/maya";
  const ask = (key: string) => call(`${base}/connections/${connection.id}/requests`, { token: app.apiKey, body: { text: "SECRET question?", idempotencyKey: key, expiresAt: deadline() } });
  const mail: OutgoingEmail[] = [];
  let failing = false;
  const sweep = () => sendNotices({ database: env.database, pageOrigin: env.origin, mailer: { async send(message) {
    if (failing) throw new Error("SMTP down");
    mail.push(message);
  } } });
  const notice = async () => (await env.database.query<{ due_at: Date | null; sent_at: Date | null; attempts: number }>("SELECT * FROM assistant_notices")).rows[0];
  const due = () => env.database.query("UPDATE assistant_notices SET due_at=now() WHERE due_at IS NOT NULL");
  const forgetGap = () => env.database.query("UPDATE assistant_notices SET sent_at=now()-interval '1 hour'");
  const owner = (await env.database.query<{ email: string }>("SELECT email FROM users WHERE id=$1", [env.ownerId])).rows[0]!.email;

  // The assistant gets a minute to draft, then several questions share one email.
  const first = await ask("1");
  assert.equal(await sweep(), 0);
  await ask("2");
  await due();
  assert.deepEqual(await Promise.all([sweep(), sweep()]).then(sent => sent.sort()), [0, 1], "two replicas send one email");
  assert.equal(mail.length, 1);
  assert.equal(mail[0]!.to, owner);
  assert.ok(mail[0]!.text.includes(`${env.origin}/cloud/assistants\n`));
  assert.doesNotMatch(JSON.stringify([mail[0]!.subject, mail[0]!.text, mail[0]!.html]), /SECRET|acme|maya|assistant-inbox/);
  // Another question inside the gap waits for it.
  await ask("3");
  const waiting = (await notice())!;
  assert.ok(waiting.due_at!.getTime() - waiting.sent_at!.getTime() >= 15 * 60_000 - 1_000);

  // A failed send is retried; nothing is sent once no question waits.
  await due(); failing = true;
  assert.equal(await sweep(), 0);
  assert.ok((await notice())!.due_at!.getTime() > Date.now());
  failing = false; await due();
  assert.equal(await sweep(), 1);
  await forgetGap();
  const last = await ask("4");
  for (const { id } of (await call(`${base}/requests`, { token: app.apiKey })).requests) await call(`${base}/requests/${id}/cancel`, { token: app.apiKey, method: "POST" });
  await due();
  assert.equal(await sweep(), 0);
  assert.equal((await notice())!.due_at, null);
  assert.equal(mail.length, 2);
  assert.equal(last.status, "pending");

  // Off drops the queued email. The partner sees the same answer either way, and cannot read the setting.
  await ask("5");
  assert.deepEqual(await call("/assistant-notices", { cookie, body: { email: false } }), { available: true, email: false });
  assert.equal((await notice())!.due_at, null);
  const quiet = await ask("6");
  assert.deepEqual(Object.keys(quiet).sort(), Object.keys(first).sort());
  assert.equal((await notice())!.due_at, null);
  await call("/assistant-notices", { token: app.apiKey }, 401);
  await call("/assistant-notices", { cookie, origin: "https://evil.test", body: { email: true } }, 403);
  await call("/assistant-notices", { cookie, body: { email: "yes" } }, 400);
  assert.equal((await call("/assistant-notices", { cookie, body: { email: true } })).email, true);

  // Someone who left the workspace, and a disconnected assistant, get nothing.
  await ask("7"); await due();
  await env.database.query("UPDATE organization_memberships SET role='guest' WHERE user_id=$1", [env.ownerId]);
  assert.equal(await sweep(), 0);
  await env.database.query("UPDATE organization_memberships SET role='owner' WHERE user_id=$1", [env.ownerId]);
  const kept = await ask("8");
  draft(bot.peer, kept.id, "SECRET draft");
  assert.ok((await call(`/assistant-links/${link}/v1/me/requests/${kept.id}/preview`, { cookie })).draft);
  await due();
  await call(`/assistant-links/${link}/v1/me/connections/${connection.id}`, { cookie, method: "DELETE" });
  assert.equal(await sweep(), 0);
  assert.equal(mail.length, 2);
});
