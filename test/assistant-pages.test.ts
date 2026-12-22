import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir } from "node:fs/promises";
import test from "node:test";
import { assistantSetup, deadline } from "./support/assistants.js";

test("the hosted assistant pages are private static shells", { timeout: 60_000 }, async t => {
  const { env } = await assistantSetup(t);
  const nonces = new Set<string>();
  for (const path of ["/cloud/assistant-connections", `/cloud/assistant-connect/${randomUUID()}`]) {
    const answer = await fetch(env.origin + path), body = await answer.text();
    assert.equal(answer.status, 200, path);
    const policy = answer.headers.get("content-security-policy")!;
    const nonce = /script-src 'nonce-([^']+)'/.exec(policy)![1]!;
    nonces.add(nonce);
    assert.match(policy, /default-src 'none'.*frame-ancestors 'none'/);
    assert.ok(!policy.includes("unsafe-inline"));
    assert.equal([...body.matchAll(/<(?:script|style) nonce="([^"]+)"/g)].filter(match => match[1] === nonce).length, 2);
    assert.equal(answer.headers.get("cache-control"), "no-store");
    assert.equal(answer.headers.get("referrer-policy"), "no-referrer");
    assert.equal((await fetch(env.origin + path, { method: "POST" })).status, 404);
  }
  assert.equal(nonces.size, 2);
  assert.equal((await fetch(`${env.origin}/cloud/assistant-connect/not-a-setup`)).status, 404);
});

// ASSISTANT_PLAYWRIGHT_MODULE: path of a Playwright index.mjs. ASSISTANT_CHROMIUM: the browser to run.
const playwright = process.env.ASSISTANT_PLAYWRIGHT_MODULE;
test("a customer connects, reviews, keeps private, shares and disconnects in a browser",
  { skip: playwright ? false : "ASSISTANT_PLAYWRIGHT_MODULE is not set (browser proof)", timeout: 90_000 }, async t => {
    const { env, cookie, call, newApp, assistant, start, draft } = await assistantSetup(t);
    const { chromium } = await import(playwright!);
    const browser = await chromium.launch({ executablePath: process.env.ASSISTANT_CHROMIUM });
    t.after(() => browser.close());
    const app = await newApp("<b>CRM</b>");
    const bot = await assistant("grok-bot"), dot = await assistant("dot");
    const context = await browser.newContext({ viewport: { width: 390, height: 900 } });
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    const errors: string[] = [], urls: string[] = [];
    page.on("pageerror", (error: Error) => errors.push(error.message));
    page.on("console", (message: { type(): string; text(): string }) => { if (/Content Security Policy/.test(message.text())) errors.push(message.text()); });
    page.on("request", (request: { url(): string }) => urls.push(request.url()));
    const shot = async (name: string) => {
      assert.doesNotMatch(await page.locator("#view").innerText(), /\b(null|undefined|NaN)\b|\[object/, name);
      assert.ok(await page.evaluate("document.documentElement.scrollWidth<=innerWidth"), `${name} fits a phone`);
      if (process.env.ASSISTANT_SCREENSHOTS) {
        await mkdir(process.env.ASSISTANT_SCREENSHOTS, { recursive: true });
        await page.screenshot({ path: `${process.env.ASSISTANT_SCREENSHOTS}/${name}.png`, fullPage: true });
      }
    };
    const signIn = (value: string) => context.addCookies([{ name: "agent_relay_session", value: value.split("=")[1]!, url: `${env.origin}/cloud` }]);

    const base = "/assistants/organizations/acme/users/maya";
    const setup = await call(`${base}/connect-sessions`, { token: app.apiKey, body: { returnUrl: "https://crm.partner.test/done" } }, 201);
    const secret = new URL(setup.url).hash.slice(1);
    await page.goto(setup.url);
    await page.getByRole("heading", { name: "Sign in to continue" }).waitFor();
    assert.ok(!page.url().includes(secret), "the secret leaves the address bar");
    await shot("1-signed-out");
    // Signing in returns to the same path, and the tab still has the secret.
    await signIn(cookie);
    await page.goto(`${env.origin}/cloud/assistant-connect/${setup.id}`);
    await page.getByRole("heading", { name: "Let <b>CRM</b> ask your assistant?" }).waitFor();
    assert.equal(await page.locator("#view b").count(), 0, "application names are text, not markup");
    const connect = page.getByRole("button", { name: "Connect", exact: true });
    assert.ok(await connect.isDisabled());
    await page.getByRole("radio", { name: /Grok Bot/ }).check();
    assert.ok(await connect.isDisabled(), "choosing is not consent");
    await page.getByRole("checkbox").check();
    await shot("2-consent");
    await connect.click();
    await page.getByRole("heading", { name: "Connected" }).waitFor();
    assert.equal(await page.getByRole("link", { name: /Return to/ }).getAttribute("href"), "https://crm.partner.test/done");
    await shot("3-connected");
    const status = await call(`${base}/connect-sessions/${setup.id}`, { token: app.apiKey });
    assert.equal(status.status, "connected");
    assert.equal((await call(`${base}/connections`, { token: app.apiKey })).connections[0].provider, "grok-bot");
    // Reopening a used link explains itself.
    await page.goto(setup.url);
    await page.getByRole("heading", { name: "This setup link has ended" }).waitFor();

    const ask = (key: string, text: string) => call(`${base}/connections/${status.connectionId}/requests`, { token: app.apiKey, body: { text, idempotencyKey: key, expiresAt: deadline() } });
    const one = await ask("1", "Did James book a demo?"), two = await ask("2", "Which budget?");
    draft(bot.peer, one.id, "Yes, Thursday <img src=x onerror=alert(1)>");
    draft(bot.peer, two.id, "PRIVATE budget");
    await page.getByRole("link", { name: "See your connections" }).click();
    const first = page.locator(`[data-request="${one.id}"]`), second = page.locator(`[data-request="${two.id}"]`);
    await first.getByText("Yes, Thursday").waitFor();
    assert.equal(await page.locator("#view img").count(), 0);
    await shot("4-review");
    await second.getByRole("button", { name: "Keep private" }).click();
    await second.getByText("Kept private").waitFor();
    assert.deepEqual(await call(`${base}/requests/${two.id}`, { token: app.apiKey }), two, "keeping private is invisible to the partner");
    // The assistant replaces its draft after the customer read the first one: the old text must not be shared.
    draft(bot.peer, one.id, "No booking");
    await first.getByRole("button", { name: "Share this answer" }).click();
    await page.getByText("The draft changed").waitFor();
    assert.equal((await call(`${base}/requests/${one.id}`, { token: app.apiKey })).status, "pending");
    await first.getByText("No booking").waitFor();
    await first.getByRole("button", { name: "Share this answer" }).click();
    await page.getByText("Earlier questions").click();
    await first.getByText("Shared", { exact: true }).waitFor();
    assert.equal((await call(`${base}/requests/${one.id}`, { token: app.apiKey })).answer.text, "No booking");

    await page.getByRole("button", { name: "Disconnect" }).click();
    await shot("5-disconnect");
    await page.getByRole("button", { name: "Disconnect now" }).click();
    await page.getByText("Not connected.").waitFor();
    assert.equal((await call(`${base}/requests/${two.id}`, { token: app.apiKey })).status, "cancelled");

    // A blocked assistant names the exact sender to allow.
    await env.database.query("UPDATE grok_bot_routines SET from_filter='someone-else' WHERE grant_id=$1", [bot.grantId]);
    await page.goto((await start(app)).url);
    await page.getByText("assistant-inbox-").waitFor();
    assert.equal(await page.getByRole("radio").count(), 1);
    await shot("6-blocked");
    assert.ok(dot.bindingId);
    assert.deepEqual(errors, []);
    assert.ok(urls.every(url => new URL(url).origin === env.origin && !new URL(url).search.includes("acs_")), "no external request and no secret in a URL");
  });
