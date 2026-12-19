import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { readFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { demoTransport } from "../demo.mjs";

const { chromium } = await import(process.env.ONBOARDING_PLAYWRIGHT_MODULE ?? "playwright");
let browser;
before(async () => {
  browser = await chromium.launch({ executablePath: process.env.ONBOARDING_CHROMIUM, args: ["--no-sandbox", "--disable-dev-shm-usage"] });
});
after(async () => { await browser?.close(); });

async function setup(context, transport, viewport = { width: 1280, height: 1000 }) {
  const page = await browser.newPage({ viewport });
  const calls = [];
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  context.after(async () => { await page.close(); assert.deepEqual(errors, []); });
  await page.route("**/*", async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== "https://onboarding.test") throw Error("Unexpected external request");
    if (url.pathname.startsWith("/v1/")) {
      const options = { method: request.method(), body: request.postData(), headers: request.headers() };
      calls.push({ path: url.pathname, ...options });
      assert.ok(transport, "Demo must never call the network API");
      const response = await transport(url.pathname, options);
      await route.fulfill({ status: response.status, contentType: "application/json", body: await response.text() });
      return;
    }
    const file = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    if (!["index.html", "client.mjs", "demo.mjs", "onboarding.mjs", "onboarding.css", "assets/inter-latin.woff2", "assets/sora-latin.woff2", "assets/openai.svg", "assets/grokbot.png"].includes(file)) {
      await route.fulfill({ status: 404 }); return;
    }
    await route.fulfill({ body: await readFile(new URL("../" + file, import.meta.url)),
      contentType: file.endsWith("mjs") ? "text/javascript" : file.endsWith("css") ? "text/css"
        : file.endsWith("woff2") ? "font/woff2" : file.endsWith("svg") ? "image/svg+xml"
          : file.endsWith("png") ? "image/png" : "text/html" });
  });
  await page.goto("https://onboarding.test");
  return { page, calls };
}

async function demo(page, scenario = "available") {
  await page.getByLabel("Demo scenario").selectOption(scenario);
  await page.getByRole("button", { name: "Try demo" }).click();
  await page.getByText("Connection list refreshed.", { exact: true }).waitFor();
}

async function consent(page) {
  await page.locator("#consent").check();
  await page.locator("#confirm").click();
}

async function providerLogos(page) {
  await page.locator(".icon img").evaluateAll(images => Promise.all(images.map(image => image.decode())));
  assert.deepEqual(await page.locator("img").evaluateAll(images => images.map(image => ({
    src: image.getAttribute("src"), alt: image.alt, loaded: image.complete && image.naturalWidth > 0,
    decorative: image.parentElement.getAttribute("aria-hidden") === "true",
  }))), [
    { src: "./assets/openai.svg", alt: "", loaded: true, decorative: true },
    { src: "./assets/grokbot.png", alt: "", loaded: true, decorative: true },
  ]);
}

async function owner(page) {
  await page.evaluate(async () => {
    const { openOwnerSession } = await import("/onboarding.mjs");
    openOwnerSession({
      applicationName: "Fictional host", environmentName: "Test",
      request: (path, options) => fetch(path, {
        ...options, headers: { ...options.headers, Authorization: "Bearer fictional-owner-code" },
      }),
    });
  });
  await page.getByText("Connection list refreshed.", { exact: true }).waitFor();
}

test("connect, verify, reconnect and disconnect require deliberate owner actions", async context => {
  const { page, calls } = await setup(context);
  await demo(page);
  const dot = page.getByRole("region", { name: "Dot", exact: true });
  await dot.getByLabel("Choose the exact Dot account").selectOption("1");
  await dot.getByRole("button", { name: "Connect Dot", exact: true }).click();
  assert.match(await page.getByRole("dialog").textContent(), /dot-work@demo/);
  await page.locator("#confirm").click();
  assert.equal(await page.getByRole("dialog").isVisible(), true);
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  assert.equal(await dot.getByRole("button", { name: "Connect Dot", exact: true }).isVisible(), true);
  await dot.getByRole("button", { name: "Connect Dot", exact: true }).click();
  await consent(page);
  await dot.getByRole("button", { name: "Verify link" }).click();
  await page.getByText("Link found. Delivery and reply readiness are still unverified; no test message was sent.", { exact: true }).waitFor();
  await dot.getByRole("button", { name: "Reconnect", exact: true }).click();
  assert.match(await page.getByRole("dialog").textContent(), /cancelled requests will not resume/);
  await consent(page);
  await dot.getByRole("button", { name: "Connect Dot", exact: true }).waitFor();
  assert.match(await page.locator("#notice").textContent(), /confirm the new link/);
  await dot.getByRole("button", { name: "Connect Dot", exact: true }).click();
  await consent(page);
  await dot.getByRole("button", { name: "Disconnect", exact: true }).click();
  assert.match(await page.getByRole("dialog").textContent(), /does not uninstall/);
  await consent(page);
  await dot.getByRole("button", { name: "Connect Dot", exact: true }).waitFor();
  assert.deepEqual(calls, []);
});

test("multiple links disable reconnect without deletion and explicit disconnect preserves other links", async context => {
  const fixture = demoTransport("linked");
  const personal = { provider: "dot", id: "00000000-0000-4000-8000-000000000001" };
  const work = { provider: "dot", id: "00000000-0000-4000-8000-000000000003" };
  const grok = { provider: "grok-bot", id: "00000000-0000-4000-8000-000000000002" };
  let connections = [personal, work, grok];
  const { page, calls } = await setup(context, async (path, options) => {
    if (options.method === "DELETE") {
      connections = connections.filter(connection => connection.id !== path.split("/").at(-1));
      return Response.json({ revoked: true });
    }
    const data = await (await fixture(path, options)).json();
    return Response.json({ ...data, connections });
  });
  await owner(page);
  const dot = page.getByRole("region", { name: "Dot", exact: true });
  for (const reconnect of await dot.getByRole("button", { name: "Reconnect", exact: true }).all()) {
    assert.equal(await reconnect.isDisabled(), true);
    assert.equal(await reconnect.getAttribute("aria-describedby"), "reconnect-reason-dot");
    await reconnect.evaluate(control => control.click());
  }
  assert.match(await dot.textContent(), /cannot replace one independently/);
  assert.equal(await page.getByRole("dialog").count(), 0);
  assert.deepEqual(calls.filter(call => call.method === "DELETE"), []);
  assert.deepEqual(connections, [personal, work, grok]);
  await dot.getByRole("button", { name: "Disconnect", exact: true }).first().click();
  await consent(page);
  await page.getByText("Selected link disconnected. Its pending requests are cancelled; approved replies remain shared. Another link for this assistant remains active.", { exact: true }).waitFor();
  assert.deepEqual(connections, [work, grok]);
  assert.deepEqual(calls.filter(call => call.method === "DELETE").map(call => call.path), ["/v1/me/connections/" + personal.id]);
  await dot.getByRole("button", { name: "Reconnect", exact: true }).click();
  connections = [work, grok, personal];
  await consent(page);
  await page.getByRole("alert").filter({ hasText: "multiple links" }).waitFor();
  assert.equal(calls.filter(call => call.method === "DELETE").length, 1);
  assert.deepEqual(connections, [work, grok, personal]);
});

test("linked accounts remain manageable without choices; empty and unsupported states offer guidance", async context => {
  const { page } = await setup(context);
  await demo(page, "linked-unavailable");
  assert.equal(await page.getByRole("button", { name: "Disconnect", exact: true }).count(), 1);
  assert.equal(await page.getByRole("button", { name: "Reconnect", exact: true }).isDisabled(), true);
  assert.equal(await page.getByRole("button", { name: "Connect Dot", exact: true }).count(), 0);
  await page.getByRole("button", { name: "Exit demo" }).click();
  await demo(page, "addressless");
  assert.match(await page.locator("#workspace").textContent(), /Name-only linking is not supported/);
  assert.equal(await page.getByRole("button", { name: /^Connect / }).count(), 0);
  await page.getByText("Grok Bot setup & connection checks", { exact: true }).click();
  assert.match(await page.locator("#workspace").textContent(), /notes-only mode is not eligible/);
  await page.getByRole("button", { name: "Exit demo" }).click();
  await demo(page, "new");
  assert.equal(await page.getByRole("heading", { name: "No eligible account available" }).count(), 2);
});

test("host mode uses exact choice, renders untrusted strings safely, and stores no token", async context => {
  const fixture = demoTransport();
  const injection = '<img src=x onerror="window.injected=true">';
  const { page, calls } = await setup(context, async (path, options) => {
    const response = await fixture(path, options);
    if (options.method !== "GET") return response;
    const data = await response.json();
    data.userId = injection;
    data.requests = [{ question: "PRIVATE_REQUEST_TEXT" }];
    return Response.json(data);
  });
  await owner(page);
  await providerLogos(page);
  assert.equal(await page.evaluate(() => window.injected), undefined);
  assert.ok(!(await page.locator("body").textContent()).includes("PRIVATE_REQUEST_TEXT"));
  await page.getByLabel("Choose the exact Dot account").selectOption("1");
  await page.getByRole("button", { name: "Connect Dot", exact: true }).click();
  assert.match(await page.getByRole("dialog").textContent(), /Fictional host \(Test\)/);
  assert.equal(await page.locator('input[type="password"]').count(), 0);
  await consent(page);
  await page.getByRole("button", { name: "Verify link" }).waitFor();
  const write = calls.find(call => call.method === "POST");
  assert.deepEqual(JSON.parse(write.body), { provider: "dot", bindingId: "fictional-dot-second-chat", address: "dot-work@demo" });
  assert.ok(calls.every(call => call.headers.authorization === "Bearer fictional-owner-code"));
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length, document.cookie, location.hash]), [0, 0, "", ""]);
  await page.reload();
  await page.getByRole("button", { name: "Try demo" }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Disconnect", exact: true }).count(), 0);
});

test("host-reported unavailable accounts cannot be selected even if choices overlap", async context => {
  const fixture = demoTransport("unavailable");
  const { page, calls } = await setup(context, async (path, options) => {
    const response = await fixture(path, options);
    const data = await response.json();
    if (options.method === "GET") {
      data.choices.push({ provider: "dot", bindingId: "fictional-dot-chat", address: "dot@demo" });
      data.unavailable[0].error = '<img src=x onerror="window.injected=true">';
    }
    return Response.json(data, { status: response.status });
  });
  await owner(page);
  assert.equal(await page.getByRole("heading", { name: "Accounts unavailable to link" }).count(), 2);
  const select = page.getByLabel("Choose the exact Dot account");
  assert.equal(await select.locator("option").count(), 1);
  assert.match(await select.textContent(), /dot-work@demo/);
  assert.equal(await page.getByRole("button", { name: "Connect Grok Bot", exact: true }).count(), 0);
  await providerLogos(page);
  assert.ok(!(await page.locator("body").textContent()).includes("window.injected"));
  await page.getByRole("button", { name: "Connect Dot", exact: true }).click();
  await consent(page);
  await page.getByRole("button", { name: "Verify link" }).waitFor();
  assert.equal(JSON.parse(calls.find(call => call.method === "POST").body).bindingId, "fictional-dot-second-chat");
});

test("uncertain write cannot be repeated until the list is refreshed", async context => {
  const fixture = demoTransport();
  const { page, calls } = await setup(context, async (path, options) => {
    const response = await fixture(path, options);
    return options.method === "POST" ? Response.json({ error: "unavailable" }, { status: 503 }) : response;
  });
  await owner(page);
  await page.getByRole("button", { name: "Connect Dot", exact: true }).click();
  await consent(page);
  await page.getByRole("alert").filter({ hasText: "temporarily unavailable" }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Connect Dot", exact: true }).isDisabled(), true);
  await page.getByRole("button", { name: "Refresh accounts" }).click();
  await page.getByRole("button", { name: "Verify link" }).waitFor();
  assert.equal(calls.filter(call => call.method === "POST").length, 1);
});

test("outage and expired session do not present a disconnected account as fact", async context => {
  const fixture = demoTransport("linked");
  let status = 200;
  const { page } = await setup(context, (path, options) => status === 200 ? fixture(path, options) : Response.json({ error: "failure" }, { status }));
  await owner(page);
  status = 503;
  await page.getByRole("button", { name: "Refresh accounts" }).click();
  await page.getByText("Status unknown", { exact: true }).first().waitFor();
  for (const control of await page.getByRole("button", { name: "Disconnect", exact: true }).all()) assert.equal(await control.isDisabled(), true);
  status = 401;
  await page.getByRole("button", { name: "Refresh accounts" }).click();
  await page.getByText("Sign-in required", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Disconnect", exact: true }).count(), 0);
});

test("published branding, provider logos and local fonts work under the unchanged server CSP", { timeout: 15000 }, async context => {
  const server = spawn(process.execPath, [new URL("../server.mjs", import.meta.url).pathname], {
    env: { ...process.env, ONBOARDING_PORT: "0" }, stdio: ["ignore", "pipe", "pipe"],
  });
  const lines = createInterface({ input: server.stdout });
  context.after(async () => {
    lines.close();
    if (server.exitCode === null) {
      const closed = once(server, "exit");
      server.kill();
      await closed;
    }
  });
  const [line] = await Promise.race([
    once(lines, "line"),
    once(server, "exit").then(() => { throw Error("Example server exited before listening"); }),
  ]);
  const origin = line.replace("Fictional onboarding demo: ", "");
  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  const page = await browser.newPage();
  context.after(() => page.close());
  const external = [];
  await page.route("**/*", route => {
    if (new URL(route.request().url()).origin !== origin) {
      external.push(route.request().url());
      return route.abort();
    }
    return route.continue();
  });
  await page.addInitScript(() => {
    window.cspViolations = [];
    document.addEventListener("securitypolicyviolation", event => window.cspViolations.push(event.violatedDirective));
  });
  const response = await page.goto(origin);
  assert.equal(response.headers()["content-security-policy"], "default-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'");
  await demo(page);
  await page.evaluate(() => document.fonts.ready);
  await providerLogos(page);
  const brand = page.getByRole("link", { name: "Agent Relay home" });
  assert.equal(await brand.locator("svg").count(), 2);
  assert.equal(await brand.locator(".mark").getAttribute("viewBox"), "0 0 112 91");
  assert.equal(await brand.locator(".wordmark").getAttribute("viewBox"), "64 0 264 54");
  assert.deepEqual(await page.evaluate(() => ({
    fonts: [...document.fonts].map(font => [font.family, font.status]),
    primary: getComputedStyle(document.documentElement).getPropertyValue("--primary").trim(),
    heading: getComputedStyle(document.querySelector("h1")).fontFamily.split(",")[0],
    tail: getComputedStyle(document.querySelector(".card")).borderBottomLeftRadius,
  })), { fonts: [["Inter", "loaded"], ["Sora", "loaded"]], primary: "#74b8e2", heading: "Sora", tail: "4px" });
  for (const font of ["inter", "sora"]) {
    const asset = await page.request.get(origin + "/assets/" + font + "-latin.woff2");
    assert.equal(asset.status(), 200);
    assert.equal(asset.headers()["content-type"], "font/woff2");
  }
  for (const [file, mime] of [["openai.svg", "image/svg+xml"], ["grokbot.png", "image/png"]]) {
    const asset = await page.request.get(origin + "/assets/" + file);
    assert.equal(asset.status(), 200);
    assert.equal(asset.headers()["content-type"], mime);
  }
  await page.getByRole("button", { name: "Connect Dot", exact: true }).click();
  await consent(page);
  await page.getByRole("button", { name: "Verify link" }).waitFor();
  assert.deepEqual(await page.evaluate(() => window.cspViolations), []);
  assert.deepEqual(external, []);
});

test("responsive page and confirmation are keyboard accessible without horizontal overflow", async context => {
  const { page } = await setup(context);
  await demo(page);
  await page.evaluate(() => document.fonts.ready);
  await providerLogos(page);
  for (const viewport of [{ width: 1280, height: 1000 }, { width: 390, height: 844 }]) {
    await page.setViewportSize(viewport);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    if (process.env.ONBOARDING_SCREENSHOTS) {
      await mkdir(process.env.ONBOARDING_SCREENSHOTS, { recursive: true });
      await page.screenshot({ path: join(process.env.ONBOARDING_SCREENSHOTS, "onboarding-" + viewport.width + ".png"), fullPage: true });
    }
  }
  const connect = page.getByRole("button", { name: "Connect Grok Bot", exact: true });
  await connect.focus();
  await page.keyboard.press("Enter");
  assert.equal(await page.locator("#cancel").evaluate(control => control === document.activeElement), true);
  await page.keyboard.press("Escape");
  assert.equal(await page.getByRole("dialog").count(), 0);
  assert.equal(await connect.evaluate(control => control === document.activeElement), true);
});
