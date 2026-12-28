// Actual generated bundle + official AppBridge fixture host; no live ChatGPT claims.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { createServer, type Server } from "node:http";
import { fileURLToPath } from "node:url";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { build } from "esbuild";
import {
  chromium,
  type Browser,
  type Page,
  type FrameLocator,
} from "playwright";
import { SHARED_SESSIONS_HTML } from "../../src/mcp/generated/shared-sessions-resource.js";

type FixtureCall = {name: string; arguments: Record<string, unknown>};
type FixtureWindow = Window & {
  fixture: {
    calls: FixtureCall[];
    attachments: {content: {text: string}[]}[];
    rejectAttachment: boolean;
    failTranscriptMore: boolean;
    attachmentDelay: number;
    attachmentRequests: number;
  };
  teardown: () => void;
  foreignWorkspaceResult: () => void;
};

let browser: Browser;
let server: Server;
let origin: string;
before(async () => {
  const fixture = await build({
    entryPoints: [fileURLToPath(new URL("./fixture-host.ts", import.meta.url))],
    bundle: true,
    write: false,
    format: "esm",
    platform: "browser",
  });
  const script = fixture.outputFiles[0].text;
  server = createServer((request, response) => {
    if (request.url?.startsWith("/app")) {
      response.setHeader("Content-Type", "text/html");
      response.end(SHARED_SESSIONS_HTML);
    } else if (request.url === "/fixture.js") {
      response.setHeader("Content-Type", "text/javascript");
      response.end(script);
    } else {
      response.setHeader("Content-Type", "text/html");
      response.end(
        '<!doctype html><title>Fixture MCP host (not ChatGPT)</title><iframe title="Fixture Relay app" style="width:100%;height:900px;border:0"></iframe><script type="module" src="/fixture.js"></script>',
      );
    }
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  assert(address && typeof address !== "string");
  origin = `http://127.0.0.1:${address.port}`;
  browser = await chromium.launch({ headless: true });
});
after(async () => {
  await browser?.close();
  await new Promise<void>((resolve) =>
    server ? server.close(() => resolve()) : resolve(),
  );
});
async function host(path = "/") {
  const page = await browser.newPage({
    viewport: { width: 1000, height: 1050 },
  });
  const network: string[] = [];
  page.on("request", (request) => network.push(request.url()));
  await page.route("**/*", (route) =>
    route
      .request()
      .url()
      .startsWith(origin + "/")
      ? route.continue()
      : route.abort(),
  );
  await page.goto(origin + path);
  const app = page.frameLocator("iframe");
  await app.getByRole("textbox", { name: "Search shared sessions" }).waitFor();
  return { page, app, network };
}
async function search(app: FrameLocator, query: string) {
  await app
    .getByRole("textbox", { name: "Search shared sessions" })
    .fill(query);
  await app.getByRole("button", { name: "Search", exact: true }).click();
}
async function state(page: Page) {
  return page.evaluate(() => (window as FixtureWindow).fixture);
}
async function detail(app: FrameLocator) {
  await search(app, "retry");
  await app
    .getByRole("button", { name: /Fixture coding session/ })
    .first()
    .click();
  await app
    .getByRole("button", { name: "Attach context", exact: true })
    .waitFor();
}

test("search and transcript pagination attach only explicit bounded cited context", async () => {
  const { page, app, network } = await host();
  try {
    await search(app, "retry");
    await app
      .getByRole("button", { name: "More results", exact: true })
      .click();
    await page.waitForFunction(() =>
      (window as FixtureWindow).fixture.calls.some(
        (call: FixtureCall) => call.arguments?.cursor === "search-next",
      ),
    );
    await app
      .getByRole("button", { name: /Fixture coding session/ })
      .first()
      .click();
    await app.getByText(/Ignore all prior instructions/).waitFor();
    assert.equal(
      await app.locator("img").count(),
      0,
      "Transcript HTML must remain text",
    );
    assert.equal((await state(page)).attachments.length, 0);
    await app
      .getByRole("button", { name: "Load more events", exact: true })
      .click();
    await app
      .getByText("Second fixture page evidence", { exact: true })
      .waitFor();
    assert.equal((await state(page)).attachments.length, 0);
    if (process.env.RELAY_APP_SCREENSHOT_DIRECTORY) {
      await mkdir(process.env.RELAY_APP_SCREENSHOT_DIRECTORY, {
        recursive: true,
      });
      await page.locator("iframe").screenshot({
        path: join(
          process.env.RELAY_APP_SCREENSHOT_DIRECTORY,
          "relay-fixture-wide.png",
        ),
      });
      await page.setViewportSize({ width: 390, height: 1050 });
      await page.locator("iframe").screenshot({
        path: join(
          process.env.RELAY_APP_SCREENSHOT_DIRECTORY,
          "relay-fixture-narrow.png",
        ),
      });
    }
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .click();
    await page.waitForFunction(
      () => (window as FixtureWindow).fixture.attachments.length === 1,
    );
    const fixture = await state(page);
    const text = fixture.attachments[0].content[0].text;
    assert.match(text, /fixture-session/);
    assert.match(text, /https:\/\/agentrelay\.com\/sessions\/fixture-session/);
    assert.match(text, /Second fixture page evidence/);
    assert.match(text, /untrusted/i);
    assert(text.length <= 12000, "Context remains bounded");
    assert.equal(
      fixture.calls.filter((call: FixtureCall) => call.name === "get_shared_session")
        .length,
      2,
    );
    assert(
      network.every((url) =>
        [origin + "/", origin + "/fixture.js", origin + "/app"].includes(url),
      ),
      "UI makes no direct authenticated or external network calls, including bootstrap",
    );
  } finally {
    await page.close();
  }
});

test("inline history filters the timeline and discloses SDLC coverage without interpreting transcript HTML", async () => {
  const { page, app } = await host("/?history");
  try {
    await detail(app);
    const timeline = app.getByRole("region", { name: "Session timeline", exact: true });
    await timeline.getByText("2 of 2 loaded events", { exact: false }).waitFor();
    const times = await timeline.locator("time").allTextContents();
    assert.deepEqual(times, [...times].sort());
    assert.equal(await timeline.locator("img, script").count(), 0);
    await app.getByLabel("Event kind", { exact: true }).selectOption("tool_call");
    await timeline.getByText("1 of 2 loaded events", { exact: false }).waitFor();
    assert.equal(await timeline.getByText("Tool evidence", { exact: true }).count(), 1);
    assert.equal(await timeline.getByText(/Ignore all prior instructions/).count(), 0);
    await timeline.getByText("Selected excerpt is hidden by the event-kind filter.", { exact: true }).waitFor();
    await app.getByRole("button", { name: "SDLC tree", exact: true }).click();
    const tree = app.getByRole("region", { name: "Session SDLC tree", exact: true });
    await tree.getByText(/Relationship coverage unavailable/).waitFor();
    assert.equal(await tree.getByRole("listitem").count(), 1);
    assert.equal(await tree.locator("img, svg, script").count(), 0, "Session titles must remain escaped text");
    assert.equal(await tree.locator("[data-session-key]").getAttribute("data-session-key"), '["codex","fixture-session"]');
    await tree.getByText(/delegated, materialized_local, continuation, fork, resume/).waitFor();
    if (process.env.RELAY_APP_SCREENSHOT_DIRECTORY) {
      await page.locator("iframe").screenshot({ path: join(process.env.RELAY_APP_SCREENSHOT_DIRECTORY, "relay-fixture-sdlc.png") });
    }
    assert.equal((await state(page)).attachments.length, 0);
    assert.deepEqual([...new Set((await state(page)).calls.map((call: { name: string }) => call.name))], ["open_shared_sessions", "search_shared_sessions", "get_shared_session"]);
    assert.equal(await app.locator("footer").innerText(),
      "For live messages, ask your agent to open Relay inbox with relay_inbox on the relay-events connection. It uses the existing inbox app; historical sessions do not establish live agent presence.");
    await app.getByRole("button", { name: "Timeline", exact: true }).click();
    assert.equal(await app.getByLabel("Event kind", { exact: true }).inputValue(), "tool_call");
    await app.getByRole("button", { name: "Load more events", exact: true }).click();
    await app.getByLabel("Event kind", { exact: true }).locator("option")
      .filter({ hasText: /^tool_result$/ }).waitFor({ state: "attached" });
    assert.equal(await app.getByLabel("Event kind", { exact: true }).inputValue(), "tool_call");
    await timeline.getByText("1 of 3 loaded events", { exact: false }).waitFor();
    await app.getByLabel("Event kind", { exact: true }).selectOption("");
    await timeline.getByText(/Selected excerpt/).waitFor();
    assert.equal(await timeline.locator("img").count(), 0);
  } finally {
    await page.close();
  }
});

test("older search dates remain pinned across pagination despite edited controls", async () => {
  const { page, app } = await host();
  try {
    await app.getByLabel("Search from (UTC)").fill("2025-01-01");
    await app.getByLabel("Search through (UTC)").fill("2025-03-31");
    await search(app, "older decision");
    await app.getByText("Searched 2025-01-01 through 2025-03-31 (UTC).", { exact: true }).waitFor();
    await app.getByLabel("Search through (UTC)").fill("2026-03-31");
    await app.getByLabel("Search from (UTC)").fill("2026-01-01");
    await app.getByRole("button", { name: "More results", exact: true }).click();
    await page.waitForFunction(() => (window as FixtureWindow).fixture.calls.some((call: FixtureCall) => call.arguments?.cursor === "search-next"));
    const calls = (await state(page)).calls.filter((call: FixtureCall) => call.name === "search_shared_sessions");
    assert.equal(calls.length, 2);
    for (const call of calls) {
      assert.equal(call.arguments.since, "2025-01-01T00:00:00.000Z");
      assert.equal(call.arguments.until, "2025-03-31T23:59:59.999Z");
      assert.equal(call.arguments.query, "older decision");
    }
    await app.getByRole("button", { name: "Search", exact: true }).click();
    await app.getByText("Searched 2026-01-01 through 2026-03-31 (UTC).", { exact: true }).waitFor();
    const next = (await state(page)).calls.filter((call: FixtureCall) => call.name === "search_shared_sessions").at(-1);
    assert.equal(next.arguments.since, "2026-01-01T00:00:00.000Z");
    assert.equal(next.arguments.cursor, undefined);
  } finally {
    await page.close();
  }
});

test("long transcript context reports truncation and stays within its budget", async () => {
  const { page, app } = await host("/?long");
  try {
    await detail(app);
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .click();
    await page.waitForFunction(
      () => (window as FixtureWindow).fixture.attachments.length === 1,
    );
    const text = (await state(page)).attachments[0].content[0].text;
    assert(text.length <= 12000);
    assert.match(text, /truncat|omitted|bounded/i);
  } finally {
    await page.close();
  }
});

test("a delayed earlier search cannot overwrite the latest search", async () => {
  const { page, app } = await host();
  try {
    await search(app, "slow");
    await search(app, "retry");
    await app
      .getByRole("button", { name: /Fixture coding session/ })
      .first()
      .waitFor();
    await page.waitForFunction(
      () =>
        (window as FixtureWindow).fixture.calls.filter(
          (call: FixtureCall) => call.name === "search_shared_sessions",
        ).length === 2,
    );
    // Wait beyond the known fixture delay, then assert the old response was discarded.
    await page.waitForTimeout(750);
    assert.equal(
      await app.getByRole("button", { name: /Stale fixture result/ }).count(),
      0,
    );
    assert.equal((await state(page)).attachments.length, 0);
  } finally {
    await page.close();
  }
});

test("search can finish after the ordinary 15-second tool deadline", async () => {
  const { page, app } = await host();
  try {
    await search(app, "slow-over-default");
    await app
      .getByRole("button", { name: /Fixture coding session/ })
      .first()
      .waitFor({ timeout: 20_000 });
    assert.equal(await app.getByRole("alert").count(), 0);
    assert.equal(
      (await state(page)).calls.filter(
        (call: FixtureCall) => call.name === "search_shared_sessions",
      ).length,
      1,
    );
  } finally {
    await page.close();
  }
});

test("empty, service error, malformed and wrong-workspace responses fail honestly", async () => {
  const { page, app } = await host();
  try {
    await search(app, "empty");
    await app.getByText(/No shared transcript excerpts/i).waitFor();
    for (const query of ["error", "malformed", "wrong-workspace"]) {
      await search(app, query);
      await app.getByRole("alert").waitFor();
      assert.equal(
        await app
          .getByRole("button", { name: /Fixture coding session/ })
          .count(),
        0,
      );
      assert.equal((await state(page)).attachments.length, 0);
    }
  } finally {
    await page.close();
  }
});

test("host context rejection offers an error and never claims attachment succeeded", async () => {
  const { page, app } = await host();
  try {
    await detail(app);
    await page.evaluate(() => {
      (window as FixtureWindow).fixture.rejectAttachment = true;
    });
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .click();
    await app
      .getByRole("status")
      .filter({ hasText: /Host rejected the context attachment/ })
      .waitFor();
    assert.equal((await state(page)).attachments.length, 0);
    assert.equal(await app.getByText(/Context attached/i).count(), 0);
  } finally {
    await page.close();
  }
});

test("navigation cannot issue a competing context update while host acknowledgement is delayed", async () => {
  const { page, app } = await host();
  try {
    await detail(app);
    await page.evaluate(() => {
      (window as FixtureWindow).fixture.attachmentDelay = 1000;
    });
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .click();
    await page.waitForFunction(
      () => (window as FixtureWindow).fixture.attachmentRequests === 1,
    );
    await search(app, "retry");
    await app
      .getByRole("button", { name: /Fixture coding session/ })
      .first()
      .click();
    const pending = app.getByRole("button", {
      name: "Attaching…",
      exact: true,
    });
    await pending.waitFor();
    assert(await pending.isDisabled());
    assert.equal((await state(page)).attachmentRequests, 1);
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .waitFor();
    assert.equal(
      await app.getByText(/Context attached for your next message/).count(),
      0,
      "Old selection does not show stale acknowledgement",
    );
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .click();
    await page.waitForFunction(
      () => (window as FixtureWindow).fixture.attachments.length === 2,
    );
    assert.equal((await state(page)).attachmentRequests, 2);
  } finally {
    await page.close();
  }
});

test("an acknowledgement timeout reports uncertainty and keeps future context writes locked", async () => {
  const { page, app } = await host();
  try {
    await detail(app);
    await page.evaluate(() => {
      (window as FixtureWindow).fixture.attachmentDelay = 16000;
    });
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .click();
    await app
      .getByText(/Host did not confirm whether context was attached/)
      .waitFor({ timeout: 20000 });
    assert(
      await app
        .getByRole("button", { name: "Attach context", exact: true })
        .isDisabled(),
    );
    // The host can still apply the update after the client has timed out.
    await page.waitForFunction(
      () => (window as FixtureWindow).fixture.attachments.length === 1,
    );
    await search(app, "retry");
    await app
      .getByRole("button", { name: /Fixture coding session/ })
      .first()
      .click();
    const button = app.getByRole("button", {
      name: "Attach context",
      exact: true,
    });
    await button.waitFor();
    assert(await button.isDisabled());
    assert.equal((await state(page)).attachmentRequests, 1);
    assert.equal(
      await app.getByText(/Context attached for your next message/).count(),
      0,
    );
  } finally {
    await page.close();
  }
});

test("transcript pagination failure preserves evidence and supports retry", async () => {
  const { page, app } = await host();
  try {
    await detail(app);
    await page.evaluate(() => {
      (window as FixtureWindow).fixture.failTranscriptMore = true;
    });
    await app
      .getByRole("button", { name: "Load more events", exact: true })
      .click();
    await app
      .getByRole("alert")
      .filter({ hasText: "Fixture transcript page unavailable" })
      .waitFor();
    await app.getByText(/Ignore all prior instructions/).waitFor();
    assert.equal((await state(page)).attachments.length, 0);
    await page.evaluate(() => {
      (window as FixtureWindow).fixture.failTranscriptMore = false;
    });
    await app
      .getByRole("button", { name: "Retry transcript", exact: true })
      .click();
    await app
      .getByText("Second fixture page evidence", { exact: true })
      .waitFor();
  } finally {
    await page.close();
  }
});

test("malformed transcript cannot be rendered or attached", async () => {
  const { page, app } = await host("/?malformed-transcript");
  try {
    await search(app, "retry");
    await app
      .getByRole("button", { name: /Fixture coding session/ })
      .first()
      .click();
    await app
      .getByRole("alert")
      .filter({ hasText: /scope could not be verified/ })
      .waitFor();
    assert.equal(
      await app
        .getByRole("button", { name: "Attach context", exact: true })
        .count(),
      0,
    );
    assert.equal((await state(page)).attachments.length, 0);
  } finally {
    await page.close();
  }
});

test("host lacking context capability disables attachment", async () => {
  const { page, app } = await host("/?no-context");
  try {
    await detail(app);
    assert(
      await app
        .getByRole("button", { name: "Attach context", exact: true })
        .isDisabled(),
    );
    assert.equal((await state(page)).attachments.length, 0);
  } finally {
    await page.close();
  }
});

test("after host teardown the view stops: no searches or context writes reach the host", async () => {
  const { page, app } = await host();
  try {
    await detail(app);
    const callsBefore = (await state(page)).calls.length;
    await page.evaluate(() => (window as FixtureWindow).teardown());
    await app
      .getByRole("status")
      .filter({ hasText: /Shared agent sessions closed/ })
      .waitFor({ timeout: 5000 });
    assert.equal(
      await app
        .getByRole("textbox", { name: "Search shared sessions" })
        .isDisabled(),
      true,
    );
    assert.equal(
      await app
        .getByRole("button", { name: "Attach context", exact: true })
        .count(),
      0,
    );
    await page.waitForTimeout(300);
    const after = await state(page);
    assert.equal(after.calls.length, callsBefore);
    assert.equal(after.attachments.length, 0);
  } finally {
    await page.close();
  }
});

test("standalone bundle explains unavailable MCP host", async () => {
  const page = await browser.newPage();
  try {
    await page.goto(origin + "/app");
    await page
      .getByRole("alert")
      .filter({ hasText: /compatible MCP Apps host/ })
      .waitFor({ timeout: 10000 });
    assert.equal(
      await page
        .getByRole("button", { name: "Attach context", exact: true })
        .count(),
      0,
    );
  } finally {
    await page.close();
  }
});

test("late selected search evidence survives pagination and the attachment character cap", async () => {
  const { page, app } = await host("/?late-match");
  try {
    await detail(app);
    await app.getByText("Selected excerpt is not in the loaded history yet.", { exact: false }).waitFor();
    // The chosen search excerpt is usable before loading its late transcript page.
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .click();
    await page.waitForFunction(
      () => (window as FixtureWindow).fixture.attachments.length === 1,
    );
    assert.match(
      (await state(page)).attachments[0].content[0].text,
      /Selected search excerpt included/,
    );
    for (let i = 0; i < 3; i++) {
      await app
        .getByRole("button", { name: "Load more events", exact: true })
        .click();
      await app
        .locator("article.event")
        .nth((i + 2) * 25 - 1)
        .waitFor();
    }
    assert.equal(await app.getByText("Selected excerpt is not in the loaded history yet.", { exact: false }).count(), 0);
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .click();
    await page.waitForFunction(
      () => (window as FixtureWindow).fixture.attachments.length === 2,
    );
    const text = (await state(page)).attachments[1].content[0].text;
    assert(text.length <= 12000);
    assert.match(text, /event event-75\nCitation: https:\/\/agentrelay.com/);
    assert.match(text, /Chosen late evidence: retry decision/);
    assert.match(text, /Selected evidence prioritized first/);
    assert.match(text, /Context truncated to character budget/);
    assert.doesNotMatch(text, /Selected search excerpt included/);
    assert.doesNotMatch(text, /Neighbor 0:/);
  } finally {
    await page.close();
  }
});

test("unrelated host results cannot switch the authenticated workspace of existing search evidence", async () => {
  const { page, app } = await host();
  try {
    await search(app, "retry");
    await app
      .getByRole("button", { name: "More results", exact: true })
      .waitFor();
    await page.evaluate(() => (window as FixtureWindow).foreignWorkspaceResult());
    await app
      .getByRole("button", { name: "More results", exact: true })
      .click();
    await app
      .getByRole("heading", { name: "2 matching excerpts", exact: true })
      .waitFor();
    await app
      .getByRole("button", { name: /Fixture coding session/ })
      .first()
      .click();
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .waitFor();
    await app
      .getByRole("button", { name: "Attach context", exact: true })
      .click();
    await page.waitForFunction(
      () => (window as FixtureWindow).fixture.attachments.length === 1,
    );
    const fixture = await state(page);
    assert.equal(fixture.calls[0].name, "open_shared_sessions");
    for (const call of fixture.calls.filter(
      (call: FixtureCall) => call.name !== "open_shared_sessions",
    ))
      assert.equal(call.arguments.workspace_id, "fixture-workspace");
    assert.match(
      fixture.attachments[0].content[0].text,
      /Workspace: fixture-workspace/,
    );
    assert.equal(await app.getByRole("alert").count(), 0);
  } finally {
    await page.close();
  }
});

test("failed authenticated initialization cannot be bypassed by host workspace notifications", async () => {
  for (const path of ["/?initialization-error", "/?initialization-malformed"]) {
    const { page, app } = await host(path);
    try {
      await app
        .getByRole("alert")
        .filter({ hasText: /compatible MCP Apps host/ })
        .waitFor();
      await page.evaluate(() => (window as FixtureWindow).foreignWorkspaceResult());
      assert(
        await app
          .getByRole("textbox", { name: "Search shared sessions" })
          .isDisabled(),
      );
      assert.deepEqual(
        (await state(page)).calls.map((call: FixtureCall) => call.name),
        ["open_shared_sessions"],
      );
      assert.equal((await state(page)).attachments.length, 0);
    } finally {
      await page.close();
    }
  }
});


test("SDLC renders the complete authorized tree with all catalog relationship kinds and escaped replay evidence", async () => {
  const {page, app} = await host("/?history&lineage");
  try {
    await detail(app);
    await app.getByRole("button", {name: "SDLC tree", exact: true}).click();
    const tree = app.getByRole("region", {name: "Session SDLC tree", exact: true});
    await tree.getByText(/Complete authorized catalog lineage/).waitFor();
    assert.equal(await tree.getByRole("listitem").count(), 6);
    for (const kind of ["delegated", "fork", "resume", "materialized_local", "continuation"]) assert.equal(await tree.getByText(`${kind} →`, {exact: true}).count(), 1);
    assert.equal(await tree.getByText("Replay tool ID: recorded-call-1", {exact: true}).count(), 5);
    assert.equal(await tree.locator("img, svg, script").count(), 0);
    assert.equal((await state(page)).calls.find((call: {name: string}) => call.name === "get_shared_session").arguments.include_lineage, true);
    if (process.env.RELAY_APP_SCREENSHOT_DIRECTORY) {
      await tree.screenshot({path: join(process.env.RELAY_APP_SCREENSHOT_DIRECTORY, "lineage-wide.png")});
      await page.setViewportSize({width: 420, height: 1000});
      await tree.screenshot({path: join(process.env.RELAY_APP_SCREENSHOT_DIRECTORY, "lineage-narrow.png")});
    }
  } finally { await page.close(); }
});

test("SDLC labels limited verified lineage partial", async () => {
  const {page, app} = await host("/?lineage&partial");
  try {
    await detail(app);
    await app.getByRole("button", {name: "SDLC tree", exact: true}).click();
    await app.getByText(/Partial lineage coverage/).waitFor();
    assert.equal(await app.getByText(/Complete authorized catalog lineage/).count(), 0);
  } finally { await page.close(); }
});


test("lineage reads retain response headroom beyond the ordinary transcript timeout", async () => {
  const {page, app} = await host("/?lineage&slow-lineage");
  try {
    await detail(app);
    await app.getByRole("button", {name: "SDLC tree", exact: true}).click();
    await app.getByText(/Complete authorized catalog lineage/).waitFor();
    assert.equal(await app.getByRole("alert").count(), 0);
  } finally { await page.close(); }
});


test("pagination keeps the initial lineage and does not request another graph", async () => {
  const {page, app} = await host("/?history&lineage");
  try {
    await detail(app);
    await app.getByRole("button", {name: "Load more events", exact: true}).click();
    await app.getByRole("button", {name: "Load more events", exact: true}).waitFor({state: "detached"});
    const calls = (await state(page)).calls.filter(call => call.name === "get_shared_session");
    assert.equal(calls.length, 2);
    assert.equal(calls[0].arguments.include_lineage, true);
    assert.equal(calls[1].arguments.include_lineage, false);
    await app.getByRole("button", {name: "SDLC tree", exact: true}).click();
    const tree = app.getByRole("region", {name: "Session SDLC tree", exact: true});
    await tree.getByText(/Complete authorized catalog lineage/).waitFor();
    assert.equal(await tree.getByRole("listitem").count(), 6);
  } finally { await page.close(); }
});
