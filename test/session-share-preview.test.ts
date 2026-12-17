import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { Ajv2020 } from "ajv/dist/2020.js";
import YAML from "yaml";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { encryptSecret, hashSecret } from "../src/crypto.js";
import { migrate } from "../src/migrations.js";
import { PipelineShareCheck } from "../src/sessions/pipeline-share-check.js";
import type { SessionShareCheck } from "../src/sessions/share-check.js";
import { PREVIEW_MAX_CHARACTERS, previewMessages, previewText } from "../src/sessions/share-preview.js";
import { ShareError } from "../src/sessions/share-service.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

const identity = { sessionId: "own-session", source: "claude" };
let serial = 0;
const event = (over: Record<string, unknown>) => ({ eventId: `event-${++serial}`, ts: "2026-12-17T10:00:00.000Z", kind: "session_event",
  type: "message", actorName: null, actorRole: "user", toolName: null, toolStatus: null, contentKind: "text",
  content: "Please fix the login page", contentTruncated: false, ...over });
const texts = (...events: Record<string, unknown>[]) => previewMessages(events.map(event), identity).map(message => message.text);

test("only text the reader states as the person's own is previewed, never the assistant's", () => {
  assert.deepEqual(previewMessages([event({}), event({ actorRole: "assistant", actorName: "agent", content: "I will look." })], identity),
    [{ role: "user", text: "Please fix the login page" }]);
  for (const over of [
    { contentKind: undefined }, { contentKind: "thinking" }, { contentKind: "other" }, { contentKind: true },
    { actorRole: "assistant", contentKind: undefined }, { actorRole: "tool_result" }, { actorRole: "system" }, { actorRole: null },
    { toolName: "Bash" }, { toolStatus: "success" }, { toolUseId: "t" },
    { kind: "tool_call" }, { kind: "file_edit" }, { kind: "trajectory" }, { kind: "convergence_event" },
    { kind: "history" }, { kind: "history", contentKind: undefined }, { kind: "history", actorRole: "assistant" },
    { actorName: "peer" }, { actorName: "subagent" }, { actorName: "task-notification" }, { actorName: "system" },
    { actorName: "other" }, { actorName: "anything new" }, { actorName: 1 }, { content: null }, { content: 7 }, { content: "  " },
    { sessionId: undefined, content: "<system-reminder>x</system-reminder>" },
  ]) assert.deepEqual(texts(over), [], JSON.stringify(over));
  assert.deepEqual(texts({}, {}), ["Please fix the login page"], "the same message is shown once");
  assert.deepEqual(previewMessages([event({}), event({ sessionId: "another-session" })], identity), [], "a foreign event hides everything");
  assert.deepEqual(previewMessages([event({}), null], identity), []);
});

test("at most three messages and 1,500 characters are previewed", () => {
  const long = "word ".repeat(2_000);
  const shown = texts({ content: `a ${long}` }, { content: `b ${long}` }, { content: `c ${long}` }, { content: `d ${long}` });
  assert.equal(shown.length, 3);
  assert.ok(shown.reduce((total, text) => total + [...text].length, 0) <= PREVIEW_MAX_CHARACTERS);
  for (const text of shown) assert.match(text, /\u2026$/);
  assert.equal(texts({ content: "one" }, { content: "two" }, { content: "three" }, { content: "four" }).length, 3);
  const emoji = previewText("x" + "\u{1f600}".repeat(19), 10)!;
  assert.equal([...emoji].length, 10);
  assert.ok(!/[\ud800-\udbff](?![\udc00-\udfff])/.test(emoji), "no halved character");
});

test("file names, paths, links and identifiers are hidden", () => {
  const secretWords = ["/Users/ada/acme/plan", "~/acme/plan", "./acme", "../acme", "C:\\acme\\plan", "src/acme", "acme.ts", "acme.ts:12",
    ".acmerc", ".env.acme", "Dockerfile", "https://acme.test/x?y=1", "acme.test", "ada@acme.test", "@ada", "#513", "ACME-12", "a1b2c3d",
    "0f8fad5b-d9cb-469f-a165-70867728950e", "toolu_01AbCdEf", "1234567", "10.1.2.3", "x".repeat(41), "\uff0facme\uff0fplan", "ac\u200bme.ts"];
  for (const word of secretWords) {
    for (const wrapped of [word, `(${word}),`, `"${word}".`, `\`${word}\``, `**${word}**`, `\u201c${word}\u201d`]) {
      assert.equal(texts({ content: `Open ${wrapped} now` })[0]!.replace(/[^A-Za-z[\] ]/g, ""), "Open [hidden] now", wrapped);
    }
  }
  assert.deepEqual(texts({ content: "Open \"/Users/ada/My Secret Plan\" now" }), ["Open [hidden] now"], "a quoted path with spaces goes as one");
  const ordinary = "Use TLS and/or a proxy, e.g. for 3 users at 10:30. It's version 1.2, isn't it? Yes: \"quite so\".";
  assert.deepEqual(texts({ content: ordinary }), [ordinary]);
});

test("code, commands, injected context and redacted secrets do not reach the preview", () => {
  assert.deepEqual(texts({ content: "Look:\n```ts\nconst acme = 1\n```\nand fix it" }), ["Look:\n[code]\nand fix it"]);
  assert.deepEqual(texts({ content: "Look:\n~~~\nacme never closed" }), ["Look:\n[code]"]);
  assert.deepEqual(texts({ content: "Look:\n````md\n```\nacme\n```\nacme again\n````\nThanks" }), ["Look:\n[code]\nThanks"], "an inner fence ends nothing");
  assert.deepEqual(texts({ content: "Look:\n```\nacme\n```~\nacme again\n````\nThanks" }), ["Look:\n[code]\nThanks"], "only the same character ends a block");
  assert.deepEqual(texts({ content: "Look:\n~~~\nacme\n~~~`\nacme again\n~~~~\nThanks" }), ["Look:\n[code]\nThanks"]);
  assert.deepEqual(texts({ content: "Look:\n```\nacme\n    ```\nacme again\n   ```\nThanks" }), ["Look:\n[code]\nThanks"], "an indented fence is code");
  assert.deepEqual(texts({ content: "Look:\n```\necho ``` acme\nacme\n```\nThanks" }), ["Look:\n[code]\nThanks"]);
  assert.deepEqual(texts({ content: "    acme leads\n  \tacme too\nThanks" }), ["Thanks"], "indentation counts on the first line as well");
  assert.deepEqual(texts({ content: "\n\n    <acme>" }), []);
  assert.deepEqual(texts({ content: "Why?\n    indented acme\n\ttabbed acme\n$ run acme\nThanks" }), ["Why?\nThanks"]);
  assert.deepEqual(texts({ content: "Fix it <system-reminder>acme</system-reminder> please" }), ["Fix it\u2026"]);
  for (const content of ["# AGENTS.md instructions for acme", "Caveat: acme", "[via Agent Relay \u2014 from @x] acme",
    "This session is being continued from acme", "```\nacme\n```", "src/acme.ts", "12345 678"]) {
    assert.deepEqual(texts({ content }), [], content);
  }
  const key = `sk-ant-api03-${"Ab1".repeat(30)}`;
  assert.ok(!JSON.stringify(texts({ content: `Use ${key} and password=hunter2secret now` })).match(/Ab1|hunter2/));
  // A secret that the length limit would cut is redacted before it is cut.
  assert.ok(!texts({ content: `${"w ".repeat(340)}${key}` })[0]!.includes("sk-ant"));
});

test("hostile text is reduced in bounded time", () => {
  const started = Date.now();
  for (const unit of ["<a ", "```", "`a", "\"", "[hidden] ", ".a", "((((", "a/", "\n", "\u201c", "a.", "!", " $ "]) previewText(unit.repeat(200_000), 700);
  assert.ok(Date.now() - started < 4_000, `${Date.now() - started} ms`);
});

async function setup(t: TestContext, makeCheck?: (config: SelfhostConfig, store: ControlPlaneStore) => SessionShareCheck) {
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const keyring = { active: { id: "test", key: Buffer.alloc(32, 7) } };
  const owner = randomUUID(), org = randomUUID(), workspace = randomUUID(), token = "sh_at_" + "p".repeat(43);
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'owner@example.test','Owner')", [owner]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Owner org')", [org]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Owner workspace','rc-owner',$3)`, [workspace, org, encryptSecret("key", keyring.active)]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')", [org, owner]);
  await db.query(`INSERT INTO token_sessions(id,token_family_id,user_id,organization_id,workspace_id,scopes,
    access_token_hash,refresh_token_hash,access_token_expires_at,refresh_token_expires_at,non_personal_sign_in)
    VALUES ($1,$2,$3,$4,$5,ARRAY['account','cli:auth','rth:read']::text[],$6,$7,now()+interval '1 day',now()+interval '1 day',false)`,
    [randomUUID(), randomUUID(), owner, org, workspace, hashSecret(token), hashSecret(randomUUID())]);
  const config: SelfhostConfig = { databaseUrl: "unused", publicBaseUrl: "https://control.test", dashboardUrl: "https://dashboard.test/",
    relaycastUrl: "http://relaycast.test", relaycastPublicUrl: "https://relaycast.test", relayhistoryUrl: "https://history.test",
    sessionReadApi: { url: "https://history.test", publicUrl: "https://history.test", secret: "test-secret-that-is-long-enough" },
    relayhistoryPublicUrl: "https://history.test", bootstrapToken: "bootstrap-token-that-is-at-least-32-bytes",
    encryptionKeyring: keyring, internalServiceToken: null, oauthRedirectUrl: "https://control.test/callback", port: 3000, host: "127.0.0.1" };
  const store = new ControlPlaneStore(db, keyring, 0, { tenancy: "multi" });
  const reader = { reads: 0, data: {} as Record<string, unknown>, attest: {} as Record<string, unknown>, during: async () => {} , fail: null as Error | null };
  const page = (over: Record<string, unknown> = {}) => ({ sessionId: "own-session", source: "claude", eligible: true, generation: "one",
    uploadState: "unknown", title: null, summary: { short: { status: "not_available" }, long: { status: "not_available" } },
    analysis: { status: "not_available" }, nextCursor: null,
    events: [event({ content: "Fix <b>login</b>" }), event({ content: "First ask" }), event({ actorRole: "assistant", content: "Tool text", contentKind: "tool_use" })], ...over });
  reader.data = page();
  const check: SessionShareCheck = makeCheck?.(config, store) ?? {
    async verify(asked) { return { outcome: "owned_live_readable", attested: asked }; },
    async events() { throw Error("the signed-in read is not for previews"); },
    async previewEvents(asked) { reader.reads++; await reader.during(); if (reader.fail) throw reader.fail;
      return { attested: { ...asked, ...reader.attest }, data: reader.data }; },
  };
  const app = createServer(createApp({ config, store, sessionSharesEnabled: true, shareCheck: check }));
  const origin = await listen(app); t.after(() => close(app));
  const create = (body: Record<string, unknown> = {}) => request(origin, `/api/v1/workspaces/${workspace}/session-shares`,
    { method: "POST", token, body: { sessionId: "own-session", source: "claude", preview: true, ...body } });
  const secretOf = (url: string) => url.split("/").at(-1)!;
  const view = (secret: string) => request(origin, `/cloud/shared/${secret}/preview`, { headers: { accept: "application/json" } });
  return { db, store, owner, org, workspace, token, config, origin, create, secretOf, view, reader, page };
}

test("a link has a preview only when its creation asks for one, and older links have none", async t => {
  const env = await setup(t);
  const on = await env.create(), off = await env.create({ preview: false });
  assert.equal(on.status, 201, on.raw); assert.equal(on.body.share.preview, true);
  assert.equal(off.body.share.preview, false);
  const silent = await env.create({ preview: undefined });
  assert.equal(silent.status, 201); assert.equal(silent.body.share.preview, false, "a client that does not know the field publishes nothing");
  for (const preview of ["false", 0, null]) {
    const answer = await env.create({ preview });
    assert.equal(answer.status, 400); assert.equal(answer.body.error, "invalid_request");
  }
  const list = await request(env.origin, `/api/v1/workspaces/${env.workspace}/session-shares`, { token: env.token });
  assert.deepEqual(new Map(list.body.shares.map((share: any) => [share.id, share.preview])).get(off.body.share.id), false);
  const contract = YAML.parse(readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8"));
  const ajv = new Ajv2020({ strict: false, validateFormats: false });
  const valid = ajv.compile(contract.components.schemas.SessionShare);
  assert.equal(valid(on.body.share), true, JSON.stringify(valid.errors));
  const shown = await env.view(env.secretOf(on.body.url));
  assert.equal(shown.status, 200);
  assert.deepEqual(shown.body, { messages: [{ role: "user", text: "Fix\u2026" }, { role: "user", text: "First ask" }] });
  const validPreview = ajv.compile(contract.paths["/cloud/shared/{token}/preview"].get.responses["200"].content["application/json"].schema);
  assert.equal(validPreview(shown.body), true, JSON.stringify(validPreview.errors));
  assert.match(shown.headers.get("cache-control") ?? "", /no-store/);
  assert.match(shown.headers.get("x-robots-tag") ?? "", /noindex/);
  assert.equal(shown.headers.get("referrer-policy"), "no-referrer");
  assert.equal(shown.headers.get("x-content-type-options"), "nosniff");
  assert.equal(shown.headers.get("cross-origin-resource-policy"), "same-origin");
  const reads = env.reader.reads;
  assert.deepEqual((await env.view(env.secretOf(off.body.url))).body, { messages: [] });
  await env.db.query(`INSERT INTO session_shares(id,owner_user_id,owner_organization_id,owner_workspace_id,session_id,source,token_hash,expires_at)
    VALUES ($1,$2,$3,$4,'own-session','claude',encode(sha256($5::bytea),'hex'),now()+interval '1 day')`,
    [randomUUID(), env.owner, env.org, env.workspace, Buffer.from("o".repeat(43))]);
  assert.deepEqual((await env.view("o".repeat(43))).body, { messages: [] }, "a row written without the column has no preview");
  assert.equal(env.reader.reads, reads, "without a preview the transcript is not read");
  assert.equal((await env.db.query("SELECT 1 FROM session_share_opens")).rows.length, 0);
  assert.equal((await env.db.query("SELECT 1 FROM session_share_receipts")).rows.length, 0);
  const capabilities = (await request(env.origin, "/api/v1/capabilities", { token: env.token })).body.capabilities;
  assert.equal(capabilities.session_share_preview, true);
});

test("the MCP tool says who can read the preview and takes the choice", async t => {
  const env = await setup(t);
  const rpc = async (method: string, params: Record<string, unknown>) => (await (await fetch(`${env.origin}/api/v1/mcp/shared-sessions`, { method: "POST",
    headers: { authorization: `Bearer ${env.token}`, accept: "application/json, text/event-stream", "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json() as any).result;
  const listed = await rpc("tools/list", {});
  assert.ok(listed, "tools/list answered");
  const tool = listed.tools.find((entry: any) => entry.name === "create_share");
  assert.match(tool.description, /anyone who has the link can read the first messages your person wrote, without signing in/);
  assert.match(tool.inputSchema.properties.preview.description, /without an account/);
  const args = { sessionId: "own-session", source: "claude" };
  const on = (await rpc("tools/call", { name: "create_share", arguments: args })).structuredContent;
  assert.equal(on.share.preview, true); assert.match(on.guidance, /without signing in/);
  const off = (await rpc("tools/call", { name: "create_share", arguments: { ...args, preview: false } })).structuredContent;
  assert.equal(off.share.preview, false); assert.doesNotMatch(off.guidance, /without signing in/);
});

test("any doubt about the transcript gives the plain page, never an error or text", async t => {
  const env = await setup(t);
  const secret = env.secretOf((await env.create()).body.url);
  for (const reason of ["not_found", "not_owner", "multiple_owners", "unverifiable_origin", "too_large", "workspace_not_verified"]) {
    env.reader.data = { sessionId: "own-session", source: "claude", eligible: false, reason };
    assert.deepEqual((await env.view(secret)).body, { messages: [] }, reason);
  }
  for (const over of [{ sessionId: "other" }, { source: "codex" }, { eligible: undefined, error: false }, { incomplete: { reason: "session_partial" } },
    { title: "x" }, { events: "x" }, { uploadState: "done" }, { events: [event({}), event({ sessionId: "other" })] }]) {
    env.reader.data = env.page(over);
    assert.deepEqual((await env.view(secret)).body, { messages: [] }, JSON.stringify(over).slice(0, 80));
  }
  env.reader.data = env.page();
  env.reader.attest = { ownerWorkspaceId: randomUUID() };
  assert.deepEqual((await env.view(secret)).body, { messages: [] });
  env.reader.attest = {};
  for (const fail of [new ShareError(429, "rate_limited", "x"), new ShareError(503, "session_shares_unavailable", "x"), new Error("x")]) {
    env.reader.fail = fail;
    const answer = await env.view(secret);
    assert.equal(answer.status, 200); assert.deepEqual(answer.body, { messages: [] });
  }
});

test("a link that ends while its transcript is read shows nothing", async t => {
  const env = await setup(t);
  for (const end of ["UPDATE session_shares SET revoked_at=now()", "UPDATE session_shares SET created_at=now()-interval '2 days',expires_at=now()-interval '1 day'",
    "DELETE FROM session_shares", "UPDATE organization_memberships SET role='guest'"]) {
    const secret = env.secretOf((await env.create()).body.url);
    env.reader.during = async () => { await env.db.query(end); };
    const answer = await env.view(secret);
    env.reader.during = async () => {};
    assert.equal(answer.status, 404, end); assert.ok(!answer.raw.includes("First ask"));
    await env.db.query("UPDATE organization_memberships SET role='member'");
  }
  const secret = env.secretOf((await env.create()).body.url);
  env.reader.during = async () => { await env.db.query("UPDATE session_shares SET preview=false"); };
  assert.deepEqual((await env.view(secret)).body, { messages: [] });
});

test("a link that expires during the last membership lookup shows nothing", async t => {
  const env = await setup(t);
  const secret = env.secretOf((await env.create()).body.url);
  const memberRole = env.store.memberRole.bind(env.store);
  let lookups = 0;
  env.store.memberRole = async (...args) => {
    const role = await memberRole(...args);
    if (++lookups === 2) await new Promise(resolve => setTimeout(resolve, 1_600));
    return role;
  };
  env.reader.during = async () => { await env.db.query("UPDATE session_shares SET expires_at=now()+interval '1 second'"); };
  const answer = await env.view(secret);
  assert.equal(lookups, 2); assert.equal(env.reader.reads, 1);
  assert.equal(answer.status, 404); assert.ok(!answer.raw.includes("First ask"));
});

test("every dead link gives a browser the same page and an API client JSON", async t => {
  const env = await setup(t);
  const html = (secret: string) => request(env.origin, `/cloud/shared/${secret}`, { headers: { accept: "text/html,*/*" } });
  const revoked = env.secretOf((await env.create()).body.url), expired = env.secretOf((await env.create()).body.url);
  const live = env.secretOf((await env.create()).body.url);
  await env.db.query("UPDATE session_shares SET revoked_at=now() WHERE token_hash=encode(sha256($1::bytea),'hex')", [Buffer.from(revoked)]);
  await env.db.query("UPDATE session_shares SET created_at=now()-interval '2 days',expires_at=now()-interval '1 day' WHERE token_hash=encode(sha256($1::bytea),'hex')", [Buffer.from(expired)]);
  const seen = new Set<string>();
  const strip = (raw: string) => raw.replace(/nonce="[^"]+"/g, "");
  for (const secret of [revoked, expired, "u".repeat(43), "short", "%22%3E%3Cimg%20src=x%3E"]) {
    const answer = await html(secret);
    assert.equal(answer.status, 404); assert.match(answer.headers.get("content-type") ?? "", /text\/html/);
    assert.match(answer.headers.get("content-security-policy") ?? "", /default-src 'none'/);
    assert.match(answer.headers.get("cache-control") ?? "", /no-store/);
    assert.ok(!answer.raw.includes(secret)); assert.doesNotMatch(answer.raw, /<script/);
    seen.add(strip(answer.raw));
    const api = await request(env.origin, `/cloud/shared/${secret}`, { headers: { accept: "application/json" } });
    assert.equal(api.status, 404); assert.equal(api.body.error, "not_found");
    assert.equal((await env.view(secret)).status, 404);
  }
  await env.db.query("DELETE FROM organization_memberships");
  seen.add(strip((await html(live)).raw));
  assert.equal(seen.size, 1, "the page does not tell unknown, revoked, expired and departed apart");
});

test("the page and its metadata carry no transcript text, and the script writes plain text only", async t => {
  const env = await setup(t);
  const secret = env.secretOf((await env.create()).body.url);
  const reads = env.reader.reads;
  for (const accept of ["text/html", "application/json", "*/*"]) {
    const answer = await request(env.origin, `/cloud/shared/${secret}`, { headers: { accept } });
    assert.equal(answer.status, 200); assert.ok(!answer.raw.includes("First ask"), accept);
  }
  assert.equal(env.reader.reads, reads, "opening or scanning the link alone never reads the transcript");
  const { raw } = await request(env.origin, `/cloud/shared/${secret}`, { headers: { accept: "text/html" } });
  assert.match(raw, /The link works until <time datetime="[^"]+">\d{1,2} \w+ \d{4}/);
  assert.match(raw, /og:description" content="Open this link in a browser\."/);
  assert.doesNotMatch(raw, /innerHTML|insertAdjacentHTML|document\.write/);
  // Run the page's own function against a small document.
  const source = /function loadPreview[\s\S]*?\.catch\(\(\)=>\{\}\)\}/.exec(raw)![0];
  const run = async (answer: unknown, ok = true) => {
    const node = (): any => ({ hidden: true, children: [] as any[], append(...items: any[]) { this.children.push(...items); } });
    const box = node(), button: any = { textContent: "Open shared session" }, asked: any[] = [];
    new Function("fetch", "document", "token", "button", `${source};loadPreview(token,button)`)(
      async (...args: any[]) => { asked.push(args); return { ok, json: async () => answer }; },
      { getElementById: () => box, createElement: node }, secret, button);
    await new Promise(resolve => setTimeout(resolve, 10));
    return { box, button, asked };
  };
  const shown = await run({ messages: [{ role: "user", text: "<img src=x onerror=1>" }] });
  assert.equal(shown.asked[0][0], `/cloud/shared/${secret}/preview`); assert.equal(shown.asked[0][1].credentials, "omit");
  assert.equal(shown.box.hidden, false); assert.equal(shown.button.textContent, "Sign in to read the rest");
  assert.equal(shown.box.children[0].textContent, "<img src=x onerror=1>");
  assert.match(raw, /<div id="preview" hidden><p class="muted">The first messages of the person who shared this session\./);
  for (const [answer, ok] of [[{ messages: [] }, true], [null, true], [{ messages: "x" }, true], [{ messages: [{ text: "x" }] }, false]] as const) {
    const plain = await run(answer, ok);
    assert.equal(plain.box.hidden, true); assert.equal(plain.button.textContent, "Open shared session");
  }
});

test("previews are limited per address and per link", async t => {
  const env = await setup(t);
  const secret = env.secretOf((await env.create()).body.url);
  const statuses: number[] = [];
  for (let index = 0; index < 21; index++) statuses.push((await env.view(secret)).status);
  assert.deepEqual(statuses, [...Array(20).fill(200), 429]);
  assert.equal(env.reader.reads, 20);
  const visits: number[] = [];
  for (let index = 0; index < 31; index++) visits.push((await request(env.origin, `/cloud/shared/${secret}`)).status);
  assert.deepEqual(visits, [...Array(30).fill(200), 429], "previews do not use up page visits");
});

test("a preview read is small, retried once smaller, and has its own slots", async t => {
  let asked: string[] = [], body: (limit: number) => unknown = () => ({}), gate: Promise<void> | null = null;
  let check!: PipelineShareCheck;
  const env = await setup(t, (config, store) => {
    config.sessionReadApi!.url = issuerOrigin;
    return check = new PipelineShareCheck(config, store, (async (url: string | URL | Request) => {
      const target = new URL(String(url)); asked.push(target.searchParams.get("limit")!); await gate;
      return new Response(JSON.stringify(body(Number(target.searchParams.get("limit")))), { headers: { "x-relayhistory-workspace-id": target.searchParams.get("workspace")! } });
    }) as typeof fetch);
  });
  const ask = { ownerUserId: env.owner, ownerOrganizationId: env.org, ownerWorkspaceId: env.workspace, sessionId: "own-session", source: "claude" };
  body = limit => env.page(limit === 20 ? { events: [event({ content: "x".repeat(600_000) })] } : {});
  assert.equal(((await check.previewEvents(ask)).data as any).events.length, 3);
  assert.deepEqual(asked, ["20", "5"]);
  body = () => env.page({ events: [event({ content: "x".repeat(600_000) })] });
  await assert.rejects(check.previewEvents(ask), { code: "session_shares_unavailable" });
  body = () => env.page();
  let open!: () => void; gate = new Promise(resolve => { open = resolve; });
  const held = [check.previewEvents(ask), check.previewEvents(ask)];
  await assert.rejects(check.previewEvents(ask), { status: 429 });
  asked = [];
  const signedIn = check.events(ask, null, randomUUID());
  open(); gate = null;
  await Promise.all([...held, signedIn]);
  assert.equal(((await check.previewEvents(ask)).data as any).eligible, true, "slots are given back");
});

test("an unsupported answer to a preview pauses previews only", async t => {
  let status = 501, calls = 0, check!: PipelineShareCheck;
  const env = await setup(t, (config, store) => {
    config.sessionReadApi!.url = issuerOrigin;
    return check = new PipelineShareCheck(config, store, (async (url: string | URL | Request) => {
      calls++;
      return new Response(JSON.stringify(env.page()), { status, headers: { "x-relayhistory-workspace-id": new URL(String(url)).searchParams.get("workspace")! } });
    }) as typeof fetch);
  });
  const ask = { ownerUserId: env.owner, ownerOrganizationId: env.org, ownerWorkspaceId: env.workspace, sessionId: "own-session", source: "claude" };
  await assert.rejects(check.previewEvents(ask), { code: "share_unsupported" });
  status = 200;
  await assert.rejects(check.previewEvents(ask), { code: "share_unsupported" });
  assert.equal(calls, 1, "previews wait");
  assert.equal(check.available(), true);
  assert.equal(((await check.events(ask, null, randomUUID())).data as any).eligible, true);
  status = 501;
  await assert.rejects(check.events(ask, null, randomUUID()), { code: "share_unsupported" });
  assert.equal(check.available(), false, "a signed-in read still pauses everything");
});

let issuerOrigin = "";
const issuer = createServer(async (incoming, response) => {
  const chunks: Buffer[] = [];
  for await (const chunk of incoming) chunks.push(Buffer.from(chunk));
  const minted = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  response.setHeader("content-type", "application/json");
  response.end(JSON.stringify({ sessionId: "read-session", userId: minted.userId, orgId: minted.orgId, workspaceId: minted.workspaceId,
    audience: minted.audience, scopes: ["rth:read"], accessToken: "rth_at_read_" + "a".repeat(43),
    accessTokenExpiresAt: new Date(Date.now() + 600_000).toISOString(), refreshToken: "rth_rt_read_" + "b".repeat(43),
    refreshTokenExpiresAt: new Date(Date.now() + 3_600_000).toISOString(), tokenType: "Bearer" }));
});
test.before(async () => { issuerOrigin = await listen(issuer); });
test.after(() => close(issuer));

test("Share is not ready until the preview column exists", async t => {
  const env = await setup(t);
  assert.equal((await env.store.readiness()).ready, true);
  await env.db.query("ALTER TABLE session_shares DROP COLUMN preview");
  const fresh = new ControlPlaneStore(env.db, { active: { id: "test", key: Buffer.alloc(32, 7) } }, 0, { tenancy: "multi" });
  assert.equal((await fresh.readiness()).ready, true, "Share off does not need it");
  fresh.enableSharePersonalOrigin();
  assert.deepEqual(await fresh.readiness(), { ready: false, reason: "schema", message: "Share preview migration is not applied" });
});
