import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { parse } from "yaml";
import { assistantSetup, deadline, WEBHOOK_ORIGIN } from "./support/assistants.js";

type Json = Record<string, any>;
const load = (name: string) => import(new URL(`../examples/assistant-partner/${name}`, import.meta.url).href) as Promise<Json>;

/** Just enough JSON Schema for this document: refs, allOf, required, enum, const and no undocumented field. */
function check(spec: Json, schema: Json, value: any, at: string) {
  const parts: Json[] = [];
  const collect = (item: Json) => {
    if (item.$ref) return collect(item.$ref.slice(2).split("/").reduce((node: Json, key: string) => node[key], spec));
    if (item.allOf) return item.allOf.forEach(collect);
    parts.push(item);
  };
  collect(schema);
  const properties = Object.assign({}, ...parts.map(part => part.properties ?? {})) as Json;
  for (const part of parts) {
    for (const key of part.required ?? []) assert.ok(value[key] !== undefined, `${at}.${key} is required`);
    if (part.enum) assert.ok(part.enum.includes(value), `${at}: ${value}`);
    if ("const" in part) assert.equal(value, part.const, at);
    if (part.items) (value as unknown[]).forEach((item, index) => check(spec, part.items, item, `${at}[${index}]`));
  }
  if (Object.keys(properties).length) for (const [key, item] of Object.entries(value)) {
    assert.ok(properties[key], `${at}.${key} is undocumented`);
    check(spec, properties[key], item, `${at}.${key}`);
  }
}

test("the partner client runs every scenario, and each response matches the OpenAPI file", { timeout: 90_000 }, async t => {
  const { env, cookie, call, newApp, assistant, hosted, draft } = await assistantSetup(t);
  const { relayAssistants, readWebhook } = await load("relay-assistants.mjs");
  const { quickstart } = await load("quickstart.mjs"), { scenarios } = await load("scenarios.mjs");
  const spec = parse(await readFile(new URL("../examples/assistant-partner/openapi.yaml", import.meta.url), "utf8")) as Json;
  const bots = { "grok-bot": await assistant("grok-bot"), dot: await assistant("dot") };
  const seen = new Set<string>();
  // Every reply the client gets is checked against the documented operation it came from.
  const checked = async (url: string, init: RequestInit) => {
    const response = await fetch(url, init), path = new URL(url).pathname.replace(/^.*?\/organizations\/[^/]+/, "");
    const [route, item] = Object.entries<Json>(spec.paths).find(([template]) => new RegExp(`^${template.replace(/\{\w+\}/g, "[^/]+")}$`).test(path)) ?? [];
    const operation = item?.[init.method!.toLowerCase()];
    assert.ok(operation, `${init.method} ${path} is documented`);
    let documented = operation.responses[String(response.status)] ?? operation.responses.default;
    if (documented.$ref) documented = documented.$ref.slice(2).split("/").reduce((node: Json, key: string) => node[key], spec);
    check(spec, documented.content["application/json"].schema, await response.clone().json(), `${init.method} ${route}`);
    if (response.ok) seen.add(operation.operationId);
    return response;
  };
  const delivered: Array<{ headers: Headers; body: string }> = [];
  const worker = hosted((async (_url: string, init: RequestInit) => {
    delivered.push({ headers: new Headers(init.headers), body: String(init.body) });
    return new Response(null, { status: 204 });
  }) as unknown as typeof fetch);

  for (const [index, name] of Object.keys(scenarios).entries()) {
    const app = await newApp(name, { webhookUrl: `${WEBHOOK_ORIGIN}/${name}` });
    const provider = index % 2 ? "dot" as const : "grok-bot" as const;
    const relay = relayAssistants({ baseUrl: env.origin, apiKey: app.apiKey, organizationId: "acme", fetch: checked });
    let link = "";
    // The customer's side, driven by what the partner script prints.
    let customer = Promise.resolve();
    const say = (line: string) => {
      const url = /https?:\S+/.exec(line)?.[0];
      customer = customer.then(async () => {
        if (url) {
          const { pathname, hash } = new URL(url), id = pathname.split("/").pop();
          link = (await call(`/assistant-connect/${id}/claim`, { cookie, body: { secret: hash.slice(1) } })).linkId;
          const me = await call(`/assistant-connect/${id}/v1/me`, { cookie });
          await call(`/assistant-connect/${id}/v1/me/connections`, { cookie, body: me.choices.find((item: Json) => item.provider === provider) }, 201);
        } else if (line.startsWith("Asked")) {
          const base = `/assistant-links/${link}/v1/me`;
          const waiting = (await call(base, { cookie })).requests.find((item: Json) => item.status === "pending");
          draft(bots[provider].peer, waiting.id, `Approved: ${waiting.question}`);
          await call(`${base}/requests/${waiting.id}/approve`, { cookie, body: (await call(`${base}/requests/${waiting.id}/preview`, { cookie })).draft });
        }
      });
    };
    const results = await quickstart({ relay, userId: "maya", scenario: scenarios[name], say, poll: { minMs: 50, maxMs: 200 } });
    await customer;
    assert.deepEqual(results.map((item: Json) => item.answer.text), [scenarios[name].first, scenarios[name].next].map(text => `Approved: ${text}`), name);
    assert.equal(results[0].threadId, results[1].threadId);

    const maya = relay.user("maya"), [connection] = await maya.connections();
    const late = await maya.ask(connection.id, { text: "Never mind", idempotencyKey: "late", expiresAt: deadline() });
    assert.equal((await maya.cancel(late.id)).status, "cancelled");
    assert.equal((await maya.requests()).length, 3);
    assert.equal((await relay.connections()).length, 1);
    assert.deepEqual(await maya.disconnect(connection.id), { revoked: true });
    delivered.length = 0;
    await worker.deliver();
    assert.deepEqual(delivered.map(item => {
      const input = { secret: app.webhookSecret, headers: item.headers, rawBody: Buffer.from(item.body) };
      assert.equal(readWebhook({ ...input, rawBody: item.body + " " }), null);
      assert.equal(readWebhook({ ...input, nowSeconds: Date.now() / 1000 + 600 }), null);
      const event = readWebhook(input);
      check(spec, spec.components.schemas.Event, event, "event");
      return event.type;
    }).sort(), ["connection.created", "connection.updated", "request.answered", "request.answered"]);
  }
  const documented = Object.values<Json>(spec.paths).flatMap(item => Object.values<Json>(item).map(operation => operation.operationId).filter(Boolean));
  assert.deepEqual([...seen].sort(), documented.sort(), "every documented operation was exercised");
});

test("the partner client retries a lost reply without asking twice, and does not retry a refusal", { timeout: 60_000 }, async t => {
  const { env, cookie, call, newApp, assistant, start } = await assistantSetup(t);
  const { relayAssistants } = await load("relay-assistants.mjs");
  await assistant("grok-bot");
  const app = await newApp("CRM"), made = await start(app);
  await call(`/assistant-connect/${made.id}/claim`, { cookie, body: { secret: made.secret } });
  const me = await call(`/assistant-connect/${made.id}/v1/me`, { cookie });
  const connection = await call(`/assistant-connect/${made.id}/v1/me/connections`, { cookie, body: me.choices[0] }, 201);
  let calls = 0;
  const client = (key: string) => relayAssistants({ baseUrl: env.origin, apiKey: key, organizationId: "acme", retryDelays: [10, 10], fetch: async (url: string, init: RequestInit) => {
    const response = await fetch(url, init);
    if (calls++ === 0 && init.method === "POST") { await response.text(); throw new TypeError("connection lost"); }
    return response;
  } }).user("maya");
  const before = env.world.messages.size, question = { text: "Booked?", idempotencyKey: "one", expiresAt: deadline() };
  assert.equal((await client(app.apiKey).ask(connection.id, question)).status, "pending");
  assert.deepEqual([calls, env.world.messages.size - before], [2, 1], "two calls, one message");
  await assert.rejects(client(app.apiKey).ask(connection.id, { ...question, text: "Changed" }), { status: 409, code: "key_reused" });
  calls = 1;
  await assert.rejects(client("ar_assistant_test_wrong").connections(), { status: 401 });
  assert.equal(calls, 2);
  assert.throws(() => client(app.apiKey).ask(connection.id, { text: "No key" }), TypeError);
});
