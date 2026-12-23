import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { PGlite } from "@electric-sql/pglite";
import { AssistantRelay, type Binding } from "../../../src/assistants/client.js";
import { assistantApi } from "../../../src/assistants/http.js";
import type { Database, SqlExecutor } from "../../../src/database.js";
import { authenticatedOwnerClient, Onboarding, ownerClient } from "../client.mjs";

test("onboarding uses #517 owner HTTP contract with real connection and cancellation behavior", async context => {
  const pg = new PGlite();
  context.after(() => pg.close());
  const executor = (client: Pick<PGlite, "query" | "exec">): SqlExecutor => ({
    query: async <Row extends Record<string, unknown>>(sql: string, values: unknown[] = []) => ({ rows: (await client.query<Row>(sql, values)).rows }),
    exec: async sql => { await client.exec(sql); },
  });
  const db: Database = { ...executor(pg), transaction: run => pg.transaction(tx => run(executor(tx))), close: () => pg.close() };
  await db.exec(await readFile(new URL("../../../migrations/0130_assistant_connections.sql", import.meta.url), "utf8"));
  const bindings: Binding[] = [
    { provider: "dot", bindingId: "fictional-chat", address: "dot@demo" },
    { provider: "grok-bot", bindingId: "fictional-grant", address: "grok@demo" },
  ];
  let resolutions = 0;
  let unavailable = false;
  const relay = new AssistantRelay(db, "onboarding-test", "test", async (actor, binding) => {
    resolutions++;
    if (unavailable || actor.userId !== "maya" || !bindings.some(current => current.bindingId === binding.bindingId && current.address === binding.address)) {
      throw Error("Assistant unavailable");
    }
    return { callTool: async () => ({ content: [], structuredContent: {
      from: "review", to: binding.provider, to_address: binding.address, conversation_id: "fictional-dm", message_id: "123",
    } }) };
  });
  const api = assistantApi(relay, async token => token === "owner-test" ? {
    role: "owner", organizationId: "fictional-org", userId: "maya", choices: bindings,
  } : token === "other-test" ? { role: "owner", organizationId: "fictional-org", userId: "sam", choices: [] }
    : token === "partner-test" ? { role: "partner", organizationId: "fictional-org" } : null);
  const transport = (path: string, options: RequestInit) => api(new Request("https://example.test" + path, options));
  const client = authenticatedOwnerClient((path: string, options: RequestInit) => transport(path, {
    ...options, headers: { ...options.headers, Authorization: "Bearer owner-test" },
  }));
  const flow = new Onboarding(client);
  await flow.refresh();
  assert.deepEqual(flow.state.snapshot.choices, bindings);
  for (const binding of bindings) {
    await flow.connect(binding);
    assert.equal(flow.state.error, "");
    const connection = flow.state.snapshot.connections.find((value: { provider: string }) => value.provider === binding.provider);
    assert.ok(connection);
    const previousResolutions = resolutions;
    unavailable = true;
    await flow.refresh(connection.id);
    assert.equal(resolutions, previousResolutions);
    assert.match(flow.state.notice, /unverified/);
    unavailable = false;
    const request = await relay.user({ organizationId: "fictional-org", userId: "maya" }).ask(connection.id, {
      text: "Fictional test question", idempotencyKey: binding.provider, expiresAt: new Date(Date.now() + 60000).toISOString(),
    });
    await ownerClient("other-test", transport).disconnect(connection.id);
    assert.equal((await client.read()).connections.length, 1);
    await flow.disconnect(connection.id, true);
    assert.equal(flow.state.snapshot.connections.length, 0);
    assert.equal((await relay.user({ organizationId: "fictional-org", userId: "maya" }).requests.get(request.id)).status, "cancelled");
    await flow.connect(binding);
    const replacement = flow.state.snapshot.connections[0];
    assert.notEqual(replacement.id, connection.id);
    await flow.disconnect(replacement.id);
  }
  await assert.rejects(ownerClient("partner-test", transport).read(), { status: 404 });
  await assert.rejects(ownerClient("expired-test", transport).read(), { status: 401 });
  await assert.rejects(ownerClient("other-test", transport).connect(bindings[0]), { status: 404 });
  unavailable = true;
  await flow.connect(bindings[0]);
  assert.equal(flow.state.fresh, false);
  assert.equal(flow.state.snapshot.connections.length, 0);
  assert.match(flow.state.error, /temporarily unavailable/);
});
