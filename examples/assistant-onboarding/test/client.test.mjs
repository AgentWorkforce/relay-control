import assert from "node:assert/strict";
import test from "node:test";
import { addressed, authenticatedOwnerClient, ConnectionError, Onboarding, ownerClient, parseSnapshot, selectableChoice } from "../client.mjs";
import { demoTransport } from "../demo.mjs";

const choice = { provider: "dot", bindingId: "chat", address: "dot@demo" };
const connection = { id: "00000000-0000-4000-8000-000000000001", provider: "dot" };
const snapshot = () => ({ userId: "fictional-owner", choices: [choice], connections: [], unavailable: [] });
const deferred = () => {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
};

test("owner HTTP client uses only the three scoped operations and forwards exact choices", async () => {
  const calls = [];
  const client = ownerClient("owner-code", async (path, options) => {
    calls.push({ path, options });
    return Response.json(options.method === "GET" ? snapshot() : { revoked: true });
  });
  await client.read();
  await client.connect({ ...choice, organizationId: "injected", userId: "other" });
  await client.disconnect(connection.id);
  assert.deepEqual(calls.map(({ path, options }) => [path, options.method]), [
    ["/v1/me", "GET"], ["/v1/me/connections", "POST"], ["/v1/me/connections/" + connection.id, "DELETE"],
  ]);
  assert.deepEqual(JSON.parse(calls[1].options.body), choice);
  for (const { options } of calls) {
    assert.equal(options.headers.Authorization, "Bearer owner-code");
    assert.equal(options.credentials, "omit");
    assert.equal(options.cache, "no-store");
    assert.equal(options.redirect, "error");
    assert.ok(options.signal instanceof AbortSignal);
  }
  assert.throws(() => client.disconnect("../requests"));
  assert.equal(calls.length, 3);
});

test("snapshot parsing drops requests and credentials and refuses unknown response shapes", () => {
  assert.deepEqual(parseSnapshot({ ...snapshot(), token: "never-render", requests: [{ question: "private" }] }), snapshot());
  for (const response of [null, {}, { ...snapshot(), connections: [{ id: "bad", provider: "dot" }] },
    { ...snapshot(), choices: [{ ...choice, provider: "unknown" }] }]) {
    assert.throws(() => parseSnapshot(response), ConnectionError);
  }
  assert.equal(addressed({ ...choice, address: "dot" }), false);
});

test("injected host authentication is required and the UI supplies no credential", async () => {
  assert.throws(() => authenticatedOwnerClient(), /host must provide/);
  let received;
  const client = authenticatedOwnerClient(async (path, options) => {
    received = { path, options };
    assert.equal(new Headers(options.headers).has("authorization"), false);
    return Response.json(snapshot());
  });
  assert.deepEqual(await client.read(), snapshot());
  assert.equal(received.path, "/v1/me");
  assert.equal(received.options.credentials, "omit");
});

test("unavailable bindings are preserved and override otherwise selectable choices", async () => {
  const unavailable = { provider: choice.provider, bindingId: choice.bindingId, error: "fictional-unavailable" };
  const data = parseSnapshot({ ...snapshot(), unavailable: [{ ...unavailable, owner: "not-browser-owned", privateInbox: "not-browser-owned" }] });
  assert.deepEqual(data.unavailable, [unavailable]);
  assert.equal(selectableChoice(data, choice), false);
  assert.equal(selectableChoice({ ...data, unavailable: [{ ...unavailable, provider: "grok-bot" }] }, choice), true);
  const flow = new Onboarding({
    read: async () => data,
    connect: async () => assert.fail("Unavailable bindings must never be submitted"),
  });
  await flow.refresh();
  await flow.connect(choice);
  assert.match(flow.state.error, /choose an available account/);
  for (const invalid of [null, {}, [{ ...unavailable, error: null }], [{ ...unavailable, provider: "unknown" }]]) {
    assert.throws(() => parseSnapshot({ ...snapshot(), unavailable: invalid }), ConnectionError);
  }
  const legacy = snapshot();
  delete legacy.unavailable;
  assert.deepEqual(parseSnapshot(legacy).unavailable, []);
});

test("provider and error bodies are untrusted and never displayed verbatim", async () => {
  for (const status of [400, 401, 403, 404, 409, 429, 503]) {
    const client = ownerClient("owner-code", async () => Response.json({ error: "private-webhook-secret" }, { status }));
    await assert.rejects(client.read(), error => error.status === status && !error.message.includes("private-webhook-secret"));
  }
  await assert.rejects(ownerClient("owner-code", async () => { throw Error("private-access-token"); }).read(),
    error => !error.message.includes("private-access-token") && /could not be reached/.test(error.message));
  await assert.rejects(ownerClient("owner-code", async () => new Response("<html>bad gateway</html>")).read(), /unreadable response/);
});

test("connect requires a fresh host choice and refuses unsupported addresses and already linked providers", async () => {
  let writes = 0;
  const client = { read: async () => snapshot(), connect: async () => { writes++; } };
  const flow = new Onboarding(client);
  await flow.connect(choice);
  assert.equal(writes, 0);
  await flow.refresh();
  await flow.connect({ ...choice, bindingId: "foreign-chat" });
  await flow.refresh();
  await flow.connect({ ...choice, address: "dot" });
  assert.equal(writes, 0);
  client.read = async () => ({ ...snapshot(), connections: [connection] });
  await flow.refresh();
  await flow.connect(choice);
  assert.equal(writes, 0);
  assert.match(flow.state.error, /already linked/);
});

test("connect confirms the returned connection id, not an unrelated same-provider link", async () => {
  const unrelated = { ...connection, id: "00000000-0000-4000-8000-000000000002" };
  for (const refreshed of [[connection, unrelated], [unrelated], []]) {
    let current = snapshot();
    const flow = new Onboarding({
      read: async () => current,
      connect: async () => {
        current = { ...current, connections: refreshed };
        return connection;
      },
    });
    await flow.refresh();
    await flow.connect(choice);
    assert.match(flow.state.notice, refreshed.includes(connection) ? /Account linked/ : /link is no longer in the refreshed list/);
  }
});

test("double click and concurrent refresh cannot race a connect", async () => {
  const pending = deferred();
  let writes = 0;
  let reads = 0;
  const flow = new Onboarding({
    read: async () => { reads++; return snapshot(); },
    connect: async () => { writes++; await pending.promise; },
  });
  await flow.refresh();
  const first = flow.connect(choice);
  await flow.connect(choice);
  await flow.refresh();
  assert.equal(writes, 1);
  assert.equal(reads, 1);
  pending.resolve();
  await first;
  assert.equal(reads, 2);
});

test("uncertain mutation and failed read-after-write block resubmission until refresh", async () => {
  for (const mutationFails of [true, false]) {
    let writes = 0;
    let reads = 0;
    const flow = new Onboarding({
      read: async () => {
        if (++reads === 2) throw new ConnectionError("Read unavailable");
        return { ...snapshot(), connections: reads > 2 ? [connection] : [] };
      },
      connect: async () => { writes++; if (mutationFails) throw new ConnectionError("Uncertain send"); },
    });
    await flow.refresh();
    await flow.connect(choice);
    assert.equal(flow.state.fresh, false);
    await flow.connect(choice);
    assert.equal(writes, 1);
    await flow.refresh();
    if (!flow.state.fresh) await flow.refresh();
    await flow.connect(choice);
    assert.equal(writes, 1);
  }
});

test("verification is a read and never claims delivery or silently reconnects a vanished link", async () => {
  let current = { ...snapshot(), connections: [connection] };
  const flow = new Onboarding({ read: async () => current });
  await flow.refresh(connection.id);
  assert.match(flow.state.notice, /Link found.*unverified/);
  assert.match(flow.state.notice, /no test message/);
  current = snapshot();
  await flow.refresh(connection.id);
  assert.match(flow.state.notice, /no longer active/);
});

test("reconnect only disconnects the exact link and waits for separate connect consent", async () => {
  const extra = { provider: "grok-bot", id: "00000000-0000-4000-8000-000000000002" };
  let current = { ...snapshot(), connections: [connection, extra] };
  const removed = [];
  const flow = new Onboarding({
    read: async () => current,
    disconnect: async id => {
      removed.push(id);
      current = { ...current, connections: current.connections.filter(item => item.id !== id) };
    },
    connect: async () => assert.fail("Reconnect must not implicitly create a link"),
  });
  await flow.refresh();
  await flow.disconnect(connection.id, true);
  assert.deepEqual(removed, [connection.id]);
  assert.deepEqual(flow.state.snapshot.connections, [extra]);
  assert.match(flow.state.notice, /confirm the new link/);
  await flow.disconnect(connection.id);
  assert.equal(removed.length, 1);
});

test("multiple same-provider links block reconnect without deleting; explicit disconnect remains available", async () => {
  const extra = { ...connection, id: "00000000-0000-4000-8000-000000000002" };
  let current = { ...snapshot(), connections: [connection, extra] };
  const removed = [];
  const flow = new Onboarding({
    read: async () => current,
    disconnect: async id => {
      removed.push(id);
      current = { ...current, connections: current.connections.filter(item => item.id !== id) };
    },
  });
  await flow.refresh();
  await flow.disconnect(connection.id, true);
  assert.deepEqual(removed, []);
  assert.deepEqual(current.connections, [connection, extra]);
  assert.match(flow.state.error, /multiple links/);
  await flow.refresh();
  await flow.disconnect(connection.id);
  assert.deepEqual(removed, [connection.id]);
  assert.deepEqual(current.connections, [extra]);
  assert.match(flow.state.notice, /Selected link disconnected\. Its pending requests are cancelled/);
  assert.match(flow.state.notice, /Another link for this assistant remains active/);
});

test("reconnect rechecks replacement eligibility before any delete", async () => {
  const initial = { ...snapshot(), connections: [connection] };
  for (const changed of [
    { ...initial, connections: [connection, { ...connection, id: "00000000-0000-4000-8000-000000000002" }] },
    { ...initial, choices: [] },
    { ...initial, unavailable: [{ provider: choice.provider, bindingId: choice.bindingId, error: "unavailable" }] },
    { ...initial, connections: [] },
  ]) {
    let current = initial;
    const flow = new Onboarding({
      read: async () => current,
      disconnect: async () => assert.fail("Ineligible replacement must not delete a link"),
    });
    await flow.refresh();
    current = changed;
    await flow.disconnect(connection.id, true);
    assert.ok(flow.state.error);
    assert.equal(flow.state.fresh, false);
  }
});

test("reconnect does not delete after a failed preflight or sign-out during preflight", async () => {
  const initial = { ...snapshot(), connections: [connection] };
  const pending = deferred();
  const client = {
    read: async () => initial,
    disconnect: async () => assert.fail("Preflight must finish in the active session before deletion"),
  };
  const flow = new Onboarding(client);
  await flow.refresh();
  client.read = () => pending.promise;
  const request = flow.disconnect(connection.id, true);
  flow.dispose();
  pending.resolve(initial);
  await request;
  client.read = async () => initial;
  const active = new Onboarding(client);
  await active.refresh();
  client.read = async () => { throw new ConnectionError("Unavailable", 503); };
  await active.disconnect(connection.id, true);
  assert.equal(active.state.fresh, false);
  assert.equal(active.state.error, "Unavailable");
});

test("service outage retains links as stale; authentication loss clears the owner data", async () => {
  const client = { read: async () => ({ ...snapshot(), connections: [connection] }) };
  const flow = new Onboarding(client);
  await flow.refresh();
  client.read = async () => { throw new ConnectionError("Temporary outage", 503); };
  await flow.refresh();
  assert.deepEqual(flow.state.snapshot.connections, [connection]);
  assert.equal(flow.state.fresh, false);
  assert.equal(flow.state.signedOut, false);
  client.read = async () => { throw new ConnectionError("Expired", 401); };
  await flow.refresh();
  assert.equal(flow.state.snapshot, null);
  assert.equal(flow.state.signedOut, true);
});

test("sign-out discards a late response without rendering a previous owner's data", async () => {
  const pending = deferred();
  const changes = [];
  const flow = new Onboarding({ read: () => pending.promise }, state => changes.push(state.snapshot));
  const request = flow.refresh();
  flow.dispose();
  pending.resolve(snapshot());
  await request;
  assert.equal(flow.state.snapshot, null);
  assert.deepEqual(changes, [null]);
});

test("demo scenarios distinguish missing choices, unsupported accounts and existing links", async () => {
  for (const scenario of ["available", "linked", "new", "addressless", "linked-unavailable"]) {
    const client = ownerClient("fictional-demo-session", demoTransport(scenario));
    const data = await client.read();
    if (scenario === "available") {
      await client.connect(data.choices[0]);
      const linked = (await client.read()).connections[0];
      await client.disconnect(linked.id);
      assert.deepEqual((await client.read()).connections, []);
    }
    if (scenario === "new") assert.deepEqual(data.choices, []);
    if (scenario === "addressless") assert.equal(addressed(data.choices[0]), false);
    if (scenario === "linked") assert.equal(data.connections.length, 2);
    if (scenario === "linked-unavailable") { assert.equal(data.choices.length, 0); assert.equal(data.connections.length, 1); }
  }
});
