import { parseShepherds } from "../src/shepherd/bindings.js";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { MCP_EVENT_REGISTRY } from "@relayfile/mcp-events";
import { PUBLISHED_WORKFLOW_SHA } from "./support/published-mcp-events.js";
import type { SelfhostConfig } from "../src/config.js";
import { hashSecret } from "../src/crypto.js";
import { acceptProviderEnvelope } from "../src/mcp/chatgpt-events/provider-ingest.js";
import { githubPullRequestEventFrom } from "../src/mcp/chatgpt-events/github-pull-request.js";
import { slackMessageCreatedEventFrom } from "../src/mcp/chatgpt-events/slack-message.js";
import { eventEnvelope, NAMED, WEBHOOK_SECRET, fixture, providerFixture } from "./chatgpt-events.fixture.js";

test("public GitHub events expose the published schemas and stay hidden when provider events are off", async t => {
  const f = await fixture(t);
  const listed = (await f.rpc("events/list")).events as Record<string, unknown>[];
  assert.deepEqual(listed.map(row => row.name), ["relay.message", "github.pull_request", "github.issue", "github.branch", "github.workflow_run", "slack.message.created"]);
  for (const name of ["github.branch", "github.issue", "github.workflow_run"]) {
    const { description, delivery, inputSchema, payloadSchema } = MCP_EVENT_REGISTRY.get(name)!;
    const advertised = listed.find(row => row.name === name)!;
    const schema = advertised.inputSchema as { properties: Record<string, unknown> };
    const { chat, ...properties } = schema.properties;
    assert.deepEqual(chat, { type: "string", description: "Optional. Use the private listen_key from this named chat to bind its callback." });
    assert.deepEqual({ ...advertised, inputSchema: { ...schema, properties } },
      { name, description, delivery, inputSchema, payloadSchema });
  }
  const off = await fixture(t, undefined, undefined, undefined, false);
  assert.deepEqual((await off.rpc("events/list")).events.map((row: { name: string }) => row.name), ["relay.message"]);
  for (const name of ["github.branch", "github.issue", "github.workflow_run"]) {
    const refused = await off.requestRpc("events/subscribe", { name, arguments: { repo: "acme/repo" },
      delivery: { url: "https://connectors.api.openai.com/off", secret: WEBHOOK_SECRET } });
    assert.equal(refused.error.code, -32011);
    assert.equal(refused.error.data.stage, "arguments");
  }
  assert.equal(off.verification.count, 0);
});

const publicGitHubCases = [
  { name: "github.branch", selected: { repo: "acme/repo", branchPrefix: "review/*" },
    wanted: { repo: "acme/repo", branch: "review/fix", action: "created" },
    other: { repo: "acme/repo", branch: "Review/fix", action: "created" } },
  { name: "github.issue", selected: { repo: "acme/repo", labels: ["Bug"] },
    wanted: { repo: "acme/repo", issueNumber: 7, event: "issues", action: "unlabeled", labels: [], label: "Bug" },
    other: { repo: "acme/repo", issueNumber: 8, event: "issues", action: "opened", labels: ["Docs"], label: null } },
  { name: "github.workflow_run", selected: { repo: "acme/repo", headSha: PUBLISHED_WORKFLOW_SHA, conclusions: ["failure"] },
    wanted: { repo: "acme/repo", headSha: PUBLISHED_WORKFLOW_SHA, conclusion: "failure", runId: "12345", runAttempt: 1 },
    other: { repo: "acme/repo", headSha: "f".repeat(40), conclusion: "failure", runId: "12345", runAttempt: 1 } },
];

for (const row of publicGitHubCases) {
  test(`public GitHub ${row.name} subscribes, reads and replays only selected facts`, async t => {
    const f = await providerFixture(t);
    await f.name("work");
    const broad = await f.sub(row.name, { repo: "ACME/Repo" }, "github-wide", "work");
    const fields = [row.wanted, row.other];
    for (const [index, value] of fields.entries()) assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, {
      name: row.name, sourceId: `public-${index}`, fields: value, summary: "Untrusted GitHub activity",
      detail: { text: `full ${index}` }, recordRef: { id: `record-${index}`, url: "https://github.com/acme/repo" },
    })), [202, { queued: 1 }]);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 2);
    assert.ok(f.callbacks.every(wake => wake.name === row.name && wake.path === "/github-wide"));
    const first = await f.get(f.callbacks[0]!.eventId, "work");
    assert.equal(first.data.agent, NAMED);
    assert.equal(first.nextSteps, MCP_EVENT_REGISTRY.get(row.name)!.nextSteps);
    assert.equal(first.recordRef.url, "https://github.com/acme/repo");
    const args = MCP_EVENT_REGISTRY.get(row.name)!.parseFilters(row.selected);
    const replay = await f.rpc("events/subscribe", { name: row.name, arguments: row.selected, cursor: "0",
      delivery: { url: "https://connectors.api.openai.com/github-selected", secret: WEBHOOK_SECRET } }, "work");
    assert.notEqual(replay.id, broad.id);
    assert.equal(replay.truncated, false);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 3);
    const selected = f.callbacks[2]!;
    assert.equal(selected.path, "/github-selected");
    assert.ok(MCP_EVENT_REGISTRY.get(row.name)!.matches(args, selected.data));
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: row.name, sourceId: "public-0", fields: row.wanted })), [202, { queued: 0 }]);
    const status = await f.tool("relay_events_status", {}, "work");
    assert.deepEqual(status.subscriptions.find((sub: { id: string }) => sub.id === replay.id).arguments, args);
  });
}

for (const row of publicGitHubCases) {
  test(`provider chat routing for ${row.name} leaves the registry filter and id stable`, async t => {
    const f = await providerFixture(t);
    const { listen_key: chat } = await f.name("named");
    const keyed = await f.sub(row.name, {...row.selected,chat}, "public-keyed");
    const status = await f.tool("relay_events_status", {}, "named");
    const subscription = status.subscriptions.find((s:{ id:string }) => s.id === keyed.id);
    assert.equal(subscription.thisChat,true);
    assert.deepEqual(subscription.arguments, MCP_EVENT_REGISTRY.get(row.name)!.parseFilters(row.selected));
    assert.ok(!JSON.stringify(subscription).includes(chat));
    assert.equal((await f.sub(row.name,row.selected,"public-keyed")).id,keyed.id);
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, {
      name:row.name, sourceId:"routed", fields:row.wanted })), [202,{queued:1}]);
    await f.worker.deliver();
    assert.equal(f.callbacks.length,1);
    assert.equal((await f.get(f.callbacks[0]!.eventId,"named")).data.agent,NAMED);
  });
}

test("public GitHub status identifies canonical repo filters in this chat without exposing another inbox", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const args = { repo: "https://github.com/AgentWorkforce/relay-app/", branchPrefix: " refs/heads/review/* " };
  const first = await f.sub("github.branch", args, "branch-review", "work");
  const same = await f.sub("github.branch", { repo: "agentworkforce/relay-app", branchPrefix: "review/" }, "branch-review", "work");
  assert.equal(same.id, first.id, "canonical prefix spelling keeps the subscription id");
  const otherRepo = await f.sub("github.branch", { repo: "acme/other", branchPrefix: "review/*" }, "branch-other", "work");
  const issue = await f.sub("github.issue", { repo: "AgentWorkforce/relay-app", labels: ["Bug"] }, "issue-bug", "work");
  assert.equal((await f.sub("github.issue", { repo: "agentworkforce/relay-app", labels: ["bug", " BUG "] }, "issue-bug", "work")).id, issue.id);
  await f.name("other", "different-agent");
  const otherChat = await f.sub("github.branch", { repo: "private/other" }, "other-chat", "other");
  const status = await f.tool("relay_events_status", {}, "work");
  const own = status.subscriptions.filter((sub: { arguments: { repo?: string } }) => sub.arguments.repo === "agentworkforce/relay-app");
  assert.deepEqual(own.map((sub: { id: string }) => sub.id).sort(), [first.id, issue.id].sort());
  assert.ok(own.every((sub: { thisChat: boolean; active: boolean }) => sub.thisChat && sub.active));
  assert.deepEqual(own.find((sub: { id: string }) => sub.id === first.id).arguments,
    { repo: "agentworkforce/relay-app", branchPrefix: "review/" });
  assert.deepEqual(status.subscriptions.find((sub: { id: string }) => sub.id === otherRepo.id).arguments,
    { repo: "acme/other", branchPrefix: "review/" });
  assert.equal(status.subscriptions.some((sub: { id: string }) => sub.id === otherChat.id), false);
  assert.ok(!JSON.stringify(status.subscriptions).includes(WEBHOOK_SECRET));
  assert.ok(!JSON.stringify(status.subscriptions).includes("connectors.api.openai.com"));
});

for (const row of publicGitHubCases) {
  test(`public GitHub ${row.name} preserves pinned repo assignment and renewal response generation`, async t => {
    const f = await providerFixture(t);
    await f.name("work", "gpt-repo-public");
    const { enrollment } = await f.tool("relay_events_status", {}, "work");
    const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/repo", repoId: "42", workflow: "branches" }]));
    f.shepherds.push(binding!);
    const sub = await f.sub(row.name, row.selected, "github-pinned", "work");
    binding!.wakeSubscriptionIds = [sub.id];
    const wrongRepo = await f.requestRpc("events/subscribe", { name: row.name, arguments: { repo: "acme/other" },
      delivery: { url: "https://connectors.api.openai.com/outside", secret: WEBHOOK_SECRET } }, "work");
    assert.equal(wrongRepo.error.code, -32003);
    const health = async () => (await f.database.query(
      "SELECT status,last_error,last_delivery_at,delivery_revision,renewal_id FROM mcp_chat_event_subscriptions WHERE id=$1", [sub.id])).rows[0]!;
    let renewed: Awaited<ReturnType<typeof health>> | undefined;
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: row.name, sourceId: "nonmatching", fields: row.other })), [202, { queued: 0 }]);
    if (row.name === "github.branch") assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,
      { name: row.name, sourceId: "not-created", fields: { ...row.wanted, action: "updated" } })), [202, { queued: 0 }]);
    f.callback.status = 410;
    f.callback.onSend = async () => {
      assert.equal((await f.sub(row.name, row.selected, "github-pinned", "work")).id, sub.id);
      renewed = await health();
      assert.ok(renewed.renewal_id);
    };
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: row.name, sourceId: "old-generation", fields: row.wanted })), [202, { queued: 1 }]);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 1);
    assert.deepEqual(await health(), renewed, "a delayed410 cannot cancel or rewrite the renewed binding");
    assert.equal((await health()).status, "active");
    f.callback.onSend = async () => {};
    assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: row.name, sourceId: "current-generation", fields: row.wanted })), [202, { queued: 1 }]);
    await f.worker.deliver();
    assert.equal((await health()).status, "cancelled", "a current-generation410 still retires the callback");
  });
}

test("both envelope versions give one event the same id, wake payload and detail", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "ACME/Repo" }, "github", "work");
  await f.sub("slack.message.created", { channelId: "C0123456789" }, "slack", "work");
  const workspaceId = f.owner.workspaceId;
  const github = { workspaceId, eventType: "pull_request.opened", deliveryId: "delivery-1",
    payload: { action: "opened", repository: { full_name: "Acme/Repo" }, number: 10,
      pull_request: { number: 10, title: "Change", body: "full body" }, sender: { login: "developer" } } };
  const slack = { workspaceId, connectionId: "slack-A", record: { _webhook: { eventType: "message.created" }, channel: "C0123456789",
    channelName: "support", ts: (f.clock().getTime() / 1000 + 2).toFixed(6), text: "hello", user: "U1" } };
  const pairs = [["github.pull_request", "github", github, githubPullRequestEventFrom(github)!],
    ["slack.message.created", "slack", slack, slackMessageCreatedEventFrom(slack)!]] as const;
  for (const [name, provider, old, event] of pairs) {
    const { summary, ...fields } = event.data;
    const next = eventEnvelope(workspaceId, { name, provider, sourceId: event.sourceId, fields, summary, detail: event.detail,
      occurredAt: event.occurredAt?.toISOString() ?? null, recordRef: { path: `/${provider}/record` } });
    assert.deepEqual(await f.post(next), [202, { queued: 1 }], name);
    assert.deepEqual(await f.post(next), [202, { queued: 0 }], "a retry");
    assert.deepEqual(await f.post({ ...next, deliveryId: "another-route" }), [202, { queued: 0 }], "a second ingress route");
    assert.deepEqual(await f.post({ name, ...old }), [202, { queued: 0 }], "the old shape of the same event");
    await f.worker.deliver();
    const wake = f.callbacks.at(-1)!;
    assert.deepEqual(wake.data, { ...event.data, agent: NAMED });
    assert.ok(!("detail" in wake) && !("recordRef" in wake));
    const read = await f.get(wake.eventId, "work");
    assert.deepEqual(read.detail, event.detail);
    assert.deepEqual(read.recordRef, { path: `/${provider}/record` });
  }
  assert.equal(f.callbacks.length, 2);
});

test("provider events stay with the chat subscribed to their repository and with their workspace", async t => {
  const f = await providerFixture(t);
  await f.name("one", "ChatOne");
  await f.name("two", "ChatTwo");
  await f.sub("github.pull_request", { repo: "acme/one" }, "one", "one");
  await f.sub("github.pull_request", { repo: "acme/two" }, "two", "two");
  const other = { workspace: randomUUID(), organization: randomUUID() };
  await f.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [other.organization]);
  await f.database.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Other', 'other-workspace', 'unused')`, [other.workspace, other.organization]);
  const event = (repo: string, workspaceId = f.owner.workspaceId) => eventEnvelope(workspaceId, {
    sourceId: `github:${repo}`, fields: { ...eventEnvelope("").fields, repo } });
  assert.deepEqual(await f.post(event("acme/one", other.workspace)), [202, { queued: 0 }]);
  assert.deepEqual(await f.post(event("Acme/One")), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(event("acme/three")), [202, { queued: 0 }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => row.path), ["/one"]);
  assert.equal((await f.get(f.callbacks[0]!.eventId, "two")).data, undefined, "the other chat cannot read it");
  assert.deepEqual(await f.post(event("acme/two")), [202, { queued: 1 }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => row.path), ["/one", "/two"]);
});

test("a version 2 event names its workspace by any id that matches exactly one", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "acme/repo" }, "github", "work");
  const post = (workspaceId: string) => f.post(eventEnvelope(workspaceId, { sourceId: `github:${workspaceId}` }));
  const missing = [404, { error: "workspace_not_found" }];
  assert.deepEqual(await post("rw_0a1b2c3d"), missing);
  assert.deepEqual(await post(randomUUID()), missing);
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id = 'rw_0a1b2c3d' WHERE id = $1", [f.owner.workspaceId]);
  const own = f.owner.workspaceId;
  for (const id of ["rw_0a1b2c3d", "fake-workspace", own, own.toUpperCase(), `rw_${own}`]) assert.deepEqual(await post(id), [202, { queued: 1 }], id);
  assert.deepEqual(await post(`rw_${randomUUID()}`), missing);
  const same = (workspaceId: string) => f.post(eventEnvelope(workspaceId, { sourceId: "github:same" }));
  assert.deepEqual([await same("rw_0a1b2c3d"), await same(own)], [[202, { queued: 1 }], [202, { queued: 0 }]], "one event under either id");
  const organization = randomUUID();
  await f.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [organization]);
  await f.database.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Other', 'rw_0a1b2c3d', 'unused')`, [randomUUID(), organization]);
  assert.deepEqual(await post("rw_0a1b2c3d"), missing, "an ambiguous id reaches neither workspace");
});

test("version 2 refuses unknown events with their own code, and bad envelopes, but not another catalogue version", async t => {
  const f = await providerFixture(t);
  const id = f.owner.workspaceId;
  assert.deepEqual(await f.post(eventEnvelope(id, { name: "acme.widget", provider: "acme" })), [409, { error: "unknown_event" }]);
  assert.deepEqual(await f.post(eventEnvelope(id, { catalogVersion: "newer", addedLater: true })), [202, { queued: 0 }]);
  assert.deepEqual(await f.post(eventEnvelope(id, { name: "github.branch" })), [202, { queued: 0 }]);
  assert.equal(MCP_EVENT_REGISTRY.list().length, 11);
  for (const { name, providerId } of MCP_EVENT_REGISTRY.list())
    assert.deepEqual(await f.post(eventEnvelope(id, { name, provider: providerId, catalogVersion: MCP_EVENT_REGISTRY.catalogVersion })), [202, { queued: 0 }], name);
  const fields = eventEnvelope(id).fields;
  for (const over of [{ version: 3 }, { version: null }, { provider: "slack" }, { sourceId: "" }, { occurredAt: "yesterday" }, { occurredAt: undefined },
    { catalogVersion: undefined }, { summary: undefined }, { workspaceId: "a\0b" }, { fields: { ...fields, agent: "someone" } },
    { fields: { ...fields, summary: "x" } }, { fields: { ...fields, text: "x" } }, { fields: { ...fields, nested: { a: 1 } } }, { fields: { ...fields, list: ["a", 1] } }, { fields: { ...fields, list: [["a"]] } }]) {
    assert.deepEqual(await f.post(eventEnvelope(id, over)), [400, { error: "invalid_request" }], JSON.stringify(over));
  }
  const deep = JSON.stringify(eventEnvelope(id, { detail: { nested: 0 } })).replace('"nested":0', `"nested":${"[".repeat(100_000)}${"]".repeat(100_000)}`);
  assert.equal((await acceptProviderEnvelope(f.database, deep, f.clock())).status, 400, "nesting that would overflow the stack");
  const keys = (count: number) => Object.fromEntries(Array.from({ length: count }, (_, index) => [`f${index}`, 1]));
  const strings = (count: number, value: string) => Object.fromEntries(Array.from({ length: count }, (_, index) => [`f${index}`, value]));
  assert.equal((await f.post(eventEnvelope(id, { fields: keys(32) })))[0], 202);
  assert.equal((await f.post(eventEnvelope(id, { fields: strings(7, "é".repeat(512)) })))[0], 202);
  assert.equal((await f.post(eventEnvelope(id, { fields: { list: Array(128).fill("x") }, detail: { text: "x".repeat(65_000) } })))[0], 202);
  for (const [over, limit] of [[{ fields: { list: Array(129).fill("x") } }, "fields: 128 items per list"],
    [{ fields: { list: ["é".repeat(129)] } }, "fields: 256 bytes per list item"], [{ fields: keys(33) }, "fields: 32 keys"], [{ fields: { repo: "é".repeat(513) } }, "fields: 1024 bytes per string"],
    [{ fields: strings(8, "x".repeat(1024)) }, "fields: 8192 bytes"], [{ detail: { text: "x".repeat(64 * 1024) } }, "detail: 65536 bytes"]] as const) {
    assert.deepEqual(await f.post(eventEnvelope(id, over)), [413, { error: "event_too_large", limit }]);
  }
});

test("issue events carry their labels as a list", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const { id } = await f.sub("github.pull_request", { repo: "acme/repo" }, "issues", "work");
  // Store the exact filter fixture; public subscription routing has separate coverage.
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET event_name = 'github.issue', arguments = $2 WHERE id = $1",
    [id, { repo: "acme/repo", labels: ["bug", "urgent"] }]);
  const post = (source: string, labels: string[], label: string | null = null) => f.post(eventEnvelope(f.owner.workspaceId, { name: "github.issue",
    sourceId: source, fields: { repo: "Acme/Repo", issueNumber: 4, event: "issues", action: "labeled", labels, label } }));
  assert.deepEqual(await post("other", ["docs"]), [202, { queued: 0 }]);
  assert.deepEqual(await post("any", ["docs", "Bug"]), [202, { queued: 1 }]);
  assert.deepEqual(await post("removed", [], "Urgent"), [202, { queued: 1 }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => (row.data as unknown as { labels: string[] }).labels).sort(), [[], ["docs", "Bug"]]);
});

test("an issue with up to 128 labels is delivered whole, and one with more is refused", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const { id } = await f.sub("github.pull_request", { repo: "acme/repo" }, "issues", "work");
  // Matches only the last label, so a shortened list would not be delivered.
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET event_name = 'github.issue', arguments = $2 WHERE id = $1",
    [id, { repo: "acme/repo", labels: ["last"] }]);
  const post = (count: number) => f.post(eventEnvelope(f.owner.workspaceId, { name: "github.issue", sourceId: `labels-${count}`, fields: {
    repo: "Acme/Repo", issueNumber: 4, event: "issues", action: "labeled", labels: [...Array.from({ length: count - 1 }, (_, index) => `label-${index}`), "last"] } }));
  for (const count of [64, 65, 100, 128]) assert.deepEqual(await post(count), [202, { queued: 1 }], `${count} labels`);
  assert.deepEqual(await post(129), [413, { error: "event_too_large", limit: "fields: 128 items per list" }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => (row.data as unknown as { labels: string[] }).labels.length).sort((a, b) => a - b), [64, 65, 100, 128]);
});

test("a string over 1,024 bytes is left out when no filter reads it, and refused when one does", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "acme/repo" }, "urls", "work");
  const fields = eventEnvelope(f.owner.workspaceId).fields;
  const url = (bytes: number) => "https://example.test/".padEnd(bytes, "x");
  const post = (sourceId: string, over: Record<string, unknown>, more: Record<string, unknown> = {}) => f.post(eventEnvelope(f.owner.workspaceId,
    { sourceId, fields: { ...fields, ...over }, ...more }));
  assert.deepEqual(await post("fits", { url: url(1024) }), [202, { queued: 1 }]);
  assert.deepEqual(await post("long", { url: url(1025) }, { detail: { url: url(1025) }, recordRef: { url: url(1025) } }), [202, { queued: 1 }]);
  await f.worker.deliver();
  const fits = f.callbacks.find(row => !("truncated" in row.data)), long = f.callbacks.find(row => "truncated" in row.data);
  assert.equal((fits!.data as Record<string, unknown>).url, url(1024));
  assert.ok(!("url" in long!.data), "left out, not cut");
  assert.equal((long!.data as Record<string, unknown>).truncated, true);
  const full = await f.get(long!.eventId, "work");
  assert.equal(full.detail.url, url(1025));
  assert.equal(full.recordRef.url, url(1025));
  // `branch` is read by a filter of github.branch and by none of github.pull_request.
  assert.deepEqual(await post("unread", { url: null, branch: "b".repeat(1025) }), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: "github.branch", fields: { ...fields, branch: "b".repeat(1025) } })),
    [413, { error: "event_too_large", limit: "fields: 1024 bytes per string" }]);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId, { name: "acme.widget", provider: "acme", fields: { url: url(1025) } })),
    [409, { error: "unknown_event" }], "an unknown event stays retryable");
  assert.deepEqual(await post("huge", { url: url(9 * 1024) }), [202, { queued: 1 }], "a string that is left out does not count in the total");
  const strings = Object.fromEntries(Array.from({ length: 7 }, (_, index) => [`f${index}`, "x".repeat(1024)]));
  const rest = (bytes: number) => {
    const kept = { ...fields, ...strings, pad: "" };
    return { ...kept, pad: "x".repeat(bytes - JSON.stringify(kept).length), long: url(1025) };
  };
  assert.deepEqual(await post("full", rest(8 * 1024)), [202, { queued: 1 }]);
  assert.deepEqual(await post("over", rest(8 * 1024 + 1)), [413, { error: "event_too_large", limit: "fields: 8192 bytes" }], "the total covers what remains");
});

test("the root truncated marker reaches the chat without using up a field", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "acme/repo" }, "marker", "work");
  const fields = eventEnvelope(f.owner.workspaceId).fields;
  const post = (sourceId: string, over: Record<string, unknown>) => f.post(eventEnvelope(f.owner.workspaceId, { sourceId, summary: sourceId, ...over }));
  const full = { ...fields, ...Object.fromEntries(Array.from({ length: 32 - Object.keys(fields).length }, (_, index) => [`f${index}`, 1])) };
  assert.equal(Object.keys(full).length, 32);
  assert.deepEqual(await post("marked", { truncated: true, fields: full }), [202, { queued: 1 }]);
  assert.deepEqual(await post("plain", { detail: { truncated: true } }), [202, { queued: 1 }]);
  assert.deepEqual(await post("false", { truncated: false }), [202, { queued: 1 }]);
  // A repeat may still add a field up to the 32nd when the stored event carries the marker.
  const { f0: _f0, ...fewer } = full as Record<string, unknown>;
  assert.deepEqual(await post("repeat", { truncated: true, fields: fewer }), [202, { queued: 1 }]);
  assert.deepEqual(await post("repeat", { truncated: true, fields: full }), [202, { queued: 0 }]);
  for (const over of [{ fields: { ...fields, truncated: true } }, { truncated: "yes" }]) assert.deepEqual(await post("refused", over), [400, { error: "invalid_request" }]);
  await f.worker.deliver();
  const data = (summary: string) => f.callbacks.map(row => row.data as Record<string, unknown>).find(row => row.summary === summary)!;
  assert.equal(data("marked").truncated, true);
  assert.equal(data("repeat").f0, 1);
  for (const summary of ["plain", "false"]) assert.ok(!("truncated" in data(summary)), summary);
});

test("a summary cut to 200 characters sets the truncated marker", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "acme/repo" }, "summary", "work");
  for (const length of [200, 201]) assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,
    { sourceId: `summary-${length}`, summary: "s".repeat(length) })), [202, { queued: 1 }]);
  await f.worker.deliver();
  const data = f.callbacks.map(row => row.data as Record<string, unknown>);
  assert.equal(data.length, 2);
  assert.ok(!("truncated" in data.find(row => row.summary === "s".repeat(200))!), "200 characters fit");
  assert.equal(data.find(row => row.summary === `${"s".repeat(199)}…`)!.truncated, true, "201 are cut and marked");
});

test("an unknown event over a limit that no filter rule can change is refused at once, not retried", async t => {
  const f = await providerFixture(t);
  const unknown = (over: Record<string, unknown>) => f.post(eventEnvelope(f.owner.workspaceId, { name: "acme.widget", provider: "acme", ...over }));
  const many = (count: number, value: unknown) => Object.fromEntries(Array.from({ length: count }, (_, index) => [`f${index}`, value]));
  assert.equal((await unknown({ detail: { text: "x".repeat(1024 * 1024) } }))[0], 413, "the whole body");
  for (const [over, limit] of [[{ detail: { text: "x".repeat(64 * 1024) } }, "detail: 65536 bytes"], [{ fields: many(8, "x".repeat(1024)) }, "fields: 8192 bytes"],
    [{ fields: many(33, 1) }, "fields: 32 keys"], [{ fields: { list: Array(129).fill("x") } }, "fields: 128 items per list"],
    [{ fields: { list: ["x".repeat(257)] } }, "fields: 256 bytes per list item"]] as const) {
    assert.deepEqual(await unknown(over), [413, { error: "event_too_large", limit }]);
  }
  assert.deepEqual(await unknown({ fields: { nested: {} } }), [400, { error: "invalid_request" }]);
});

test("a provider this server has no code for is delivered from catalogue data alone", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const sub = await f.sub("github.pull_request", { repo: "acme/repo" }, "widget", "work");
  // Subscribe parsing is not catalogue-driven yet, so store what it would.
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET event_name = 'acme.widget', arguments = $2 WHERE id = $1",
    [sub.id, { shelf: "top" }]);
  const catalog = { version: "test", events: [{ name: "acme.widget", providerId: "acme",
    filters: [{ argument: "shelf", fields: ["shelf"], normalize: ["lowercase" as const], required: true as const }] }] };
  const post = (shelf: string) => acceptProviderEnvelope(f.database, JSON.stringify(eventEnvelope(f.owner.workspaceId,
    { name: "acme.widget", provider: "acme", sourceId: `acme:${shelf}`, fields: { shelf }, summary: "Moved\0",
      detail: { "Shelf\0 name": "a\0b" } })), f.clock(), f.shepherds, catalog);
  assert.deepEqual(await post("bottom"), { status: 202, body: { queued: 0 } });
  assert.deepEqual(await post("Top"), { status: 202, body: { queued: 1 } });
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => [row.name, row.data]), [["acme.widget", { shelf: "Top", summary: "Moved\uFFFD", agent: NAMED }]]);
  assert.deepEqual((await f.get(f.callbacks[0]!.eventId, "work")).detail, { "Shelf\uFFFD name": "a\uFFFDb" });
});

test("a version 2 event cannot get round a shepherd assignment", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("github.pull_request", { repo: "acme/repo" }, "repo", "work");
  await f.sub("github.pull_request", { repo: "acme/other" }, "other", "work");
  await f.sub("slack.message.created", { channelId: "C0123456789" }, "slack", "work");
  await f.name("free", "OtherChat");
  await f.sub("github.pull_request", { repo: "acme/other" }, "free", "free");
  const pr = (repo: string, source: string, more: Record<string, unknown> = {}) => f.post(eventEnvelope(f.owner.workspaceId,
    { sourceId: source, fields: { repo, pullNumber: 7, event: "pull_request", action: "opened", messageId: source, ...more } }));
  const slack = (source: string) => f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId: source,
    fields: { channel: "C0123456789", messageId: source } }));
  const queued = (count: number) => [202, { queued: count }];
  assert.deepEqual([await pr("acme/other", "before"), await slack("slack-before")], [queued(2), queued(1)]);
  const { rows: [pin] } = await f.database.query<{ identityId: string; participantId: string; agentId: string }>(`SELECT i.id AS "identityId",
    i.participant_id AS "participantId", p.agent_remote_id AS "agentId" FROM mcp_chat_identities i
    JOIN hosted_relay_participants p ON p.id = i.participant_id WHERE i.grant_id = $1 AND p.agent_name = $2`, [f.owner.grantId, NAMED]);
  f.shepherds.push(...parseShepherds(JSON.stringify([{ ...pin, grantId: f.owner.grantId, userId: f.owner.userId,
    workspaceId: f.owner.workspaceId, agentName: NAMED, repo: "acme/repo", repoId: "42" }])));
  assert.deepEqual(await pr("Acme/Repo", "mine"), queued(1));
  assert.deepEqual([await pr("acme/other", "after"), await slack("slack-after")], [queued(1), queued(0)], "only the unassigned chat gets the other repository");
  assert.deepEqual(await pr("acme/other", "mine", { leaked: "other repository" }), queued(1), "another repository's repeat reaches only the unassigned chat");
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => `${row.path} ${row.data.messageId}`).sort(), ["/free after", "/free before", "/free mine", "/repo mine"],
    "events queued before the assignment are not sent either");
  assert.ok(!("leaked" in f.callbacks.find(row => row.path === "/repo")!.data), "nor merged into the event it has");
});

test("an assigned chat in an rw_ workspace gets only its repository and approved Slack channels", async t => {
  const f = await providerFixture(t);
  const [listed, unlisted] = ["C0123456789", "C9999999999"];
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id = 'rw_0a1b2c3d' WHERE id = $1", [f.owner.workspaceId]);
  await f.name("work");
  // Subscribed before the assignment, so ingest has to refuse them itself.
  for (const repo of ["acme/repo", "acme/other"]) await f.sub("github.pull_request", { repo }, repo.slice(5), "work");
  for (const channelId of [listed, unlisted]) await f.sub("slack.message.created", { channelId }, channelId, "work");
  const { rows: [pin] } = await f.database.query<{ identityId: string; participantId: string; agentId: string }>(`SELECT i.id AS "identityId",
    i.participant_id AS "participantId", p.agent_remote_id AS "agentId" FROM mcp_chat_identities i
    JOIN hosted_relay_participants p ON p.id = i.participant_id WHERE i.grant_id = $1`, [f.owner.grantId]);
  const [binding] = parseShepherds(JSON.stringify([{ ...pin, grantId: f.owner.grantId, userId: f.owner.userId,
    workspaceId: f.owner.workspaceId, agentName: NAMED, repo: "acme/repo", repoId: "42" }]));
  f.shepherds.push(binding!);

  const pr = (repo: string, source: string) => f.post(eventEnvelope("rw_0a1b2c3d",
    { sourceId: source, fields: { repo, pullNumber: 7, event: "pull_request", action: "opened", messageId: source } }));
  const slack = (channel: string, source: string) => f.post(eventEnvelope("rw_0a1b2c3d", { name: "slack.message.created", provider: "slack",
    sourceId: source, fields: { channel, messageId: source } }));
  const subscribe = async (name: string, args: Record<string, unknown>) => (await f.requestRpc("events/subscribe",
    { name, arguments: args, delivery: { url: "https://connectors.api.openai.com/new", secret: WEBHOOK_SECRET } }, "work")).error?.message;
  const queued = (count: number) => [202, { queued: count }];
  const outside = "This source is outside this shepherd assignment.";

  assert.deepEqual([await pr("acme/repo", "repo"), await pr("acme/other", "other-repo")], [queued(1), queued(0)]);
  assert.deepEqual(await slack(listed, "no-channels"), queued(0), "an empty allowlist allows no channel");
  assert.equal(await subscribe("slack.message.created", { channelId: listed }), outside);
  assert.equal(await subscribe("github.pull_request", { repo: "acme/other" }), outside);
  assert.equal(await subscribe("github.pull_request", { repo: "acme/repo" }), undefined);

  binding!.slackChannelIds.push(listed);
  assert.deepEqual([await slack(listed, "listed"), await slack(unlisted, "unlisted")], [queued(1), queued(0)]);
  assert.equal(await subscribe("slack.message.created", { channelId: listed }), undefined);
  assert.equal(await subscribe("slack.message.created", { channelId: unlisted }), outside);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => row.data.messageId).sort(), ["listed", "repo"]);

  // Narrowing the assignment also stops what is already queued.
  f.callbacks.length = 0;
  f.advance();
  assert.deepEqual([await pr("acme/repo", "repo-late"), await slack(listed, "slack-late")], [queued(2), queued(2)]);
  binding!.repo = "acme/other";
  binding!.slackChannelIds.length = 0;
  await f.worker.deliver();
  assert.deepEqual(f.callbacks, []);

  assert.equal((await f.post({ ...eventEnvelope("rw_0a1b2c3d"), fields: "no" }))[0], 400);
  assert.deepEqual(await f.post(eventEnvelope("rw_ffffffff")), [404, { error: "workspace_not_found" }]);
});

test("a repeat merges into the stored event, and a Slack mention wakes each subscription once in either order", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  await f.sub("slack.message.created", { channelId: "C0123456789" }, "all", "work");
  // Subscribe parsing does not take the mention filter yet, so store what it would.
  const mentionSub = async (path: string, session: string) => {
    const { id } = await f.sub("slack.message.created", { channelId: "C0123456789" }, path, session);
    await f.database.query("UPDATE mcp_chat_event_subscriptions SET arguments = $2 WHERE id = $1", [id, { channel: "c0123456789", mention: true }]);
  };
  await mentionSub("mention", "work");
  await f.name("other", "OtherChat");
  await mentionSub("only", "other");
  const copy = (post: string, mention: boolean, more: Record<string, unknown> = {}) => f.post(eventEnvelope(f.owner.workspaceId, {
    name: "slack.message.created", provider: "slack", sourceId: `slack:${post}`, deliveryId: `${post}-${mention}`, summary: `copy ${mention}`,
    fields: { channel: "C0123456789", messageId: post, mention, ...more } }));
  const queued = (count: number) => [202, { queued: count }];
  assert.deepEqual([await copy("a", false), await copy("a", true, { messageId: "changed", added: 1 }), await copy("a", true), await copy("a", false)],
    [queued(1), queued(2), queued(0), queued(0)]);
  assert.deepEqual([await copy("b", true), await copy("b", false)], [queued(3), queued(0)]);
  const full = Object.fromEntries(Array.from({ length: 29 }, (_, index) => [`f${index}`, 1]));
  assert.deepEqual([await copy("c", false, full), await copy("c", true, { extra: 1 })], [queued(1), queued(2)], "a full event can still be raised");
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => `${row.data.messageId} ${row.path}`).sort(),
    ["a /all", "a /mention", "b /all", "b /mention", "b /only", "c /all", "c /mention", "c /only", "changed /only"], "a chat that stored no earlier copy keeps the one it matched");
  const data = f.callbacks.filter(row => row.path === "/mention").map(row => row.data as unknown as Record<string, unknown>)
    .sort((left, right) => String(left.messageId).localeCompare(String(right.messageId)));
  assert.deepEqual(data, [
    { channel: "C0123456789", messageId: "a", mention: true, added: 1, summary: "copy false", agent: NAMED },
    { channel: "C0123456789", messageId: "b", mention: true, summary: "copy true", agent: NAMED },
    { channel: "C0123456789", messageId: "c", mention: true, ...full, summary: "copy false", agent: NAMED, truncated: true },
  ], "new keys are added up to the field limit, or marked as left out, and mention is raised, never lowered; nothing else changes");
});

test("a connection filter uses this server's connection, found by the provider's account", async t => {
  const f = await providerFixture(t);
  await f.name("work");
  const connection = randomUUID();
  await f.database.query(`INSERT INTO integration_connections (id, workspace_id, provider, auth_mode, status, credentials_ciphertext, account_id)
    VALUES ($1, $2, 'slack', 'oauth2', 'ready', 'v2.unused', 'T0123456')`, [connection, f.owner.workspaceId]);
  const args = { channelId: "C0123456789" };
  await f.sub("slack.message.created", args, "any", "work");
  await f.sub("slack.message.created", { ...args, connectionId: connection }, "mine", "work");
  for (const connectionId of [randomUUID(), "publisher-id"]) {
    const refused = await f.requestRpc("events/subscribe", { name: "slack.message.created", arguments: { ...args, connectionId },
      delivery: { url: "https://connectors.api.openai.com/unknown", secret: WEBHOOK_SECRET } }, "work");
    assert.equal(refused.error?.message, "arguments.connectionId is not a connected account in this workspace.");
  }
  const post = (source: string, over: Record<string, unknown>) => f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack",
    sourceId: source, connectionId: connection, fields: { channel: "C0123456789", messageId: source, connectionId: connection }, ...over }));
  assert.deepEqual(await post("none", {}), [202, { queued: 1 }], "the envelope's own connection id is never compared");
  assert.deepEqual(await post("other", { providerAccountId: "T9999999" }), [202, { queued: 1 }]);
  assert.deepEqual(await post("mine", { providerAccountId: "T0123456", connectionId: "publisher-id" }), [202, { queued: 2 }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => [row.data.messageId, row.path, (row.data as unknown as { connectionId: string | null }).connectionId]).sort(),
    [["mine", "/any", connection], ["mine", "/mine", connection], ["none", "/any", null], ["other", "/any", null]]);
});

test("a Slack subscription takes a channel ID and refuses a name, but one stored by name can be cancelled", async t => {
  const f = await providerFixture(t);
  const subscribe = async (args: Record<string, unknown>) => (await f.requestRpc("events/subscribe", { name: "slack.message.created", arguments: args,
    delivery: { url: "https://connectors.api.openai.com/slack", secret: WEBHOOK_SECRET } })).error?.message;
  for (const args of [{ channel: "#support" }, { channelId: "general" }, { channel: "cat-pictures" }, { channelId: "general1" }, { channel: "design2024" }, { channelId: "c0123456789" }]) assert.match(await subscribe(args), /channel names are not supported/);
  assert.match(await subscribe({}), /channelId is required/);
  assert.match(await subscribe({ channelId: "C0123456789", channel: "C9999999999" }), /different channels/);
  for (const args of [{ channelId: "CABCDEFGH" }, { channel: "#C0123456789" }]) assert.equal(await subscribe(args), undefined);
  const { id } = (await f.rpc("events/subscribe", { name: "slack.message.created", arguments: { channelId: "C0000000001" },
    delivery: { url: "https://connectors.api.openai.com/slack", secret: WEBHOOK_SECRET } }));
  const url = "https://connectors.api.openai.com/slack";
  const byName = `sub_${hashSecret(JSON.stringify([f.owner.grantId, hashSecret(url), "slack.message.created", { channel: "support" }])).slice(0, 32)}`;
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET id = $2, arguments = $3 WHERE id = $1", [id, byName, { channel: "support" }]);
  const mine = async () => (await f.tool("relay_events_status")).subscriptions.map((sub: { id: string; status?: string }) => [sub.id, sub.status]);
  const letters = (await f.rpc("events/subscribe", { name: "slack.message.created", arguments: { channelId: "CABCDEFGH" },
    delivery: { url, secret: WEBHOOK_SECRET } })).id;
  const listed = Object.fromEntries(await mine());
  assert.equal(listed[byName], "needs_renewal");
  assert.ok(letters in listed && listed[letters] === undefined, "an ID without digits is not taken for a name");
  const warned: unknown[] = [];
  t.mock.method(console, "warn", (_message: string, data: unknown) => warned.push(data));
  await f.worker.reportNameSubscriptions();
  assert.deepEqual(warned, [{ subscription: byName }]);
  const post = (source: string) => f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId: source,
    fields: { channel: "C7777777777", channelName: "support", messageId: source } }));
  assert.deepEqual(await post("before"), [202, { queued: 0 }]);
  assert.equal(await subscribe({ channelId: "C7777777777" }), undefined);
  assert.deepEqual(await post("after"), [202, { queued: 1 }], "subscribing again by ID wakes");
  await f.rpc("events/unsubscribe", { name: "slack.message.created", arguments: { channel: "#Support" }, delivery: { url } });
  assert.equal((await f.status(byName)).status, "cancelled");
});
