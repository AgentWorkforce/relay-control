import assert from "node:assert/strict";
import test from "node:test";
import { MCP_EVENT_REGISTRY, projectMcpEventFields } from "@relayfile/mcp-events";
import { PUBLISHED_EVENT_FIXTURES, publishedEnvelope } from "./support/published-mcp-events.js";

const bytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value));
function depth(value: unknown): number {
  return value && typeof value === "object" ? Math.max(0, ...Object.values(value).map(child => 1 + depth(child))) : 0;
}
function assertBounds(wire: Awaited<ReturnType<typeof publishedEnvelope>>["wire"]) {
  assert.ok(bytes(wire.detail) <= 65_536);
  assert.ok(bytes(wire.fields) <= 8_192);
  assert.ok(Object.keys(wire.fields).length <= 32);
  assert.ok(depth(wire) <= 64);
  assert.ok(wire.summary.trim());
  assert.ok(wire.summary.length <= 200);
  for (const [key, value] of Object.entries(wire.fields)) {
    assert.ok(!["agent", "summary", "text", "truncated"].includes(key));
    if (typeof value === "string") assert.ok(Buffer.byteLength(value) <= 1_024);
    if (Array.isArray(value)) {
      assert.ok(value.length <= 128);
      assert.ok(value.every(item => Buffer.byteLength(item) <= 256));
    }
  }
  assert.equal(Buffer.from(JSON.stringify(wire)).toString("utf8"), JSON.stringify(wire));
  // JSON.stringify escapes lone surrogates, so also check the actual string leaves.
  const visit = (value: unknown): void => {
    if (typeof value === "string") assert.equal(Buffer.from(value).toString("utf8"), value);
    else if (value && typeof value === "object") Object.values(value).forEach(visit);
  };
  visit(wire);
  assert.ok(!wire.recordRef?.url || wire.recordRef.url.length <= 4_096);
  assert.ok(!Object.hasOwn(wire, "truncated") || wire.truncated === true);
}

for (const row of PUBLISHED_EVENT_FIXTURES) {
  test(`published output bounds and separate markers: ${row.name}`, async () => {
    for (const text of ['文😀"\\\n'.repeat(30_000), row.name === "slack.message.created" ? " \t\n " : ""]) {
      const { entry, event, wire } = await publishedEnvelope(row.name, row.make(text));
      assertBounds(wire);
      assert.ok(entry.matches(entry.parseFilters(row.args), wire.fields));
      // Presentation evidence for summary/fields is independent of detail-only loss.
      const isolated = entry.projectFields({ ...event.data, summary: "Short" }, { ...event, summaryTruncated: false });
      assert.equal(isolated.truncated, false);
    }
  });
}

test("every published event is covered, with no optional dependency skip", () => {
  assert.deepEqual(PUBLISHED_EVENT_FIXTURES.map(row => row.name).sort(), MCP_EVENT_REGISTRY.list().map(entry => entry.name).sort());
});

test("published workflow fixture reaches the selected name and its 4096-byte omission boundary", async () => {
  const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === "github.workflow_run")!;
  for (const name of ["Fixture workflow name", "", "é".repeat(2048), "é".repeat(2048) + "x"]) {
    const { wire } = await publishedEnvelope(row.name, row.make(name));
    const omitted = Buffer.byteLength(name) > 4096;
    const workflow = wire.detail.workflow as Record<string, unknown>;
    assert.equal(workflow.name, omitted ? null : name, "fixture input must reach the workflow metadata the normalizer selects");
    assert.equal(wire.detail.truncated === true, omitted);
    assert.equal(wire.truncated, undefined, "detail-only omission must not mark the root");
    assertBounds(wire);
  }
});

test("published summary provenance distinguishes 200/201 UTF-16 characters and never splits emoji", async () => {
  const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === "slack.message.created")!;
  for (const [text, cut] of [["s".repeat(200), false], ["s".repeat(201), true], ["s".repeat(199) + "😀", true]] as const) {
    const { event, wire } = await publishedEnvelope(row.name, row.make(text));
    assertBounds(wire);
    assert.equal(event.summaryTruncated === true, cut);
    assert.equal(wire.truncated === true, cut);
    assert.notEqual(wire.detail.truncated, true, "a summary cut must not mark an intact detail");
  }
});

test("published reference projection uses 4096 UTF-16 units, preserves IDs/path and rejects a reserved field", () => {
  const entry = MCP_EVENT_REGISTRY.get("notion.page.updated")!;
  for (const suffix of ["x", "😀"]) for (const length of [4_096, 4_097]) {
    const url = "https://notion.so/" + "x".repeat(length - 18 - suffix.length) + suffix;
    assert.equal(url.length, length);
    const recordRef = { id: "i".repeat(512), path: "/full/path", url };
    const result = entry.projectFields({ pageId: "page" }, { recordRef });
    assert.deepEqual(result.recordRef, { id: recordRef.id, path: recordRef.path, ...(length === 4_096 ? { url } : {}) });
    assert.equal(result.truncated, length === 4_097);
  }
  assert.throws(() => entry.projectFields({ pageId: "page", truncated: true }), { name: "TypeError" });
  assert.throws(() => projectMcpEventFields({ filters: [{ argument: "truncated", fields: ["truncated"] }] }, { truncated: true }), { name: "TypeError" });
  const loss = entry.projectFields({ pageId: "page", note: "é".repeat(513) });
  assert.deepEqual({ ...loss.fields }, { pageId: "page" });
  assert.equal(loss.truncated, true);
});

test("published Notion keeps the full oversized reference URL in detail while omitting it from transport", async () => {
  const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === "notion.page.updated")!;
  const input = row.make("Body");
  const url = "https://notion.so/" + "文😀".repeat(1_500);
  input.payload.url = url;
  const { event, wire } = await publishedEnvelope(row.name, input);
  assertBounds(wire);
  assert.equal(wire.recordRef?.url, undefined);
  assert.equal(wire.recordRef?.id, event.sourceId);
  assert.equal(wire.truncated, true);
  assert.ok(JSON.stringify(wire.detail).includes(url), "full reference remains readable");
});

test("deep Jira ADF produces bounded selected text without altering identity or filter fields", async () => {
  let nested: Record<string, unknown> = { type: "text", text: "Deep note" };
  for (let i = 0; i < 16; i++) nested = { type: "bulletList", content: [{ type: "listItem", content: [nested] }] };
  const doc = { type: "doc", version: 1, content: [nested] };
  for (const name of ["jira.issue", "jira.comment"]) {
    const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === name)!;
    const shallow = await publishedEnvelope(name, row.make("Deep note"));
    const { event, wire } = await publishedEnvelope(name, row.make(doc));
    assertBounds(wire);
    assert.equal(event.sourceId, shallow.event.sourceId);
    assert.equal(event.detail.text, "Deep note");
    assert.equal(event.detail.truncated, true);
    assert.equal(wire.truncated, undefined);
    assert.equal(event.data.issueId, "i");
  }
});

test("published GitHub approvals keep bounded parent context and do not invent review text", async () => {
  const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === "github.pull_request")!;
  const parentBody = "文😀".repeat(25_000);
  for (const body of [null, "", "Looks good"]) {
    const source = row.make(parentBody);
    source.eventType = "pull_request_review.submitted";
    source.payload.action = "submitted";
    source.payload.review = { id: 7, state: "approved", body, html_url: "https://github.com/acme/api/review/7" };
    const { wire } = await publishedEnvelope(row.name, source);
    assertBounds(wire);
    assert.equal(wire.detail.text, body);
    assert.equal(wire.detail.truncated, true);
    assert.equal(wire.truncated, undefined);
    const parent = wire.detail.pullRequest as Record<string, unknown>;
    assert.equal(parent.number, 1);
    assert.equal(parent.url, "https://github.com/acme/api/pull/1");
    assert.ok(String(parent.body).length > 0 && String(parent.body).length < parentBody.length);
    assert.ok(parentBody.startsWith(String(parent.body)));
    assert.equal((wire.detail.review as Record<string, unknown>).id, 7);
  }
});
