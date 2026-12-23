import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import * as published from "@relayfile/mcp-events";
import { parse } from "yaml";
import { catalogEvent, EVENT_CATALOG, exceededDetailLimit, exceededFieldLimit, matchesEvent, omitLongFields, type EventFilterRule } from "../src/mcp/chatgpt-events/event-catalog.js";
import { matchesGitHubPullRequestFilter, parseGitHubPullRequestArguments } from "../src/mcp/chatgpt-events/github-pull-request.js";
import { matchesSlackMessageCreatedFilter, parseSlackMessageCreatedArguments } from "../src/mcp/chatgpt-events/slack-message.js";

const matches = (name: string, args: Record<string, unknown>, fields: Record<string, unknown>) =>
  matchesEvent(catalogEvent(name)!, args, fields);

test("catalogue rules select the same GitHub pull request events as the provider matcher", () => {
  let selected = 0;
  for (const repo of ["ACME/Repo", "https://github.com/acme/other/"])
    for (const pullNumber of [undefined, 1, "2"])
      for (const events of [undefined, ["pull_request"], ["issue_comment", "pull_request_review"]])
        for (const actions of [undefined, ["closed"], ["merged"], ["Opened", "created"]]) {
          const args = parseGitHubPullRequestArguments({ repo, pullNumber, events, actions });
          for (const fieldRepo of ["acme/repo", "Acme/Other", "acme/repo2", null])
            for (const number of [1, 2])
              for (const event of ["pull_request", "issue_comment"])
                for (const action of ["opened", "closed", "merged", "created", null]) {
                  const fields = { repo: fieldRepo, pullNumber: number, event, action, title: "acme/repo", actor: null };
                  const expected = matchesGitHubPullRequestFilter(args, fields);
                  assert.equal(matches("github.pull_request", args, fields), expected, JSON.stringify({ args, fields }));
                  selected += Number(expected);
                }
        }
  assert.ok(selected > 0);
});

test("a merged pull request also counts as closed, but a closed one is not merged", () => {
  const selects = (filter: string, action: string) => matches("github.pull_request", { repo: "acme/repo", actions: [filter] }, { repo: "Acme/Repo", action });
  assert.deepEqual([selects("closed", "merged"), selects("merged", "merged"), selects("closed", "closed"), selects("merged", "closed")],
    [true, true, true, false]);
});

test("catalogue rules select the same Slack messages by channel id as the provider matcher, and none by name", () => {
  let selected = 0;
  const stored = [parseSlackMessageCreatedArguments({ channel: "C0123456789" }), parseSlackMessageCreatedArguments({ channelId: "C0123456789" }), { channel: "c0123456789" },
    { channel: "support", channelId: "c0123456789" }];
  for (const args of stored)
    for (const channel of ["C0123456789", "c0123456789", "C9999999999", ""])
      for (const channelName of ["General", null, undefined]) {
        const fields = { channel, channelName, from: "support" };
        const expected = matchesSlackMessageCreatedFilter(args, fields);
        assert.equal(matches("slack.message.created", args, fields), expected, JSON.stringify({ args, fields }));
        selected += Number(expected);
      }
  assert.equal(selected, 24);
  assert.ok(!matches("slack.message.created", { channel: "support" }, { channel: "C0123456789", channelName: "support" }));
});

// Expected values are what cloud#7199's matchesGitHubIssueFilter returns at d8210525 for the same rows.
const ISSUE = { repo: "Acme/Repo", issueNumber: 4, event: "issues", action: "unlabeled", labels: ["Docs", "UI"], label: "Bug" };
const ISSUE_ROWS: [args: Record<string, unknown>, expected: boolean][] = [
  [{ repo: "acme/repo" }, true], [{ repo: "acme/other" }, false],
  [{ repo: "acme/repo", labels: ["docs"] }, true], [{ repo: "acme/repo", labels: ["docs", "other"] }, true],
  [{ repo: "acme/repo", labels: ["bug"] }, true], [{ repo: "acme/repo", labels: ["other"] }, false],
  [{ repo: "acme/repo", issueNumber: 4, actions: ["unlabeled"] }, true], [{ repo: "acme/repo", issueNumber: 5 }, false],
  [{ repo: "acme/repo", actions: ["opened"], labels: ["docs"] }, false],
];
test("issue rules match any subscribed label, as Cloud does", () => {
  for (const [args, expected] of ISSUE_ROWS) assert.equal(matches("github.issue", args, ISSUE), expected, JSON.stringify(args));
});

test("branch rules follow the adapter declaration", () => {
  const branch = { repo: "acme/repo", branch: "Release/1", action: "created" };
  assert.ok(matches("github.branch", { repo: "acme/repo" }, branch));
  assert.ok(!matches("github.branch", { repo: "acme/repo" }, { ...branch, action: "updated" }), "created only by default");
  assert.ok(matches("github.branch", { repo: "acme/repo", actions: ["updated"] }, { ...branch, action: "updated" }));
  assert.ok(matches("github.branch", { repo: "acme/repo", branchPrefix: "Release/" }, branch));
  assert.ok(!matches("github.branch", { repo: "acme/repo", branchPrefix: "release/" }, branch), "branch names keep their case");
  assert.ok(!matches("github.branch", { repo: "acme/repo", branch: "Release" }, branch));
});

test("a rule never widens a subscription", () => {
  const filters: EventFilterRule[] = [{ argument: "id", fields: ["id"], required: true }, { argument: "kind", fields: ["kind"] }];
  const rules = { filters };
  assert.ok(matchesEvent(rules, { id: 1 }, { id: 1, kind: "a" }));
  assert.ok(!matchesEvent(rules, {}, { id: 1 }), "a required argument is missing");
  assert.ok(!matchesEvent(rules, { id: 1, extra: true }, { id: 1, extra: true }), "no rule covers the argument");
  assert.ok(!matchesEvent(rules, { id: 1, kind: "a" }, { id: 1 }), "the event lacks a filtered field");
  assert.ok(!matchesEvent(rules, { id: "1" }, { id: 1 }), "types differ");
  assert.ok(!matchesEvent(rules, { id: 1, kind: [] }, { id: 1, kind: "a" }), "an empty list selects nothing");
  assert.ok(!matchesEvent({ filters: [{ argument: "toString", fields: ["constructor"], required: true }] }, {}, {}), "inherited keys are not data");
  assert.ok(matchesEvent({ filters, matches: (args, fields) => args.id === fields.other }, { id: 1 }, { other: 1 }), "an entry's own matcher wins");
});

// Written out, not read from the package: moving the pin must fail here until docs, openapi.yaml and publishers agree.
const LIMITS = { fieldKeys: 32, fieldsBytes: 8_192, stringBytes: 1_024, listItems: 128, listItemBytes: 256, detailBytes: 65_536, recordRefUrlChars: 4_096, jsonDepth: 64 };

test("the pinned package has the limits Control enforces and documents", () => {
  assert.deepEqual({ ...published.EVENT_LIMITS }, LIMITS);
  assert.equal(published.MCP_EVENT_SUMMARY_MAX_CHARS, 200);
  const list = (count: number, item = "x") => ({ list: Array(count).fill(item) });
  const keys = (count: number) => Object.fromEntries(Array.from({ length: count }, (_, index) => [`f${index}`, 1]));
  // `{"f0":"…"}`: seven full strings, then one that brings the JSON to `size` bytes.
  const total = (size: number) => {
    const fields: Record<string, string> = { ...Object.fromEntries(Array.from({ length: 7 }, (_, index) => [`f${index}`, "x".repeat(1_024)])), pad: "" };
    return { ...fields, pad: "x".repeat(size - JSON.stringify(fields).length) };
  };
  for (const [fits, over, limit] of [
    [keys(32), keys(33), "fields: 32 keys"], [total(8_192), total(8_193), "fields: 8192 bytes"],
    [{ a: "é".repeat(512) }, { a: "é".repeat(513) }, "fields: 1024 bytes per string"], [list(128), list(129), "fields: 128 items per list"],
    [list(1, "é".repeat(128)), list(1, "é".repeat(129)), "fields: 256 bytes per list item"],
    // Several at once: the first limit named must be the same on both sides.
    [{}, { ...list(129), a: "x".repeat(1_025) }, "fields: 1024 bytes per string"], [{}, { b: ["x".repeat(257)], ...list(129) }, "fields: 128 items per list"],
  ] as const) {
    assert.deepEqual([exceededFieldLimit(fits), published.exceededMcpEventFieldLimit(fits)], [null, null], limit);
    assert.deepEqual([exceededFieldLimit(over), published.exceededMcpEventFieldLimit(over)], [limit, limit]);
  }
  const detail = (size: number) => ({ text: "x".repeat(size - 11) });
  for (const check of [exceededDetailLimit, published.exceededMcpEventDetailLimit])
    assert.deepEqual([check(detail(65_536)), check(detail(65_537))], [null, "detail: 65536 bytes"]);
  const route = parse(readFileSync("openapi.yaml", "utf8")).paths["/internal/v1/mcp/events/provider"].post;
  assert.match(route.description, /depth 64 from root depth zero/);
  const schema = route.requestBody.content["application/json"].schema.oneOf[0].properties;
  assert.equal(schema.recordRef.properties.url.maxLength, 4_096);
  assert.equal(published.EVENT_LIMITS.jsonDepth, 64);
  assert.equal(schema.fields.maxProperties, LIMITS.fieldKeys);
  assert.equal(schema.fields.additionalProperties.oneOf[1].maxItems, LIMITS.listItems);
  assert.match(schema.fields.description, /At most 8 KiB in total, 1024 bytes per string, 128 items per list and 256 bytes per list item\./);
  assert.match(schema.detail.description, /At most 64 KiB\./);
  assert.match(schema.summary.description, /Cut to 200 characters/);
});

test("Control knows every published event, by the published rules", () => {
  assert.equal(EVENT_CATALOG.version, published.MCP_EVENT_CATALOG_VERSION);
  assert.deepEqual(EVENT_CATALOG.events.map(event => event.name), ["github.branch", "github.issue", "github.pull_request", "github.workflow_run", "gitlab.merge_request",
    "jira.comment", "jira.issue", "linear.comment", "linear.issue", "notion.page.updated", "slack.message.created"]);
  for (const entry of published.MCP_EVENT_REGISTRY.list()) {
    const event = catalogEvent(entry.name)!;
    assert.deepEqual([event.providerId, event.filters, event.upgradable], [entry.providerId, entry.filters, entry.upgradable], entry.name);
    // The first value of each argument selects the event, the second does not, on both sides.
    for (const rule of entry.filters) {
      const required = Object.fromEntries(entry.filters.filter(other => other.required).map(other => [other.argument, "same"]));
      const fields = Object.fromEntries(entry.filters.flatMap(other => other.fields.map(field => [field, other.default?.[0] ?? "same"])));
      const value = String(fields[rule.fields[0]!]);
      for (const [wanted, expected] of [[value, true], ["other", false]] as const) {
        const args = { ...required, [rule.argument]: wanted };
        assert.deepEqual([matchesEvent(event, args, fields), entry.matches(args, fields)], [expected, expected], `${entry.name} ${JSON.stringify(args)}`);
      }
    }
    // What the package leaves out of an event is what Control would.
    const long = Object.fromEntries([...entry.filters.flatMap(rule => rule.fields), "url"].map(field => [field, field === "url" ? "x".repeat(1_025) : "same"]));
    const ours = omitLongFields(event, long), theirs = entry.projectFields(long);
    assert.deepEqual([{ ...ours.fields }, ours.truncated], [{ ...theirs.fields }, theirs.truncated], entry.name);
    assert.ok(ours.truncated && !("url" in ours.fields));
  }
});
