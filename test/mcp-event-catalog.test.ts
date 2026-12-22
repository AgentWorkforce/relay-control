import assert from "node:assert/strict";
import test from "node:test";
import { catalogEvent, EVENT_CATALOG, matchesEvent, type EventFilterRule } from "../src/mcp/chatgpt-events/event-catalog.js";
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

test("the vendored catalogue equals the published package", async t => {
  const name = "@relayfile/adapter-core/mcp-events";
  const published = await import(name).catch((error: { code?: string }) => {
    if (["ERR_MODULE_NOT_FOUND", "ERR_PACKAGE_PATH_NOT_EXPORTED"].includes(error.code ?? "")) return null;
    throw error;
  }) as { MCP_EVENT_CATALOG: { providerId: string; definition: { name: string }; filters?: unknown }[] } | null;
  if (!published) return t.skip("no published @relayfile/adapter-core carries the catalogue yet (relay-control#587)");
  for (const event of EVENT_CATALOG.events) {
    const entry: { providerId: string; filters?: unknown } | undefined = published.MCP_EVENT_CATALOG.find(candidate => candidate.definition.name === event.name);
    assert.deepEqual({ providerId: entry?.providerId, filters: entry?.filters }, { providerId: event.providerId, filters: event.filters }, event.name);
  }
});
