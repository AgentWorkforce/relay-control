import assert from "node:assert/strict";
import test from "node:test";
import { loadSpawnMemoryPolicy } from "../src/config.js";
import type { RelaySpawnTarget } from "../src/messaging/relaycast.js";
import { harnessUsage, MAX_USAGE_WINDOWS, rankTargets, spawnPlacement } from "../src/mcp/spawn-placement/index.js";

const NOW = new Date("2026-12-01T12:00:00.000Z");
const FUTURE = "2026-12-02T02:00:00Z";
const PAST = "2026-12-01T11:00:00Z";
function reading(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { observed_at: "2026-12-01T11:59:00Z", source: "claude-oauth-usage", account: "acct_1", plan: "max",
    used_percent: 100, exhausted: true, limited_until: FUTURE,
    windows: [{ window: "five_hour", used_percent: 12, resets_at: "2026-12-01T15:00:00Z", window_minutes: 300 },
      { window: "weekly", used_percent: 100, resets_at: FUTURE }], ...overrides };
}
function node(id: string, usage: Record<string, Record<string, unknown>> = {}, harnesses = ["claude", "codex"]): RelaySpawnTarget {
  const raw = { capabilities: harnesses.map(harness => ({ name: `spawn:${harness}`,
    metadata: { configured: { node_kind: "desktop" }, live: { ...(usage[harness] ? { usage: usage[harness] } : {}) } } })) };
  return { id, name: id, live: true, handlersLive: true, capabilities: harnesses.map(harness => `spawn:${harness}`),
    activeAgents: 0, reservedAgents: 0, maxAgents: 0, stale: false, raw };
}
const owners = (...ids: string[]) => new Map(ids.map(id => [id, { userId: "me", name: "Me" }]));
function rank(targets: RelaySpawnTarget[], harness: string | null, mode = "observe") {
  return rankTargets(targets, owners(...targets.map(item => item.id)), "me",
    { policy: loadSpawnMemoryPolicy({ SELFHOST_SPAWN_MEMORY_POLICY: mode }), now: NOW, harness });
}

test("usage parser keeps only the bounded fields, per capability", () => {
  assert.deepEqual(harnessUsage(reading()), {
    used_percent: 100, exhausted: true, limited_until: FUTURE, plan: "max", observed_at: "2026-12-01T11:59:00Z",
    windows: [{ window: "five_hour", used_percent: 12, resets_at: "2026-12-01T15:00:00Z" },
      { window: "weekly", used_percent: 100, resets_at: FUTURE }],
  });
  const six = Array.from({ length: MAX_USAGE_WINDOWS }, (_, index) => ({ window: ` w${index} `, used_percent: 1, resets_at: null }));
  const fine = harnessUsage(reading({ used_percent: 1, exhausted: false, limited_until: null, plan: undefined, windows: six }))!;
  assert.equal(fine.windows.length, MAX_USAGE_WINDOWS);
  assert.equal(fine.windows[0]!.window, "w0");
  assert.equal("plan" in fine, false);
  assert.equal(harnessUsage(reading({ limited_until: null }))!.limited_until, null);
  assert.equal(harnessUsage(reading({ plan: null }))!.plan, undefined);
  // One object per spawn:<harness> capability (relay-node wire.rs), not a map keyed by harness.
  const placement = spawnPlacement({ capabilities: [
    { name: "spawn:claude", metadata: { live: { usage: reading() } } },
    { name: "spawn:codex", metadata: { live: { usage: reading({ exhausted: false }) } } },
    { name: "spawn:grok", metadata: { live: { usage: { grok: reading() } } } },
    { name: "release", metadata: { live: { usage: reading() } } },
  ] });
  assert.deepEqual(Object.keys(placement.usage), ["claude"]);
  assert.deepEqual(spawnPlacement({ capabilities: [{ name: "spawn:claude" }] }).usage, {});
});

test("usage parser drops the whole harness entry on any bad field and never throws", () => {
  const window = (overrides: Record<string, unknown>) => reading({ windows: [{ window: "weekly", used_percent: 100, resets_at: FUTURE, ...overrides }] });
  const inherited = Object.create({ used_percent: 100, exhausted: true }) as Record<string, unknown>;
  Object.assign(inherited, { observed_at: "2026-12-01T11:59:00Z", windows: [{ window: "weekly", used_percent: 100 }] });
  const cases: Record<string, unknown> = {
    null: null, string: "full", array: [], number: 7, inherited,
    over100: reading({ used_percent: 101 }), negative: reading({ used_percent: -1 }), stringPercent: reading({ used_percent: "50" }),
    nan: reading({ used_percent: Number.NaN }), infinite: reading({ used_percent: Infinity }),
    exhaustedString: reading({ exhausted: "true" }), exhaustedBelow100: reading({ used_percent: 99.9 }),
    notExhaustedAt100: reading({ exhausted: false, limited_until: null }),
    limitedNotExhausted: reading({ used_percent: 50, exhausted: false }),
    observedMissing: reading({ observed_at: undefined }), observedWords: reading({ observed_at: "yesterday" }),
    observedMillis: reading({ observed_at: "2026-12-01T11:59:00.000Z" }), observedOffset: reading({ observed_at: "2026-12-01T11:59:00+00:00" }),
    observedNotADate: reading({ observed_at: "2026-02-30T00:00:00Z" }), limitedBad: reading({ limited_until: "soon" }),
    planBlank: reading({ plan: "   " }), planLong: reading({ plan: "x".repeat(65) }), planControl: reading({ plan: "max\u0007" }),
    planNumber: reading({ plan: 5 }), windowsString: reading({ windows: "weekly" }), windowsEmpty: reading({ windows: [] }),
    windowsMissing: reading({ windows: undefined }),
    windowsSeven: reading({ windows: Array.from({ length: MAX_USAGE_WINDOWS + 1 }, () => ({ window: "w", used_percent: 100 })) }),
    windowNull: reading({ windows: [null] }), windowBlank: window({ window: " " }), windowLong: window({ window: "x".repeat(65) }),
    windowPercent: window({ used_percent: 200 }), windowReset: window({ resets_at: "2026-12-02 02:00:00" }),
  };
  for (const [name, bad] of Object.entries(cases)) assert.equal(harnessUsage(bad), null, name);
  assert.deepEqual(harnessUsage(window({ window: "x".repeat(64) }))!.windows[0]!.window, "x".repeat(64));
});

test("an exhausted login with a future reset is not admissible for its harness and ranks last", () => {
  for (const mode of ["off", "observe", "rank", "enforce"]) {
    const ranking = rank([node("limited", { claude: reading() }), node("free"), node("other")], "claude", mode);
    assert.deepEqual(ranking.targets.map(item => item.target_node), ["free", "other", "limited"], mode);
    const limited = ranking.targets[2]!;
    assert.equal(limited.admissible, false, mode);
    assert.match(limited.why, /Its claude subscription is used up until 2026-12-02T02:00:00Z\.$/, mode);
    assert.equal(ranking.ranked.at(-1)!.admissible, false, mode);
    assert.equal(limited.usage!.claude!.exhausted, true, mode);
  }
  // No reset time: limited until a reading says otherwise.
  const open = rank([node("limited", { claude: reading({ limited_until: null }) }), node("free")], "claude");
  assert.deepEqual(open.targets.map(item => [item.target_node, item.admissible]), [["free", true], ["limited", false]]);
});

test("a past limited_until is admissible, and another harness's usage never counts", () => {
  const reset = rank([node("reset", { claude: reading({ limited_until: PAST }) }), node("free")], "claude");
  assert.deepEqual(reset.targets.map(item => [item.target_node, item.admissible]), [["reset", true], ["free", true]]);
  const other = rank([node("codex-out", { codex: reading() }), node("free")], "claude");
  assert.deepEqual(other.targets.map(item => [item.target_node, item.admissible]), [["codex-out", true], ["free", true]]);
  assert.equal(other.targets[0]!.usage!.codex!.exhausted, true);
  assert.doesNotMatch(other.targets[0]!.why, /subscription/);
  // Without a harness nothing is judged.
  const unjudged = rank([node("limited", { claude: reading() }), node("free")], null);
  assert.deepEqual(unjudged.targets.map(item => [item.target_node, item.admissible]), [["limited", true], ["free", true]]);
});

test("no usage: targets and order are unchanged", () => {
  for (const mode of ["off", "observe"]) {
    const ranking = rank([node("a"), node("b")], "claude", mode);
    assert.deepEqual(ranking.targets.map(item => item.target_node), ["a", "b"]);
    for (const item of ranking.targets) {
      assert.equal("usage" in item, false);
      assert.equal(item.why, "Your computer.");
      assert.equal("admissible" in item, mode !== "off");
    }
  }
});
