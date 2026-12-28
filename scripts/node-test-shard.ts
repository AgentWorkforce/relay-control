import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

// Approximate seconds from CI run 51329715847. Sum top-level TAP durations
// per file, round files over 20s to 5s and use the remaining mean for others.
// This is a scheduling hint only. The shell glob supplies the full test set.
const heavy: [number, string[]][] = [
  [125, ["connect"]],
  [110, ["owner-delegates"]],
  [105, ["session-share-egress"]],
  [100, ["chatgpt-events-recovery", "sessions"]],
  [85, ["identity", "mcp-oauth-admission"]],
  [75, ["delegation-release-gates"]],
  [70, ["chatgpt-events-isolation", "password-links-without-email", "session-access-routes"]],
  [65, ["chatgpt-events-subscriptions", "events-shim", "mcp-oauth-token-flow", "mcp",
    "messaging-policy-sync", "messaging", "replicas-failure-paths"]],
  [60, ["shepherd-watch-state"]],
  [55, ["claude-desktop-identities", "codex-desktop-sender", "introspect", "mcp-launch", "session-erasure"]],
  [50, ["chatgpt-events-wake", "desktop-feed", "password-hardening", "replicas-env-mcp"]],
  [45, ["delegation-approval-requests", "session-audience", "session-intel-work-groups"]],
  [40, ["flow-provider-broker"]],
  [35, ["agent-identity-tokens", "chatgpt-events", "cloud-import", "delegation-trust-rule",
    "events-shim-agent-link", "features", "gate-only-hosted-participants", "grok-routines-cloud-copy",
    "person-device-credentials"]],
  [30, ["amp-outbox", "cloud-bridge", "factory-worker", "history-upload-credentials", "organization-teams",
    "setup-key-temporary-passwords", "web-session-device-approval"]],
  [25, ["admin", "agent-wake", "amp", "cursor-cloud-agents", "desktop-enrollment-keys", "flows-broker",
    "guest-access", "introspect-outage-hold", "migrations", "password-signin", "relay-node-self-mint",
    "relaycast-rekey", "slashy-inbox"]],
  [20, ["amp-history", "chatgpt-events-providers", "copilot-desktop-identities", "factory-teardown",
    "gate-only-desktop-identities", "grok-routines", "multi-tenant", "password-lockout",
    "replicas-tombstone-retention", "team-sync-default"]],
];
const weights = new Map<string, number>(heavy.flatMap(([seconds, names]) =>
  names.map(name => [`test/${name}.test.ts`, seconds] as const)));
const weight = (file: string) => weights.get(file) ?? 4;

export function shardArgs(shard: string, files: string[]): string[] {
  const match = /^([1-9]\d*)\/([1-9]\d*)$/.exec(shard);
  if (!match || Number(match[1]) > Number(match[2]) || Number(match[2]) > files.length) {
    throw new Error("Expected a nonempty Node test shard");
  }
  if (new Set(files).size !== files.length || files.some(file => !/^test\/[^/]+\.test\.ts$/.test(file))) {
    throw new Error("Expected unique test/*.test.ts paths");
  }
  const lanes = Array.from({ length: Number(match[2]) }, () => ({ load: 0, files: [] as string[] }));
  // Stable tie breaks independent of runner locale or shell expansion order.
  for (const file of [...files].sort().sort((a, b) => weight(b) - weight(a))) {
    const lane = lanes.reduce((a, b) => a.load <= b.load ? a : b);
    lane.files.push(file);
    lane.load += weight(file);
  }
  // Test-only PGlite uses WebAssembly. Both Node 24.23 and 24.24
  // hit V8 jit_page.has_value crashes across unrelated test processes.
  // Use baseline Wasm compilation in shards, leaving JS optimization intact.
  return ["--liftoff-only", "--import", "tsx", "--test", "--test-concurrency=2", ...lanes[Number(match[1]) - 1]!.files];
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = shardArgs(process.argv[2] ?? "", process.argv.slice(3));
  const result = spawnSync(process.execPath, args, { stdio: "inherit" });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
}
