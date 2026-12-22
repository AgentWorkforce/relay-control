import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createApp } from "../src/app.js";
import { loadSpawnMemoryPolicy, type SelfhostConfig } from "../src/config.js";
import { NO_FEATURES } from "../src/features.js";
import { migrate } from "../src/migrations.js";
import type { McpContext } from "../src/mcp/context.js";
import { LaunchRetirement } from "../src/mcp/launch-retirement.js";
import { launcherName, ownerHash } from "../src/mcp/relay-participants.js";
import { relaySpawnDeps, relaySpawnService, spawnStore } from "../src/mcp/relay-spawn.js";
import { createRelaycastClient, type RelaycastClient } from "../src/messaging/relaycast.js";
import { readerSessionVisibility, SESSION_VISIBILITY_BATCH, SESSION_VISIBILITY_MAX_REFS } from "../src/mcp/relay-task-visibility.js";
import { taskService } from "../src/mcp/relay-tasks.js";
import { ControlPlaneStore } from "../src/store.js";
import { copilotDesktopSetup, identitiesPath } from "./support/copilot-desktop.js";
import { createRelaycastWorld } from "./support/relaycast-world.js";
import { PGliteDatabase, request } from "./support/harness.js";

/** SELFHOST_FEATURES=launch: the agent launch MCP tools (docs/agent-launch.md). */

async function listen(server: Server): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert(address && typeof address === "object");
  return `http://127.0.0.1:${address.port}`;
}

const PUBLIC_ORIGIN = "https://control.internal.example";
const MCP_PATH = "/api/v1/mcp/shared-sessions";
const FIRST_KEY = "rk_live_first";
const OTHER_KEY = "rk_live_other";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };

function node(id: string, name: string, options: { machine?: string; kind?: "desktop" | "broker" | null; teammates?: boolean; live?: boolean;
  harnesses?: string[]; max?: number; active?: number; memory?: { availableGiB: number; totalGiB: number }; profiles?: boolean;
  fullAccess?: boolean | Record<string, boolean>; defaults?: boolean; usage?: Record<string, Record<string, unknown>> } = {}) {
  const configured: Record<string, unknown> = {};
  if (options.machine) configured.machine = options.machine;
  const fullAccessFor = (harness: string) =>
    typeof options.fullAccess === "object" ? options.fullAccess[harness] : options.fullAccess;
  // A fresh relay-node sample (metadata.live) when the test gives one.
  const live = options.memory ? { live: { observed_at: new Date().toISOString(), resources: { cpus: 8, load_1m: 1,
    memory_available_bytes: options.memory.availableGiB * 1024 ** 3, memory_total_bytes: options.memory.totalGiB * 1024 ** 3 } } } : {};
  if (options.kind !== null) configured.node_kind = options.kind ?? "desktop";
  if (options.teammates !== undefined) configured.teammates = options.teammates;
  return {
    id, name, live: options.live ?? true, handlers_live: options.live ?? true,
    active_agents: options.active ?? 0, max_agents: options.max ?? 0, reserved_agents: 0,
    capabilities: [...(options.harnesses ?? ["codex", "claude"]).map(harness => ({ name: `spawn:${harness}`, metadata: {
      configured: { ...configured, ...(fullAccessFor(harness) === undefined ? {} : { full_access: fullAccessFor(harness) }) },
      ...(options.usage?.[harness] ? { live: { ...live.live, usage: options.usage[harness] } } : live) } })),
      ...(options.profiles ? [{ name: "relay:spawn-approval-profile:v1" }] : []),
      ...(options.defaults ? [{ name: "relay:spawn-approval-default:v1" }] : [])],
    tags: ["repo:acme/app"],
  };
}

/**
 * A sessions Reader for the task tree's visibility check: it mints the
 * person-bound read token and answers a session's metadata only for the
 * sessions in `visible`, attesting the workspace the way the Reader does.
 */
async function sessionReader(t: TestContext, visible: Set<string>) {
  const visibilityChecks: Array<Array<{ source: string; sessionId: string }>> = [];
  /** Visibility requests (counted from 1) answered with a 500. */
  const failing = new Set<number>();
  const mints: number[] = [];
  const upstream = createServer(async (incoming, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of incoming) chunks.push(Buffer.from(chunk));
    const url = new URL(incoming.url!, "http://reader.test");
    if (url.pathname === "/internal/v1/session-read/sessions") {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      mints.push(Date.now());
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({
        sessionId: "reader-session", userId: body.userId, orgId: body.orgId, workspaceId: body.workspaceId,
        audience: body.audience, scopes: ["rth:read"], tokenType: "Bearer", accessToken: `rth_at_read_${"m".repeat(43)}`,
        accessTokenExpiresAt: new Date(Date.now() + 30 * 60_000).toISOString(),
        refreshToken: `rth_rt_read_${"n".repeat(43)}`, refreshTokenExpiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      }));
      return;
    }
    if (url.pathname === "/v1/sessions/visibility" && incoming.method === "POST") {
      // The batched check: only sessions this person may read come back (keys are source:sessionId).
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { workspace: string; sessions: Array<{ source: string; sessionId: string }> };
      visibilityChecks.push(body.sessions);
      if (failing.has(visibilityChecks.length)) {
        response.writeHead(500, { "content-type": "application/json" });
        response.end("{}");
        return;
      }
      response.writeHead(200, { "content-type": "application/json", "x-relayhistory-workspace-id": body.workspace });
      response.end(JSON.stringify({ visible: body.sessions.filter(ref => visible.has(`${ref.source}:${ref.sessionId}`)) }));
      return;
    }
    response.writeHead(404, { "content-type": "application/json" });
    response.end("{}");
  });
  const url = await listen(upstream);
  t.after(() => new Promise<void>((resolve) => { upstream.closeAllConnections(); upstream.close(() => resolve()); }));
  return { url, visibilityChecks, failing, mints };
}

async function setup(t: TestContext, options: { launch?: boolean; env?: Record<string, string>; githubFetch?: typeof fetch;
  readerUrl?: string } = {}) {
  const agents: unknown[] = [];
  /** Live presence rows Relaycast answers at /v1/agents/presence. */
  const presence: Array<Record<string, unknown>> = [];
  const world = createRelaycastWorld(agents);
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    const headers = new Headers(init?.headers);
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url.pathname === "/v1/agents" && (init?.method ?? "GET") === "GET") return json(200, { ok: true, data: agents });
    if (url.pathname === "/v1/agents/presence") return json(200, { ok: true, data: presence });
    const body = typeof init?.body === "string" && init.body ? JSON.parse(init.body) as Record<string, any> : null;
    const handled = await world.handle(init?.method ?? "GET", url.pathname, url.searchParams,
      (headers.get("authorization") ?? "").replace(/^Bearer /, ""), body, headers.get("idempotency-key"));
    return handled ? json(handled.status, handled.body) : json(404, { ok: false, error: { code: "not_found" } });
  }) as typeof fetch;
  const database = new PGliteDatabase();
  await migrate(database);
  const config: SelfhostConfig = {
    databaseUrl: "unused-in-test",
    publicBaseUrl: PUBLIC_ORIGIN,
    relaycastUrl: "http://relaycast.internal",
    relaycastPublicUrl: "https://cast.selfhosted.example",
    relayhistoryUrl: "http://history.invalid",
    relayhistoryPublicUrl: "https://history.selfhosted.test",
    sessionReadApi: { url: "http://history.invalid", publicUrl: "https://history.selfhosted.test", secret: "session-read-secret-session-read-secret-" },
    bootstrapToken: "bootstrap-token-that-is-at-least-32-bytes",
    encryptionKeyring: KEYRING,
    internalServiceToken: "service-token-that-is-at-least-32-bytes",
    oauthRedirectUrl: `${PUBLIC_ORIGIN}/api/v1/integrations/oauth/callback`,
    dashboardUrl: `${PUBLIC_ORIGIN}/`,
    port: 3000,
    host: "127.0.0.1",
    ...(options.env ? { spawnMemoryPolicy: loadSpawnMemoryPolicy(options.env) } : {}),
    ...(options.readerUrl ? { relayhistoryUrl: options.readerUrl, relayhistoryPublicUrl: options.readerUrl,
      sessionReadApi: { url: options.readerUrl, publicUrl: options.readerUrl, secret: "session-read-secret-session-read-secret-", mintReaderKind: true } } : {}),
  };
  const store = new ControlPlaneStore(database, config.encryptionKeyring, 0);
  const features = { ...NO_FEATURES, launch: options.launch ?? true };
  const server = createServer(createApp({ config, store, messagingFetch: fetchImpl, features,
    ...(options.githubFetch ? { taskGithubFetch: options.githubFetch } : {}) }));
  const origin = await listen(server);
  t.after(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await database.close();
  });
  const post = async (path: string, body: Record<string, unknown>, token = config.bootstrapToken) => {
    const response = await fetch(`${origin}${path}`, {
      method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() as Record<string, any> };
  };
  const org = await post("/api/v1/organizations", { name: "Tenant", ownerEmail: "owner@example.test", ownerName: "Owner" });
  assert.equal(org.status, 201);
  const workspace = await post(`/api/v1/organizations/${org.body.id}/workspaces`, {
    name: "Primary", relaycastWorkspaceId: "rc-first", relaycastApiKey: FIRST_KEY,
  });
  assert.equal(workspace.status, 201);
  const other = await post(`/api/v1/organizations/${org.body.id}/workspaces`, {
    name: "Other", relaycastWorkspaceId: "rc-other", relaycastApiKey: OTHER_KEY,
  });
  assert.equal(other.status, 201);
  const ownerId = org.body.owner.id as string;
  /** A CLI login (authMode cli_login) for one person in one workspace. */
  const deviceToken = async (userId: string, onWorkspace: string): Promise<string> => {
    const started = await post("/api/v1/auth/device/start", { client_name: "mcp-test" });
    const approved = await post("/api/v1/auth/device/approve", {
      action: "approve", user_code: started.body.user_code, user_id: userId, workspace_id: onWorkspace,
    });
    assert.equal(approved.status, 200);
    const tokens = await post("/api/v1/auth/device/token", { device_code: started.body.device_code });
    assert.equal(tokens.status, 200);
    return tokens.body.access_token as string;
  };
  const ownerToken = await deviceToken(ownerId, workspace.body.id as string);
  const workspaceId = workspace.body.id as string;
  const orgId = org.body.id as string;
  /** Records a fleet_node_owners claim directly (the claim route is covered by its own tests). */
  const claim = async (nodeId: string, userId = ownerId, relaycastWorkspaceId = "rc-first", onWorkspace = workspaceId) => {
    await database.query(
      `INSERT INTO fleet_node_owners (id, workspace_id, organization_id, relaycast_workspace_id, node_id, node_name, user_id)
       VALUES ($1, $2, $3, $4, $5, $5, $6)`, [randomUUID(), onWorkspace, orgId, relaycastWorkspaceId, nodeId, userId]);
  };
  const setRole = (role: "owner" | "admin" | "member") => database.query(
    "UPDATE organization_memberships SET role = $1 WHERE organization_id = $2 AND user_id = $3", [role, orgId, ownerId]);
  /** Each call is a new MCP session (a new Mcp-Session-Id), as after a client restart. */
  const connect = async (token = ownerToken) => {
    const client = new Client({ name: "mcp-test", version: "1.0.0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${origin}${MCP_PATH}`),
      { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
    t.after(() => client.close());
    return client;
  };
  const del = (path: string) => fetch(`${origin}${path}`, { method: "DELETE", headers: { authorization: `Bearer ${config.bootstrapToken}` } });
  return { presence, origin, ownerToken, post, del, fetchImpl, world, database, workspaceId, otherWorkspaceId: other.body.id as string, orgId, ownerId, claim, setRole, connect, deviceToken };
}

type Env = Awaited<ReturnType<typeof setup>>;
type ToolResult = Awaited<ReturnType<Client["callTool"]>>;
function data(result: ToolResult): Record<string, any> {
  assert.notEqual(result.isError, true, JSON.stringify(result.content));
  return result.structuredContent as Record<string, any>;
}
function errorText(result: ToolResult): string {
  assert.equal(result.isError, true, JSON.stringify(result.content));
  return (result.content as Array<{ text: string }>)[0]!.text;
}
function assertNoSecrets(env: Env, result: unknown): void {
  const text = JSON.stringify(result);
  for (const agent of env.world.agents.values()) assert.equal(text.includes(agent.token), false, agent.name);
  assert.equal(text.includes(FIRST_KEY), false);
  assert.equal(text.includes("at_secret"), false);
}
const LAUNCH_TOOLS = ["get_relay_spawn_status", "list_relay_spawn_targets", "release_relay_agent", "spawn_relay_agent"];
const launch = (target_node: string, extra: Record<string, unknown> = {}) => ({
  name: "reviewer-1", cli: "codex", target_node, task: "Say hello", worker_cwd: "/work/app", idempotency_key: "launch-key-1", ...extra,
});

test("launch off (default): no launch tools, can_launch false, and the group explains how to enable it", async (t) => {
  const env = await setup(t, { launch: false });
  const client = await env.connect();
  const names = (await client.listTools()).tools.map(tool => tool.name);
  for (const name of LAUNCH_TOOLS) assert.equal(names.includes(name), false, name);
  const report = data(await client.callTool({ name: "describe_capabilities", arguments: {} }));
  assert.equal(report.workspace.can_launch, false);
  const group = report.groups.find((item: { id: string }) => item.id === "hosted_launch");
  assert.equal(group.status, "unavailable");
  assert.match(group.how_to_enable, /SELFHOST_FEATURES/);
});

test("launch on: owner sees the tools and can_launch true; a member is refused on every call", async (t) => {
  const env = await setup(t);
  const client = await env.connect();
  const names = (await client.listTools()).tools.map(tool => tool.name);
  for (const name of LAUNCH_TOOLS) assert.ok(names.includes(name), name);
  const report = data(await client.callTool({ name: "describe_capabilities", arguments: {} }));
  assert.equal(report.workspace.can_launch, true);
  assert.equal(report.groups.find((item: { id: string }) => item.id === "hosted_launch").status, "available");

  await env.setRole("admin");
  assert.equal(data(await client.callTool({ name: "describe_capabilities", arguments: {} })).workspace.can_launch, true);

  // Role is reread on every request: demotion takes effect on the next call.
  await env.setRole("member");
  const demoted = data(await client.callTool({ name: "describe_capabilities", arguments: {} }));
  assert.equal(demoted.workspace.can_launch, false);
  assert.equal(demoted.groups.find((item: { id: string }) => item.id === "hosted_launch").status, "restricted");
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  assert.match(errorText(await client.callTool({ name: "list_relay_spawn_targets", arguments: {} })), /owners and admins/);
  assert.match(errorText(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") })), /owners and admins/);
  assert.equal(env.world.bodies.some(body => body.path === "/v1/actions/spawn/invoke"), false);
  assert.equal((await env.database.query("SELECT 1 FROM relay_spawns")).rows.length, 0);
});

test("targets: only this workspace's relay nodes and claims; unclaimed desktops and teammates without opt-in are not allowed", async (t) => {
  const env = await setup(t);
  // A second member of the organization owns one node.
  const otherUser = randomUUID();
  await env.database.query("INSERT INTO users (id, email, name) VALUES ($1, 'mate@example.test', 'Mate')", [otherUser]);
  await env.database.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'member')", [env.orgId, otherUser]);
  env.world.nodes.set(FIRST_KEY, [
    node("mine", "my-desktop"),
    node("mate-closed", "mate-desktop"),
    node("mate-open", "mate-open-desktop", { teammates: true }),
    node("unclaimed", "loose-desktop"),
    node("legacy", "legacy-node", { kind: null }),
    node("broker", "shared-broker", { kind: "broker" }),
    node("asleep", "asleep-desktop", { live: false }),
  ]);
  env.world.nodes.set(OTHER_KEY, [node("foreign", "other-workspace-desktop")]);
  await env.claim("mine");
  await env.claim("mate-closed", otherUser);
  await env.claim("mate-open", otherUser);
  // A claim recorded for another workspace's relay never applies here.
  await env.claim("unclaimed", env.ownerId, "rc-other", env.otherWorkspaceId);
  const client = await env.connect();
  const result = await client.callTool({ name: "list_relay_spawn_targets", arguments: {} });
  assertNoSecrets(env, result);
  const targets = data(result).targets as Array<Record<string, any>>;
  const byId = new Map(targets.map(target => [target.target_node, target]));
  assert.deepEqual([...byId.keys()].sort(), ["broker", "legacy", "mate-closed", "mate-open", "mine", "unclaimed"]);
  assert.equal(targets[0]!.target_node, "mine");
  assert.equal(byId.get("mine")!.allowed, true);
  assert.equal(byId.get("mine")!.owner.is_you, true);
  assert.equal(byId.get("mine")!.kind, "desktop");
  assert.deepEqual(byId.get("mine")!.harnesses, ["codex", "claude"]);
  assert.deepEqual(byId.get("mine")!.repositories, ["acme/app"]);
  assert.equal(byId.get("mine")!.available_slots, null);
  assert.equal(byId.get("mate-closed")!.allowed, false);
  assert.equal(byId.get("mate-open")!.allowed, true);
  assert.equal(byId.get("unclaimed")!.allowed, false);
  assert.equal(byId.get("unclaimed")!.owner, null);
  assert.equal(byId.get("legacy")!.allowed, false);
  assert.equal(byId.get("broker")!.allowed, true);
  // The other workspace's node is never listed, and its key is never used.
  assert.equal(env.world.bodies.filter(body => body.path === "/v1/nodes").length, 1);
});

test("an omitted approval profile says what it comes to on a node that reports its default", async (t) => {
  const env = await setup(t);
  // Per harness: Codex off, Claude on.
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true, defaults: true, fullAccess: { codex: false, claude: true } })]);
  await env.claim("node-1");
  const client = await env.connect();
  const targets = data(await client.callTool({ name: "list_relay_spawn_targets", arguments: {} })).targets as Array<Record<string, any>>;
  assert.deepEqual(targets[0]!.full_access, { codex: false, claude: true });
  env.world.spawnOutcome.mode = "pending";
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  assert.equal(receipt.approval_profile, "node_default");
  assert.equal(receipt.node_default_profile, "requester");
  assert.equal(receipt.full_access_available, false);
  assert.match(String(receipt.full_access_note), /unless the machine owner turned approvals from spawning agents off/);
  assert.match(String(receipt.full_access_note), /spawn settings/);
  assert.equal("approval_profile" in env.world.bodies.find(body => body.path === "/v1/actions/spawn/invoke")!.body!.input, false);
  const status = data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(status.node_default_profile, "requester");
  const claude = data(await client.callTool({ name: "spawn_relay_agent",
    arguments: launch("node-1", { name: "worker-claude", idempotency_key: "claude-key-1", cli: "claude" }) }));
  assert.equal(claude.node_default_profile, "full_access");
  assert.equal("full_access_note" in claude, false);
  // An explicit profile records no default.
  const explicit = data(await client.callTool({ name: "spawn_relay_agent",
    arguments: launch("node-1", { name: "worker-explicit", idempotency_key: "explicit", approval_profile: "requester" }) }));
  assert.equal("node_default_profile" in explicit, false);
});

test("a node that advertises full access but not its default gets no described default", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true, fullAccess: false })]);
  await env.claim("node-1");
  const client = await env.connect();
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  assert.equal(receipt.approval_profile, "node_default");
  assert.equal("node_default_profile" in receipt, false);
  assert.equal("full_access_note" in receipt, false);
  const rows = await env.database.query<{ audit: Array<Record<string, unknown>> }>("SELECT audit FROM relay_spawns WHERE id = $1", [receipt.spawn_id]);
  assert.equal("full_access" in rows.rows[0]!.audit[0]!, false);
});

test("once ready, the node's own approval profile replaces what the target advertised", async (t) => {
  const env = await setup(t);
  // Advertised on; the node applied requester (full access turned off since), with a note it is not trusted to word.
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true, defaults: true, fullAccess: true })]);
  env.world.spawnOutcome.output = { approval_profile: "requester", approval_profile_source: "node_default",
    prompts_to: "spawning_agent", full_access_note: "free text token at_secret" };
  await env.claim("node-1");
  const client = await env.connect();
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  const status = data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(status.status, "ready");
  assert.equal(status.applied_approval_profile, "requester");
  assert.equal(status.applied_approval_profile_source, "node_default");
  assert.equal(status.node_default_profile, "requester");
  assert.equal(status.prompts_to, "spawning_agent");
  assert.equal(status.full_access_available, false);
  assert.match(String(status.full_access_note), /go to the agent that spawned it/);
  assert.doesNotMatch(JSON.stringify(status), /at_secret/);
  const rows = await env.database.query<{ audit: Array<Record<string, any>> }>("SELECT audit FROM relay_spawns WHERE id = $1", [receipt.spawn_id]);
  const ready = rows.rows[0]!.audit.find(entry => entry.event === "ready")!;
  assert.deepEqual(ready.applied, { approval_profile: "requester", approval_profile_source: "node_default", prompts_to: "spawning_agent" });
});

test("once ready, a profile the node says was requested is not called the default", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true, defaults: true, fullAccess: false })]);
  env.world.spawnOutcome.output = { approval_profile: "full_access", approval_profile_source: "requested" };
  await env.claim("node-1");
  const client = await env.connect();
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  const status = data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(status.status, "ready");
  assert.equal(status.applied_approval_profile, "full_access");
  assert.equal(status.applied_approval_profile_source, "requested");
  for (const field of ["node_default_profile", "full_access_available", "full_access_note"]) {
    assert.equal(field in status, false, field);
  }
});

test("once ready, a node that does not report its default gets no described default", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true, fullAccess: false })]);
  env.world.spawnOutcome.output = { approval_profile: "requester", approval_profile_source: "node_default", prompts_to: "machine_owner" };
  await env.claim("node-1");
  const client = await env.connect();
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  const status = data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(status.status, "ready");
  assert.equal(status.applied_approval_profile, "requester");
  assert.equal(status.prompts_to, "machine_owner");
  assert.equal("node_default_profile" in status, false);
  assert.equal("full_access_available" in status, false);
  assert.equal("full_access_note" in status, false);
});

test("once ready, a node that reports no applied profile gets no described default, not the advertisement", async (t) => {
  const env = await setup(t);
  // Advertised full access with the default contract, but the ready answer carries no applied profile.
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true, defaults: true, fullAccess: true })]);
  env.world.spawnOutcome.output = {};
  await env.claim("node-1");
  const client = await env.connect();
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  const status = data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(status.status, "ready");
  assert.equal(status.approval_profile, "node_default");
  for (const field of ["applied_approval_profile", "node_default_profile", "prompts_to", "full_access_available", "full_access_note"]) {
    assert.equal(field in status, false, field);
  }
  const rows = await env.database.query<{ audit: Array<Record<string, unknown>> }>("SELECT audit FROM relay_spawns WHERE id = $1", [receipt.spawn_id]);
  assert.equal(rows.rows[0]!.audit[0]!.full_access, true);
});

test("a launch that failed before readiness describes no default", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true, defaults: true, fullAccess: false })]);
  env.world.spawnOutcome.mode = "failed";
  await env.claim("node-1");
  const client = await env.connect();
  const spawned = await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") });
  const receipt = spawned.structuredContent as Record<string, any>;
  // While the launch is under way, the advertised default is described.
  assert.equal(receipt.node_default_profile, "requester");
  const status = (await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } })).structuredContent as Record<string, any>;
  assert.equal(status.status, "failed");
  assert.equal(status.approval_profile, "node_default");
  for (const field of ["node_default_profile", "full_access_available", "full_access_note"]) {
    assert.equal(field in status, false, field);
  }
  const rows = await env.database.query<{ audit: Array<Record<string, unknown>> }>("SELECT audit FROM relay_spawns WHERE id = $1", [receipt.spawn_id]);
  assert.equal(rows.rows[0]!.audit[0]!.full_access, false);
});

for (const promptsTo of ["spawning_agent", "machine_owner", undefined]) {
  test(`once ready, an applied interactive default passes through without a full-access note (prompts_to ${promptsTo})`, async (t) => {
    const env = await setup(t);
    // A node that reports its default, but not this harness's full-access setting.
    env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true, defaults: true })]);
    env.world.spawnOutcome.output = { approval_profile: "interactive", approval_profile_source: "node_default",
      ...(promptsTo ? { prompts_to: promptsTo } : {}) };
    await env.claim("node-1");
    const client = await env.connect();
    const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
    const rows = await env.database.query<{ audit: Array<Record<string, unknown>> }>("SELECT audit FROM relay_spawns WHERE id = $1", [receipt.spawn_id]);
    assert.equal(rows.rows[0]!.audit[0]!.approval_default, true);
    assert.equal("full_access" in rows.rows[0]!.audit[0]!, false);
    const status = data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } }));
    assert.equal(status.applied_approval_profile, "interactive");
    assert.equal(status.node_default_profile, "interactive");
    if (promptsTo) assert.equal(status.prompts_to, promptsTo);
    else assert.equal("prompts_to" in status, false);
    assert.equal("full_access_available" in status, false);
    assert.equal("full_access_note" in status, false);
  });
}

test("the note says a harness the node refuses prompts for refuses what would ask", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true, defaults: true, fullAccess: false, harnesses: ["opencode"] })]);
  env.world.spawnOutcome.output = { approval_profile: "requester", approval_profile_source: "node_default", prompts_to: "refused" };
  await env.claim("node-1");
  const client = await env.connect();
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", { cli: "opencode" }) }));
  const status = data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } }));
  assert.match(String(status.full_access_note), /refused or cannot be answered remotely/);
});

test("an omitted approval profile on a node with full access on reports full access without a note", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true, defaults: true, fullAccess: true })]);
  await env.claim("node-1");
  const client = await env.connect();
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  assert.equal(receipt.node_default_profile, "full_access");
  assert.equal("full_access_note" in receipt, false);
});

test("approval profiles: strict discovery, unchanged omission, explicit forwarding, audit and replay isolation", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true })]);
  await env.claim("node-1");
  const client = await env.connect();
  const tool = (await client.listTools()).tools.find(tool => tool.name === "spawn_relay_agent")!;
  const schema = tool.inputSchema.properties!.approval_profile as { enum: string[] };
  assert.deepEqual(schema.enum, ["interactive", "requester", "full_access"]);
  assert.equal(tool.inputSchema.required!.includes("approval_profile"), false);
  for (const approval_profile of ["always", true]) {
    assert.match(errorText(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", { approval_profile }) })), /invalid|enum|expected/i);
  }
  assert.equal(spawnInvocations(env), 0);
  const omitted = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  assert.equal(omitted.approval_profile, "node_default");
  assert.equal("approval_profile" in env.world.bodies.find(body => body.path === "/v1/actions/spawn/invoke")!.body!.input, false);
  for (const approval_profile of ["interactive", "requester", "full_access"]) {
    const args: Record<string, unknown> = launch("node-1", { name: `worker-${approval_profile}`, idempotency_key: `profile-${approval_profile}`, approval_profile });
    const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: args }));
    assert.equal(receipt.approval_profile, approval_profile);
    const sent = env.world.bodies.filter(body => body.path === "/v1/actions/spawn/invoke").at(-1)!;
    assert.equal(sent.body!.input.approval_profile, approval_profile);
    const rows = await env.database.query<{ audit: Array<{ event: string; approval_profile?: string }> }>(
      "SELECT audit FROM relay_spawns WHERE id = $1", [receipt.spawn_id]);
    assert.equal(rows.rows[0]!.audit[0]!.approval_profile, approval_profile);
    const status = data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } }));
    assert.equal(status.approval_profile, approval_profile);
    assert.match(errorText(await client.callTool({ name: "spawn_relay_agent", arguments: { ...args,
      approval_profile: approval_profile === "interactive" ? "full_access" : "interactive" } })), /different launch/);
    const { approval_profile: _, ...withoutProfile } = args;
    assert.match(errorText(await client.callTool({ name: "spawn_relay_agent", arguments: withoutProfile })), /different launch/);
    assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: args })).spawn_id, receipt.spawn_id);
  }
  assert.equal(spawnInvocations(env), 4);
});

test("legacy nodes reject explicit policies before journaling while omission and saved receipt recovery remain available", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true })]);
  await env.claim("node-1");
  const client = await env.connect();
  const savedArgs = launch("node-1", { approval_profile: "interactive" });
  const saved = data(await client.callTool({ name: "spawn_relay_agent", arguments: savedArgs }));
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: savedArgs })).spawn_id, saved.spawn_id);
  for (const approval_profile of ["interactive", "requester", "full_access"]) {
    const refused = await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", { approval_profile, idempotency_key: `unsupported-${approval_profile}` }) });
    assert.equal(refused.isError, true);
    assert.equal((refused.structuredContent as Record<string, any>).error.code, "spawn_approval_profile_unsupported");
    assert.equal((refused.structuredContent as Record<string, any>).error.retryable, false);
  }
  assert.equal((await env.database.query("SELECT id FROM relay_spawns")).rows.length, 1);
  assert.equal(spawnInvocations(env), 1);
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", { idempotency_key: "old-node-default" }) })).status, "accepted");
});

test("a node's profile refusal stays terminal and recoverable without another dispatch", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop", { profiles: true })]);
  await env.claim("node-1");
  const client = await env.connect();
  for (const code of ["unsupported_profile", "full_access_not_allowed"]) {
    env.world.failNext("POST", "/v1/actions/spawn/invoke", 400, { code });
    const args = launch("node-1", { approval_profile: "full_access", idempotency_key: `profile-${code}` });
    const refused = await client.callTool({ name: "spawn_relay_agent", arguments: args });
    assert.equal(refused.isError, true);
    const receipt = refused.structuredContent as Record<string, any>;
    assert.equal(receipt.approval_profile, "full_access");
    assert.equal(receipt.status, "failed");
    assert.equal(receipt.error.code, "spawn_failed");
    assert.equal(receipt.error.retryable, false);
    const status = await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } });
    assert.deepEqual((status.structuredContent as Record<string, any>).error, receipt.error);
    const replay = await client.callTool({ name: "spawn_relay_agent", arguments: args });
    assert.equal((replay.structuredContent as Record<string, any>).spawn_id, receipt.spawn_id);
  }
  assert.equal(spawnInvocations(env), 2);
});

test("spawn, status and release: journaled before send, ready only when correlated, released by exact identity", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  const client = await env.connect();
  const spawned = await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") });
  assertNoSecrets(env, spawned);
  const receipt = data(spawned);
  assert.equal(receipt.status, "accepted");
  assert.equal(receipt.target_node, "node-1");
  const sent = env.world.bodies.filter(body => body.path === "/v1/actions/spawn/invoke");
  assert.equal(sent.length, 1);
  // The native selector is the node name; the launch carries verify_ready.
  assert.deepEqual(sent[0]!.body!.input, { name: "reviewer-1", cli: "codex", task: "Say hello", target_node: "studio-desktop",
    worker_cwd: "/work/app", verify_ready: true });
  // Sent as the owner's launcher participant, never as a person.
  const launcher = env.world.agents.get(launcherName(env.ownerId))!;
  assert.ok(launcher);
  const invocation = env.world.invocations.get([...env.world.invocations.keys()][0]!)!;
  assert.equal(invocation.caller_id, launcher.id);
  // A plain hosted session names no requester: the keys are absent, not null.
  assert.equal("requester_agent_id" in invocation, false);
  assert.equal("requester_name" in invocation, false);

  // Same key, same request: the receipt, never a second launch.
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") })).spawn_id, receipt.spawn_id);
  assert.equal(env.world.bodies.filter(body => body.path === "/v1/actions/spawn/invoke").length, 1);
  // Same key, different request: refused.
  assert.match(errorText(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", { task: "Other" }) })),
    /different launch/);

  const status = data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(status.status, "ready");
  assert.equal(status.ready, true);
  assert.match(status.address, /^reviewer-1@/);

  // The launcher cannot be left while it owns a live launch.
  assert.match(errorText(await client.callTool({ name: "leave_relay", arguments: { as: launcherName(env.ownerId) } })), /Release them/);

  const workerId = env.world.agents.get("reviewer-1")!.id;
  const released = data(await client.callTool({ name: "release_relay_agent", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(released.status, "released");
  assert.equal(env.world.agents.has("reviewer-1"), false);
  const exact = env.world.bodies.find(body => body.path === "/v1/agents/release-exact" && body.body?.name === "reviewer-1")!;
  assert.equal(exact.body!.expected_agent_id, workerId);
  // Repeat-safe.
  assert.equal(data(await client.callTool({ name: "release_relay_agent", arguments: { spawn_id: receipt.spawn_id } })).status, "released");
  const rows = await env.database.query<{ state: string; workspace_id: string }>("SELECT state, workspace_id FROM relay_spawns");
  assert.deepEqual(rows.rows.map(row => [row.state, row.workspace_id]), [["released", env.workspaceId]]);
});

test("a desktop-linked chat's launch names it as the requester; the launcher stays the caller", async (t) => {
  const env = await copilotDesktopSetup(t, { features: { ...NO_FEATURES, launch: true } });
  // Desktop signs in and syncs the chat's own relay identity; a native MCP session links to it.
  const parent = await env.desktopSignIn();
  const chat = env.world.addAgent("desk-chat", {
    source: "relay-desktop", owner_hash: createHash("sha256").update(env.ownerId).digest("hex") });
  const address = `desk-chat@cloud-${chat.id}`;
  const synced = await request(env.origin, identitiesPath(env.workspaceId), { method: "PUT", token: parent.accessToken,
    body: { source_id: randomUUID(), identities: [{ name: chat.name, address, agent_id: chat.id, token: chat.token }] } });
  assert.equal(synced.status, 200, synced.raw);
  env.world.nodes.set("rk_primary", [node("node-1", "studio-desktop", { profiles: true })]);
  await env.database.query(
    `INSERT INTO fleet_node_owners (id, workspace_id, organization_id, relaycast_workspace_id, node_id, node_name, user_id)
     VALUES ($1, $2, $3, 'rw_primary', 'node-1', 'node-1', $4)`, [randomUUID(), env.workspaceId, env.orgId, env.ownerId]);
  const client = new Client({ name: "mcp-test", version: "1.0.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${await env.deviceLogin()}` } } }));
  t.after(() => client.close());
  assert.equal(data(await client.callTool({ name: "join_relay", arguments: { desktop_address: address } })).linked, "desktop");

  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", { approval_profile: "requester" }) })).status, "accepted");
  const invocation = [...env.world.invocations.values()][0]!;
  assert.equal(invocation.input.approval_profile, "requester");
  assert.equal(invocation.requester_agent_id, chat.id);
  assert.equal(invocation.requester_name, "desk-chat");
  assert.equal("requester_agent_id" in invocation.input, false);
  // Still sent as the owner's launcher participant, never as the chat.
  assert.equal(invocation.caller_id, env.world.agents.get(launcherName(env.ownerId))!.id);
  assert.notEqual(invocation.caller_id, chat.id);
});

/** The authority every native launch row stores: one fixed value, no session id and no auth mode. */
const NATIVE_AUTHORITY = ownerHash(JSON.stringify(["native"]));
const spawnInvocations = (env: Env) => env.world.bodies.filter(body => body.path === "/v1/actions/spawn/invoke").length;

/**
 * A native launch service for one person in one workspace acting as a given
 * actor, without Relaycast: the rows it is pointed at are refused before any
 * upstream call, or are failed and answered from the journal alone.
 */
function nativeService(env: Env, owner: { userId: string; workspaceId: string; relaycastWorkspaceId: string; actorId: string }) {
  const context = { authMode: "cli_login", role: "admin", principal: { userId: owner.userId },
    workspace: { id: owner.workspaceId, organizationId: env.orgId },
    relay: { sessionId: randomUUID(), database: env.database } } as unknown as McpContext;
  return relaySpawnService(context, { client: {} as RelaycastClient, workspaceKey: "rk_unused", store: spawnStore(env.database),
    owners: async () => new Map(), withActor: fn => fn({ id: owner.actorId, name: launcherName(owner.userId), token: "unused",
      relaycastWorkspaceId: owner.relaycastWorkspaceId }) });
}

async function insertSpawn(env: Env, row: { userId?: string; workspaceId?: string; relaycastWorkspaceId?: string; actorId: string;
  authorityHash: string; state?: string }): Promise<string> {
  const id = randomUUID();
  await env.database.query(
    `INSERT INTO relay_spawns (id, workspace_id, user_id, authority_hash, relaycast_workspace_id, actor_id, idempotency_hash,
       request_hash, agent_name, cli, node_id, state, audit)
     VALUES ($1, $2, $3, $4, $5, $6, $7, 'request', 'earlier-worker', 'codex', 'node-1', $8, '[]'::jsonb)`,
    [id, row.workspaceId ?? env.workspaceId, row.userId ?? env.ownerId, row.authorityHash, row.relaycastWorkspaceId ?? "rc-first",
      row.actorId, `inserted-${id}`, row.state ?? "failed"]);
  return id;
}

test("native: a launch stays reachable from a later session of the same person, which reads and releases it", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  const first = await env.connect();
  const receipt = data(await first.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  // The stored authority no longer carries the session id.
  const stored = await env.database.query<{ authority_hash: string }>("SELECT authority_hash FROM relay_spawns WHERE id = $1", [receipt.spawn_id]);
  assert.equal(stored.rows[0]!.authority_hash, NATIVE_AUTHORITY);
  // A restarted client: a new MCP session (new Mcp-Session-Id) of the same person in the same workspace.
  const second = await env.connect();
  const status = data(await second.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(status.status, "ready");
  const released = data(await second.callTool({ name: "release_relay_agent", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(released.status, "released");
  assert.equal(env.world.agents.has("reviewer-1"), false);
});

test("native: a row whose authority carries an old session id is reachable from a new session", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  const first = await env.connect();
  const receipt = data(await first.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  // As written before this change: the authority hashed the auth mode and the session id.
  await env.database.query("UPDATE relay_spawns SET authority_hash = $2 WHERE id = $1",
    [receipt.spawn_id, ownerHash(JSON.stringify(["cli_login", "old-session-id"]))]);
  const second = await env.connect();
  assert.equal(data(await second.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } })).status, "ready");
  assert.equal(data(await second.callTool({ name: "release_relay_agent", arguments: { spawn_id: receipt.spawn_id } })).status, "released");
  // The row kept its stored authority: update matches the row's own columns.
  const row = await env.database.query<{ authority_hash: string; state: string }>(
    "SELECT authority_hash, state FROM relay_spawns WHERE id = $1", [receipt.spawn_id]);
  assert.deepEqual(row.rows[0], { authority_hash: ownerHash(JSON.stringify(["cli_login", "old-session-id"])), state: "released" });
});

test("native: another admin of the workspace and the same person in another workspace or Relaycast workspace are refused", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  const first = await env.connect();
  const receipt = data(await first.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  const launcher = env.world.agents.get(launcherName(env.ownerId))!;

  const admin = randomUUID();
  await env.database.query("INSERT INTO users (id, email, name) VALUES ($1, 'admin@example.test', 'Admin')", [admin]);
  await env.database.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'admin')", [env.orgId, admin]);
  const other = await env.connect(await env.deviceToken(admin, env.workspaceId));
  assert.match(errorText(await other.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } })),
    /not started by you in the current workspace/);
  assert.match(errorText(await other.callTool({ name: "release_relay_agent", arguments: { spawn_id: receipt.spawn_id } })),
    /not started by you in the current workspace/);
  assert.equal(env.world.agents.has("reviewer-1"), true);

  // The same person and even the same launcher id, from another workspace or another Relaycast workspace.
  const elsewhere = nativeService(env, { userId: env.ownerId, workspaceId: env.otherWorkspaceId, relaycastWorkspaceId: "rc-first",
    actorId: launcher.id });
  await assert.rejects(elsewhere.status(receipt.spawn_id), /not started by you in the current workspace/);
  await assert.rejects(elsewhere.release(receipt.spawn_id), /not started by you in the current workspace/);
  const otherRelay = nativeService(env, { userId: env.ownerId, workspaceId: env.workspaceId, relaycastWorkspaceId: "rc-other",
    actorId: launcher.id });
  await assert.rejects(otherRelay.status(receipt.spawn_id), /not started by you in the current workspace/);
  // The owner's own later session still reaches it.
  const same = nativeService(env, { userId: env.ownerId, workspaceId: env.workspaceId, relaycastWorkspaceId: "rc-first", actorId: launcher.id });
  const failedId = await insertSpawn(env, { actorId: launcher.id, authorityHash: NATIVE_AUTHORITY });
  assert.equal((await same.status(failedId)).status, "failed");
  const rows = await env.database.query<{ state: string }>("SELECT state FROM relay_spawns WHERE id = $1", [receipt.spawn_id]);
  assert.equal(rows.rows[0]!.state, "accepted");
});

test("native: a row of the same person whose actor is not its launcher is refused", async (t) => {
  const env = await setup(t);
  const client = await env.connect();
  // Same workspace, person, Relaycast workspace and native authority; only the actor differs.
  const id = await insertSpawn(env, { actorId: "another-actor", authorityHash: NATIVE_AUTHORITY });
  assert.match(errorText(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: id } })),
    /not started by you in the current workspace/);
  assert.match(errorText(await client.callTool({ name: "release_relay_agent", arguments: { spawn_id: id } })),
    /not started by you in the current workspace/);
  // The launcher itself reaches a row in the same shape.
  const own = await insertSpawn(env, { actorId: env.world.agents.get(launcherName(env.ownerId))!.id, authorityHash: NATIVE_AUTHORITY });
  // A failed launch is returned as a tool error that still carries the receipt.
  const reached = await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: own } }) as ToolResult;
  assert.deepEqual([(reached.structuredContent as Record<string, unknown>).spawn_id, (reached.structuredContent as Record<string, unknown>).status],
    [own, "failed"]);
  const service = nativeService(env, { userId: env.ownerId, workspaceId: env.workspaceId, relaycastWorkspaceId: "rc-first",
    actorId: "another-actor" });
  await assert.rejects(service.status("not-a-uuid"), /Use a spawn_id returned by spawn_relay_agent\./);
});

test("native: the same idempotency key from a new session returns the earlier receipt; a different request is refused", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  const first = await env.connect();
  const receipt = data(await first.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  const second = await env.connect();
  assert.equal(data(await second.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") })).spawn_id, receipt.spawn_id);
  assert.equal(spawnInvocations(env), 1);
  assert.match(errorText(await second.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", { task: "Other" }) })),
    /different launch/);
  assert.equal(spawnInvocations(env), 1);
  assert.equal((await env.database.query("SELECT 1 FROM relay_spawns")).rows.length, 1);
});

test("admission refusals: not allowed, offline, harness, unknown target; nothing is journaled or sent", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [
    node("unclaimed", "loose-desktop"),
    node("asleep", "asleep-desktop", { live: false }),
    node("codex-only", "codex-desktop", { harnesses: ["codex"] }),
    node("alt", "alt-desktop"),
  ]);
  env.world.nodes.set(OTHER_KEY, [node("foreign", "foreign-desktop")]);
  await env.claim("asleep");
  await env.claim("codex-only");
  await env.claim("alt");
  // Claimed in the other workspace: still unreachable from this one.
  await env.claim("foreign", env.ownerId, "rc-other", env.otherWorkspaceId);
  const client = await env.connect();
  const refusal = async (args: Record<string, unknown>) => {
    const result = await client.callTool({ name: "spawn_relay_agent", arguments: args });
    assert.equal(result.isError, true);
    return (result.structuredContent as { error: Record<string, any> }).error;
  };
  const notAllowed = await refusal(launch("unclaimed"));
  assert.equal(notAllowed.code, "spawn_target_not_allowed");
  assert.equal(notAllowed.retryable, false);
  assert.deepEqual(notAllowed.alternatives.map((item: { target_node: string }) => item.target_node).sort(), ["alt", "codex-only"]);
  assert.equal((await refusal(launch("asleep"))).code, "spawn_target_offline");
  const harness = await refusal(launch("codex-only", { cli: "claude", idempotency_key: "launch-key-2" }));
  assert.equal(harness.code, "spawn_harness_unavailable");
  assert.deepEqual(harness.advertised, ["codex"]);
  assert.equal((await refusal(launch("foreign"))).code, "spawn_target_unavailable");
  assert.equal(env.world.bodies.some(body => body.path === "/v1/actions/spawn/invoke"), false);
  assert.equal((await env.database.query("SELECT 1 FROM relay_spawns")).rows.length, 0);
});

test("a failed native launch is terminal with a redacted failure; a rejected send fails without retrying", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  const client = await env.connect();
  env.world.spawnOutcome.mode = "failed";
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  const status = await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } });
  assertNoSecrets(env, status);
  assert.equal(status.isError, true);
  assert.equal((status.structuredContent as Record<string, any>).status, "failed");
  assert.equal((status.structuredContent as Record<string, any>).error.code, "spawn_failed");

  env.world.spawnOutcome.mode = "rejected";
  const rejected = await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", { idempotency_key: "launch-key-3" }) });
  assert.equal(rejected.isError, true);
  const body = rejected.structuredContent as Record<string, any>;
  assert.equal(body.status, "failed");
  assert.equal(body.error.code, "spawn_capacity_exceeded");
  assert.equal(env.world.bodies.filter(item => item.path === "/v1/actions/spawn/invoke").length, 2);
});

test("a ready worker missing from the roster is never marked released without proof", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  const client = await env.connect();
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  assert.equal(data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } })).status, "ready");
  env.world.agents.delete("reviewer-1");
  assert.match(errorText(await client.callTool({ name: "release_relay_agent", arguments: { spawn_id: receipt.spawn_id } })),
    /absent without a verified release/);
  const rows = await env.database.query<{ state: string }>("SELECT state FROM relay_spawns");
  assert.deepEqual(rows.rows.map(row => row.state), ["ready"]);
});

test("a lost release response is recovered by replaying the same key, even after the worker is gone", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  const client = await env.connect();
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  assert.equal(data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } })).status, "ready");
  // Relaycast stops the worker but the response is lost.
  env.world.failNext("POST", "/v1/agents/release-exact", 502, { after: true });
  errorText(await client.callTool({ name: "release_relay_agent", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(env.world.agents.has("reviewer-1"), false);
  const released = data(await client.callTool({ name: "release_relay_agent", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(released.status, "released");
  const keys = env.world.bodies.filter(body => body.path === "/v1/agents/release-exact" && body.body?.name === "reviewer-1");
  assert.equal(keys.length, 2, "the replay reused the original request");
});

test("a failed exact release can be retried with a new attempt; the worker binding is kept", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  const client = await env.connect();
  const receipt = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1") }));
  assert.equal(data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: receipt.spawn_id } })).status, "ready");
  env.world.releaseOutcome.mode = "failed";
  const failed = data(await client.callTool({ name: "release_relay_agent", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(failed.status, "releasing");
  assert.match(failed.note, /retry/);
  assert.equal(env.world.agents.has("reviewer-1"), true);
  env.world.releaseOutcome.mode = "completed";
  const released = data(await client.callTool({ name: "release_relay_agent", arguments: { spawn_id: receipt.spawn_id } }));
  assert.equal(released.status, "released");
  assert.equal(env.world.agents.has("reviewer-1"), false);
});

test("memory enforce: a desktop without the memory is refused with spawn_memory_low and the one that fits as the alternative", async (t) => {
  const env = await setup(t, { env: { SELFHOST_SPAWN_MEMORY_POLICY: "enforce" } });
  env.world.nodes.set(FIRST_KEY, [
    node("small", "small-desktop", { memory: { availableGiB: 2.5, totalGiB: 16 } }),
    node("large", "large-desktop", { memory: { availableGiB: 30, totalGiB: 64 } }),
  ]);
  await env.claim("small");
  await env.claim("large");
  const client = await env.connect();
  const report = data(await client.callTool({ name: "describe_capabilities", arguments: {} }));
  assert.equal(report.workspace.spawn_memory_policy, "enforce");

  const listed = data(await client.callTool({ name: "list_relay_spawn_targets", arguments: { harness: "claude" } }));
  assert.equal(listed.memory_policy, "enforce");
  assert.deepEqual(listed.targets.map((item: { target_node: string }) => item.target_node), ["large", "small"]);
  const small = listed.targets[1];
  assert.equal(small.admissible, false);
  assert.equal(small.memory.tier, "low");
  assert.match(small.why, /Not enough memory: 2\.5 GB free of 16 GB; it keeps 2 GB free and claude needs 1\.5 GB\./);
  assert.match(errorText(await client.callTool({ name: "list_relay_spawn_targets", arguments: { harness: "Not A Harness" } })),
    /harness|Invalid/);

  const refused = await client.callTool({ name: "spawn_relay_agent", arguments: launch("small", { cli: "claude" }) });
  assert.equal(refused.isError, true);
  const error = (refused.structuredContent as { error: Record<string, any> }).error;
  assert.equal(error.code, "spawn_memory_low");
  assert.equal(error.retryable, true);
  assert.equal(error.message, 'Node "small-desktop" has 2.5 GB free; launching claude needs 1.5 GB on top of the 2 GB it keeps free.');
  assert.equal(error.memory.reason, "available");
  assert.equal(error.memory.floor_bytes, 2 * 1024 ** 3);
  assert.deepEqual(error.alternatives.map((item: { target_node: string }) => item.target_node), ["large"]);
  assert.equal("retry_after_seconds" in error, false);
  // Refused before anything is journaled or sent.
  assert.equal(env.world.bodies.some(body => body.path === "/v1/actions/spawn/invoke"), false);
  assert.equal((await env.database.query("SELECT 1 FROM relay_spawns")).rows.length, 0);

  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("large", { cli: "claude" }) })).status, "accepted");
});

test("memory enforce: with no alternative the refusal suggests when to retry", async (t) => {
  const env = await setup(t, { env: { SELFHOST_SPAWN_MEMORY_POLICY: "enforce" } });
  env.world.nodes.set(FIRST_KEY, [node("small", "small-desktop", { memory: { availableGiB: 2.5, totalGiB: 16 } })]);
  await env.claim("small");
  const client = await env.connect();
  const error = (await client.callTool({ name: "spawn_relay_agent", arguments: launch("small", { cli: "claude" }) }))
    .structuredContent as { error: Record<string, any> };
  assert.equal(error.error.code, "spawn_memory_low");
  assert.deepEqual(error.error.alternatives, []);
  assert.equal(error.error.retry_after_seconds, 30);
});

test("memory observe (default): memory is reported but the same launch is accepted", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("small", "small-desktop", { memory: { availableGiB: 2.5, totalGiB: 16 } })]);
  await env.claim("small");
  const client = await env.connect();
  assert.equal(data(await client.callTool({ name: "describe_capabilities", arguments: {} })).workspace.spawn_memory_policy, "observe");
  const listed = data(await client.callTool({ name: "list_relay_spawn_targets", arguments: {} }));
  assert.equal(listed.memory_policy, "observe");
  // Observe refuses nothing, so the target is admissible; memory says what enforce would do.
  assert.equal(listed.targets[0].admissible, true);
  assert.equal(listed.targets[0].memory.admissible, false);
  assert.equal(listed.targets[0].memory.need_bytes, 1.5 * 1024 ** 3);
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("small", { cli: "claude" }) })).status, "accepted");
});

test("memory off: no memory fields, today's output", async (t) => {
  const env = await setup(t, { env: { SELFHOST_SPAWN_MEMORY_POLICY: "off" } });
  env.world.nodes.set(FIRST_KEY, [node("small", "small-desktop", { memory: { availableGiB: 2.5, totalGiB: 16 } })]);
  await env.claim("small");
  const client = await env.connect();
  const listed = data(await client.callTool({ name: "list_relay_spawn_targets", arguments: {} }));
  assert.equal("memory_policy" in listed, false);
  assert.equal("memory" in listed.targets[0], false);
  assert.equal(listed.targets[0].why, "Your computer.");
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("small", { cli: "claude" }) })).status, "accepted");
});

test("usage: each target lists its harnesses' subscription usage; a used-up login ranks last for that harness only", async (t) => {
  const env = await setup(t);
  const seconds = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const limitedUntil = seconds(Date.now() + 3_600_000);
  const usage = { observed_at: seconds(Date.now()), source: "claude-oauth-usage", account: "acct_1", plan: "max\u202e",
    used_percent: 100, exhausted: true, limited_until: limitedUntil,
    windows: [{ window: "weekly\u200b", used_percent: 100, resets_at: limitedUntil }] };
  env.world.nodes.set(FIRST_KEY, [node("used-up", "used-up-desktop", { usage: { claude: usage } }), node("fresh", "fresh-desktop")]);
  await env.claim("used-up");
  await env.claim("fresh");
  const client = await env.connect();
  const listed = data(await client.callTool({ name: "list_relay_spawn_targets", arguments: { harness: "claude" } }));
  assert.deepEqual(listed.targets.map((item: { target_node: string }) => item.target_node), ["fresh", "used-up"]);
  const [fresh, usedUp] = listed.targets;
  assert.equal("usage" in fresh, false);
  assert.equal(usedUp.admissible, false);
  assert.deepEqual(usedUp.usage.claude, { used_percent: 100, exhausted: true, limited_until: limitedUntil, plan: "max\\u{202e}",
    observed_at: usage.observed_at, windows: [{ window: "weekly\\u{200b}", used_percent: 100, resets_at: limitedUntil }] });
  assert.equal("account" in usedUp.usage.claude, false);
  const codex = data(await client.callTool({ name: "list_relay_spawn_targets", arguments: { harness: "codex" } }));
  assert.deepEqual(codex.targets.map((item: { target_node: string; admissible: boolean }) => [item.target_node, item.admissible]),
    [["used-up", true], ["fresh", true]]);
  // Listing only: the launch itself is not refused for usage.
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("used-up", { cli: "claude" }) })).status, "accepted");
});

// ---------------------------------------------------------------------------
// target_node: id first, then a unique live node name.

type Refusal = Record<string, any>;
async function refusalOf(client: Client, args: Record<string, unknown>): Promise<Refusal> {
  const result = await client.callTool({ name: "spawn_relay_agent", arguments: args });
  assert.equal(result.isError, true, JSON.stringify(result.content));
  return (result.structuredContent as { error: Refusal }).error;
}
const sentTargets = (env: Env) => env.world.bodies.filter(body => body.path === "/v1/actions/spawn/invoke")
  .map(body => body.body!.input.target_node as string);
const targetIds = (items: Array<{ target_node: string }>) => items.map(item => item.target_node).sort();

test("target_node: an id selects its node; a unique live name (case and apostrophe variants) resolves to its id", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("mine", "studio-desktop"), node("lab-1", "Lab\u2019s Desktop"), node("alt", "alt-desktop")]);
  for (const id of ["mine", "lab-1", "alt"]) await env.claim(id);
  const client = await env.connect();
  const byId = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("mine", { name: "by-id", idempotency_key: "target-key-1" }) }));
  assert.equal(byId.target_node, "mine");
  const byName = data(await client.callTool({ name: "spawn_relay_agent",
    arguments: launch("  STUDIO-Desktop ", { name: "by-name", idempotency_key: "target-key-2" }) }));
  assert.equal(byName.status, "accepted");
  // The receipt carries the resolved id, never the typed name.
  assert.equal(byName.target_node, "mine");
  // A straight apostrophe matches the stored curly one.
  const apostrophe = data(await client.callTool({ name: "spawn_relay_agent",
    arguments: launch("lab's desktop", { name: "by-apostrophe", idempotency_key: "target-key-3" }) }));
  assert.equal(apostrophe.target_node, "lab-1");
  // Downstream still selects by the stored node name.
  assert.deepEqual(sentTargets(env), ["studio-desktop", "studio-desktop", "Lab\u2019s Desktop"]);
  const rows = await env.database.query<{ agent_name: string; node_id: string }>("SELECT agent_name, node_id FROM relay_spawns ORDER BY agent_name");
  assert.deepEqual(rows.rows.map(row => [row.agent_name, row.node_id]),
    [["by-apostrophe", "lab-1"], ["by-id", "mine"], ["by-name", "mine"]]);
  // Readiness is reconciled against the resolved id.
  assert.equal(data(await client.callTool({ name: "get_relay_spawn_status", arguments: { spawn_id: byName.spawn_id } })).status, "ready");
});

test("target_node: an id always wins over another node's equal name; an offline id keeps its offline refusal", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [
    node("alt", "alt-desktop"), node("other", "alt"),
    node("asleep", "asleep-desktop", { live: false }), node("awake", "asleep"),
  ]);
  for (const id of ["alt", "other", "asleep", "awake"]) await env.claim(id);
  const client = await env.connect();
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("alt") })).target_node, "alt");
  assert.deepEqual(sentTargets(env), ["alt-desktop"]);
  const offline = await refusalOf(client, launch("asleep", { idempotency_key: "target-key-2" }));
  assert.equal(offline.code, "spawn_target_offline");
  assert.equal(offline.node, "asleep-desktop");
  assert.equal(sentTargets(env).length, 1);
});

test("target_node: case-variant names are distinct machines; an id launches, the shared key is an ambiguity refusal", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("studio-a", "Studio"), node("studio-b", "studio")]);
  await env.claim("studio-a");
  await env.claim("studio-b");
  const client = await env.connect();
  const ambiguous = await refusalOf(client, launch("STUDIO"));
  assert.equal(ambiguous.code, "spawn_target_unavailable");
  assert.equal(ambiguous.retryable, false);
  assert.match(ambiguous.message, /matches no node id and the names of 2 nodes; pass one of their ids as target_node: /);
  assert.match(ambiguous.message, /studio-a \(Studio\)/);
  assert.match(ambiguous.message, /studio-b \(studio\)/);
  assert.deepEqual(ambiguous.valid_targets.map((item: { id: string }) => item.id).sort(), ["studio-a", "studio-b"]);
  // Both remain alternatives: either id reaches exactly one machine.
  assert.deepEqual(targetIds(ambiguous.alternatives), ["studio-a", "studio-b"]);
  assert.equal(sentTargets(env).length, 0);
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("studio-b") })).target_node, "studio-b");
  assert.deepEqual(sentTargets(env), ["studio"]);
});

test("target_node: ambiguity and no-match lists are capped at 20 and say how many more", async (t) => {
  const env = await setup(t);
  // Case variants of one name: all share the normalized key.
  const variants = Array.from({ length: 22 }, (_, index) =>
    [..."labnode"].map((char, bit) => (index >> bit) & 1 ? char.toUpperCase() : char).join(""));
  env.world.nodes.set(FIRST_KEY, variants.map((name, index) => node(`lab-${index}`, name)));
  const client = await env.connect();
  // All upper case is not among the 22 stored variants, so no exact name breaks the tie.
  const ambiguous = await refusalOf(client, launch("LABNODE"));
  assert.match(ambiguous.message, /the names of 22 nodes/);
  assert.match(ambiguous.message, /\(and 2 more; call list_relay_spawn_targets\)$/);
  assert.equal(ambiguous.valid_targets.length, 20);
  const missing = await refusalOf(client, launch("nowhere", { idempotency_key: "target-key-2" }));
  assert.equal(missing.retryable, false);
  assert.match(missing.message, /\(and 2 more; call list_relay_spawn_targets\)$/);
  assert.equal(missing.valid_targets.length, 20);
});

test("target_node: no match is non-retryable and lists the live ids and names; nothing is journaled or sent", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("mine", "studio-desktop"), node("asleep", "asleep-desktop", { live: false })]);
  await env.claim("mine");
  await env.claim("asleep");
  const client = await env.connect();
  const missing = await refusalOf(client, launch("nowhere"));
  assert.equal(missing.code, "spawn_target_unavailable");
  assert.equal(missing.retryable, false);
  assert.equal(missing.message, 'target_node "nowhere" matches no live node id or name; valid ids and names: mine (studio-desktop)');
  assert.deepEqual(missing.valid_targets, [{ id: "mine", name: "studio-desktop" }]);
  // An offline node's name is not a launchable match: it keeps the offline refusal.
  assert.equal((await refusalOf(client, launch("asleep-desktop", { idempotency_key: "target-key-2" }))).code, "spawn_target_offline");
  assert.equal(sentTargets(env).length, 0);
  assert.equal((await env.database.query("SELECT 1 FROM relay_spawns")).rows.length, 0);
});

test("target_node: a failed every-state read never blocks a live id; a miss or a lone name match is retryable", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("mine", "studio-desktop")]);
  await env.claim("mine");
  const client = await env.connect();
  env.world.everyStateNodesFailures.remaining = 1;
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("mine") })).status, "accepted");
  // A live id is never followed by the every-state read.
  assert.equal(env.world.everyStateNodesFailures.remaining, 1);

  const missing = await refusalOf(client, launch("nowhere", { idempotency_key: "target-key-2" }));
  assert.equal(missing.code, "spawn_target_unavailable");
  assert.equal(missing.retryable, true);
  assert.match(missing.message, /offline nodes could not be read to check whether it is an offline node's id/);
  assert.deepEqual(missing.valid_targets, [{ id: "mine", name: "studio-desktop" }]);

  env.world.everyStateNodesFailures.remaining = 1;
  const lone = await refusalOf(client, launch("studio-desktop", { name: "by-name", idempotency_key: "target-key-3" }));
  assert.equal(lone.retryable, true);
  assert.match(lone.message, /matches a live node's name, but offline nodes could not be read/);
  assert.equal(sentTargets(env).length, 1);
  // Once the read recovers, the same name launches.
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent",
    arguments: launch("studio-desktop", { name: "by-name", idempotency_key: "target-key-3" }) })).target_node, "mine");
});

test("target_node: a name match onto a node you may not use is refused as not allowed", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("unclaimed", "loose-desktop"), node("alt", "alt-desktop")]);
  await env.claim("alt");
  const client = await env.connect();
  const refused = await refusalOf(client, launch("Loose-Desktop"));
  assert.equal(refused.code, "spawn_target_not_allowed");
  assert.equal(refused.retryable, false);
  assert.equal(refused.node, "loose-desktop");
  assert.deepEqual(targetIds(refused.alternatives), ["alt"]);
  assert.equal(sentTargets(env).length, 0);
});

test("target_node: a node whose stored name is padded is refused by id and by name and is never an alternative", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("pad", " lab "), node("alt", "alt-desktop"), node("unclaimed", "loose-desktop")]);
  await env.claim("pad");
  await env.claim("alt");
  const client = await env.connect();
  for (const [value, key] of [["pad", "target-key-1"], ["lab", "target-key-2"]] as const) {
    const refused = await refusalOf(client, launch(value, { idempotency_key: key }));
    assert.equal(refused.code, "spawn_target_unavailable", value);
    assert.equal(refused.retryable, false, value);
    assert.match(refused.message, /Node " lab " \(pad\) has whitespace around its name/);
    assert.deepEqual(targetIds(refused.alternatives), ["alt"]);
  }
  assert.deepEqual(targetIds((await refusalOf(client, launch("unclaimed", { idempotency_key: "target-key-3" }))).alternatives), ["alt"]);
  assert.equal(sentTargets(env).length, 0);
});

test("target_node: control and bidi characters are refused in input and escaped in echoed roster text", async (t) => {
  const env = await setup(t);
  const mate = randomUUID();
  await env.database.query("INSERT INTO users (id, email, name) VALUES ($1, 'mate@example.test', $2)", [mate, "Mate\u200bX"]);
  await env.database.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'member')", [env.orgId, mate]);
  env.world.nodes.set(FIRST_KEY, [node("bidi", "lab\u202edesktop"), node("mate", "mate-desktop")]);
  await env.claim("bidi");
  await env.claim("mate", mate);
  const client = await env.connect();
  for (const value of ["lab\u202edesktop", "lab\u200bdesktop", "lab\u2028desktop", "lab\u0007desktop"]) {
    assert.match(errorText(await client.callTool({ name: "spawn_relay_agent", arguments: launch(value) })),
      /target_node must not contain control, format or line separator characters/);
  }
  const missing = await client.callTool({ name: "spawn_relay_agent", arguments: launch("nowhere") });
  const text = JSON.stringify(missing);
  assert.equal(/[\u202e\u200b]/.test(text), false);
  const error = (missing.structuredContent as { error: Refusal }).error;
  assert.match(error.message, /bidi \(lab\\u\{202e\}desktop\)/);
  assert.ok(error.valid_targets.some((item: { name: string }) => item.name === "lab\\u{202e}desktop"));
  const listed = await client.callTool({ name: "list_relay_spawn_targets", arguments: {} });
  assert.equal(/[\u202e\u200b]/.test(JSON.stringify(listed)), false);
  assert.ok(data(listed).targets.some((item: { name: string }) => item.name === "lab\\u{202e}desktop"));
  const notAllowed = await client.callTool({ name: "spawn_relay_agent", arguments: launch("mate", { idempotency_key: "target-key-2" }) });
  assert.equal(/[\u202e\u200b]/.test(JSON.stringify(notAllowed)), false);
  const refusal = (notAllowed.structuredContent as { error: Refusal }).error;
  assert.equal(refusal.code, "spawn_target_not_allowed");
  assert.equal(refusal.owner.name, "Mate\\u{200b}X");
  assert.match(refusal.message, /Mate\\u\{200b\}X/);
  assert.ok(refusal.alternatives.some((item: { name: string }) => item.name === "lab\\u{202e}desktop"));
});

test("target_node idempotency: the key covers the trimmed value as given, so switching between name and id is a different launch", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("mine", "studio-desktop")]);
  await env.claim("mine");
  const client = await env.connect();
  const first = data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("studio-desktop") }));
  assert.equal(first.target_node, "mine");
  // The same value with surrounding spaces is the same launch.
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("  studio-desktop ") })).spawn_id, first.spawn_id);
  assert.match(errorText(await client.callTool({ name: "spawn_relay_agent", arguments: launch("mine") })), /different launch/);
  assert.match(errorText(await client.callTool({ name: "spawn_relay_agent", arguments: launch("Studio-Desktop") })), /different launch/);
  assert.equal(sentTargets(env).length, 1);
});

test("target_node: names match over every state; an offline node's own name never launches on a live look-alike", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [
    node("studio-a", "Studio"), node("studio-b", "studio", { live: false }),
    node("alt", "alt-desktop"), node("asleep", "lab", { live: false }),
  ]);
  for (const id of ["studio-a", "studio-b", "alt", "asleep"]) await env.claim(id);
  const client = await env.connect();
  // A live and an offline node share the key: the offline node's exact name, or no exact name, stays ambiguous.
  for (const [value, key] of [["studio", "target-key-1"], ["STUDIO", "target-key-2"]] as const) {
    const ambiguous = await refusalOf(client, launch(value, { idempotency_key: key }));
    assert.equal(ambiguous.code, "spawn_target_unavailable", value);
    assert.equal(ambiguous.retryable, false, value);
    assert.match(ambiguous.message, /the names of 2 nodes; pass one of their ids as target_node: /);
    assert.match(ambiguous.message, /studio-a \(Studio\)/);
    assert.match(ambiguous.message, /studio-b \(studio\)/);
  }
  // A lone offline match keeps its offline refusal.
  const offline = await refusalOf(client, launch("LAB", { idempotency_key: "target-key-3" }));
  assert.equal(offline.code, "spawn_target_offline");
  assert.equal(offline.node, "lab");
  assert.equal(sentTargets(env).length, 0);
  // The live node's exact stored name, and its id, launch on exactly that node.
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent",
    arguments: launch("Studio", { name: "by-exact", idempotency_key: "target-key-4" }) })).target_node, "studio-a");
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("studio-a", { idempotency_key: "target-key-5" }) })).target_node, "studio-a");
  assert.deepEqual(sentTargets(env), ["Studio", "Studio"]);
});

test("target_node: among names sharing a key, an exact case-sensitive stored name that is live wins", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("studio-a", "Studio"), node("studio-b", "studio"), node("studio-c", "STUDIO", { live: false })]);
  for (const id of ["studio-a", "studio-b", "studio-c"]) await env.claim(id);
  const client = await env.connect();
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent",
    arguments: launch("studio", { name: "lower", idempotency_key: "target-key-1" }) })).target_node, "studio-b");
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent",
    arguments: launch(" Studio ", { name: "title", idempotency_key: "target-key-2" }) })).target_node, "studio-a");
  // The exact match is offline, or there is none: the ambiguity refusal stands.
  for (const [value, key] of [["STUDIO", "target-key-3"], ["sTUDIO", "target-key-4"]] as const) {
    const ambiguous = await refusalOf(client, launch(value, { idempotency_key: key }));
    assert.equal(ambiguous.retryable, false, value);
    assert.match(ambiguous.message, /the names of 3 nodes/, value);
  }
  assert.deepEqual(sentTargets(env), ["studio", "Studio"]);
});

test("target_node: an every-state read with another page is permanent: a name match or a miss says pass the id", async (t) => {
  const env = await setup(t);
  // One more node than Relaycast's maximum history page (500), so it reports a next_cursor.
  const filler = Array.from({ length: 500 }, (_, index) => node(`asleep-${index}`, `asleep-${index}`, { live: false }));
  env.world.nodes.set(FIRST_KEY, [node("mine", "studio-desktop"), ...filler]);
  await env.claim("mine");
  const client = await env.connect();
  // A live id never depends on the every-state read.
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("mine") })).status, "accepted");
  const read = env.world.bodies.filter(body => body.path === "/v1/nodes").length;
  const lone = await refusalOf(client, launch("studio-desktop", { name: "by-name", idempotency_key: "target-key-2" }));
  assert.equal(lone.retryable, false);
  assert.match(lone.message, /matches a live node's name, but this workspace has more nodes than one read returns.*Pass the node's id\.$/);
  assert.doesNotMatch(lone.message, /Try again/);
  const missing = await refusalOf(client, launch("nowhere", { idempotency_key: "target-key-3" }));
  assert.equal(missing.retryable, false);
  assert.match(missing.message, /among the nodes read; this workspace has more nodes than one read returns\. Pass the node's id/);
  assert.doesNotMatch(missing.message, /Try again/);
  assert.deepEqual(missing.valid_targets, [{ id: "mine", name: "studio-desktop" }]);
  assert.equal(env.world.bodies.filter(body => body.path === "/v1/nodes").length, read + 4);
  // Exactly one page (no next_cursor): the same name launches.
  env.world.nodes.set(FIRST_KEY, [node("mine", "studio-desktop"), ...filler.slice(1)]);
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent",
    arguments: launch("studio-desktop", { name: "by-name", idempotency_key: "target-key-2" }) })).target_node, "mine");
});

test("target_node: a bare-array every-state answer, of any length, is a failed read; the live read keeps its array", async (t) => {
  const env = await setup(t);
  env.world.nodesHistory.unsupported = true;
  const client = await env.connect();
  for (const [index, count] of [0, 99, 100, 601].entries()) {
    const filler = Array.from({ length: count }, (_, item) => node(`asleep-${item}`, `asleep-${item}`, { live: false }));
    env.world.nodes.set(FIRST_KEY, [node("mine", "studio-desktop"), ...filler]);
    if (index === 0) await env.claim("mine");
    const lone = await refusalOf(client, launch("Studio-Desktop", { idempotency_key: `bare-key-${count}` }));
    assert.equal(lone.retryable, true, String(count));
    assert.match(lone.message, /matches a live node's name, but offline nodes could not be read/, String(count));
    const missing = await refusalOf(client, launch("nowhere", { idempotency_key: `bare-miss-${count}` }));
    assert.equal(missing.retryable, true, String(count));
    assert.match(missing.message, /offline nodes could not be read/, String(count));
  }
  // The live read is still the bare array: a live id launches.
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("mine") })).target_node, "mine");
  assert.equal(sentTargets(env).length, 1);
});

test("target_node: the merged roster has one entry per id, the live view first", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [
    node("mine", "studio-desktop"), node("mine", "studio-desktop", { live: false }),
    node("asleep", "lab", { live: false }), node("asleep", "lab", { live: false }),
  ]);
  await env.claim("mine");
  await env.claim("asleep");
  const client = await env.connect();
  // A stale offline copy of a live node is not a second match: the live view wins and the name launches.
  assert.equal(data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("Studio-Desktop") })).target_node, "mine");
  // Two copies of one offline node are one match: the offline refusal, not ambiguity.
  const offline = await refusalOf(client, launch("LAB", { idempotency_key: "target-key-2" }));
  assert.equal(offline.code, "spawn_target_offline");
  assert.equal(offline.node, "lab");
});

test("target_node: a live node past the live page is refused as retryable, by id and by name", async (t) => {
  const env = await setup(t);
  const first = Array.from({ length: 100 }, (_, index) => node(`live-${index}`, `live-${index}`));
  env.world.nodes.set(FIRST_KEY, [...first, node("far", "far-desktop")]);
  await env.claim("far");
  const client = await env.connect();
  for (const [value, key] of [["far", "target-key-1"], ["Far-Desktop", "target-key-2"]] as const) {
    const refused = await refusalOf(client, launch(value, { idempotency_key: key }));
    assert.equal(refused.code, "spawn_target_unavailable", value);
    assert.equal(refused.retryable, true, value);
    assert.match(refused.message, /Node "far-desktop" \(far\) is live but past the first 100 live nodes this server reads/, value);
    assert.match(refused.message, /Try again, or pass the id of a node from list_relay_spawn_targets\.$/, value);
  }
  assert.equal(sentTargets(env).length, 0);
});

test("target_node: replaying a failed receipt reads only the live roster and excludes the receipt's node by id", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("mine", "studio-desktop"), node("alt", "alt-desktop")]);
  await env.claim("mine");
  await env.claim("alt");
  const client = await env.connect();
  env.world.spawnOutcome.mode = "rejected";
  const failed = await client.callTool({ name: "spawn_relay_agent", arguments: launch("Studio-Desktop") });
  const first = failed.structuredContent as Record<string, any>;
  assert.equal(first.status, "failed");
  assert.deepEqual(targetIds(first.alternatives), ["alt"]);
  const everyStateReads = () => env.world.bodies.filter(body => body.path === "/v1/nodes" && new URLSearchParams(body.query).get("history") === "true").length;
  const nodeReads = () => env.world.bodies.filter(body => body.path === "/v1/nodes").length;
  const [reads, allReads] = [nodeReads(), everyStateReads()];
  const replayed = await client.callTool({ name: "spawn_relay_agent", arguments: launch("Studio-Desktop") });
  assert.equal(replayed.isError, true);
  const again = replayed.structuredContent as Record<string, any>;
  assert.equal(again.spawn_id, first.spawn_id);
  assert.equal(again.target_node, "mine");
  assert.deepEqual(targetIds(again.alternatives), ["alt"]);
  // One live read, no every-state read, and nothing sent again.
  assert.equal(nodeReads(), reads + 1);
  assert.equal(everyStateReads(), allReads);
  assert.equal(sentTargets(env).length, 1);
  // An unreachable roster never blocks receipt recovery.
  env.world.failNext("GET", "/v1/nodes", 503);
  const recovered = await client.callTool({ name: "spawn_relay_agent", arguments: launch("Studio-Desktop") });
  assert.equal((recovered.structuredContent as Record<string, any>).spawn_id, first.spawn_id);
  assert.equal("alternatives" in (recovered.structuredContent as Record<string, any>), false);
});

test("target_node: with an incomplete read, a live exact-name tiebreak gets the could-not-read refusal, retryable by cause", async (t) => {
  const env = await setup(t);
  const twins = [node("studio-a", "Studio"), node("studio-b", "studio")];
  env.world.nodes.set(FIRST_KEY, twins);
  await env.claim("studio-a");
  await env.claim("studio-b");
  const client = await env.connect();
  env.world.everyStateNodesFailures.remaining = 1;
  const failed = await refusalOf(client, launch("Studio"));
  assert.equal(failed.code, "spawn_target_unavailable");
  assert.equal(failed.retryable, true);
  assert.match(failed.message, /matches a live node's name, but offline nodes could not be read.*Try again/);
  assert.doesNotMatch(failed.message, /names of 2 nodes/);
  // A next page: the same refusal, permanent.
  env.world.nodes.set(FIRST_KEY, [...twins, ...Array.from({ length: 500 }, (_, index) => node(`asleep-${index}`, `asleep-${index}`, { live: false }))]);
  const partial = await refusalOf(client, launch("Studio", { idempotency_key: "target-key-2" }));
  assert.equal(partial.retryable, false);
  assert.match(partial.message, /more nodes than one read returns.*Pass the node's id/);
  // Without an exact live match, several matches stay ambiguous either way.
  assert.match((await refusalOf(client, launch("STUDIO", { idempotency_key: "target-key-3" }))).message, /names of 2 nodes/);
  assert.equal(sentTargets(env).length, 0);
});

test("target_node: an offline node with a padded stored name gets the padded-name refusal by name and by id", async (t) => {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("pad", " lab ", { live: false }), node("alt", "alt-desktop")]);
  await env.claim("pad");
  await env.claim("alt");
  const client = await env.connect();
  const refused = await refusalOf(client, launch("LAB"));
  assert.equal(refused.code, "spawn_target_unavailable");
  assert.equal(refused.retryable, false);
  assert.match(refused.message, /Node " lab " \(pad\) has whitespace around its name/);
  assert.deepEqual(targetIds(refused.alternatives), ["alt"]);
  // By id too, even offline: renaming, not waiting, is what helps.
  const byId = await refusalOf(client, launch("pad", { idempotency_key: "target-key-2" }));
  assert.equal(byId.code, "spawn_target_unavailable");
  assert.equal(byId.retryable, false);
  assert.match(byId.message, /has whitespace around its name/);
  assert.equal(sentTargets(env).length, 0);
});

test("Relay tasks share REST and MCP revisions, membership and date-only semantics", async t => {
  const env = await setup(t);
  const client = await env.connect();
  await env.setRole("member");
  const base = env.origin + "/cloud/api/v1/workspaces/rc-first";
  const headers = { authorization: "Bearer " + env.ownerToken, "content-type": "application/json" };
  const response = await fetch(base + "/tasks", {method:"POST",headers,body:JSON.stringify({title:"Review",due_at:"2026-12-17"})});
  assert.equal(response.status,201);
  assert.equal(response.headers.get("cache-control"),"no-store");
  const {task} = await response.json() as Record<string,any>;
  assert.equal(task.revision,0);
  const list = data(await client.callTool({name:"list_relay_tasks",arguments:{timezone:"America/Los_Angeles"}}));
  assert.equal(list.unassigned[0].due_at,"2026-12-17");
  assert.equal(list.unassigned[0].id,task.id);
  const changed = data(await client.callTool({name:"update_relay_task",arguments:{task_id:task.id,revision:0,owner:{kind:"person",user_id:env.ownerId}}}));
  assert.equal(changed.task.owned,true);
  const stale = await fetch(base+"/tasks/"+task.id,{method:"PATCH",headers,body:JSON.stringify({revision:0,status:"done"})});
  assert.equal(stale.status,409);
  assert.deepEqual(await stale.json(),{error:{code:"revision_conflict"}});
  assert.equal((await fetch(base+"/spawn-targets",{headers})).status,403);
  assert.equal((await fetch(base.replace("rc-first","rc-other")+"/tasks",{headers})).status,403);
  assert.equal((await fetch(base+"/tasks?owned=1",{headers})).status,400);
});

test("Relay tasks deny excluded targets before binding and replay one receipt across clients",async t=>{
  const env=await setup(t);
  env.world.nodes.set(FIRST_KEY,[node("node-1","studio-desktop"),node("node-2","ip-10-private")]);
  await env.claim("node-1");
  await env.claim("node-2");
  const client=await env.connect();
  const {task}=data(await client.callTool({name:"create_relay_task",arguments:{title:"Review"}}));
  const launchTask=(target_node:string)=>client.callTool({name:"spawn_relay_task_agent",arguments:{task_id:task.id,target_node,cli:"codex"}});
  assert.equal((await launchTask("node-2")).isError,true);
  assert.equal((await env.database.query("SELECT id FROM relay_spawns")).rows.length,0);
  const invalid = await client.callTool({ name: "spawn_relay_task_agent",
    arguments: { task_id: task.id, target_node: "node-1", cli: "opencode", model: "missing-provider" } });
  assert.equal((invalid.structuredContent as Record<string, any>).error.code, "invalid_input");
  const first=data(await launchTask("node-1"));
  assert.equal(first.task.spawn_id,first.spawn.spawn_id);
  assert.equal(first.task.status,"in_progress");
  const base=env.origin+"/api/v1/workspaces/"+env.workspaceId;
  const headers={authorization:"Bearer "+env.ownerToken,"content-type":"application/json"};
  const replay=await fetch(base+"/tasks/"+task.id+"/spawn",{method:"POST",headers,body:JSON.stringify({target_node:"node-1",cli:"codex"})});
  assert.equal(replay.status,200);
  const guess = await fetch(base+"/tasks/"+task.id+"/spawn", { method: "POST", headers,
    body: JSON.stringify({ target_node: "node-1", cli: "codex", model: "gpt-6.3-astra" }) });
  assert.equal(guess.status, 200);
  assert.deepEqual((await guess.json() as Record<string, any>).spawn, (await replay.clone().json() as Record<string, any>).spawn);
  assert.equal((await fetch(base+"/tasks/"+task.id+"/spawn",{headers})).status,403);
  assert.equal((await fetch(base+"/tasks/"+task.id+"/release",{method:"POST",headers})).status,403);
  assert.equal((await replay.json() as Record<string,any>).spawn.spawn_id,first.spawn.spawn_id);
  const conflict = await client.callTool({ name: "spawn_relay_task_agent",
    arguments: { task_id: task.id, target_node: "node-1", cli: "codex", model: "gpt-6.3-astra" } });
  assert.equal((conflict.structuredContent as Record<string, any>).error.code, "spawn_model_options_conflict");
  assert.equal(env.world.bodies.filter(b=>b.path==="/v1/actions/spawn/invoke").length,1);
  data(await client.callTool({name:"update_relay_task",arguments:{task_id:task.id,revision:first.task.revision,status:"done",owner:{kind:"person",user_id:env.ownerId}}}));
  await env.database.query("UPDATE relay_spawns SET state='released' WHERE id=$1",[first.spawn.spawn_id]);
  assert.deepEqual((await env.database.query("SELECT owner_user_id,status FROM relay_tasks")).rows,[{owner_user_id:env.ownerId,status:"done"}]);
});

test("Relay tasks paginate globally before grouping and leave reads unchanged", async t => {
  const env = await setup(t);
  const root = env.origin + "/cloud/api/v1/workspaces/rc-first/tasks";
  const headers = { authorization: "Bearer " + env.ownerToken, "content-type": "application/json" };
  for (const [title, due_at, owner] of [["last", null, null], ["first", "2001-01-01", {kind:"person",user_id:env.ownerId}], ["second","2001-01-02",null]]) {
    assert.equal((await fetch(root,{headers,method:"POST",body:JSON.stringify({title,due_at,owner})})).status,201);
  }
  const page = async (query:string) => await (await fetch(root+"?limit=1&"+query,{headers})).json() as Record<string,any>;
  const a = await page("overdue=true");
  assert.equal(a.owned[0].title,"first");
  const b = await page("cursor="+a.next_cursor);
  assert.equal(b.unassigned[0].title,"second");
  const c = await page("cursor="+b.next_cursor);
  assert.equal(c.unassigned[0].title,"last");
  assert.equal(c.next_cursor,null);
  assert.equal((await page("cursor=bad")).error.code,"invalid_cursor");
  assert.equal((await page("limit=201")).error.code,"invalid_input");
  assert.equal((await env.database.query("SELECT count(*)::int AS n FROM relay_tasks WHERE revision<>0")).rows[0]!.n,0);
});

test("Relay task tree mirrors cloud#7091 work-groups/2 M3-M5: parents, agentRefs, PR/CI, reconcile and include filters", async t => {
  const SHA = { open: "a".repeat(40), merged: "b".repeat(40), held: "c".repeat(40) };
  const githubCalls: string[] = [];
  const githubFetch = (async (input: string | URL | Request) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    githubCalls.push(url.pathname);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    const runs = (items: unknown[]) => json({ total_count: items.length, check_runs: items });
    const statuses = (items: unknown[]) => json({ state: "pending", statuses: items });
    switch (url.pathname) {
      case "/repos/acme/app/pulls/7": return json({ state: "open", draft: false, merged: false, head: { sha: SHA.open } });
      case `/repos/acme/app/commits/${SHA.open}/check-runs`:
        return runs([{ status: "completed", conclusion: "success" }, { status: "completed", conclusion: "failure" }]);
      case `/repos/acme/app/commits/${SHA.open}/status`: return statuses([]);
      case "/repos/acme/app/pulls/8": return json({ state: "closed", merged: true, head: { sha: SHA.merged } });
      case `/repos/acme/app/commits/${SHA.merged}/check-runs`: return runs([]);
      case `/repos/acme/app/commits/${SHA.merged}/status`: return statuses([
        { context: "ci", state: "failure", updated_at: "2026-12-19T00:00:00Z", id: 1 },
        { context: "ci", state: "success", updated_at: "2026-12-19T01:00:00Z", id: 2 }]);
      case "/repos/acme/app/pulls/10": return json({ state: "open", draft: true, merged: false, head: { sha: SHA.held } });
      case `/repos/acme/app/commits/${SHA.held}/check-runs`: return runs([{ status: "completed", conclusion: "success" }]);
      case `/repos/acme/app/commits/${SHA.held}/status`: return statuses([{ context: "deploy", state: "pending" }]);
      default: return json({ message: "Not Found" }, 404);
    }
  }) as typeof fetch;
  const readable = new Set(["claude:sess-lead", "codex:s-p"]);
  const reader = await sessionReader(t, readable);
  const env = await setup(t, { githubFetch, readerUrl: reader.url });
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  await env.claim("node-1");
  const base = env.origin + "/api/v1/workspaces/" + env.workspaceId;
  const headers = { authorization: "Bearer " + env.ownerToken, "content-type": "application/json" };
  const call = async (path: string, method = "GET", body?: unknown) => {
    const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json() as Record<string, any> };
  };
  const group = randomUUID();

  // M3: the launched owner and relay#2499's orchestrator from the spawn answer.
  const root = (await call("/tasks", "POST", { title: "Lead the change", status: "in_progress", task_group_id: group })).body.task;
  assert.deepEqual([root.owner, root.orchestrator, root.archived, root.ci_state, root.reconcile_state], [null, null, false, null, "unknown"]);
  assert.equal((await call(`/tasks/${root.id}/spawn`, "POST", { cli: "codex", target_node: "node-1" })).status, 200);
  const invocation = [...env.world.invocations.values()].find(item => item.input?.name === "task-" + root.id)!;
  const leadRef = { session: { source: "claude", sessionId: "sess-lead" }, registrationRef: "ag_lead", relayAddress: "lead@host" };
  invocation.output = { ...invocation.output, task_id: root.id, owner: { name: "lead", agent_id: "ag_lead", verified: true,
    agent_ref: { session: { source: "claude", session_id: "sess-lead" }, registration_ref: "ag_lead", relay_address: "lead@host" } } };
  const ready = (await call(`/tasks/${root.id}/spawn`)).body;
  assert.equal(ready.spawn.status, "ready");
  assert.deepEqual(ready.spawn.owner, { name: "lead", agent_id: "ag_lead", agent_ref: leadRef, verified: true });
  assert.equal(ready.spawn.task_id, root.id);
  // The receipt's relay#2499 owner is redacted with the task: hidden from a caller who cannot read its session.
  readable.delete("claude:sess-lead");
  const unreadable = (await call(`/tasks/${root.id}/spawn`)).body;
  assert.deepEqual([unreadable.spawn.owner, unreadable.task.spawn_orchestrator, unreadable.task.orchestrator], [null, null, null]);
  readable.add("claude:sess-lead");
  const owned = (await call(`/tasks/${root.id}`)).body.task;
  const journal = (await env.database.query<{ orchestrator: any; task_id: string; worker_address: string }>(
    "SELECT orchestrator, task_id, worker_address FROM relay_spawns WHERE id=$1", [owned.spawn_id])).rows[0]!;
  assert.equal(journal.task_id, root.id);
  assert.deepEqual(owned.orchestrator,
    { agent_id: "ag_lead", agent_name: "lead", principal_id: null, source: "spawn", verified: true, agentRef: leadRef });
  assert.deepEqual(owned.owner, { kind: "agent", agent_id: owned.owner_agent_id, agent_name: owned.owner_agent_name, principal_id: null,
    agentRef: { session: null, registrationRef: null, relayAddress: journal.worker_address } });
  assert.equal(owned.reconcile_state, "unknown");

  // M4: pr_state from the pull request; Check Runs first, commit statuses as the fallback and as a hold.
  const child = (await call("/tasks", "POST", { title: "Fix CI", parent_task_id: root.id, task_group_id: group,
    pr_url: "https://github.com/acme/app/pull/7", next_step: "fix the failing check", expected_state: "CI green",
    orchestrator: { agent_name: "planner", registration_ref: "ag_planner", relay_address: "planner@host", session_source: "codex", session_id: "s-p" } })).body.task;
  assert.deepEqual([child.parent_task_id, child.task_group_id, child.pr_state, child.ci_state], [root.id, group, "open", "failing"]);
  assert.ok(child.pr_checked_at);
  assert.deepEqual(child.orchestrator, { agent_id: null, agent_name: "planner", principal_id: null, source: "task", verified: false,
    agentRef: { session: { source: "codex", sessionId: "s-p" }, registrationRef: "ag_planner", relayAddress: "planner@host" } });
  assert.deepEqual([child.next_step, child.expected_state], ["fix the failing check", "CI green"]);
  const grand = (await call("/tasks", "POST", { title: "Ship", parent_task_id: child.id, pr_url: "https://github.com/acme/app/pull/8" })).body.task;
  assert.deepEqual([grand.pr_state, grand.ci_state], ["merged", "passing"]);
  const held = (await call("/tasks", "POST", { title: "Deploy", pr_url: "https://github.com/acme/app/pull/10" })).body.task;
  assert.deepEqual([held.pr_state, held.ci_state], ["draft", "pending"]);
  const missing = (await call("/tasks", "POST", { title: "Gone", pr_url: "https://github.com/acme/app/pull/9" })).body.task;
  assert.deepEqual([missing.pr_state, missing.ci_state], [null, "unknown"]);
  assert.equal((await call("/tasks", "POST", { title: "Explicit", pr_url: "https://github.com/acme/app/pull/7", pr_state: "closed" })).body.task.pr_state, "closed");
  assert.deepEqual(await call("/tasks", "POST", { title: "Doc", pr_url: "https://example.com/review/1" }),
    { status: 400, body: { error: { code: "invalid_input" } } });
  assert.deepEqual(await call(`/tasks/${root.id}`, "PATCH", { revision: owned.revision, refresh_pr: true }),
    { status: 400, body: { error: { code: "pr_url_missing" } } });
  let calls = githubCalls.length;
  const noted = (await call(`/tasks/${child.id}`, "PATCH", { revision: child.revision, next_step: "rerun" })).body.task;
  assert.equal(githubCalls.length, calls, "an unchanged pr_url is not re-read");
  // An explicit refresh waits 30 s after the last read; past it, GitHub is read again.
  assert.equal((await call(`/tasks/${child.id}`, "PATCH", { revision: noted.revision, refresh_pr: true })).status, 429);
  await env.database.query("UPDATE relay_tasks SET pr_checked_at=now() - interval '1 minute' WHERE id=$1", [child.id]);
  const refreshed = (await call(`/tasks/${child.id}`, "PATCH", { revision: noted.revision, refresh_pr: true })).body.task;
  assert.ok(githubCalls.length > calls);
  const cleared = (await call(`/tasks/${missing.id}`, "PATCH", { revision: missing.revision, pr_url: null })).body.task;
  assert.deepEqual([cleared.pr_url, cleared.pr_state, cleared.ci_state, cleared.pr_checked_at], [null, null, null, null]);

  // Parent edges stay a forest.
  assert.deepEqual(await call(`/tasks/${root.id}`, "PATCH", { revision: owned.revision, parent_task_id: grand.id }),
    { status: 409, body: { error: { code: "parent_cycle" } } });
  assert.deepEqual(await call(`/tasks/${child.id}`, "PATCH", { revision: refreshed.revision, parent_task_id: child.id }),
    { status: 409, body: { error: { code: "parent_cycle" } } });
  assert.deepEqual(await call("/tasks", "POST", { title: "Orphan", parent_task_id: randomUUID() }),
    { status: 400, body: { error: { code: "parent_not_found" } } });

  // M5: reconcile_state, settled and archived.
  const settled = (await call(`/tasks/${grand.id}`, "PATCH", { revision: grand.revision, status: "done" })).body.task;
  assert.equal(settled.reconcile_state, "completed");
  const archived = (await call("/tasks", "POST", { title: "Old", archived: true })).body.task;
  assert.equal(archived.archived, true);
  assert.ok(archived.archived_at);
  assert.ok(!(await call("/tasks?limit=200")).body.unassigned.some((item: any) => item.id === archived.id));
  assert.deepEqual((await call("/tasks?archived=true")).body.unassigned.map((item: any) => item.id), [archived.id]);
  const reconcile = async (body: Record<string, unknown>) => (await call("/tasks", "POST", { title: "R", ...body })).body.task.reconcile_state;
  assert.equal(await reconcile({ reconcile_state: "blocked_on_decision", due_at: "2020-01-01" }), "blocked_on_decision");
  assert.equal(await reconcile({ due_at: "2020-01-01" }), "overdue");
  assert.equal(await reconcile({ due_at: new Date(Date.now() + 2 * 3600_000).toISOString() }), "due_soon");
  assert.equal(await reconcile({ due_at: "2099-01-01" }), "on_track");
  assert.equal(await reconcile({}), "unknown");

  calls = githubCalls.length;
  const tree = (await call("/tasks/tree")).body;
  assert.equal(githubCalls.length, calls, "tree reads never call GitHub");
  assert.deepEqual(Object.keys(tree), ["contract", "workspace_id", "as_of", "include", "visibility", "counts", "next_cursor", "truncated",
    "managers", "unmanaged", "settled", "archived"]);
  assert.deepEqual([tree.contract, tree.workspace_id, tree.include, tree.visibility, tree.next_cursor, tree.truncated],
    ["relay-tasks-tree/1", env.workspaceId, ["active", "settled"], "checked", null, false]);
  // Task nodes by root lifecycle: the settled grandchild of an active root counts as active.
  const totals = (await env.database.query<{ active: number; archived: number }>(
    `SELECT count(*) FILTER (WHERE archived_at IS NULL)::int AS active, count(*) FILTER (WHERE archived_at IS NOT NULL)::int AS archived
      FROM relay_tasks WHERE workspace_id=$1`, [env.workspaceId])).rows[0]!;
  assert.deepEqual(tree.counts, { managers: 1, active: totals.active, settled: 0, archived: totals.archived });
  // Active roots group under their visible reports_to agent; the relay#2499 report names "lead".
  const leadGroup = tree.managers.find((item: any) => item.agent_name === "lead");
  // "lead" is not in this workspace's roster: kind and online are unknown (null), never guessed.
  assert.deepEqual(Object.keys(leadGroup), ["agent_id", "agent_name", "kind", "online", "tasks"]);
  assert.deepEqual([leadGroup.agent_id, leadGroup.kind, leadGroup.online], ["ag_lead", null, null]);
  const lead = leadGroup.tasks[0];
  assert.deepEqual(Object.keys(lead), ["id", "title", "owner_agent_id", "owner_agent_name", "reports_to", "parent_task_id", "status", "spawn_state",
    "session_id", "session_source", "agentRef", "pr_url", "pr_state", "ci_state", "reconcile_state", "started_at", "updated_at", "elapsed_ms", "children"]);
  assert.deepEqual([lead.id, lead.status, lead.reports_to], [root.id, "in_progress", { agent_id: "ag_lead", agent_name: "lead" }]);
  assert.ok(lead.elapsed_ms >= 0 && Date.parse(lead.started_at) <= Date.parse(tree.as_of));
  assert.deepEqual(lead.children.map((item: any) => [item.id, item.reports_to]), [[child.id, { agent_id: null, agent_name: "planner" }]]);
  assert.deepEqual(lead.children[0].children.map((item: any) => [item.id, item.status]), [[grand.id, "settled"]]);
  assert.equal(tree.managers.length, 1, "no synthetic manager row: roots without a visible manager are unmanaged");
  assert.ok(tree.unmanaged.length > 0 && tree.unmanaged.every((node: any) => node.reports_to === null || node.reports_to.agent_id === null));
  assert.ok(!tree.settled.some((item: any) => item.id === grand.id), "a settled descendant stays under its root");
  assert.deepEqual(tree.archived, [], "arrays left out of include are empty");
  const active = (await call("/tasks/tree?include=active")).body;
  assert.deepEqual(active.managers.find((item: any) => item.agent_name === "lead").tasks[0].children[0].children, []);
  assert.deepEqual(active.counts, tree.counts, "counts are returned for every lifecycle whatever include says");
  const onlyArchived = (await call("/tasks/tree?include=archived")).body;
  assert.deepEqual([onlyArchived.archived.map((item: any) => item.id), onlyArchived.managers, onlyArchived.unmanaged, onlyArchived.settled],
    [[archived.id], [], [], []]);
  const grouped = (await call(`/tasks/tree?include=active&task_group_id=${group}`)).body.managers;
  assert.deepEqual(grouped.map((item: any) => [item.agent_name, item.tasks.map((task: any) => [task.id, task.children.map((c: any) => c.id)])]),
    [["lead", [[root.id, [child.id]]]]]);
  const limited = (await call("/tasks/tree?limit=1")).body;
  assert.ok(limited.next_cursor && limited.truncated);
  assert.deepEqual(await call("/tasks/tree?include=everything"), { status: 400, body: { error: { code: "invalid_input" } } });
  assert.deepEqual(await call("/tasks/tree?limit=201"), { status: 400, body: { error: { code: "invalid_input" } } });
});

test("Relay task tree redacts hidden managers before grouping, counting and paging; units never split across pages", async t => {
  const visibleSessions = new Set(["claude:s-owner-visible", "codex:s-lead-visible"]);
  const reader = await sessionReader(t, visibleSessions);
  const env = await setup(t, { readerUrl: reader.url });
  env.world.addAgent("hidden-worker");
  env.world.addAgent("visible-worker");
  const leadAgent = env.world.addAgent("lead");
  const secretAgent = env.world.addAgent("secret-manager");
  env.presence.push({ agent_id: leadAgent.id, agent_name: "lead", status: "online" });
  const base = env.origin + "/api/v1/workspaces/" + env.workspaceId;
  const headers = { authorization: "Bearer " + env.ownerToken, "content-type": "application/json" };
  const call = async (path: string, method = "GET", body?: unknown) => {
    const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json() as Record<string, any> };
  };
  const create = async (body: Record<string, unknown>) => (await call("/tasks", "POST", body)).body.task;
  const hiddenManager = { agent_id: secretAgent.id, agent_name: "secret-manager", registration_ref: "ag_secret", relay_address: "secret-manager@host",
    session_id: "s-manager-hidden", session_source: "claude" };
  const lead = { agent_id: leadAgent.id, agent_name: "lead", session_id: "s-lead-visible", session_source: "codex" };
  const managed = await create({ title: "Managed by a hidden agent", due_at: "2030-01-01", orchestrator: hiddenManager });
  const otherRoot = await create({ title: "Hidden owner", session_id: "s-owner-hidden", session_source: "claude",
    owner: { kind: "agent", agent_name: "hidden-worker", relay_address: "hidden-worker@host" } });
  // The parent's children are created after another root: they still travel with their parent.
  const child = await create({ title: "Child (visible lead)", parent_task_id: managed.id, orchestrator: lead });
  const settledChild = await create({ title: "Settled child", parent_task_id: managed.id, status: "done", orchestrator: hiddenManager });
  const visibleOwner = await create({ title: "Visible owner", session_id: "s-owner-visible", session_source: "claude",
    owner: { kind: "agent", agent_name: "visible-worker" } });
  const leadRoot = await create({ title: "Managed by visible lead", orchestrator: lead });
  // A second root of the same visible agent_id, even under a different name, joins the same group.
  const leadRoot2 = await create({ title: "Also managed by lead", orchestrator: { ...lead, agent_name: "lead-renamed" } });
  // A manager known by name alone forms no group (as Cloud): two such roots with the same name are two unmanaged units.
  const nameOnly = await create({ title: "Name-only manager", orchestrator: { agent_name: "lead" } });
  const nameOnly2 = await create({ title: "Name-only manager again", orchestrator: { agent_name: "lead" } });
  const settledRoot = await create({ title: "Done", status: "done", orchestrator: hiddenManager });
  const archived = await create({ title: "Archived", archived: true, orchestrator: hiddenManager });
  // Every task answer is redacted, not only the tree; the stored row is unchanged.
  assert.equal(managed.orchestrator, null);
  assert.equal((await env.database.query<{ orchestrator_agent_name: string }>("SELECT orchestrator_agent_name FROM relay_tasks WHERE id=$1",
    [managed.id])).rows[0]!.orchestrator_agent_name, "secret-manager");
  assert.equal((await call(`/tasks/${otherRoot.id}`)).body.task.owner, null);
  const listed = (await call("/tasks?limit=200")).body;
  assert.equal(listed.visibility, "checked");
  const secrets = ["secret-manager", secretAgent.id, "ag_secret", "s-manager-hidden", "hidden-worker", "s-owner-hidden"];
  const leaks = (value: unknown) => secrets.filter(secret => JSON.stringify(value).includes(secret));
  assert.deepEqual(leaks(listed), []);

  const all = "/tasks/tree?include=active,settled,archived";
  const tree = (await call(all)).body;
  assert.deepEqual(leaks(tree), []);
  assert.equal(tree.visibility, "checked");
  // Groups come from the redacted set: only the visible lead (by agent_id) has one, with roster kind and
  // live presence. The hidden manager's root, a root with no manager and a name-only manager's root are
  // all unmanaged, identically: no synthetic manager row and no reason field.
  assert.deepEqual(tree.managers.map((item: any) => [item.agent_id, item.agent_name, item.kind, item.online, item.tasks.map((task: any) => task.id)]),
    [[leadAgent.id, "lead", "agent", true, [leadRoot.id, leadRoot2.id]]]);
  assert.deepEqual(Object.keys(tree.managers[0]), ["agent_id", "agent_name", "kind", "online", "tasks"]);
  const unmanagedIds = [managed.id, otherRoot.id, visibleOwner.id, nameOnly.id, nameOnly2.id].sort();
  assert.deepEqual(tree.unmanaged.map((node: any) => node.id), unmanagedIds);
  const nodeOf = (id: string) => tree.unmanaged.find((node: any) => node.id === id);
  for (const id of unmanagedIds) assert.deepEqual(Object.keys(nodeOf(id)), Object.keys(tree.managers[0].tasks[0]));
  const managedNode = nodeOf(managed.id);
  assert.equal(managedNode.reports_to, null);
  assert.deepEqual(nodeOf(nameOnly.id).reports_to, { agent_id: null, agent_name: "lead" });
  assert.deepEqual(managedNode.children.map((node: any) => [node.id, node.status, node.reports_to]),
    [[child.id, "todo", { agent_id: leadAgent.id, agent_name: "lead" }], [settledChild.id, "settled", null]]);
  const hidden = nodeOf(otherRoot.id);
  assert.deepEqual([hidden.owner_agent_id, hidden.owner_agent_name, hidden.agentRef, hidden.session_id, hidden.session_source], [null, null, null, null, null]);
  assert.deepEqual(nodeOf(visibleOwner.id).agentRef.session, { source: "claude", sessionId: "s-owner-visible" });
  assert.deepEqual([tree.settled.map((node: any) => node.id), tree.archived.map((node: any) => [node.id, node.reports_to])],
    [[settledRoot.id], [[archived.id, null]]]);
  // Task nodes by root lifecycle (the settled child of an active root is active); one visible manager group.
  assert.deepEqual(tree.counts, { managers: 1, active: 9, settled: 1, archived: 1 });
  // One batched Reader check per answer, naming each distinct session once.
  const checks = reader.visibilityChecks.length;
  await call(all);
  assert.equal(reader.visibilityChecks.length, checks + 1);
  assert.deepEqual(reader.visibilityChecks.at(-1)!.map(ref => ref.source + ":" + ref.sessionId).sort(),
    ["claude:s-manager-hidden", "claude:s-owner-hidden", "claude:s-owner-visible", "codex:s-lead-visible"]);

  // Pages of whole units (limit=1): manager groups, then unmanaged, settled and archived root trees, by bucket
  // and stable key. The parent and its later-created children never split; lifecycles and grouping hold.
  const walk = async () => {
    const pages: Array<Record<string, any>> = [];
    let cursor: string | null = null;
    do {
      const page: Record<string, any> = (await call(all + "&limit=1" + (cursor ? "&cursor=" + cursor : ""))).body;
      pages.push(page);
      assert.equal(page.truncated, page.next_cursor !== null);
      cursor = page.next_cursor;
    } while (cursor);
    return pages;
  };
  const units = (page: Record<string, any>) => [
    ...page.managers.map((item: any) => [item.agent_name, item.tasks.map((task: any) => task.id)]),
    ...page.unmanaged.map((node: any) => ["unmanaged", [node.id]]),
    ...page.settled.map((node: any) => ["settled", [node.id]]),
    ...page.archived.map((node: any) => ["archived", [node.id]])];
  const ids = (nodes: any[]): string[] => nodes.flatMap((node: any) => [node.id, ...ids(node.children)]);
  const everyId = (page: Record<string, any>) =>
    ids([...page.managers.flatMap((item: any) => item.tasks), ...page.unmanaged, ...page.settled, ...page.archived]);
  const pages = await walk();
  // limit=1: both roots of the one visible agent_id are one unit on one page; the two name-only roots are two units.
  assert.deepEqual(pages.map(units), [
    [["lead", [leadRoot.id, leadRoot2.id]]], ...unmanagedIds.map(id => [["unmanaged", [id]]]),
    [["settled", [settledRoot.id]]], [["archived", [archived.id]]]]);
  const parentPage = pages.find(page => page.unmanaged[0]?.id === managed.id)!;
  assert.deepEqual(everyId(parentPage), [managed.id, child.id, settledChild.id]);
  assert.deepEqual(parentPage.unmanaged[0].children.map((node: any) => node.status), ["todo", "settled"]);
  assert.deepEqual(pages.flatMap(everyId).sort(),
    [managed.id, otherRoot.id, child.id, settledChild.id, visibleOwner.id, leadRoot.id, leadRoot2.id, nameOnly.id, nameOnly2.id,
      settledRoot.id, archived.id].sort());
  for (const page of pages) {
    assert.deepEqual(page.counts, tree.counts);
    assert.deepEqual(leaks(page), []);
  }
  assert.deepEqual(await call("/tasks/tree?cursor=not-a-cursor"), { status: 400, body: { error: { code: "invalid_cursor" } } });

  // Redaction comes before grouping, counting and paging: a caller who can see the manager's session
  // gets its group, one more manager in counts and a different unit layout, while the hidden caller's
  // pages and counts show no trace of it.
  for (const key of ["claude:s-manager-hidden", "claude:s-owner-hidden"]) visibleSessions.add(key);
  const seeing = await walk();
  const groupOrder = [[leadAgent.id, "lead", [leadRoot.id, leadRoot2.id]], [secretAgent.id, "secret-manager", [managed.id]]]
    .sort((a, b) => ((a[0] as string) < (b[0] as string) ? -1 : 1)).map(([, name, ids]) => [[name, ids]]);
  assert.deepEqual(seeing.map(units), [...groupOrder,
    ...[otherRoot.id, visibleOwner.id, nameOnly.id, nameOnly2.id].sort().map(id => [["unmanaged", [id]]]),
    [["settled", [settledRoot.id]]], [["archived", [archived.id]]]]);
  assert.deepEqual(seeing[0]!.counts, { managers: 2, active: 9, settled: 1, archived: 1 });
  // A roster agent with no presence row: online is unknown (null), never false.
  env.presence.splice(0, env.presence.length);
  const noPresence = (await call(all)).body.managers.find((item: any) => item.agent_id === leadAgent.id);
  assert.deepEqual([noPresence.kind, noPresence.online], ["agent", null]);
  env.presence.push({ agent_id: leadAgent.id, agent_name: "lead", status: "offline" });
  assert.equal((await call(all)).body.managers.find((item: any) => item.agent_id === leadAgent.id).online, false);
  for (const key of ["claude:s-manager-hidden", "claude:s-owner-hidden"]) visibleSessions.delete(key);

  // Fail closed: with the sessions Reader unavailable, every session-scoped reference is hidden.
  const closed = await setup(t);
  closed.world.addAgent("visible-worker");
  const closedHeaders = { authorization: "Bearer " + closed.ownerToken, "content-type": "application/json" };
  const closedBase = closed.origin + "/api/v1/workspaces/" + closed.workspaceId;
  const made = (await (await fetch(closedBase + "/tasks", { method: "POST", headers: closedHeaders, body: JSON.stringify({ title: "Visible elsewhere",
    session_id: "s-owner-visible", session_source: "claude", owner: { kind: "agent", agent_name: "visible-worker" },
    orchestrator: { agent_name: "lead", session_id: "s-lead-visible", session_source: "codex" } }) })).json() as Record<string, any>).task;
  const closedTree = await (await fetch(closedBase + "/tasks/tree", { headers: closedHeaders })).json() as Record<string, any>;
  assert.equal(closedTree.visibility, "unavailable");
  assert.deepEqual(closedTree.managers, []);
  assert.equal(closedTree.counts.managers, 0);
  const node = closedTree.unmanaged.find((item: any) => item.id === made.id);
  assert.deepEqual([node.owner_agent_name, node.agentRef, node.session_id, node.reports_to], [null, null, null, null]);
});

test("Session visibility sends 3,000-session batches under one read token, fails the whole answer closed, refuses over 15,000", async t => {
  const refs = Array.from({ length: 7_001 }, (_, index) => ({ source: index % 2 ? "claude" : "codex", sessionId: `s-${index}` }));
  const visibleKeys = new Set(refs.filter((_, index) => index % 3 === 0).map(ref => `${ref.source}:${ref.sessionId}`));
  const reader = await sessionReader(t, visibleKeys);
  const config = {
    relayhistoryUrl: reader.url, relayhistoryPublicUrl: reader.url,
    sessionReadApi: { url: reader.url, publicUrl: reader.url, secret: "session-read-secret-session-read-secret-", mintReaderKind: true },
  } as unknown as SelfhostConfig;
  const identity = { userId: randomUUID(), organizationId: randomUUID(), workspaceId: randomUUID(), role: "owner" as const,
    callerToken: "sh_at_" + randomUUID(), readerKind: "device" as const };
  const logs: string[] = [];
  const check = readerSessionVisibility(config, identity, (line, fields) => logs.push(line + " " + JSON.stringify(fields)));
  // Multi-batch parity: the same answer as one unbounded check, from ceil(7001 / 3000) = 3 requests, one token mint.
  const answer = await check(refs);
  assert.equal(SESSION_VISIBILITY_BATCH, 3_000);
  assert.deepEqual(reader.visibilityChecks.map(batch => batch.length), [3_000, 3_000, 1_001]);
  assert.deepEqual(reader.visibilityChecks.flat(), refs);
  assert.equal(reader.mints.length, 1);
  assert.deepEqual([...answer!].sort(), [...visibleKeys].sort());
  // Any failed batch fails the whole answer closed (null: every reference hidden), never a partial set.
  reader.failing.add(reader.visibilityChecks.length + 2);
  assert.equal(await check(refs), null);
  // Over 15,000 sessions is refused before any request, never truncated.
  const before = reader.visibilityChecks.length;
  const tooMany = Array.from({ length: SESSION_VISIBILITY_MAX_REFS + 1 }, (_, index) => ({ source: "claude", sessionId: `x-${index}` }));
  assert.equal(await check(tooMany), null);
  assert.equal(reader.visibilityChecks.length, before);
  assert.ok(logs.some(line => line.includes("too_many")));
  // No read scope (no identity) is unavailable too.
  assert.equal(await readerSessionVisibility(config, null, () => undefined)(refs.slice(0, 2)), null);
});

test("Relay task PR reads: atomic workspace budget, 30 s refresh wait (also for a resent pr_url), slot given back", async t => {
  const githubCalls: string[] = [];
  const githubFetch = (async (input: string | URL | Request) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    githubCalls.push(url.pathname);
    const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
    if (/\/pulls\/\d+$/.test(url.pathname)) return json({ state: "open", draft: false, merged: false, head: { sha: "d".repeat(40) } });
    if (url.pathname.endsWith("/check-runs")) return json({ total_count: 1, check_runs: [{ status: "completed", conclusion: "success" }] });
    return json({ state: "success", statuses: [] });
  }) as typeof fetch;
  const env = await setup(t, { githubFetch });
  const base = env.origin + "/api/v1/workspaces/" + env.workspaceId;
  const headers = { authorization: "Bearer " + env.ownerToken, "content-type": "application/json" };
  const call = async (path: string, method = "GET", body?: unknown) => {
    const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json() as Record<string, any> };
  };
  const pr = (n: number) => `https://github.com/acme/app/pull/${n}`;
  const first = (await call("/tasks", "POST", { title: "PR", pr_url: pr(1) })).body.task;
  assert.deepEqual([first.pr_state, first.ci_state], ["open", "passing"]);
  // The 30 s wait applies to an explicit refresh and to a request that resends the same pr_url.
  assert.deepEqual(await call(`/tasks/${first.id}`, "PATCH", { revision: first.revision, refresh_pr: true }),
    { status: 429, body: { error: { code: "pr_refresh_throttled" } } });
  assert.deepEqual(await call(`/tasks/${first.id}`, "PATCH", { revision: first.revision, refresh_pr: true, pr_url: pr(1) }),
    { status: 429, body: { error: { code: "pr_refresh_throttled" } } });
  // A stale revision costs no GitHub read.
  const calls = githubCalls.length;
  assert.deepEqual(await call(`/tasks/${first.id}`, "PATCH", { revision: first.revision + 5, pr_url: pr(2) }),
    { status: 409, body: { error: { code: "revision_conflict" } } });
  assert.equal(githubCalls.length, calls);
  // The workspace budget: 30 reads a minute, reserved atomically before each read.
  for (let n = 2; n <= 30; n++) assert.equal((await call("/tasks", "POST", { title: "PR " + n, pr_url: pr(n) })).body.task.ci_state, "passing");
  const reads = githubCalls.length;
  const over = (await call("/tasks", "POST", { title: "Over budget", pr_url: pr(31) })).body.task;
  assert.deepEqual([over.pr_url, over.pr_state, over.ci_state, over.pr_checked_at], [pr(31), null, "unknown", null]);
  assert.equal(githubCalls.length, reads, "a refused read never calls GitHub");
  // An explicit refresh past the budget is refused and gives the task's refresh slot back.
  await env.database.query("UPDATE relay_tasks SET pr_checked_at=now() - interval '1 hour' WHERE id=$1", [first.id]);
  const before = (await env.database.query<{ pr_checked_at: Date }>("SELECT pr_checked_at FROM relay_tasks WHERE id=$1", [first.id])).rows[0]!.pr_checked_at;
  assert.deepEqual(await call(`/tasks/${first.id}`, "PATCH", { revision: first.revision, refresh_pr: true }),
    { status: 429, body: { error: { code: "pr_refresh_throttled" } } });
  const after = (await env.database.query<{ pr_checked_at: Date }>("SELECT pr_checked_at FROM relay_tasks WHERE id=$1", [first.id])).rows[0]!.pr_checked_at;
  assert.equal(after.getTime(), before.getTime());
  // A new window: the read is allowed again.
  await env.database.query("UPDATE relay_task_policies SET pr_read_window_start=now() - interval '2 minutes' WHERE workspace_id=$1", [env.workspaceId]);
  const refreshed = (await call(`/tasks/${first.id}`, "PATCH", { revision: first.revision, refresh_pr: true })).body.task;
  assert.equal(refreshed.ci_state, "passing");
  assert.ok(Date.parse(refreshed.pr_checked_at) > before.getTime());
});

test("Relay task refresh slot is bound to the loaded revision and pr_url: a stale refresh is 409 and moves nothing", async t => {
  const env = await setup(t);
  const base = env.origin + "/api/v1/workspaces/" + env.workspaceId;
  const headers = { authorization: "Bearer " + env.ownerToken, "content-type": "application/json" };
  // No GitHub connection here: the PR read answers unknown without a network call.
  const created = await (await fetch(base + "/tasks", { method: "POST", headers,
    body: JSON.stringify({ title: "PR", pr_url: "https://github.com/acme/app/pull/1" }) })).json() as Record<string, any>;
  const id = created.task.id as string;
  await env.database.query("UPDATE relay_tasks SET pr_checked_at=now() - interval '1 hour' WHERE id=$1", [id]);
  const workspace = (await env.database.query<{ relaycast_api_key: string }>("SELECT * FROM workspaces WHERE id=$1", [env.workspaceId])).rows[0]!;
  // Another client changes the task (new revision, pr_url cleared) after this request loaded it and before
  // it claims the refresh slot: the window where the claim must not touch the newer task.
  let raced = false;
  const database = {
    query: async (sql: string, params?: unknown[]) => {
      if (!raced && sql.includes("UPDATE relay_tasks SET pr_checked_at=$3")) {
        raced = true;
        await env.database.query("UPDATE relay_tasks SET revision=revision+1, pr_url=NULL, pr_checked_at=NULL WHERE id=$1", [id]);
      }
      return env.database.query(sql, params as never);
    },
    transaction: <T,>(run: (tx: never) => Promise<T>) => env.database.transaction(run as never) as Promise<T>,
  };
  const context = {
    launch: true, authMode: "cli_login",
    principal: { userId: env.ownerId, scopes: ["cli:auth"], pendingHandoff: false, handoff: false },
    workspace: { id: env.workspaceId, relaycastApiKey: workspace.relaycast_api_key, relaycastWorkspaceId: "rc-first" },
    relay: { database, client: {} },
  } as unknown as McpContext;
  await assert.rejects(taskService(context, "bearer").update(id, { revision: created.task.revision, refresh_pr: true }),
    (error: any) => error.status === 409 && error.code === "revision_conflict");
  assert.ok(raced);
  const row = (await env.database.query<{ revision: number; pr_url: string | null; pr_checked_at: Date | null }>(
    "SELECT revision, pr_url, pr_checked_at FROM relay_tasks WHERE id=$1", [id])).rows[0]!;
  assert.deepEqual([row.revision, row.pr_url, row.pr_checked_at], [created.task.revision + 1, null, null], "the newer task is untouched");
  // Unchanged task within the 30 s wait: still a throttle, not a conflict.
  const fresh = await (await fetch(base + "/tasks", { method: "POST", headers,
    body: JSON.stringify({ title: "PR 2", pr_url: "https://github.com/acme/app/pull/2" }) })).json() as Record<string, any>;
  assert.deepEqual(await (await fetch(base + "/tasks/" + fresh.task.id, { method: "PATCH", headers,
    body: JSON.stringify({ revision: fresh.task.revision, refresh_pr: true }) })).json(), { error: { code: "pr_refresh_throttled" } });
});

test("Relay tasks REST requester launches in_progress, refreshes and releases without implicit GET activity",async t=>{
  const env=await setup(t);
  env.world.nodes.set(FIRST_KEY,[node("node-1","studio-desktop")]);
  await env.claim("node-1");
  const base=env.origin+"/api/v1/workspaces/"+env.workspaceId;
  const headers={authorization:"Bearer "+env.ownerToken,"content-type":"application/json"};
  const call=async(path:string,method="GET",body?:unknown)=>{
    const res=await fetch(base+path,{method,headers,body:JSON.stringify(body)});
    return await res.json() as Record<string,any>;
  };
  assert.equal((await call("/spawn-targets?harness=codex")).targets[0].target_node,"node-1");
  const root="/tasks/"+(await call("/tasks","POST",{title:"Run",status:"in_progress"})).task.id;
  assert.equal((await call(root+"/spawn")).error.code,"spawn_not_started");
  const launched=await call(root+"/spawn","POST",{cli:"codex",target_node:"node-1"});
  assert.equal(launched.task.owner_kind,"agent");
  const admin = randomUUID();
  await env.database.query("INSERT INTO users (id,email,name) VALUES ($1,'otheradmin@example.test','Admin')",[admin]);
  await env.database.query("INSERT INTO organization_memberships (organization_id,user_id,role) VALUES ($1,$2,'admin')",[env.orgId,admin]);
  headers.authorization="Bearer "+await env.deviceToken(admin,env.workspaceId);
  const before=env.world.bodies.length;
  assert.equal((await call(root+"/spawn")).error.code,"spawn_not_owned");
  assert.equal((await call(root+"/release","POST")).error.code,"spawn_not_owned");
  assert.equal(env.world.bodies.length,before);
  headers.authorization="Bearer "+await env.deviceToken(env.ownerId,env.workspaceId);
  const count=env.world.bodies.length;
  assert.equal((await call(root)).task.spawn_state,"accepted");
  assert.equal((await call("/tasks")).owned[0].revision,launched.task.revision);
  assert.equal(env.world.bodies.length,count);
  await env.setRole("member");
  assert.equal((await call(root+"/release","POST")).error.code,"forbidden");
  await env.setRole("owner");
  assert.equal((await call(root+"/spawn")).spawn.status,"ready");
  const released=await call(root+"/release","POST");
  assert.equal(released.spawn.status,"released");
  assert.equal(released.task.owner_kind,null);
});

for (const deniedFirst of [true, false]) {
  test(`Relay tasks resolve exact twins before policy and filter advice (denied first: ${deniedFirst})`, async t => {
    const env = await setup(t);
    const twins = [node("denied-id", "Twin", { machine: "ip-10-private" }), node("allowed-node", "twin")];
    env.world.nodes.set(FIRST_KEY, deniedFirst ? twins : twins.reverse());
    await env.claim("denied-id");
    await env.claim("allowed-node");
    const client = await env.connect();
    const { task } = data(await client.callTool({ name: "create_relay_task", arguments: { title: "Resolve target" } }));
    const spawn = (target_node: string) => client.callTool({ name: "spawn_relay_task_agent",
      arguments: { task_id: task.id, cli: "codex", target_node } });
    const picker = await fetch(env.origin + "/api/v1/workspaces/rc-first/spawn-targets",
      { headers: { authorization: "Bearer " + env.ownerToken } });
    assert.deepEqual((await picker.json() as { targets: { target_node: string }[] }).targets.map(t => t.target_node), ["allowed-node"]);
    for (const name of ["missing", "TWIN"]) {
      const refused = await spawn(name);
      assert.equal(refused.isError, true);
      assert.doesNotMatch(JSON.stringify(refused), /denied-id/);
      assert.match(JSON.stringify(refused), /allowed-node/);
    }
    assert.match(JSON.stringify(await spawn("Twin")), /spawn_target_denied/);
    assert.equal((await env.database.query("SELECT id FROM relay_spawns")).rows.length, 0);
    assert.equal(data(await spawn("twin")).spawn.target_node, "allowed-node");
    assert.equal(env.world.bodies.filter(b => b.path === "/v1/actions/spawn/invoke").length, 1);
  });
}

/** A second admin with their own desktop and one launched agent; the last owner cannot leave. */
async function departing(t: TestContext) {
  const env = await setup(t);
  env.world.nodes.set(FIRST_KEY, [node("node-1", "studio-desktop")]);
  const admin = await env.post(`/api/v1/organizations/${env.orgId}/memberships`, { email: "leaver@example.test", name: "Leaver", role: "admin" });
  assert.equal(admin.status, 200);
  const userId = admin.body.userId as string;
  await env.claim("node-1", userId);
  const client = await env.connect(await env.deviceToken(userId, env.workspaceId));
  const spawnAs = async (name = "reviewer-1", key = "launch-key-1") =>
    data(await client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", { name, idempotency_key: key }) })).spawn_id as string;
  const states = async () => Object.fromEntries((await env.database.query<{ agent_name: string; state: string }>(
    "SELECT agent_name, state FROM relay_spawns")).rows.map(row => [row.agent_name, row.state]));
  const outcomes = async () => (await env.database.query<{ outcome: string | null }>(
    "SELECT outcome FROM relay_spawn_retirements ORDER BY created_at")).rows.map(row => row.outcome);
  const remove = async () => assert.equal((await env.del(`/api/v1/organizations/${env.orgId}/memberships/${userId}`)).status, 204);
  const demote = async () => assert.equal((await env.post(`/api/v1/organizations/${env.orgId}/memberships`,
    { email: "leaver@example.test", name: "Leaver", role: "guest" })).status, 200);
  let now = Date.now();
  const worker = new LaunchRetirement({ database: env.database, keyring: KEYRING, now: () => new Date(now),
    client: createRelaycastClient({ internalOrigin: "http://relaycast.internal", fetchImpl: env.fetchImpl }) });
  return { ...env, userId, client, spawnAs, states, outcomes, remove, demote, worker, advance: (ms: number) => { now += ms; } };
}
const eventually = async (check: () => Promise<boolean> | boolean) => {
  for (let i = 0; i < 100; i += 1) { if (await check()) return; await new Promise(resolve => setTimeout(resolve, 20)); }
  assert.fail("condition not reached");
};
const toAgent = (env: Env, path: string) => env.world.bodies.filter(body => body.method === "POST" && body.path === path);

for (const way of ["remove", "demote"] as const) {
  test(`owner left (${way}): the agents a person launched lose their token and are released; a teammate's are not`, async (t) => {
    const env = await departing(t);
    await env.spawnAs();
    const worker = env.world.agents.get("reviewer-1")!;
    await env.database.query("UPDATE fleet_node_owners SET user_id = $1", [env.ownerId]);
    const teammate = await env.connect();
    data(await teammate.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", { name: "teammate-1", idempotency_key: "launch-key-2" }) }));

    await env[way]();
    await eventually(() => !env.world.agents.has("reviewer-1"));
    await eventually(async () => (await env.states())["reviewer-1"] === "released");
    const [revoked] = toAgent(env, "/v1/agents/reviewer-1/revoke-token");
    assert.equal(revoked!.body!.expected_agent_id, worker.id);
    const release = toAgent(env, "/v1/agents/release-exact").find(body => body.body!.name === "reviewer-1")!;
    assert.equal(release.body!.expected_agent_id, worker.id);
    assert.ok(env.world.bodies.indexOf(revoked!) < env.world.bodies.indexOf(release), "the token ends before the release is asked for");
    assert.ok(env.world.agents.has("teammate-1"));
    assert.equal((await env.states())["teammate-1"], "accepted");
    assert.deepEqual(await env.outcomes(), ["released"]);
  });
}

test("owner left: a machine that ignores the release has a minute, then the agent is removed outright", async (t) => {
  const env = await departing(t);
  await env.spawnAs();
  env.world.workspaceReleaseOutcome.mode = "pending";
  const token = env.world.agents.get("reviewer-1")!.token;
  await env.remove();
  await eventually(() => toAgent(env, "/v1/agents/release-exact").length === 1);
  assert.notEqual(env.world.agents.get("reviewer-1")!.token, token);
  assert.deepEqual(await env.outcomes(), [null]);
  // Not due yet, then due. The first attempt leaves the agent so its machine can stop it.
  assert.deepEqual(await env.worker.drain(), { completed: 0, pending: 0 });
  assert.ok(env.world.agents.has("reviewer-1"));
  env.advance(61_000);
  assert.deepEqual(await env.worker.drain(), { completed: 1, pending: 0 });
  assert.equal(env.world.agents.has("reviewer-1"), false);
  assert.equal((await env.states())["reviewer-1"], "released");
  // Each attempt has its own idempotency key, so a stuck release is never just replayed.
  assert.equal(toAgent(env, "/v1/agents/release-exact").length, 2);
});

for (const [status, code] of [[503, "node_dispatch_unavailable"], [409, "agent_release_identity_mismatch"]] as const) {
  test(`owner left: a release that keeps failing with ${status} does not keep the agent`, async (t) => {
    const env = await departing(t);
    await env.spawnAs();
    const failed = { status, code, after: false };
    env.world.failures.set("POST /v1/agents/release-exact", [failed, failed, failed]);
    await env.remove();
    await eventually(() => toAgent(env, "/v1/agents/release-exact").length === 1);
    await eventually(() => env.worker.drain().then(() => true));
    assert.ok(env.world.agents.has("reviewer-1"));
    env.advance(61_000);
    assert.deepEqual(await env.worker.drain(), { completed: 1, pending: 0 });
    assert.equal(env.world.agents.has("reviewer-1"), false);
  });
}

test("owner left: an unreachable Relaycast only delays it, and rejoining does not cancel it", async (t) => {
  const env = await departing(t);
  await env.spawnAs();
  env.world.failures.set("GET /v1/agents/reviewer-1", [{ status: 503, code: "unavailable", after: false }]);
  await env.remove();
  await eventually(async () => (await env.database.query<{ attempts: number }>("SELECT attempts FROM relay_spawn_retirements")).rows[0]?.attempts === 1);
  await eventually(() => !env.world.failures.has("GET /v1/agents/reviewer-1"));
  assert.ok(env.world.agents.has("reviewer-1"));
  assert.equal((await env.post(`/api/v1/organizations/${env.orgId}/memberships`, { email: "leaver@example.test", name: "Leaver", role: "admin" })).status, 200);
  env.advance(61_000);
  assert.deepEqual(await env.worker.drain(), { completed: 1, pending: 0 });
  assert.equal(env.world.agents.has("reviewer-1"), false);
});

test("owner left: a launch that was still starting is released once its agent appears; one that never starts is given up", async (t) => {
  const env = await departing(t);
  env.world.spawnOutcome.mode = "pending";
  await env.spawnAs("late-1", "launch-key-1");
  await env.spawnAs("never-1", "launch-key-2");
  const invocation = [...env.world.invocations.values()].find(item => item.input.name === "late-1")!;
  await env.remove();
  await eventually(async () => (await env.database.query<{ attempts: number }>("SELECT attempts FROM relay_spawn_retirements")).rows.every(row => row.attempts === 1));
  // Someone else's agent of the same name is never touched.
  env.world.addAgent("never-1", { fleet: { invocation_id: "inv_other", node_id: "node-1" } });
  env.world.addAgent("late-1", { fleet: { invocation_id: invocation.id, node_id: "node-1" } });
  env.advance(61_000);
  assert.deepEqual(await env.worker.drain(), { completed: 1, pending: 1 });
  assert.equal(env.world.agents.has("late-1"), false);
  env.advance(25 * 3_600_000);
  assert.deepEqual(await env.worker.drain(), { completed: 1, pending: 0 });
  assert.ok(env.world.agents.has("never-1"));
  assert.deepEqual(await env.states(), { "late-1": "released", "never-1": "failed" });
});

test("owner left: a launch whose response was lost is matched by who started it, never by name alone", async (t) => {
  const env = await departing(t);
  await env.spawnAs();
  await env.database.query("UPDATE relay_spawns SET state = 'unknown', invocation_id = NULL");
  const invocation = [...env.world.invocations.values()][0]!;
  const launcher = invocation.caller_id;
  invocation.caller_id = "ag_someone_else";
  await env.remove();
  await eventually(async () => (await env.database.query<{ attempts: number }>("SELECT attempts FROM relay_spawn_retirements")).rows[0]?.attempts === 1);
  env.advance(61_000);
  assert.deepEqual(await env.worker.drain(), { completed: 0, pending: 1 });
  assert.ok(env.world.agents.has("reviewer-1"));
  invocation.caller_id = launcher;
  // Nor when that invocation is another recorded launch's.
  await env.database.query(`INSERT INTO relay_spawns (id, workspace_id, user_id, authority_hash, relaycast_workspace_id, actor_id, idempotency_hash,
      request_hash, agent_name, cli, node_id, state, invocation_id, audit)
    SELECT $1, workspace_id, user_id, authority_hash, relaycast_workspace_id, actor_id, 'other', request_hash, 'other-1', cli, node_id, 'released', $2, '[]'::jsonb
      FROM relay_spawns LIMIT 1`, [randomUUID(), invocation.id]);
  env.advance(3_600_000);
  assert.deepEqual(await env.worker.drain(), { completed: 0, pending: 1 });
  await env.database.query("DELETE FROM relay_spawns WHERE agent_name = 'other-1'");
  env.advance(3_600_000);
  assert.deepEqual(await env.worker.drain(), { completed: 1, pending: 0 });
  assert.equal(env.world.agents.has("reviewer-1"), false);
});

test("owner left: a newer unanswered launch of the same name holds a lost one back; a failed or another person's does not", async (t) => {
  const env = await departing(t);
  await env.spawnAs();
  await env.database.query("UPDATE relay_spawns SET state = 'unknown', invocation_id = NULL");
  env.world.failures.set("GET /v1/agents/reviewer-1", [{ status: 503, code: "unavailable", after: false }]);
  await env.remove();
  await eventually(async () => (await env.database.query<{ attempts: number }>("SELECT attempts FROM relay_spawn_retirements")).rows[0]?.attempts === 1);
  await eventually(() => !env.world.failures.has("GET /v1/agents/reviewer-1"));
  // Back in the organization, they launch the same name again and that response is lost too: the agent may be the new one.
  assert.equal((await env.post(`/api/v1/organizations/${env.orgId}/memberships`, { email: "leaver@example.test", name: "Leaver", role: "admin" })).status, 200);
  const newer = randomUUID();
  await env.database.query(`INSERT INTO relay_spawns (id, workspace_id, user_id, authority_hash, relaycast_workspace_id, actor_id, idempotency_hash,
      request_hash, agent_name, cli, node_id, state, audit, created_at)
    SELECT $1, workspace_id, user_id, authority_hash, relaycast_workspace_id, actor_id, 'newer', request_hash, agent_name, cli, node_id, 'unknown', '[]'::jsonb,
           created_at + interval '1 minute' FROM relay_spawns LIMIT 1`, [newer]);
  env.advance(61_000);
  assert.deepEqual(await env.worker.drain(), { completed: 0, pending: 1 });
  assert.ok(env.world.agents.has("reviewer-1"));
  // Relaycast refused the newer launch, so the agent is the older one's.
  const actor = (await env.database.query<{ actor_id: string }>("UPDATE relay_spawns SET state = 'failed' WHERE id = $1 RETURNING actor_id", [newer])).rows[0]!.actor_id;
  // A launch by someone else cannot own an agent this person's actor started.
  await env.database.query(`INSERT INTO relay_spawns (id, workspace_id, user_id, authority_hash, relaycast_workspace_id, actor_id, idempotency_hash,
      request_hash, agent_name, cli, node_id, state, audit, created_at)
    SELECT $1, workspace_id, $2, authority_hash, relaycast_workspace_id, $3, 'teammate', request_hash, agent_name, cli, node_id, 'unknown', '[]'::jsonb,
           created_at + interval '1 minute' FROM relay_spawns WHERE id = $4`, [randomUUID(), env.ownerId, `${actor}_other`, newer]);
  env.advance(3_600_000);
  assert.deepEqual(await env.worker.drain(), { completed: 1, pending: 0 });
  assert.equal(env.world.agents.has("reviewer-1"), false);
});

test("owner left: an agent that took the name during the release is not deleted", async (t) => {
  const env = await departing(t);
  await env.spawnAs();
  env.world.workspaceReleaseOutcome.mode = "pending";
  await env.remove();
  await eventually(() => toAgent(env, "/v1/agents/release-exact").length === 1);
  let now = Date.now() + 61_000;
  const client = createRelaycastClient({ internalOrigin: "http://relaycast.internal", fetchImpl: env.fetchImpl });
  const worker = new LaunchRetirement({ database: env.database, keyring: KEYRING, now: () => new Date(now), client: {
    ...client,
    releaseAgentAsWorkspace: async (...args: Parameters<typeof client.releaseAgentAsWorkspace>) => {
      const released = await client.releaseAgentAsWorkspace(...args);
      env.world.agents.delete("reviewer-1");
      env.world.addAgent("reviewer-1", { fleet: { invocation_id: "inv_other", node_id: "node-1" } });
      return released;
    },
  } });
  await eventually(async () => (await worker.drain()).pending === 1);
  assert.ok(env.world.agents.has("reviewer-1"));
  assert.equal(env.world.bodies.filter(body => body.method === "DELETE").length, 0);
  assert.deepEqual(await env.outcomes(), [null]);
  // The launched agent is gone, so the next attempt closes the row and still leaves the new one.
  now += 3_600_000;
  assert.deepEqual(await worker.drain(), { completed: 1, pending: 0 });
  assert.deepEqual(await env.outcomes(), ["absent"]);
  assert.ok(env.world.agents.has("reviewer-1"));
});

test("owner left: people who left before this existed are covered, and a rebound workspace's agents are left alone", async (t) => {
  const env = await departing(t);
  await env.spawnAs("old-1", "launch-key-1");
  await env.database.query("DELETE FROM organization_memberships WHERE user_id = $1", [env.userId]);
  assert.deepEqual(await env.worker.drain(), { completed: 1, pending: 0 });
  assert.equal(env.world.agents.has("old-1"), false);

  // A workspace that is disconnected for now is retried, not given up.
  const paused = await departing(t);
  await paused.spawnAs();
  const key = (await paused.database.query<{ k: string }>("SELECT relaycast_api_key_ciphertext AS k FROM workspaces WHERE id = $1", [paused.workspaceId])).rows[0]!.k;
  await paused.database.query("DELETE FROM organization_memberships WHERE user_id = $1", [paused.userId]);
  await paused.database.query("UPDATE workspaces SET relaycast_api_key_ciphertext = NULL, relaycast_workspace_id = NULL WHERE id = $1", [paused.workspaceId]);
  assert.deepEqual(await paused.worker.drain(), { completed: 0, pending: 1 });
  await paused.database.query("UPDATE workspaces SET relaycast_api_key_ciphertext = $1, relaycast_workspace_id = 'rc-first' WHERE id = $2", [key, paused.workspaceId]);
  paused.advance(61_000);
  assert.deepEqual(await paused.worker.drain(), { completed: 1, pending: 0 });

  const other = await departing(t);
  await other.spawnAs();
  await other.database.query("UPDATE workspaces SET relaycast_workspace_id = 'rc-rebound' WHERE id = $1", [other.workspaceId]);
  await other.remove();
  await eventually(async () => (await other.outcomes())[0] === "workspace_mismatch");
  assert.ok(other.world.agents.has("reviewer-1"));
  assert.equal(toAgent(other, "/v1/agents/release-exact").length, 0);
});

test("owner left: a launch already past its role check is not reserved once the person is gone", async (t) => {
  const env = await departing(t);
  const context = { authMode: "cli_login", role: "admin", principal: { userId: env.userId },
    workspace: { id: env.workspaceId, organizationId: env.orgId, relaycastWorkspaceId: "rc-first", relaycastApiKey: FIRST_KEY },
    relay: { sessionId: randomUUID(), database: env.database, client: {} } } as unknown as McpContext;
  const row = { id: randomUUID(), workspaceId: env.workspaceId, userId: env.userId, authorityHash: "a", relaycastWorkspaceId: "rc-first",
    actorId: "ag_1", idempotencyHash: randomUUID(), requestHash: "r", agentName: "n", cli: "codex", nodeId: "node-1", state: "reserved" as const,
    invocationId: null, workerId: null, workerAddress: null, releaseInvocationId: null, taskUnconfirmed: false, revision: 0, audit: [] };
  const { store } = relaySpawnDeps(context);
  assert.equal((await store.reserve(row)).created, true);
  await env.remove();
  await assert.rejects(store.reserve({ ...row, id: randomUUID(), idempotencyHash: randomUUID() }), /owner|admin/i);
});

test("per-agent model selection requires a capable target and reaches the launch unchanged", async (t) => {
  const env = await setup(t);
  const target = node("node-1", "studio-desktop");
  env.world.nodes.set(FIRST_KEY, [target]);
  await env.claim("node-1");
  const client = await env.connect();
  const spawn = (extra: Record<string, unknown>) => client.callTool({ name: "spawn_relay_agent", arguments: launch("node-1", extra) });
  const options = { cli: "claude", model: "fable", reasoning_effort: "high" };
  const refused = await spawn(options);
  assert.equal((refused.structuredContent as Record<string, any>).error.code, "spawn_model_options_unsupported");
  target.capabilities.push({ name: "relay:spawn-model-options:v1" });
  const targets = data(await client.callTool({ name: "list_relay_spawn_targets", arguments: {} })).targets;
  assert.equal(targets[0].model_options_supported, true);
  for (const change of [{ model: "--help" }, { model: "x y" }, { reasoning_effort: "ultra" }, { cli: "grok" }])
    assert.equal((await spawn({ ...options, ...change })).isError, true);
  env.world.spawnOutcome.mode = "pending";
  const receipt = data(await spawn(options));
  assert.equal(receipt.status, "accepted");
  assert.equal(receipt.requested_model, "fable");
  assert.equal(receipt.requested_reasoning_effort, "high");
  assert.equal(data(await spawn(options)).spawn_id, receipt.spawn_id);
  assert.equal((await spawn({ ...options, reasoning_effort: "max" })).isError, true);
  const calls = env.world.bodies.filter(body => body.path === "/v1/actions/spawn/invoke");
  assert.equal(calls.length, 1);
  assert.equal(calls[0]!.body!.input.model, "fable");
  assert.equal(calls[0]!.body!.input.reasoning_effort, "high");
});

test("per-harness declarations gate each model and effort before dispatch", async (t) => {
  const env = await setup(t);
  const harnesses = ["opencode", "grok", "muse", "agy", "devin", "droid", "claude"];
  const target = node("node-1", "studio-desktop", { harnesses });
  target.capabilities.push({ name: "relay:spawn-model-options:v1" });
  env.world.nodes.set(FIRST_KEY, [target]);
  await env.claim("node-1");
  const client = await env.connect();
  env.world.spawnOutcome.mode = "pending";
  const spawn = (cli: string, effort: string) => client.callTool({ name: "spawn_relay_agent",
    arguments: launch("node-1", { cli, name: "agent-" + cli, idempotency_key: "launch-key-" + cli,
      model: cli === "opencode" ? "router/org/m" : "m", reasoning_effort: effort }) });
  assert.equal((await spawn("grok", "high")).isError, true);
  assert.equal((await spawn("claude", "ultra")).isError, true);
  target.capabilities.push({ name: "spawn:claude" });
  assert.equal((await spawn("claude", "high")).isError, true);
  target.capabilities.pop();
  for (const cap of target.capabilities) {
    if ("metadata" in cap && cap.name === "spawn:claude")
      Object.assign(cap.metadata.configured, { model_options: { version: 1, reasoning_efforts: ["high", "turbo"] } });
  }
  assert.equal((await spawn("claude", "high")).isError, true);
  for (const cap of target.capabilities) {
    if ("metadata" in cap) Object.assign(cap.metadata.configured, { model_options: { version: 1, reasoning_efforts: [cap.name === "spawn:claude" ? "ultra" : "high"] } });
  }
  const [listed] = data(await client.callTool({ name: "list_relay_spawn_targets", arguments: {} })).targets;
  for (const cli of harnesses) {
    const effort = cli === "claude" ? "ultra" : "high";
    assert.deepEqual(listed.model_options_by_harness[cli], { reasoning_efforts: [effort] });
    assert.equal((await spawn(cli, "low")).isError, true);
    const result = data(await spawn(cli, effort));
    assert.equal(result.requested_reasoning_effort, effort);
  }
  const { task } = data(await client.callTool({ name: "create_relay_task", arguments: { title: "Review" } }));
  const args = { task_id: task.id, target_node: "node-1", cli: "grok", model: "grok-4.5", reasoning_effort: "high" };
  const taskResult = data(await client.callTool({ name: "spawn_relay_task_agent", arguments: args }));
  assert.equal(taskResult.spawn.status, "accepted");
  const calls = env.world.bodies.filter(body => body.path === "/v1/actions/spawn/invoke");
  assert.equal(calls.length, harnesses.length + 1);
  assert.equal(calls.at(-1)!.body!.input.model, args.model);
  assert.equal(calls.at(-1)!.body!.input.reasoning_effort, args.reasoning_effort);
});
