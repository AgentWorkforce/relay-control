import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage } from "node:http";
import test, { type TestContext } from "node:test";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { NO_FEATURES } from "../src/features.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { messagingPolicy } from "../src/messaging/messaging-scope.js";
import {
  attestedAgentOwners, createMessagingPolicySync, engineLimitBreach, ENGINE_POLICY_LIMITS, MESSAGING_POLICY_RETRY_MAX_MS,
  MESSAGING_POLICY_RETRY_MIN_MS, messagingPolicyPushBody, messagingPolicyRetryDelayMs, messagingPolicySyncCandidates,
  messagingPolicyRetirementCandidates, retireMessagingPolicy, relaycastMessagingPolicyEngine, syncWorkspaceMessagingPolicy, type MessagingPolicyPushBody, type MessagingPolicySyncDeps,
} from "../src/messaging/messaging-policy-sync.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

/**
 * The messaging policy sync worker (docs/messaging-scope.md, "Sync to the
 * engine") against a fake Relaycast engine that keeps relaycast#787's
 * contract: PUT replaces the stored snapshot, a generation at or below the
 * stored one is 409 stale_generation unless it is an identical replay (200),
 * GET answers { generation, mode }, and GET /v1/workspace answers the
 * workspace a workspace key belongs to. It also keeps relaycast#802's
 * compare-and-set: with `expectedGeneration`, an identical replay is 200, then
 * a stored generation other than it is 409 generation_mismatch, writing
 * nothing. With `state.noCas` it is an engine older than #802, whose strict
 * body schema refuses the field with 400 invalid_request.
 */

const BOOTSTRAP = "bootstrap-token-that-is-at-least-32-bytes";
const SECRET = "internal-secret-that-is-at-least-32-bytes";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const HOUR = 3_600_000;

type Stored = { generation: number; mode: string; fingerprint: string; body: MessagingPolicyPushBody };
type Call = { method: string; path: string; authorization?: string; body?: MessagingPolicyPushBody & { expectedGeneration?: number } };

/** A Relaycast engine with the #787 routes, plus a public roster whose agents claim owners in their metadata. */
async function fakeEngine(t: TestContext) {
  const stored = new Map<string, Stored>();
  /** Workspace key (or observer token) to the Relaycast workspace it belongs to. */
  const keys = new Map<string, string>();
  /** Keys in `keys` that are observer tokens: GET /v1/workspace reads, full-key routes refuse. */
  const observers = new Set<string>();
  const calls: Call[] = [];
  const state = { missingRoute: false, delayMs: 0, failStatus: 0, always409: false, unmarkedObservers: false, probeMissing: false,
    /** Another writer stores this generation just before the next PUT is handled (then it resets). */
    raceGeneration: 0,
    /** An engine older than relaycast#802: `expectedGeneration` is an unknown key. */
    noCas: false,
    /** The next PUT is applied, but its answer comes this late (a lost response; then it resets). */
    answerLateMs: 0 };
  const server = createServer(async (req: IncomingMessage, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const raw = Buffer.concat(chunks).toString("utf8");
    const path = req.url ?? "";
    calls.push({ method: req.method ?? "", path, authorization: req.headers.authorization,
      ...(raw && req.method === "PUT" ? { body: JSON.parse(raw) } : {}) });
    const send = (status: number, body: unknown) => {
      if (res.destroyed) return;
      res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    };
    if (state.delayMs) await new Promise((resolve) => setTimeout(resolve, state.delayMs));
    // Agent-written metadata Control must never read for ownership.
    if (path.startsWith("/v1/agents")) {
      send(200, { ok: true, data: [{ id: "agt_claimer", name: "claimer", metadata: { owner_hash: "x", owner_user_id: "y" } }] });
      return;
    }
    const key = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
    if (path === "/v1/workspace" && req.method === "GET") {
      const workspace = key ? keys.get(key) : undefined;
      if (!workspace) send(401, { ok: false, error: { code: "unauthorized", message: "Invalid API key" } });
      else if (observers.has(key!) && !state.unmarkedObservers) send(200, { ok: true, data: { id: workspace, name: "ws", observer_token_id: "obs_1" } });
      else send(200, { ok: true, data: { id: workspace, name: "ws", plan: "free" } });
      return;
    }
    if (path.startsWith("/v1/observer-tokens/") && req.method === "GET") {
      // Full workspace key only (relaycast requireWorkspaceKey).
      if (state.probeMissing) send(404, { ok: false, error: { code: "not_found", message: "Not found" } });
      else if (!key || !keys.has(key) || observers.has(key)) send(401, { ok: false, error: { code: "unauthorized", message: "Workspace key required" } });
      else send(404, { ok: false, error: { code: "observer_token_not_found", message: "Observer token not found" } });
      return;
    }
    const match = /^\/internal\/workspaces\/([^/]+)\/messaging-policy$/.exec(path);
    if (!match || state.missingRoute) {
      send(404, { ok: false, error: { code: "not_found", message: "Not found" } });
      return;
    }
    if (req.headers.authorization !== `Bearer ${SECRET}`) {
      send(401, { ok: false, error: { code: "unauthorized", message: "Invalid internal token" } });
      return;
    }
    if (state.failStatus) {
      send(state.failStatus, { ok: false, error: { code: "internal_error", message: "boom" } });
      return;
    }
    const workspace = decodeURIComponent(match[1]!);
    if (req.method === "PUT" && state.raceGeneration) {
      stored.set(workspace, { generation: state.raceGeneration, mode: "enforce", fingerprint: "racer", body: {} as MessagingPolicyPushBody });
      state.raceGeneration = 0;
    }
    const current = stored.get(workspace);
    if (req.method === "GET") {
      send(200, { ok: true, data: { generation: current?.generation ?? 0, mode: current?.mode ?? "off" } });
      return;
    }
    const { expectedGeneration: expected, ...body } = JSON.parse(raw) as MessagingPolicyPushBody & { expectedGeneration?: unknown };
    if (expected !== undefined) {
      // relaycast's strict zod schema: the first issue, as `path: message` (no path for an unknown key).
      if (state.noCas) {
        send(400, { ok: false, error: { code: "invalid_request", message: 'Unrecognized key: "expectedGeneration"' } });
        return;
      }
      if (typeof expected !== "number" || !Number.isSafeInteger(expected) || expected < 0 || expected >= body.generation) {
        send(400, { ok: false, error: { code: "invalid_request", message: "expectedGeneration: expectedGeneration must be less than generation" } });
        return;
      }
    }
    if (body.relaycastWorkspaceId !== undefined && body.relaycastWorkspaceId !== workspace) {
      send(400, { ok: false, error: { code: "workspace_mismatch", message: "mismatch" } });
      return;
    }
    // expectedGeneration is a precondition, not part of the replay fingerprint.
    const fingerprint = JSON.stringify(body);
    const details = { generation: current?.generation ?? 0, mode: current?.mode ?? "off" };
    if (state.always409) {
      send(409, { ok: false, error: { code: "stale_generation", message: "stale", details } });
      return;
    }
    if (current && current.generation === body.generation && current.fingerprint === fingerprint) {
      send(200, { ok: true, data: { workspace_id: workspace, generation: body.generation, mode: body.mode, replayed: true } });
      return;
    }
    if (expected !== undefined && details.generation !== expected) {
      send(409, { ok: false, error: { code: "generation_mismatch", message: "mismatch", details } });
      return;
    }
    if (current && current.generation >= body.generation) {
      send(409, { ok: false, error: { code: "stale_generation", message: "stale", details } });
      return;
    }
    stored.set(workspace, { generation: body.generation, mode: body.mode, fingerprint, body });
    if (state.answerLateMs) {
      const late = state.answerLateMs;
      state.answerLateMs = 0;
      await new Promise((resolve) => setTimeout(resolve, late));
    }
    send(200, { ok: true, data: { workspace_id: workspace, generation: body.generation, mode: body.mode, replayed: false } });
  });
  const origin = await listen(server);
  t.after(() => close(server));
  const puts = () => calls.filter((call) => call.method === "PUT");
  const putsTo = (relaycastId: string) => puts().filter((call) => call.path === `/internal/workspaces/${relaycastId}/messaging-policy`);
  /** An engine policy this Control did not write. */
  const preset = (relaycastId: string, generation: number, mode: string) =>
    stored.set(relaycastId, { generation, mode, fingerprint: "elsewhere", body: {} as MessagingPolicyPushBody });
  return { origin, stored, keys, observers, calls, puts, putsTo, preset, state };
}

type SetupOptions = { sync?: boolean; gateOnly?: boolean; timeoutMs?: number; ownersRecheckMs?: number; reconcileMs?: number; stopWaitMs?: number };

async function setup(t: TestContext, options: SetupOptions = {}) {
  const engine = await fakeEngine(t);
  const database = new PGliteDatabase();
  await migrate(database);
  const store = new ControlPlaneStore(database, KEYRING, 0, { tenancy: "multi" });
  const logs: { event: string; fields: Record<string, unknown> }[] = [];
  const log = (event: string, fields: Record<string, unknown>) => { logs.push({ event, fields }); };
  const deps: MessagingPolicySyncDeps = {
    database,
    engine: relaycastMessagingPolicyEngine({ relaycastUrl: engine.origin, internalSecret: SECRET, timeoutMs: options.timeoutMs, log }),
    binding: (workspaceId) => store.existingRelaycastBinding(workspaceId),
    gateOnly: options.gateOnly ?? false,
    ownersRecheckMs: options.ownersRecheckMs ?? 0,
    reconcileMs: options.reconcileMs ?? HOUR,
    log,
  };
  const sync = options.sync === false ? null : createMessagingPolicySync({ ...deps, stopWaitMs: options.stopWaitMs });
  const control = createServer();
  const origin = await listen(control);
  const config: SelfhostConfig = {
    databaseUrl: "unused",
    publicBaseUrl: origin,
    relaycastUrl: engine.origin,
    relaycastPublicUrl: "https://relaycast.selfhosted.test",
    relayhistoryUrl: "http://relayhistory.invalid",
    relayhistoryPublicUrl: "https://history.selfhosted.test",
    sessionReadApi: { url: "http://relayhistory.invalid", publicUrl: "https://history.selfhosted.test", secret: "r".repeat(32) },
    bootstrapToken: BOOTSTRAP,
    encryptionKeyring: KEYRING,
    internalServiceToken: null,
    oauthRedirectUrl: `${origin}/api/v1/integrations/oauth/callback`,
    dashboardUrl: `${origin}/`,
    port: 0,
    host: "127.0.0.1",
  };
  control.on("request", createApp({ config, store, features: { ...NO_FEATURES, teams: true }, messagingPolicySync: sync }));
  t.after(async () => {
    await sync?.stop();
    await close(control);
    await database.close();
  });

  const call = (token: string, method: string, path: string, body?: unknown) =>
    request(origin, path, { method, token, ...(body === undefined ? {} : { body }) });
  /** An organization with one workspace bound to `relaycastId` (default rw_<name>) with `key` (default rk_<name>), which the engine says belongs to `keyFor`. */
  const organization = async (name: string, binding: { relaycastId?: string; key?: string; keyFor?: string | null } = {}) => {
    const relaycastId = binding.relaycastId ?? `rw_${name}`;
    const created = await call(BOOTSTRAP, "POST", "/api/v1/organizations", { name, ownerEmail: `owner@${name}.test`, ownerName: "Owner" });
    assert.equal(created.status, 201, created.raw);
    const id = created.body.id as string;
    const key = binding.key ?? `rk_${name}`;
    const workspace = await call(BOOTSTRAP, "POST", `/api/v1/organizations/${id}/workspaces`,
      { name: `${name}-ws`, relaycastApiKey: key, relaycastWorkspaceId: relaycastId });
    assert.equal(workspace.status, 201, workspace.raw);
    const keyFor = binding.keyFor === undefined ? relaycastId : binding.keyFor;
    if (keyFor) engine.keys.set(key, keyFor);
    return { id, ownerId: created.body.owner.id as string, workspaceId: workspace.body.id as string, relaycastId };
  };
  const addMember = async (organizationId: string, email: string, role = "member") => {
    const added = await call(BOOTSTRAP, "POST", `/api/v1/organizations/${organizationId}/memberships`, { email, name: email, role });
    assert.equal(added.status, 200, added.raw);
    return added.body.userId as string;
  };
  const tokenFor = async (userId: string, organizationId: string, workspaceId: string) =>
    (await database.transaction((tx) => store.issueBrowserSession(tx, { userId, organizationId, workspaceId, label: "sync-test" }))).accessToken;
  const ws = (workspaceId: string, suffix: string) => `/api/v1/workspaces/${workspaceId}${suffix}`;
  const setMode = async (workspaceId: string, mode: string) => {
    const patched = await call(BOOTSTRAP, "PATCH", ws(workspaceId, "/messaging-policy"), { mode });
    assert.equal(patched.status, 200, patched.raw);
    return patched;
  };
  /** One periodic pass, waited out. */
  const pass = async () => {
    assert(sync);
    await sync.tick();
    await sync.idle();
  };
  /** Lets a backing-off workspace be tried again now. */
  const due = (workspaceId: string) =>
    database.query("UPDATE workspace_messaging_policy_sync SET next_attempt_at = NULL WHERE workspace_id = $1", [workspaceId]);
  const syncRow = async (workspaceId: string) => (await database.query<Record<string, any>>(
    `SELECT relaycast_workspace_id, acked_generation::int AS acked_generation, acked_mode, last_error, failures,
            next_attempt_at, lease_id, lease_until, verified_relaycast_workspace_id, sent_generation::int AS sent_generation, engine_checked_relaycast_workspace_id,
            adopt_engine_policy, owned_agents, ambiguous_agents
       FROM workspace_messaging_policy_sync WHERE workspace_id = $1`, [workspaceId])).rows[0] as Record<string, any>;
  const retirements = async () => (await database.query<Record<string, any>>(
    "SELECT relaycast_workspace_id, generation::int AS generation, reason, attempts FROM messaging_policy_retirements ORDER BY relaycast_workspace_id")).rows;
  const generation = async (workspaceId: string) => (await messagingPolicy(database, workspaceId)).generation;
  const a = await organization("acme");
  const memberId = await addMember(a.id, "member@acme.test");
  return { engine, database, store, sync, deps, logs, origin, call, organization, addMember, tokenFor, ws, setMode, pass, due, syncRow,
    retirements, generation, a, memberId };
}

/** Rows Control writes when it registers, launches or verifies an agent for a person (only the columns the mapping reads matter). */
function owners(database: PGliteDatabase) {
  return {
    person: (workspaceId: string, userId: string, agentId: string, relaycastId: string) => database.query(
      `INSERT INTO person_identities (id, workspace_id, user_id, agent_name, agent_remote_id, token_ciphertext, relaycast_workspace_id)
       VALUES ($1, $2, $3, $4, $5, 'sealed', $6)`, [randomUUID(), workspaceId, userId, `person-${agentId}`, agentId, relaycastId]),
    hosted: (workspaceId: string, userId: string, agentId: string, relaycastId: string) => database.query(
      `INSERT INTO hosted_relay_participants (id, workspace_id, user_id, relaycast_workspace_id, agent_name, agent_remote_id, token_ciphertext)
       VALUES ($1, $2, $3, $4, $5, $6, 'sealed')`, [randomUUID(), workspaceId, userId, relaycastId, `hosted-${agentId}`, agentId]),
    desktop: (workspaceId: string, organizationId: string, userId: string, agentId: string, relaycastId: string) => database.query(
      `INSERT INTO desktop_relay_identities (id, workspace_id, organization_id, user_id, relaycast_workspace_id, source_id, agent_name,
         agent_remote_id, address, token_ciphertext)
       VALUES ($1, $2, $3, $4, $5, 'source-1', $6, $7, $8, 'sealed')`,
      [randomUUID(), workspaceId, organizationId, userId, relaycastId, `desk-${agentId}`, agentId, `desk-${agentId}@node`]),
    launch: (workspaceId: string, userId: string, agentId: string, relaycastId: string, state = "ready") => database.query(
      `INSERT INTO relay_spawns (id, workspace_id, user_id, authority_hash, relaycast_workspace_id, actor_id, idempotency_hash, request_hash,
         agent_name, cli, node_id, state, worker_id, audit)
       VALUES ($1, $2, $3, 'a', $4, 'actor', $5, 'r', $6, 'codex', 'node', $7, $8, '[]')`,
      [randomUUID(), workspaceId, userId, relaycastId, randomUUID(), `launch-${agentId}`, state, agentId]),
    capy: (workspaceId: string, organizationId: string, userId: string, agentId: string, relaycastId: string, state = "bound") => database.query(
      `INSERT INTO capy_bindings (id, workspace_id, organization_id, user_id, thread_id, state, connection_digest, relaycast_workspace_id,
         agent_name, agent_remote_id, token_ciphertext)
       VALUES ($1, $2, $3, $4, $5, $6, 'd', $7, $8, $9, $10)`,
      [randomUUID(), workspaceId, organizationId, userId, `thread-${agentId}`, state, relaycastId, `capy-${agentId}`, agentId,
        state === "bound" ? "sealed" : null]),
    factory: (workspaceId: string, organizationId: string, userId: string, agentId: string, state = "bound") => database.query(
      `INSERT INTO factory_bindings (id, workspace_id, organization_id, user_id, session_id, computer_id, state, relay_agent_name, relay_agent_id)
       VALUES ($1, $2, $3, $4, $5, 'computer', $6, $7, $8)`,
      [randomUUID(), workspaceId, organizationId, userId, `session-${agentId}`, state, `factory-${agentId}`, agentId]),
    assistant: (workspaceId: string, userId: string, agentId: string, relaycastId: string) => database.query(
      `INSERT INTO assistant_inboxes (workspace_id, user_id, relaycast_workspace_id, agent_name, agent_remote_id, token_ciphertext)
       VALUES ($1, $2, $3, $4, $5, 'sealed')`, [workspaceId, userId, relaycastId, `assistant-${agentId}`, agentId]),
    eventsSender: (workspaceId: string, userId: string, agentId: string, relaycastId: string) => database.query(
      `INSERT INTO events_shim_agent_links (shim_id, workspace_id, user_id, relaycast_workspace_id, agent_name, agent_kind, binding_id,
         agent_remote_id, sender_name, sender_remote_id, sender_token_ciphertext, secret_hash, linked_at)
       VALUES ($1, $2, $3, $4, 'capy-x', 'capy', $5, 'agt_events_target', $6, $7, 'sealed', 'h', now())`,
      [randomUUID(), workspaceId, userId, relaycastId, randomUUID(), `events-${agentId}`, agentId]),
  };
}

const path = (relaycastId: string) => `/internal/workspaces/${relaycastId}/messaging-policy`;

test("flag off: no worker, so no engine call, and the operator sees sync disabled", async (t) => {
  const env = await setup(t, { sync: false });
  await env.setMode(env.a.workspaceId, "enforce");
  const member = await env.tokenFor(env.memberId, env.a.id, env.a.workspaceId);
  assert.equal((await env.call(member, "PUT", env.ws(env.a.workspaceId, "/messaging-scope/me"), { scope: "teams" })).status, 200);
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(env.engine.calls.length, 0);
  const status = await env.call(BOOTSTRAP, "GET", env.ws(env.a.workspaceId, "/messaging-policy"));
  assert.equal(status.body.sync.enabled, false);
  assert.equal(status.body.sync.ackedGeneration, null);
});

test("mode off stays off: a workspace never pushed is checked with the engine once and not pushed", async (t) => {
  const env = await setup(t);
  const { a } = env;
  const member = await env.tokenFor(env.memberId, a.id, a.workspaceId);
  assert.equal((await env.call(member, "PUT", env.ws(a.workspaceId, "/messaging-scope/me"), { scope: "only" })).status, 200);
  await env.sync!.idle();
  await env.pass();
  assert.ok(await env.generation(a.workspaceId) > 0);
  assert.deepEqual(env.engine.calls.map((c) => `${c.method} ${c.path}`),
    ["GET /v1/workspace", "GET /v1/observer-tokens/control_messaging_policy_key_check", `GET ${path(a.relaycastId)}`]);
  // The key check carries the workspace's own key, never the internal secret; the status read the reverse.
  assert.equal(env.engine.calls[0]!.authorization, "Bearer rk_acme");
  assert.equal(env.engine.calls[1]!.authorization, "Bearer rk_acme");
  assert.equal(env.engine.calls[2]!.authorization, `Bearer ${SECRET}`);
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.engine_checked_relaycast_workspace_id, a.relaycastId);
  assert.equal(row.verified_relaycast_workspace_id, a.relaycastId);
  assert.equal(row.acked_generation, null);
  assert.equal(row.lease_id, null);
  // Checked once: later passes and direct runs call nothing.
  await env.pass();
  assert.equal(await messagingPolicySyncCandidates(env.database).then((ids) => ids.includes(a.workspaceId)), false);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "skipped_off");
  assert.equal(env.engine.calls.length, 3);
});

test("mode off, never pushed, but the engine holds a policy: foreign_policy, nothing pushed, until the operator adopts", async (t) => {
  const env = await setup(t);
  const { a } = env;
  env.engine.preset(a.relaycastId, 7, "enforce");
  await env.pass();
  assert.equal(env.engine.puts().length, 0, "a policy this Control never wrote is not overwritten");
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.last_error, "foreign_policy");
  assert.equal(row.engine_checked_relaycast_workspace_id, null);
  assert.ok(new Date(row.next_attempt_at).getTime() - Date.now() > MESSAGING_POLICY_RETRY_MAX_MS - 60_000);
  assert.ok(await env.generation(a.workspaceId) < 7, "no generation moved past the engine's");
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.engine_not_off"));
  // The operator adopts: the push turns it off, past the engine's generation.
  assert.equal((await env.call(BOOTSTRAP, "POST", env.ws(a.workspaceId, "/messaging-policy/sync/adopt"))).status, 200);
  await env.sync!.idle();
  const puts = env.engine.putsTo(a.relaycastId);
  assert.equal(puts.length, 1);
  assert.equal(puts[0]!.body!.mode, "off");
  assert.equal(puts[0]!.body!.generation, 8);
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, 8);
});

test("more than one Control workspace on one Relaycast workspace: neither is synced, and the sync block says so", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  assert.equal(env.engine.puts().length, 1);
  // Another organization binds the same Relaycast workspace (the store allows it with the same key).
  const b = await env.organization("globex", { relaycastId: a.relaycastId, key: "rk_acme" });
  await env.setMode(b.workspaceId, "enforce");
  // acme is otherwise current: only the read-only look can see the sharing.
  await env.pass();
  assert.equal(env.engine.puts().length, 1, "neither workspace pushes");
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "shared_binding");
  assert.equal((await env.syncRow(b.workspaceId)).last_error, "shared_binding");
  const status = await env.call(BOOTSTRAP, "GET", env.ws(a.workspaceId, "/messaging-policy"));
  assert.equal(status.body.sync.sharedBinding, true);
  assert.equal(status.body.sync.lastError, "shared_binding");
  // Sharing that starts after the look is caught under the lease.
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = 'rw_globex' WHERE id = $1", [b.workspaceId]);
  await env.due(a.workspaceId);
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 1 WHERE workspace_id = $1", [a.workspaceId]);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId, {
    afterLook: async () => { await env.database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [b.workspaceId, a.relaycastId]); },
  }), "failed");
  assert.equal(env.engine.puts().length, 1);
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "shared_binding");
  // One of them moves away: the other syncs again.
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = 'rw_globex' WHERE id = $1", [b.workspaceId]);
  await env.due(a.workspaceId);
  await env.pass();
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, await env.generation(a.workspaceId));
  assert.equal((await env.syncRow(a.workspaceId)).last_error, null);
  assert.equal((await env.call(BOOTSTRAP, "GET", env.ws(a.workspaceId, "/messaging-policy"))).body.sync.sharedBinding, false);
});

test("initial push after a settings write, no re-push without a change, then pushes on scope, team, membership and mode changes", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  let puts = env.engine.puts();
  assert.equal(puts.length, 1, "the PATCH kicked one push");
  assert.equal(puts[0]!.path, path(a.relaycastId));
  // The key was checked first, with the workspace's own key.
  // The key was checked, then the engine read (nothing there yet), then the PUT.
  assert.deepEqual(env.engine.calls.slice(0, 4).map((c) => `${c.method} ${c.path}`),
    ["GET /v1/workspace", "GET /v1/observer-tokens/control_messaging_policy_key_check", `GET ${path(a.relaycastId)}`, `PUT ${path(a.relaycastId)}`]);
  const first = puts[0]!.body!;
  assert.equal(first.mode, "audit");
  assert.equal(first.relaycastWorkspaceId, a.relaycastId);
  assert.equal(first.generation, await env.generation(a.workspaceId));
  assert.deepEqual(first.people.map((p) => p.personId).sort(), [a.ownerId, env.memberId].sort());
  assert.deepEqual(first.agents, []);
  assert.deepEqual(Object.keys(first).sort(),
    ["agents", "defaultScope", "expectedGeneration", "generation", "guestGrants", "mode", "people", "relaycastWorkspaceId"]);
  assert.equal(first.expectedGeneration, 0, "never pushed and nothing stored: the push expects nothing stored");
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.acked_generation, first.generation);
  assert.equal(row.acked_mode, "audit");
  assert.equal(row.last_error, null);
  assert.equal(row.lease_until, null);
  assert.equal(row.lease_id, null);

  // Nothing changed: periodic passes push nothing, and the key is not checked again.
  await env.pass();
  await env.pass();
  assert.equal(env.engine.puts().length, 1);
  assert.equal(env.engine.calls.filter((c) => c.path === "/v1/workspace").length, 1);

  // A person's own scope (kicked by the route).
  const member = await env.tokenFor(env.memberId, a.id, a.workspaceId);
  assert.equal((await env.call(member, "PUT", env.ws(a.workspaceId, "/messaging-scope/me"), { scope: "only", allow: [a.ownerId] })).status, 200);
  await env.sync!.idle();
  puts = env.engine.puts();
  assert.equal(puts.length, 2);
  const scoped = puts[1]!.body!;
  assert.ok(scoped.generation > first.generation);
  assert.deepEqual(scoped.people.find((p) => p.personId === env.memberId), {
    personId: env.memberId, scope: "only", allow: [a.ownerId], teams: [], admin: false, guest: false,
  });

  // A team change reaches the engine through the 0165 triggers and the periodic pass.
  const team = (await env.call(BOOTSTRAP, "POST", `/api/v1/organizations/${a.id}/teams`, { name: "Platform" })).body.id as string;
  assert.equal((await env.call(BOOTSTRAP, "PUT", `/api/v1/organizations/${a.id}/teams/${team}/members/${env.memberId}`)).status, 200);
  await env.pass();
  puts = env.engine.puts();
  assert.equal(puts.length, 3);
  assert.deepEqual(puts[2]!.body!.people.find((p) => p.personId === env.memberId)!.teams, [team]);

  // A membership change: a new member appears.
  const joined = await env.addMember(a.id, "joined@acme.test");
  await env.pass();
  puts = env.engine.puts();
  assert.equal(puts.length, 4);
  assert.ok(puts[3]!.body!.people.some((p) => p.personId === joined));

  // Back to off: once pushed, off is pushed too, so the engine stops evaluating.
  await env.setMode(a.workspaceId, "off");
  await env.sync!.idle();
  puts = env.engine.puts();
  assert.equal(puts.length, 5);
  assert.equal(puts[4]!.body!.mode, "off");
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "off");

  const status = await env.call(BOOTSTRAP, "GET", env.ws(a.workspaceId, "/messaging-policy"));
  assert.equal(status.status, 200);
  assert.equal(status.body.sync.enabled, true);
  assert.equal(status.body.sync.ackedGeneration, puts[4]!.body!.generation);
  assert.equal(status.body.sync.ackedMode, "off");
  assert.equal(status.body.sync.relaycastWorkspaceId, a.relaycastId);
  assert.equal(status.body.sync.verifiedRelaycastWorkspaceId, a.relaycastId);
  assert.equal(status.body.sync.lastError, null);
  assert.equal(status.body.sync.ownedAgents, 0);
  assert.equal(status.body.sync.ambiguousAgents, 0);
  assert.equal(typeof status.body.sync.lastPushAt, "string");
});

test("the sync state is shown to the operator and to owners and admins, never to members", async (t) => {
  const env = await setup(t);
  const { a } = env;
  const adminId = await env.addMember(a.id, "admin@acme.test", "admin");
  const route = env.ws(a.workspaceId, "/messaging-policy");
  const owner = await env.call(await env.tokenFor(a.ownerId, a.id, a.workspaceId), "GET", route);
  const admin = await env.call(await env.tokenFor(adminId, a.id, a.workspaceId), "GET", route);
  const member = await env.call(await env.tokenFor(env.memberId, a.id, a.workspaceId), "GET", route);
  assert.equal(owner.body.sync.enabled, true);
  assert.equal(admin.body.sync.enabled, true);
  assert.equal(member.status, 200);
  assert.equal(member.body.sync, undefined);
  assert.deepEqual(Object.keys(member.body).sort(), ["defaultScope", "generation", "mode", "updatedAt"]);
});

test("an agent-mapping change bumps the generation and pushes the attested owners, with the counts shown", async (t) => {
  const env = await setup(t);
  const { a } = env;
  const add = owners(env.database);
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  assert.equal(env.engine.puts().length, 1);
  const before = await env.generation(a.workspaceId);

  await add.person(a.workspaceId, env.memberId, "agt_member_person", a.relaycastId);
  await add.hosted(a.workspaceId, a.ownerId, "agt_owner_hosted", a.relaycastId);
  await add.person(a.workspaceId, a.ownerId, "agt_two_owners", a.relaycastId);
  await add.hosted(a.workspaceId, env.memberId, "agt_two_owners", a.relaycastId);
  await env.pass();
  let puts = env.engine.puts();
  assert.equal(puts.length, 2);
  assert.equal(await env.generation(a.workspaceId), before + 1, "the worker bumped the generation for the mapping");
  assert.equal(puts[1]!.body!.generation, before + 1);
  assert.deepEqual(puts[1]!.body!.agents, [
    { agentId: "agt_member_person", personId: env.memberId },
    { agentId: "agt_owner_hosted", personId: a.ownerId },
  ]);
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.owned_agents, 2);
  assert.equal(row.ambiguous_agents, 1);
  const pushed = env.logs.filter((line) => line.event === "messaging_policy.sync.pushed").at(-1)!;
  assert.equal(pushed.fields.owned_agents, 2);
  assert.equal(pushed.fields.ambiguous_agents, 1);

  // Unchanged mapping: nothing more.
  await env.pass();
  assert.equal(env.engine.puts().length, 2);

  // A launch turning ready is a mapping change too.
  await add.launch(a.workspaceId, env.memberId, "agt_launched", a.relaycastId);
  await env.pass();
  puts = env.engine.puts();
  assert.equal(puts.length, 3);
  assert.ok(puts[2]!.body!.agents.some((agent) => agent.agentId === "agt_launched" && agent.personId === env.memberId));
});

test("a current workspace's owners are rebuilt at most once per recheck interval, read only", async (t) => {
  const env = await setup(t, { ownersRecheckMs: 1_000 });
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  assert.equal(env.engine.puts().length, 1);
  await owners(env.database).person(a.workspaceId, env.memberId, "agt_new", a.relaycastId);
  await env.pass();
  assert.equal(env.engine.puts().length, 1, "within the interval the mapping is not rebuilt");
  // A pass on a current workspace takes no lease and writes nothing.
  const updated = (await env.database.query<{ updated_at: Date }>(
    "SELECT updated_at FROM workspace_messaging_policy_sync WHERE workspace_id = $1", [a.workspaceId])).rows[0]!.updated_at;
  await env.pass();
  assert.deepEqual((await env.database.query<{ updated_at: Date }>(
    "SELECT updated_at FROM workspace_messaging_policy_sync WHERE workspace_id = $1", [a.workspaceId])).rows[0]!.updated_at, updated);
  await new Promise((resolve) => setTimeout(resolve, 1_100));
  await env.pass();
  assert.equal(env.engine.puts().length, 2);
  assert.deepEqual(env.engine.puts()[1]!.body!.agents, [{ agentId: "agt_new", personId: env.memberId }]);
});

test("only attested sources map agents: each source in and out of its state, other workspaces, other orgs on the same Relaycast id", async (t) => {
  const env = await setup(t);
  const { a, database } = env;
  const add = owners(database);
  const otherId = await env.addMember(a.id, "other@acme.test");
  const leaverId = await env.addMember(a.id, "leaver@acme.test");
  // Another workspace of the same organization, bound elsewhere.
  const sibling = await env.call(BOOTSTRAP, "POST", `/api/v1/organizations/${a.id}/workspaces`,
    { name: "acme-two", relaycastApiKey: "rk_acme_two", relaycastWorkspaceId: "rw_acme_two" });
  assert.equal(sibling.status, 201, sibling.raw);
  const siblingId = sibling.body.id as string;
  // Another organization bound to the same Relaycast workspace id.
  const b = await env.organization("globex", { relaycastId: a.relaycastId, key: "rk_acme" });
  const m = env.memberId;
  // The same person belongs to both organizations.
  assert.equal(await env.addMember(b.id, "member@acme.test"), m);

  // Attested, in their required state: one per source.
  await add.person(a.workspaceId, m, "agt_person", a.relaycastId);
  await add.hosted(a.workspaceId, m, "agt_hosted", a.relaycastId);
  await add.desktop(a.workspaceId, a.id, otherId, "agt_desktop", a.relaycastId);
  await add.launch(a.workspaceId, otherId, "agt_launch", a.relaycastId);
  await add.capy(a.workspaceId, a.id, m, "agt_capy", a.relaycastId);
  await add.factory(a.workspaceId, a.id, otherId, "agt_factory");
  await add.assistant(a.workspaceId, otherId, "agt_assistant", a.relaycastId);

  // Out of their required state.
  await add.launch(a.workspaceId, otherId, "agt_launch_pending", a.relaycastId, "accepted");
  await add.capy(a.workspaceId, a.id, m, "agt_capy_preparing", a.relaycastId, "preparing");
  await add.capy(a.workspaceId, a.id, m, "agt_capy_retired", a.relaycastId, "retired");
  await add.factory(a.workspaceId, a.id, otherId, "agt_factory_preparing", "preparing");
  await add.factory(a.workspaceId, a.id, otherId, "agt_factory_retired", "retired");

  // The same Relaycast id in another workspace (a sibling's stale row, and another org's): never this workspace's.
  for (const [workspaceId, organizationId, tag] of [[siblingId, a.id, "sibling"], [b.workspaceId, b.id, "globex"]] as const) {
    await add.person(workspaceId, m, `agt_${tag}_person`, a.relaycastId);
    await add.hosted(workspaceId, m, `agt_${tag}_hosted`, a.relaycastId);
    await add.desktop(workspaceId, organizationId, m, `agt_${tag}_desktop`, a.relaycastId);
    await add.launch(workspaceId, m, `agt_${tag}_launch`, a.relaycastId);
    await add.capy(workspaceId, organizationId, m, `agt_${tag}_capy`, a.relaycastId);
    await add.factory(workspaceId, organizationId, m, `agt_${tag}_factory`);
    await add.assistant(workspaceId, m, `agt_${tag}_assistant`, a.relaycastId);
    await add.eventsSender(workspaceId, m, `agt_${tag}_events`, a.relaycastId);
  }
  // This workspace's rows for another Relaycast workspace (a former binding).
  await add.person(a.workspaceId, leaverId, "agt_old_person", "rw_previous");
  await add.hosted(a.workspaceId, m, "agt_old_hosted", "rw_previous");
  await add.desktop(a.workspaceId, a.id, m, "agt_old_desktop", "rw_previous");
  await add.launch(a.workspaceId, m, "agt_old_launch", "rw_previous");
  await add.capy(a.workspaceId, a.id, otherId, "agt_old_capy", "rw_previous");
  await database.query("DELETE FROM assistant_inboxes WHERE workspace_id = $1 AND user_id = $2", [a.workspaceId, otherId]);
  await add.assistant(a.workspaceId, leaverId, "agt_old_assistant", "rw_previous");
  await add.assistant(a.workspaceId, otherId, "agt_assistant", a.relaycastId);

  // Events-inbox senders relay untrusted webhook content: never owned.
  await add.eventsSender(a.workspaceId, m, "agt_events_sender", a.relaycastId);
  // A workspace agent identity's participant: owned by the workspace, not a person.
  const identity = randomUUID();
  await database.query("INSERT INTO agent_identities (id, workspace_id, organization_id, agent_name) VALUES ($1, $2, $3, 'ops-bot')",
    [identity, a.workspaceId, a.id]);
  await database.query(
    `INSERT INTO hosted_relay_participants (id, workspace_id, agent_identity_id, relaycast_workspace_id, agent_name, agent_remote_id, token_ciphertext)
     VALUES ($1, $2, $3, $4, 'ops-bot', 'agt_workspace_identity', 'sealed')`, [randomUUID(), a.workspaceId, identity, a.relaycastId]);
  // Two people for one agent id: ambiguous, so unowned.
  await add.person(a.workspaceId, otherId, "agt_contested", a.relaycastId);
  await add.hosted(a.workspaceId, m, "agt_contested", a.relaycastId);
  // Ids the engine refuses (its id rule): left unowned, never sent.
  await add.launch(a.workspaceId, m, "agt with space", a.relaycastId);
  await add.launch(a.workspaceId, m, 'agt"quote', a.relaycastId);
  await add.launch(a.workspaceId, m, "a".repeat(65), a.relaycastId);

  const expected = [
    { agentId: "agt_assistant", personId: otherId },
    { agentId: "agt_capy", personId: m },
    { agentId: "agt_desktop", personId: otherId },
    { agentId: "agt_factory", personId: otherId },
    { agentId: "agt_hosted", personId: m },
    { agentId: "agt_launch", personId: otherId },
    { agentId: "agt_person", personId: m },
  ];
  const mapped = await attestedAgentOwners(database, { workspaceId: a.workspaceId, relaycastWorkspaceId: a.relaycastId, gateOnly: false });
  assert.deepEqual(mapped.owners, expected);
  assert.equal(mapped.ambiguous, 1);
  assert.equal(mapped.invalid, 3);

  // A person who left: their rows stay, but they are not in `people`, so their agents are not sent.
  await add.hosted(a.workspaceId, leaverId, "agt_leaver", a.relaycastId);
  const removed = await env.call(BOOTSTRAP, "DELETE", `/api/v1/organizations/${a.id}/memberships/${leaverId}`);
  assert.equal(removed.status, 204, removed.raw);

  // Two workspaces on one Relaycast workspace are never synced (shared_binding): globex moves away, its rows stay.
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = 'rw_globex' WHERE id = $1", [b.workspaceId]);
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const body = env.engine.putsTo(a.relaycastId).at(-1)!.body!;
  assert.deepEqual(body.agents, expected);
  // The engine's public roster, whose agent metadata claims owners, is never read.
  // (The membership removal above revoked the leaver's identity there; nothing reads an agent.)
  assert.deepEqual(env.engine.calls.filter((c) => c.method === "GET" && c.path.startsWith("/v1/agents")), []);

  // Gate-only installs: Desktop rows hold relaygate's id, not the engine's, so they are left out.
  const gated = await attestedAgentOwners(database, { workspaceId: a.workspaceId, relaycastWorkspaceId: a.relaycastId, gateOnly: true });
  assert.deepEqual(gated.owners.map((owner) => owner.agentId).filter((id) => id !== "agt_leaver"), expected.map((owner) => owner.agentId).filter((id) => id !== "agt_desktop"));

  // The other organization on the same Relaycast id gets its own sources only, from its own workspace.
  const theirs = await attestedAgentOwners(database, { workspaceId: b.workspaceId, relaycastWorkspaceId: a.relaycastId, gateOnly: false });
  assert.deepEqual(theirs.owners.map((owner) => owner.agentId),
    ["agt_globex_assistant", "agt_globex_capy", "agt_globex_desktop", "agt_globex_factory", "agt_globex_hosted", "agt_globex_launch", "agt_globex_person"]);
});

test("the push target is verified: a key that belongs to another Relaycast workspace, or a refused key, pushes nothing", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  // An engine workspace no Control workspace here is bound to (another tenant of the same engine).
  env.engine.preset("rw_victim", 4, "enforce");
  const victim = env.engine.stored.get("rw_victim")!;
  // Another organization's admin binds their workspace to it, with their own key.
  const mallory = await env.organization("mallory", { relaycastId: "rw_victim", keyFor: "rw_mallory" });
  await env.setMode(mallory.workspaceId, "enforce");
  await env.sync!.idle();
  assert.equal(env.engine.putsTo("rw_victim").length, 0, "nothing reaches the victim's engine workspace");
  assert.equal(env.engine.stored.get("rw_victim"), victim);
  const row = await env.syncRow(mallory.workspaceId);
  assert.equal(row.last_error, "key_mismatch");
  assert.equal(row.verified_relaycast_workspace_id, null);
  assert.ok(new Date(row.next_attempt_at).getTime() - Date.now() > MESSAGING_POLICY_RETRY_MAX_MS - 60_000);
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.failed" && line.fields.error === "key_mismatch"));

  // An observer token for the workspace, marked as one in the answer.
  const watcher = await env.organization("watcher", { relaycastId: "rw_watched" });
  env.engine.observers.add("rk_watcher");
  await env.setMode(watcher.workspaceId, "enforce");
  await env.sync!.idle();
  assert.equal(env.engine.putsTo("rw_watched").length, 0);
  assert.equal((await env.syncRow(watcher.workspaceId)).last_error, "key_rejected:observer_token");
  // An observer token the answer does not mark: the full-key route refuses it.
  env.engine.state.unmarkedObservers = true;
  await env.due(watcher.workspaceId);
  await env.pass();
  assert.equal(env.engine.putsTo("rw_watched").length, 0);
  assert.equal((await env.syncRow(watcher.workspaceId)).last_error, "key_rejected:not_workspace_key");
  assert.equal((await env.syncRow(watcher.workspaceId)).verified_relaycast_workspace_id, null);

  // A full-key probe that answers anything else (here a bare 404) proves nothing.
  env.engine.state.unmarkedObservers = false;
  env.engine.state.probeMissing = true;
  const probed = await env.organization("probed");
  await env.setMode(probed.workspaceId, "enforce");
  await env.sync!.idle();
  assert.equal(env.engine.putsTo(probed.relaycastId).length, 0);
  assert.equal((await env.syncRow(probed.workspaceId)).last_error, "engine_not_found:not_found");
  assert.equal((await env.syncRow(probed.workspaceId)).verified_relaycast_workspace_id, null);
  env.engine.state.probeMissing = false;

  // A key the engine does not know.
  const stray = await env.organization("stray", { keyFor: null });
  await env.setMode(stray.workspaceId, "enforce");
  await env.sync!.idle();
  assert.equal(env.engine.putsTo(stray.relaycastId).length, 0);
  assert.equal((await env.syncRow(stray.workspaceId)).last_error, "key_rejected");
});

test("409 on a Relaycast workspace never pushed from here: foreign_policy, no bump, until the operator adopts it", async (t) => {
  const env = await setup(t);
  const { a } = env;
  env.engine.preset(a.relaycastId, 100, "enforce");
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const before = await env.generation(a.workspaceId);
  assert.equal(env.engine.putsTo(a.relaycastId).length, 0, "the engine read before the PUT found it");
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, 100);
  assert.ok(before < 100, "the generation did not move past the engine's");
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.last_error, "foreign_policy");
  assert.equal(row.acked_generation, null);
  assert.ok(new Date(row.next_attempt_at).getTime() - Date.now() > MESSAGING_POLICY_RETRY_MAX_MS - 60_000);

  // Only the operator adopts.
  const adminId = await env.addMember(a.id, "admin@acme.test", "admin");
  const adopt = env.ws(a.workspaceId, "/messaging-policy/sync/adopt");
  const denied = await env.call(await env.tokenFor(adminId, a.id, a.workspaceId), "POST", adopt);
  assert.equal(denied.status, 403, denied.raw);
  const adopted = await env.call(BOOTSTRAP, "POST", adopt);
  assert.equal(adopted.status, 200, adopted.raw);
  await env.sync!.idle();
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, 101);
  const healed = await env.syncRow(a.workspaceId);
  assert.equal(healed.acked_generation, 101);
  assert.equal(healed.adopt_engine_policy, false, "adoption is for one push");
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.foreign"));
  const audit = await env.database.query("SELECT 1 FROM admin_audit_events WHERE action = 'messaging_policy.sync.adopt' AND workspace_id = $1", [a.workspaceId]);
  assert.equal(audit.rows.length, 1);
});

test("race 2 (#663): a stale sent record no longer makes another writer's policy at that generation count as ours", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const acked = (await env.syncRow(a.workspaceId)).acked_generation as number;
  // A push recorded as sent but never applied (a crash after the record, a timeout the engine never
  // saw), and another writer stores that same generation, with another body.
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 1 WHERE workspace_id = $1", [a.workspaceId]);
  await env.database.query("UPDATE workspace_messaging_policy_sync SET sent_generation = $2 WHERE workspace_id = $1", [a.workspaceId, acked + 1]);
  env.engine.preset(a.relaycastId, acked + 1, "enforce");
  const puts = env.engine.puts().length;
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  // One PUT, expecting what the engine acknowledged: only an identical replay could have passed.
  const sent = env.engine.puts().slice(puts);
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.body!.expectedGeneration, acked);
  assert.equal(env.engine.stored.get(a.relaycastId)!.fingerprint, "elsewhere", "not overwritten");
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "enforce");
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.last_error, "foreign_policy:generation_mismatch");
  assert.equal(row.acked_generation, acked);
  assert.equal(row.sent_generation, acked + 1, "the record is as it was");
  assert.ok(new Date(row.next_attempt_at).getTime() - Date.now() > MESSAGING_POLICY_RETRY_MAX_MS - 60_000, "the longest backoff");
  assert.equal(await env.generation(a.workspaceId), acked + 1, "no generation moved past the other writer");
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.generation_mismatch"
    && line.fields.engine_generation === acked + 1 && line.fields.engine_mode === "enforce"));
  // Anywhere between the acknowledged and the sent generation, too.
  await env.due(a.workspaceId);
  await env.database.query("UPDATE workspace_messaging_policy_sync SET sent_generation = $2 WHERE workspace_id = $1", [a.workspaceId, acked + 5]);
  env.engine.preset(a.relaycastId, acked + 3, "enforce");
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, acked + 3);
  assert.equal(env.engine.stored.get(a.relaycastId)!.fingerprint, "elsewhere");
  // Ahead of every generation this Control made: found by the read, before any PUT.
  await env.due(a.workspaceId);
  const before = env.engine.puts().length;
  env.engine.preset(a.relaycastId, acked + 40, "enforce");
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal(env.engine.puts().length, before);
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "foreign_policy");
  // The operator adopts: the push expects exactly what it read, and moves past it.
  assert.equal((await env.call(BOOTSTRAP, "POST", env.ws(a.workspaceId, "/messaging-policy/sync/adopt"))).status, 200);
  await env.sync!.idle();
  const adopted = env.engine.puts().at(-1)!.body!;
  assert.equal(adopted.expectedGeneration, acked + 40);
  assert.equal(adopted.generation, acked + 41);
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, acked + 41);
});

test("on an engine without compare-and-set, a lost push at the same generation is still moved past once (legacy)", async (t) => {
  const env = await setup(t);
  const { a } = env;
  env.engine.state.noCas = true;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const current = await env.generation(a.workspaceId);
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 1 WHERE workspace_id = $1", [a.workspaceId]);
  await env.database.query("UPDATE workspace_messaging_policy_sync SET sent_generation = $2 WHERE workspace_id = $1", [a.workspaceId, current + 1]);
  env.engine.preset(a.relaycastId, current + 1, "audit");
  await env.pass();
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, current + 2);
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, current + 2);
});

test("every push carries expectedGeneration: 0 before anything is stored, then what the engine acknowledged", async (t) => {
  const env = await setup(t, { reconcileMs: 0 });
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const first = env.engine.puts()[0]!.body!;
  assert.equal(first.expectedGeneration, 0);
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  const second = env.engine.puts()[1]!.body!;
  assert.equal(second.expectedGeneration, first.generation);
  assert.ok(second.generation > first.generation);
  // A settings change pushed while one is acknowledged: it expects that one.
  const member = await env.tokenFor(env.memberId, a.id, a.workspaceId);
  assert.equal((await env.call(member, "PUT", env.ws(a.workspaceId, "/messaging-scope/me"), { scope: "teams" })).status, 200);
  await env.sync!.idle();
  const third = env.engine.puts()[2]!.body!;
  assert.equal(third.expectedGeneration, second.generation);
  // The engine was reset (it holds nothing): the push again expects nothing stored.
  env.engine.stored.delete(a.relaycastId);
  await env.pass();
  const fourth = env.engine.puts()[3]!.body!;
  assert.equal(fourth.expectedGeneration, 0);
  assert.equal(fourth.generation, third.generation);
  assert.ok(env.logs.filter((line) => line.event === "messaging_policy.sync.pushed").every((line) => line.fields.compare_and_set === true));
});

test("race 1 (#663): a writer between the engine read and the PUT, below the push's generation, is not overwritten", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const acked = (await env.syncRow(a.workspaceId)).acked_generation as number;
  // Control is ten generations ahead; another writer lands at acked + 5 after the read.
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 10 WHERE workspace_id = $1", [a.workspaceId]);
  env.engine.state.raceGeneration = acked + 5;
  const puts = env.engine.puts().length;
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  const sent = env.engine.puts().slice(puts);
  assert.equal(sent.length, 1, "one PUT, refused; the read that follows finds the other writer");
  assert.equal(sent[0]!.body!.expectedGeneration, acked);
  assert.equal(sent[0]!.body!.generation, acked + 10);
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, acked + 5);
  assert.equal(env.engine.stored.get(a.relaycastId)!.fingerprint, "racer");
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.last_error, "foreign_policy");
  assert.equal(row.acked_generation, acked);
  assert.equal(row.sent_generation, acked, "the refused push is not counted as sent");
  assert.ok(new Date(row.next_attempt_at).getTime() - Date.now() > MESSAGING_POLICY_RETRY_MAX_MS - 60_000, "the longest backoff");
  assert.equal(await env.generation(a.workspaceId), acked + 10, "no generation moved past the racer");
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.generation_mismatch" && line.fields.engine_generation === acked + 5));
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.foreign" && line.fields.engine_generation === acked + 5));
});

test("race 1 on an engine without compare-and-set: the racer is overwritten, as before (why #802 is needed)", async (t) => {
  const env = await setup(t);
  const { a } = env;
  env.engine.state.noCas = true;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const acked = (await env.syncRow(a.workspaceId)).acked_generation as number;
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 10 WHERE workspace_id = $1", [a.workspaceId]);
  env.engine.state.raceGeneration = acked + 5;
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "pushed");
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, acked + 10);
});

test("a lost answer: the retry of the same body with the same expectedGeneration is a replay, and converges", async (t) => {
  const env = await setup(t, { sync: false, timeoutMs: 200 });
  const { a } = env;
  await env.database.query(
    "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'audit', 5) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'audit', generation = 5",
    [a.workspaceId]);
  // The engine applies the push, and its answer comes after Control gave up (a crash would lose it too).
  env.engine.state.answerLateMs = 600;
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, 5);
  const lost = await env.syncRow(a.workspaceId);
  assert.equal(lost.last_error, "timeout");
  assert.equal(lost.acked_generation, null);
  assert.equal(lost.sent_generation, 5, "the record stays: the engine may hold it");
  // A later attempt with no memory of it (a restarted process): the same body, the same expectedGeneration.
  await env.due(a.workspaceId);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "replayed");
  const [original, retry] = env.engine.puts();
  assert.deepEqual(retry!.body, original!.body);
  assert.equal(retry!.body!.expectedGeneration, 0);
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.acked_generation, 5);
  assert.equal(row.last_error, null);
  // And on from there: the next change expects it.
  await env.database.query("UPDATE workspace_messaging_policy SET generation = 6 WHERE workspace_id = $1", [a.workspaceId]);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "pushed");
  assert.equal(env.engine.puts().at(-1)!.body!.expectedGeneration, 5);
});

for (const outcome of ["mismatch", "applied", "truncated"] as const) {
  test(`an uncertain ordinary push cannot treat a lower winner as a clean reset (${outcome})`, async t => {
    const env = await setup(t, { sync: false });
    const { workspaceId, relaycastId } = env.a;
    await env.database.query(
      "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'audit', 10) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'audit', generation = 10",
      [workspaceId]);
    assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "pushed");
    await env.database.query("UPDATE workspace_messaging_policy SET generation = 20 WHERE workspace_id = $1", [workspaceId]);
    const winner = 5;
    if (outcome === "mismatch") env.engine.state.raceGeneration = winner;
    let observed: string | undefined;
    const wrapped: MessagingPolicySyncDeps = {
      ...env.deps,
      engine: {
        ...env.deps.engine,
        async put(...args) {
          if (outcome === "truncated") {
            return relaycastMessagingPolicyEngine({
              relaycastUrl: env.engine.origin, internalSecret: SECRET, fetchImpl: async () => new Response("{", {status: 409}),
            }).put(...args);
          }
          observed = (await env.deps.engine.put(...args)).kind;
          return { kind: "error", error: "timeout", status: null };
        },
      },
    };
    assert.equal(await syncWorkspaceMessagingPolicy(wrapped, workspaceId), "failed");
    if (outcome !== "truncated") assert.equal(observed, outcome === "applied" ? "ok" : "mismatch");
    assert.equal((await env.syncRow(workspaceId)).sent_generation, 20);
    if (outcome !== "mismatch") env.engine.preset(relaycastId, winner, "enforce");
    for (let n = 0; n < 2; n++) {
      await env.due(workspaceId);
      await syncWorkspaceMessagingPolicy(env.deps, workspaceId);
      assert.equal(env.engine.puts().length, outcome === "truncated" ? 1 : 2);
      assert.equal(env.engine.stored.get(relaycastId)!.mode, "enforce");
      assert.equal((await env.syncRow(workspaceId)).last_error, "foreign_policy:cas_race");
    }
  });
}

test("a lost answer, then a change: a restore between GET and PUT cannot resurrect the old body", async (t) => {
  const env = await setup(t, { timeoutMs: 200 });
  const { a } = env;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  const confirmed = env.engine.stored.get(a.relaycastId)!.generation;
  env.engine.state.answerLateMs = 600;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "timeout");
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "audit");
  env.engine.state.raceGeneration = confirmed;
  await env.setMode(a.workspaceId, "enforce");
  await env.due(a.workspaceId);
  await env.pass();
  const retry = env.engine.puts()[2]!.body!;
  assert.equal(retry.expectedGeneration, confirmed);
  assert.equal(retry.mode, "enforce");
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "enforce");
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, retry.generation);
});

test("a lost answer, a restart and a change: unproven, so it stops on foreign_policy rather than overwrite", async (t) => {
  const env = await setup(t, { sync: false, timeoutMs: 200 });
  const { a } = env;
  await env.database.query(
    "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'audit', 5) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'audit', generation = 5",
    [a.workspaceId]);
  env.engine.state.answerLateMs = 600;
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  await env.database.query("UPDATE workspace_messaging_policy SET mode = 'enforce', generation = 6 WHERE workspace_id = $1", [a.workspaceId]);
  await env.due(a.workspaceId);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, 5);
  assert.equal(env.engine.puts().at(-1)!.body!.expectedGeneration, 0);
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "foreign_policy:generation_mismatch");
});

test("an engine without compare-and-set: one retry without the field, remembered, logged once", async (t) => {
  const env = await setup(t);
  const { a } = env;
  env.engine.state.noCas = true;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const [probe, plain] = env.engine.puts();
  assert.equal(env.engine.puts().length, 2);
  assert.equal(probe!.body!.expectedGeneration, 0);
  assert.equal("expectedGeneration" in plain!.body!, false);
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "audit");
  assert.equal((await env.syncRow(a.workspaceId)).last_error, null);
  // Later pushes skip the field: no extra round trip, no second log line.
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  assert.equal(env.engine.puts().length, 3);
  assert.equal("expectedGeneration" in env.engine.puts()[2]!.body!, false);
  assert.equal(env.logs.filter((line) => line.event === "messaging_policy.sync.engine_without_compare_and_set").length, 1);
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.pushed" && line.fields.compare_and_set === false));
});

test("the engine client acknowledges only the requested workspace, generation and policy mode", async () => {
  const body: MessagingPolicyPushBody = {
    relaycastWorkspaceId: "rw_probe", generation: 4, mode: "audit", defaultScope: "everyone", people: [], guestGrants: [], agents: [],
  };
  for (const change of [{generation: null}, {generation: 3}, {generation: "4"}, {mode: "off"}, {workspace_id: "rw_other"}]) {
    const engine = relaycastMessagingPolicyEngine({
      relaycastUrl: "https://example.invalid", internalSecret: SECRET,
      fetchImpl: async () => Response.json({ok: true, data: {workspace_id: "rw_probe", generation: 4, mode: "audit", replayed: false, ...change}}),
    });
    assert.equal((await engine.put("rw_probe", body, {expectedGeneration: 3})).kind, "error");
  }
});

test("the engine client re-probes compare-and-set after its interval and picks up an upgrade", async (t) => {
  const fake = await fakeEngine(t);
  fake.state.noCas = true;
  let clock = 1_000_000;
  const logs: string[] = [];
  const engine = relaycastMessagingPolicyEngine({
    relaycastUrl: fake.origin, internalSecret: SECRET, casReprobeMs: 60_000, now: () => clock, log: (event) => { logs.push(event); },
  });
  const body = (generation: number): MessagingPolicyPushBody => ({
    relaycastWorkspaceId: "rw_probe", generation, mode: "audit", defaultScope: "everyone", people: [], guestGrants: [], agents: [],
  });
  assert.deepEqual(await engine.put("rw_probe", body(1), { expectedGeneration: 0 }),
    { kind: "ok", generation: 1, replayed: false, compareAndSet: false });
  assert.equal(fake.puts().length, 2);
  clock += 59_000;
  assert.equal((await engine.put("rw_probe", body(2), { expectedGeneration: 1 })).kind, "ok");
  assert.equal(fake.puts().length, 3, "inside the interval: no probe");
  // Due again, still without it: probed, and not logged again.
  clock += 2_000;
  assert.equal((await engine.put("rw_probe", body(3), { expectedGeneration: 2 })).kind, "ok");
  assert.equal(fake.puts().length, 5);
  assert.deepEqual(logs, ["messaging_policy.sync.engine_without_compare_and_set"]);
  // Upgraded: the next due probe carries the field and keeps it.
  fake.state.noCas = false;
  clock += 61_000;
  assert.deepEqual(await engine.put("rw_probe", body(4), { expectedGeneration: 3 }),
    { kind: "ok", generation: 4, replayed: false, compareAndSet: true });
  assert.equal(fake.puts().length, 6);
  assert.deepEqual(await engine.put("rw_probe", body(5), { expectedGeneration: 3 }), { kind: "mismatch", generation: 4, mode: "audit" });
  assert.deepEqual(logs, ["messaging_policy.sync.engine_without_compare_and_set", "messaging_policy.sync.engine_compare_and_set_available"]);
  // A refused value on an engine with the field is a refusal, never a reason to drop the field.
  assert.deepEqual(await engine.put("rw_probe", body(6), { expectedGeneration: 6 }),
    { kind: "error", error: "rejected", status: 400, code: "invalid_request" });
  assert.equal(fake.puts().length, 8);
});

test("a retirement needs no manual cleanup on a confirmed empty engine", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  env.engine.stored.delete(a.relaycastId);
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = 'rw_elsewhere' WHERE id = $1", [a.workspaceId]);
  await env.pass();
  assert.equal(env.engine.stored.has(a.relaycastId), false);
  assert.deepEqual(await env.retirements(), []);
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.retirement_dropped" && line.fields.cause === "empty"));
});

test("a retirement after a restore survives deletion and waits for operator reconciliation", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const older = env.engine.stored.get(a.relaycastId)!;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  const latest = env.engine.stored.get(a.relaycastId)!;
  assert.ok(older.generation < latest.generation);
  env.engine.stored.set(a.relaycastId, older);
  const deleted = await env.call(BOOTSTRAP, "DELETE", `/api/v1/organizations/${a.id}/workspaces/${a.workspaceId}`);
  assert.equal(deleted.status, 204, deleted.raw);
  await env.pass();
  const held = await env.database.query(
    `SELECT generation::int, reason, last_error, next_attempt_at = 'infinity' AS held,
            lease_id IS NULL AND lease_until IS NULL AS released FROM messaging_policy_retirements`);
  assert.deepEqual(held.rows, [{
    generation: latest.generation + 1, reason: "deleted", last_error: "generation_mismatch", held: true, released: true,
  }]);
  assert.equal(env.engine.stored.get(a.relaycastId), older);
  const count = env.engine.putsTo(a.relaycastId).length;
  await env.pass();
  assert.equal(env.engine.putsTo(a.relaycastId).length, count);
  // An operator restored the known snapshot and explicitly released the hold.
  env.engine.stored.set(a.relaycastId, latest);
  await env.database.query("UPDATE messaging_policy_retirements SET last_error = NULL, next_attempt_at = NULL WHERE relaycast_workspace_id = $1", [a.relaycastId]);
  await env.pass();
  assert.equal(env.engine.putsTo(a.relaycastId).at(-1)!.body!.expectedGeneration, latest.generation);
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "off");
  assert.deepEqual(await env.retirements(), []);
});

test("a retirement expects this Control's last push: a policy written there since, at any generation, is not turned off", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  // The engine was reset and another writer stored generation 1 there, below what this Control acknowledged.
  env.engine.preset(a.relaycastId, 1, "enforce");
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = 'rw_elsewhere' WHERE id = $1", [a.workspaceId]);
  await env.pass();
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "enforce");
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, 1);
  assert.equal((await env.retirements()).length, 1);
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.retirement_held" && line.fields.engine_generation === 1));
});

test("a 409 that keeps coming is retried once, then left to the backoff", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const puts = env.engine.puts().length;
  env.engine.state.always409 = true;
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 1 WHERE workspace_id = $1", [a.workspaceId]);
  const generation = await env.generation(a.workspaceId);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal(env.engine.puts().length, puts + 2, "the first push and one re-push");
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.last_error, "stale_generation");
  assert.equal(row.failures, 1);
  assert.ok(new Date(row.next_attempt_at).getTime() > Date.now());
  // One bump past the engine's generation (it answered the same one), no more.
  assert.equal(await env.generation(a.workspaceId), generation + 1);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "backing_off");
  assert.equal(env.engine.puts().length, puts + 2);
});

test("a foreign policy at a lower generation is never overwritten: never pushed here", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.database.query(
    "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'audit', 21) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'audit', generation = 21",
    [a.workspaceId]);
  env.engine.preset(a.relaycastId, 1, "enforce");
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal(env.engine.puts().length, 0);
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "enforce");
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.last_error, "foreign_policy");
  assert.equal(row.acked_generation, null);
});

test("a foreign policy at a lower generation is never overwritten: written after this Control's acknowledged push", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.database.query(
    "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'audit', 2) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'audit', generation = 2",
    [a.workspaceId]);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "pushed");
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, 2);
  // Another writer stores 4; Control moves to 4 (a 409 would look like its own).
  env.engine.preset(a.relaycastId, 4, "enforce");
  await env.database.query("UPDATE workspace_messaging_policy SET generation = 4 WHERE workspace_id = $1", [a.workspaceId]);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal(env.engine.puts().length, 1);
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, 4);
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "foreign_policy");
  // Control above the other writer (no 409 would ever come): still not overwritten.
  await env.due(a.workspaceId);
  await env.database.query("UPDATE workspace_messaging_policy SET generation = 6 WHERE workspace_id = $1", [a.workspaceId]);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal(env.engine.puts().length, 1);
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "enforce");
  assert.equal((await env.syncRow(a.workspaceId)).sent_generation, 2, "nothing more was recorded as sent");
});

test("a foreign policy at a lower generation is never overwritten: acknowledged elsewhere, then rebound onto it", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.database.query(
    "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'audit', 10) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'audit', generation = 10",
    [a.workspaceId]);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "pushed");
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, 10);
  // Rebound onto a Relaycast workspace where someone else already stored a policy, lower than 10.
  engineKeyMoves(env, "rk_acme", "rw_acme_new");
  env.engine.preset("rw_acme_new", 3, "enforce");
  const moved = await env.call(BOOTSTRAP, "PUT", `/api/v1/organizations/${a.id}/workspaces/${a.workspaceId}`, { relaycastWorkspaceId: "rw_acme_new" });
  assert.equal(moved.status, 200, moved.raw);
  // The rebind kicks the worker.
  await waitFor(async () => (await env.syncRow(a.workspaceId)).last_error === "foreign_policy");
  await env.sync!.idle();
  assert.equal(env.engine.putsTo("rw_acme_new").length, 0, "what was acknowledged on the old id does not count here");
  assert.equal(env.engine.stored.get("rw_acme_new")!.mode, "enforce");
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "foreign_policy");
});

test("a lease taken over during the engine read: nothing is recorded as sent, and nothing is sent", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.database.query(
    "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'audit', 3) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'audit', generation = 3",
    [a.workspaceId]);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "pushed");
  await env.database.query("UPDATE workspace_messaging_policy SET generation = 4 WHERE workspace_id = $1", [a.workspaceId]);
  const reads = () => env.engine.calls.filter((c) => c.method === "GET" && c.path === path(a.relaycastId)).length;
  const before = reads();
  env.engine.state.delayMs = 300;
  const run = syncWorkspaceMessagingPolicy(env.deps, a.workspaceId);
  await waitFor(() => reads() > before);
  await env.database.query("UPDATE workspace_messaging_policy_sync SET lease_id = gen_random_uuid() WHERE workspace_id = $1", [a.workspaceId]);
  assert.equal(await run, "busy");
  env.engine.state.delayMs = 0;
  assert.equal(env.engine.puts().length, 1, "no PUT without the lease");
  assert.equal((await env.syncRow(a.workspaceId)).sent_generation, 3);
});

test("another writer between the engine read and the PUT: the 409 is foreign, and the sent record is put back", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const acked = (await env.syncRow(a.workspaceId)).acked_generation as number;
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 1 WHERE workspace_id = $1", [a.workspaceId]);
  env.engine.state.raceGeneration = acked + 9;
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, acked + 9);
  assert.equal(env.engine.puts().length, 2, "one PUT, refused; no second one past the racer");
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.last_error, "foreign_policy");
  assert.equal(row.sent_generation, acked, "the refused generation is not counted as sent");
  assert.equal(await env.generation(a.workspaceId), acked + 1, "no generation moved past the racer");
});

test("a workspace stopped on a foreign policy is read back on its next attempt, without waiting for the reconcile interval", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  const acked = (await env.syncRow(a.workspaceId)).acked_generation as number;
  env.engine.preset(a.relaycastId, acked + 2, "audit");
  // A run without the worker's memory reads the engine back and finds another writer.
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "foreign_policy");
  // The worker read the engine minutes ago by its own clock; a stopped workspace is read again anyway.
  env.engine.preset(a.relaycastId, acked, "enforce");
  await env.due(a.workspaceId);
  await env.pass();
  assert.equal((await env.syncRow(a.workspaceId)).last_error, null);
});

test("rebound during the PUT: not acknowledged, and the engine workspace just pushed is retired one above", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.database.query(
    "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'enforce', 5) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'enforce', generation = 5",
    [a.workspaceId]);
  env.engine.state.delayMs = 200;
  const run = syncWorkspaceMessagingPolicy(env.deps, a.workspaceId);
  await waitFor(() => env.engine.puts().length === 1);
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = 'rw_elsewhere' WHERE id = $1", [a.workspaceId]);
  const outcome = await run;
  env.engine.state.delayMs = 0;
  assert.equal(outcome, "unbound");
  const pushed = env.engine.puts()[0]!.body!.generation;
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.acked_generation, null);
  assert.equal(row.lease_id, null);
  assert.deepEqual((await env.retirements()).map((r) => [r.relaycast_workspace_id, r.generation, r.reason]),
    [[a.relaycastId, pushed + 1, "rebound"]]);
});

test("an identical replay of an acknowledged generation is accepted without a new generation", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const pushed = env.engine.puts().length;
  // Control lost its acknowledgement (a crash before the write): it pushes the same body again.
  await env.database.query("UPDATE workspace_messaging_policy_sync SET acked_generation = acked_generation - 1 WHERE workspace_id = $1", [a.workspaceId]);
  const generation = await env.generation(a.workspaceId);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "replayed");
  assert.equal(env.engine.puts().length, pushed + 1);
  assert.equal(await env.generation(a.workspaceId), generation);
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, generation);
});

test("reconcile: an engine behind what it acknowledged is pushed again; one ahead or changed is another writer", async (t) => {
  const env = await setup(t, { reconcileMs: 0 });
  const { a } = env;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  const acked = (await env.syncRow(a.workspaceId)).acked_generation as number;
  // In step: a read back, no push.
  await env.pass();
  assert.equal(env.engine.puts().length, 1);
  assert.ok(env.engine.calls.some((c) => c.method === "GET" && c.path === path(a.relaycastId)));
  // The engine was reset (behind): pushed again at the acknowledged generation.
  env.engine.stored.delete(a.relaycastId);
  await env.pass();
  assert.equal(env.engine.puts().length, 2);
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, acked);
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "enforce");
  // Another mode at the same generation: someone else wrote it. Not overwritten.
  env.engine.preset(a.relaycastId, acked, "off");
  await env.pass();
  assert.equal(env.engine.puts().length, 2);
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "off");
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "foreign_policy");
  // Back in step: the error clears on the next attempt.
  env.engine.preset(a.relaycastId, acked, "enforce");
  await env.due(a.workspaceId);
  await env.pass();
  assert.equal((await env.syncRow(a.workspaceId)).last_error, null);
  // Ahead of what it acknowledged: another writer too.
  env.engine.preset(a.relaycastId, acked + 3, "audit");
  await env.pass();
  assert.equal(env.engine.puts().length, 2);
  assert.equal(await env.generation(a.workspaceId), acked);
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "foreign_policy");
  // The operator adopts: the next push moves past it.
  assert.equal((await env.call(BOOTSTRAP, "POST", env.ws(a.workspaceId, "/messaging-policy/sync/adopt"))).status, 200);
  await env.sync!.idle();
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, acked + 4);
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "enforce");
  assert.equal(env.logs.filter((line) => line.event === "messaging_policy.sync.drift").length, 4);
});

test("an engine older than relaycast#787 (404): logged once per workspace, the longest backoff, no spam", async (t) => {
  const env = await setup(t);
  const { a } = env;
  env.engine.state.missingRoute = true;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.last_error, "engine_not_found:not_found");
  assert.equal(row.failures, 1);
  assert.equal(row.lease_until, null);
  const wait = new Date(row.next_attempt_at).getTime() - Date.now();
  assert.ok(wait > MESSAGING_POLICY_RETRY_MAX_MS - 60_000, `backoff ${wait}`);
  // Backing off: neither the periodic pass nor a kick calls the engine again.
  const calls = env.engine.calls.length;
  await env.pass();
  env.sync!.kick(a.workspaceId);
  await env.sync!.idle();
  assert.equal(env.engine.calls.length, calls);
  // Due again and still 404: no second log line (the key stays verified, so one call).
  await env.due(a.workspaceId);
  await env.pass();
  assert.equal(env.engine.calls.length, calls + 1);
  assert.equal((await env.syncRow(a.workspaceId)).failures, 2);
  assert.equal(env.logs.filter((line) => line.event === "messaging_policy.sync.failed").length, 1);
  // The engine is upgraded: the next due attempt pushes, and recovery is logged once.
  env.engine.state.missingRoute = false;
  await env.due(a.workspaceId);
  await env.pass();
  assert.equal(env.engine.stored.get(a.relaycastId)?.mode, "enforce");
  const healed = await env.syncRow(a.workspaceId);
  assert.equal(healed.last_error, null);
  assert.equal(healed.failures, 0);
  assert.equal(env.logs.filter((line) => line.event === "messaging_policy.sync.recovered").length, 1);
});

test("timeouts and outages back off exponentially within bounds", async (t) => {
  const env = await setup(t, { timeoutMs: 100 });
  const { a } = env;
  env.engine.state.delayMs = 1_000;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.last_error, "timeout");
  assert.equal(row.failures, 1);
  assert.equal(row.acked_generation, null);
  const wait = new Date(row.next_attempt_at).getTime() - Date.now();
  assert.ok(wait > 0 && wait <= MESSAGING_POLICY_RETRY_MIN_MS, `backoff ${wait}`);

  env.engine.state.delayMs = 0;
  env.engine.state.failStatus = 503;
  await env.due(a.workspaceId);
  await env.pass();
  const outage = await env.syncRow(a.workspaceId);
  assert.equal(outage.last_error, "unavailable:internal_error");
  assert.equal(outage.failures, 2);

  assert.equal(messagingPolicyRetryDelayMs(1, "unavailable"), MESSAGING_POLICY_RETRY_MIN_MS);
  assert.equal(messagingPolicyRetryDelayMs(2, "timeout"), 2 * MESSAGING_POLICY_RETRY_MIN_MS);
  assert.equal(messagingPolicyRetryDelayMs(50, "unavailable"), MESSAGING_POLICY_RETRY_MAX_MS);
  for (const error of ["engine_not_found", "foreign_policy", "key_mismatch", "key_rejected", "over_limit"] as const) {
    assert.equal(messagingPolicyRetryDelayMs(1, error), MESSAGING_POLICY_RETRY_MAX_MS, error);
  }

  env.engine.state.failStatus = 0;
  await env.due(a.workspaceId);
  await env.pass();
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, await env.generation(a.workspaceId));
});

test("candidates leave out workspaces backing off, leased, or off and already checked", async (t) => {
  const env = await setup(t);
  const { a } = env;
  const b = await env.organization("globex");
  await env.setMode(a.workspaceId, "audit");
  await env.setMode(b.workspaceId, "audit");
  await env.sync!.idle();
  const candidates = () => messagingPolicySyncCandidates(env.database);
  assert.deepEqual((await candidates()).sort(), [a.workspaceId, b.workspaceId].sort());
  await env.database.query("UPDATE workspace_messaging_policy_sync SET next_attempt_at = now() + interval '1 minute' WHERE workspace_id = $1", [a.workspaceId]);
  assert.deepEqual(await candidates(), [b.workspaceId]);
  await env.database.query("UPDATE workspace_messaging_policy_sync SET lease_until = now() + interval '1 minute' WHERE workspace_id = $1", [b.workspaceId]);
  assert.deepEqual(await candidates(), []);
  await env.due(a.workspaceId);
  assert.deepEqual(await candidates(), [a.workspaceId]);
  // A backing-off workspace is not pushed by a pass.
  await env.database.query("UPDATE workspace_messaging_policy_sync SET next_attempt_at = now() + interval '1 minute' WHERE workspace_id = $1", [a.workspaceId]);
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 1 WHERE workspace_id = $1", [a.workspaceId]);
  const puts = env.engine.puts().length;
  await env.pass();
  assert.equal(env.engine.puts().length, puts);
});

test("the mode is checked again under the lease: turned off since the look, a never-pushed workspace is not pushed", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.database.query(
    "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'enforce', 3) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'enforce', generation = 3",
    [a.workspaceId]);
  const outcome = await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId, {
    afterLook: async () => { await env.database.query("UPDATE workspace_messaging_policy SET mode = 'off' WHERE workspace_id = $1", [a.workspaceId]); },
  });
  assert.equal(outcome, "skipped_off");
  assert.equal(env.engine.calls.length, 0);
  assert.equal((await env.syncRow(a.workspaceId)).lease_id, null);
});

test("a rebind since the look pushes nothing to either Relaycast workspace", async (t) => {
  const env = await setup(t);
  const { a } = env;
  // Never verified: the binding read sees the new id.
  await env.database.query(
    "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'enforce', 3) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'enforce', generation = 3",
    [a.workspaceId]);
  const rebind = (id: string) => async () => {
    await env.database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [a.workspaceId, id]);
  };
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId, { afterLook: rebind("rw_moved") }), "unbound");
  assert.equal(env.engine.calls.length, 0);
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [a.workspaceId, a.relaycastId]);
  await env.due(a.workspaceId);
  // Verified and pushed: the snapshot sees the new id before the PUT.
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "pushed");
  const puts = env.engine.puts().length;
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 1 WHERE workspace_id = $1", [a.workspaceId]);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId, { afterLook: rebind("rw_moved_again") }), "unbound");
  assert.equal(env.engine.puts().length, puts);
});

test("a rebind or a deletion tells the former engine workspace off, once, without waiting", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  const acked = (await env.syncRow(a.workspaceId)).acked_generation as number;
  // Rebind (the Relaycast behind it was replaced): the old engine workspace is retired.
  engineKeyMoves(env, "rk_acme", "rw_acme_new");
  const moved = await env.call(BOOTSTRAP, "PUT", `/api/v1/organizations/${a.id}/workspaces/${a.workspaceId}`, { relaycastWorkspaceId: "rw_acme_new" });
  assert.equal(moved.status, 200, moved.raw);
  await waitFor(() => env.engine.stored.get(a.relaycastId)?.mode === "off");
  const retired = env.engine.putsTo(a.relaycastId).at(-1)!.body!;
  assert.equal(retired.generation, acked + 1);
  assert.equal(retired.expectedGeneration, acked, "it expects this Control's last push there");
  assert.deepEqual([retired.people, retired.guestGrants, retired.agents], [[], [], []]);
  await waitFor(async () => (await env.retirements()).length === 0);
  // The retirement is forgotten before it is logged: let the worker finish first.
  await env.sync!.idle();
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.retired" && line.fields.reason === "rebound"));
  // The new binding is verified and pushed on its own.
  await waitFor(() => env.engine.stored.get("rw_acme_new")?.mode === "enforce");
  // The engine stores the push before Control records the acknowledgement: let the worker finish.
  await env.sync!.idle();
  const settled = await env.syncRow(a.workspaceId);
  assert.equal(settled.relaycast_workspace_id, "rw_acme_new");
  assert.equal(settled.acked_generation, env.engine.stored.get("rw_acme_new")!.generation);

  // Deletion: the workspace is gone at once; its engine workspace is told off after.
  const ackedNew = settled.acked_generation as number;
  env.engine.state.delayMs = 1_000;
  const started = Date.now();
  const deleted = await env.call(BOOTSTRAP, "DELETE", `/api/v1/organizations/${a.id}/workspaces/${a.workspaceId}`);
  assert.equal(deleted.status, 204, deleted.raw);
  assert.ok(Date.now() - started < 1_000, "the deletion does not wait on the engine");
  assert.deepEqual((await env.retirements()).map((row) => [row.relaycast_workspace_id, row.generation, row.reason]),
    [["rw_acme_new", ackedNew + 1, "deleted"]]);
  await waitFor(() => env.engine.stored.get("rw_acme_new")?.mode === "off");
  await waitFor(async () => (await env.retirements()).length === 0);
});

test("a retirement past which the engine moved on is dropped, not forced", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  env.engine.preset(a.relaycastId, 500, "enforce");
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = 'rw_elsewhere' WHERE id = $1", [a.workspaceId]);
  assert.equal((await env.retirements()).length, 1);
  await env.pass();
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, 500);
  assert.equal(env.engine.stored.get(a.relaycastId)!.mode, "enforce");
  assert.deepEqual(await env.retirements(), []);
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.retirement_dropped" && line.fields.cause === "newer_generation"));
});

for (const outcome of ["lost", "crash", "refused", "replaced", "truncated"] as const) {
  test(`a retirement protects its exact intent across a ${outcome} response`, async t => {
    const env = await setup(t);
    const { a, database, engine } = env;
    await env.setMode(a.workspaceId, "audit");
    await env.sync!.idle();
    const id = a.relaycastId;
    const generation = (await env.syncRow(a.workspaceId)).acked_generation as number;
    assert.ok(generation > 1);
    await database.query("UPDATE workspaces SET relaycast_workspace_id = 'rw_unverified' WHERE id = $1", [a.workspaceId]);
    engine.preset(id, generation - 1, "enforce");
    let observed = "";
    const wrapped: MessagingPolicySyncDeps = {
      ...env.deps,
      engine: {
        ...env.deps.engine,
        async put(...args) {
          if (outcome === "truncated") {
            return relaycastMessagingPolicyEngine({
              relaycastUrl: engine.origin, internalSecret: SECRET, fetchImpl: async () => new Response("{", {status: 409}),
            }).put(...args);
          }
          if (outcome === "replaced") {
            await database.query("UPDATE messaging_policy_retirements SET generation = generation + 1, workspace_id = $2 WHERE relaycast_workspace_id = $1", [id, randomUUID()]);
          }
          if (outcome === "refused" || outcome === "replaced") return {kind: "error", status: 403, error: "key_rejected"};
          observed = (await env.deps.engine.put(...args)).kind;
          if (outcome === "crash") throw Error("no result");
          return {kind: "error", status: null, error: "timeout"};
        },
      },
    };
    assert.equal(await retireMessagingPolicy(wrapped, id), "failed");
    const row = (await database.query("SELECT attempts,last_error FROM messaging_policy_retirements WHERE relaycast_workspace_id = $1", [id])).rows[0]!;
    if (outcome === "refused") {
      assert.equal(row.attempts, 1);
      assert.equal(row.last_error, "key_rejected");
      return;
    }
    assert.equal(row.attempts, 0);
    if (outcome === "lost" || outcome === "crash") assert.equal(observed, "mismatch");
    engine.preset(id, generation, "enforce");
    await database.query("UPDATE messaging_policy_retirements SET lease_until = now() - interval '1 minute', next_attempt_at = NULL WHERE relaycast_workspace_id = $1", [id]);
    assert.equal(await retireMessagingPolicy(env.deps, id), "busy");
    assert.equal(engine.stored.get(id)!.mode, "enforce");
    assert.equal(row.last_error, "retirement_uncertain");
  });
}

test("a retirement hold survives trigger upserts on both rebind and deletion", async (t) => {
  const env = await setup(t);
  const { a, database, engine } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  const latest = engine.stored.get(a.relaycastId)!;
  const rebind = (id: string) =>
    database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [a.workspaceId, id]);
  await rebind("rw_unverified");
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  assert.equal((await env.syncRow(a.workspaceId)).last_error, "key_mismatch");
  engine.preset(a.relaycastId, latest.generation - 1, "enforce");
  assert.equal(await retireMessagingPolicy(env.deps, a.relaycastId), "failed");
  // A different writer can reach the old expected generation.
  engine.preset(a.relaycastId, latest.generation, "enforce");
  const puts = engine.putsTo(a.relaycastId).length;
  await rebind(a.relaycastId);
  await rebind("rw_again");
  const stillHeld = async () => {
    assert.deepEqual(await messagingPolicyRetirementCandidates(database), []);
    assert.equal(await retireMessagingPolicy(env.deps, a.relaycastId), "busy");
    assert.equal(engine.putsTo(a.relaycastId).length, puts);
    assert.equal(engine.stored.get(a.relaycastId)!.mode, "enforce");
  };
  await stillHeld();
  await database.query("DELETE FROM workspace_messaging_policy_sync WHERE workspace_id = $1", [a.workspaceId]);
  assert.equal((await env.retirements())[0]!.reason, "deleted");
  await stillHeld();
});

test("an unacknowledged temporary return keeps cleanup for the next departure", async (t) => {
  const env = await setup(t);
  const { a, database, engine } = env;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  const first = engine.stored.get(a.relaycastId)!;
  const rebind = (id: string) =>
    database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [a.workspaceId, id]);
  await rebind("rw_replacement");
  engine.keys.set("rk_acme", "rw_replacement");
  engine.preset("rw_replacement", first.generation + 10, "audit");
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "failed");
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.verified_relaycast_workspace_id, "rw_replacement");
  assert.equal(row.acked_generation, null);
  await rebind(a.relaycastId);
  const queued = await env.retirements();
  assert.equal(queued.length, 1);
  assert.deepEqual(await messagingPolicyRetirementCandidates(database), []);
  assert.equal(await retireMessagingPolicy(env.deps, a.relaycastId), "busy");
  assert.deepEqual(await env.retirements(), queued);
  assert.equal(engine.stored.get(a.relaycastId), first);
  await rebind("rw_elsewhere");
  assert.equal(await retireMessagingPolicy(env.deps, a.relaycastId), "retired");
  assert.equal(engine.putsTo(a.relaycastId).at(-1)!.body!.expectedGeneration, first.generation);
  assert.equal(engine.stored.get(a.relaycastId)!.mode, "off");
  assert.deepEqual(await env.retirements(), []);
});

test("an acknowledgement preserves operator holds and newer retirement generations", async (t) => {
  const env = await setup(t, { sync: false });
  const { a, database } = env;
  await database.query(
    `INSERT INTO messaging_policy_retirements (relaycast_workspace_id, generation, workspace_id, reason, last_error)
     VALUES ($1, 2, $2, 'rebound', 'generation_mismatch')`, [a.relaycastId, a.workspaceId]);
  await env.setMode(a.workspaceId, "enforce");
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "pushed");
  assert.equal((await env.retirements())[0]!.generation, 2);
  await database.query("UPDATE messaging_policy_retirements SET last_error = NULL, generation = 1000");
  await env.setMode(a.workspaceId, "audit");
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "pushed");
  assert.equal((await env.retirements())[0]!.generation, 1000);
});

test("a retirement is dropped after a bound workspace acknowledges a replacement policy", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = 'rw_acme_next' WHERE id = $1", [a.workspaceId]);
  assert.equal((await env.retirements()).length, 1);
  // Before the retirement runs, another workspace binds the old Relaycast workspace and pushes its own policy.
  const b = await env.organization("globex", { relaycastId: a.relaycastId, key: "rk_acme" });
  env.engine.stored.delete(a.relaycastId);
  await env.database.query("INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'enforce', 900)", [b.workspaceId]);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, b.workspaceId), "pushed");
  await env.pass();
  assert.equal(env.engine.putsTo(a.relaycastId).filter((call) => call.body!.mode === "off").length, 0);
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, 900);
  assert.deepEqual(await env.retirements(), []);
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.retirement_dropped" && line.fields.cause === "bound"));
  assert.ok(b.workspaceId);
});

test("a replica that lost its lease records neither a failure nor a release", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.database.query(
    "INSERT INTO workspace_messaging_policy (workspace_id, mode, generation) VALUES ($1, 'enforce', 3) ON CONFLICT (workspace_id) DO UPDATE SET mode = 'enforce', generation = 3",
    [a.workspaceId]);
  env.engine.state.delayMs = 300;
  env.engine.state.failStatus = 503;
  const slow = syncWorkspaceMessagingPolicy(env.deps, a.workspaceId);
  await waitFor(async () => (await env.syncRow(a.workspaceId))?.lease_id != null);
  const other = randomUUID();
  await env.database.query(
    "UPDATE workspace_messaging_policy_sync SET lease_id = $2, lease_until = now() + interval '1 minute' WHERE workspace_id = $1",
    [a.workspaceId, other]);
  assert.equal(await slow, "failed");
  assert.ok(env.engine.calls.some((c) => c.method === "GET" && c.path === path(a.relaycastId)), "it did reach the engine");
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.lease_id, other);
  assert.equal(row.failures, 0);
  assert.equal(row.last_error, null);
  assert.equal(row.next_attempt_at, null);
});

test("a snapshot over an engine cap is not sent and nothing is truncated", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const puts = env.engine.puts().length;
  // One more attested agent than the engine takes.
  await env.database.query(
    `INSERT INTO hosted_relay_participants (id, workspace_id, user_id, relaycast_workspace_id, agent_name, agent_remote_id, token_ciphertext)
     SELECT gen_random_uuid(), $1, $2, $3, 'bulk-' || n, 'agt_bulk_' || n, 'sealed' FROM generate_series(1, $4::int) AS n`,
    [a.workspaceId, env.memberId, a.relaycastId, ENGINE_POLICY_LIMITS.agents + 1]);
  await env.pass();
  assert.equal(env.engine.puts().length, puts);
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.last_error, "over_limit:agents");
  assert.ok(new Date(row.next_attempt_at).getTime() - Date.now() > MESSAGING_POLICY_RETRY_MAX_MS - 60_000);
});

test("engine caps: each one is checked before a PUT", () => {
  const person = (id: string, extra: { allow?: string[]; teams?: string[] } = {}) =>
    ({ personId: id, scope: "everyone" as const, allow: extra.allow ?? [], teams: extra.teams ?? [], admin: false, guest: false });
  const base: MessagingPolicyPushBody = {
    relaycastWorkspaceId: "rw", generation: 1, mode: "audit", defaultScope: "everyone", people: [person("p1")], guestGrants: [], agents: [],
  };
  const ids = (n: number, prefix: string) => Array.from({ length: n }, (_, i) => `${prefix}${i}`);
  assert.equal(engineLimitBreach(base), null);
  assert.equal(engineLimitBreach({ ...base, people: ids(ENGINE_POLICY_LIMITS.people + 1, "p").map((id) => person(id)) }), "people");
  assert.equal(engineLimitBreach({ ...base, people: [person("p1", { allow: ids(51, "a") })] }), "allow");
  assert.equal(engineLimitBreach({ ...base, people: [person("p1", { teams: ids(101, "t") })] }), "teams");
  assert.equal(engineLimitBreach({ ...base, people: ids(501, "p").map((id) => person(id, { allow: ids(50, "a") })) }), "allow_total");
  assert.equal(engineLimitBreach({ ...base, people: ids(251, "p").map((id) => person(id, { teams: ids(100, "t") })) }), "teams_total");
  assert.equal(engineLimitBreach({ ...base, guestGrants: ids(ENGINE_POLICY_LIMITS.guestGrants + 1, "g").map((g) => ({ guestId: g, personId: "p1" })) }), "guest_grants");
  assert.equal(engineLimitBreach({ ...base, agents: ids(ENGINE_POLICY_LIMITS.agents + 1, "x").map((x) => ({ agentId: x, personId: "p1" })) }), "agents");
  assert.equal(engineLimitBreach({ ...base, people: [person("p 1")] }), "id");
  assert.equal(engineLimitBreach({ ...base, people: [person("p1", { teams: ['t"1'] })] }), "id");
  assert.equal(engineLimitBreach({ ...base, people: [person("p1", { allow: ["a\\1"] })] }), "id");
  assert.equal(engineLimitBreach({ ...base, guestGrants: [{ guestId: "g".repeat(65), personId: "p1" }] }), "id");
  assert.equal(engineLimitBreach({ ...base, agents: [{ agentId: "x", personId: "p1" }, { agentId: "é", personId: "p1" }] }), "id");
  assert.equal(engineLimitBreach({ ...base, relaycastWorkspaceId: "rw 1" }), "relaycast_workspace_id");
  assert.equal(engineLimitBreach({ ...base, relaycastWorkspaceId: "r".repeat(65) }), "relaycast_workspace_id");
  assert.equal(engineLimitBreach({ ...base, relaycastWorkspaceId: "r".repeat(64) }), null);
  assert.equal(engineLimitBreach({ ...base, generation: 0 }), "generation");
  assert.equal(engineLimitBreach({ ...base, generation: Number.MAX_SAFE_INTEGER }), null);
  assert.equal(engineLimitBreach({ ...base, generation: Number.MAX_SAFE_INTEGER + 1 }), "generation");
  // At the caps exactly is fine; the totals bind before every per-person cap is reached.
  assert.equal(engineLimitBreach({ ...base, people: ids(500, "p").map((id) => person(id, { allow: ids(50, "a") })) }), null);
  assert.equal(engineLimitBreach({ ...base, people: ids(250, "p").map((id) => person(id, { teams: ids(100, "t") })) }), null);
  assert.deepEqual(ENGINE_POLICY_LIMITS, { people: 10_000, allowPerPerson: 50, allowTotal: 25_000, teamsPerPerson: 100, teamsTotal: 25_000,
    guestGrants: 10_000, agents: 50_000, idLength: 64, generationMax: Number.MAX_SAFE_INTEGER, bodyBytes: 16 * 1024 * 1024 });
  // The body cap (the counts above keep a valid body near 13.6 MiB, so a smaller cap shows the check).
  assert.equal(engineLimitBreach(base, { ...ENGINE_POLICY_LIMITS, bodyBytes: 100 }), "body_bytes");
  assert.equal(engineLimitBreach(base, { ...ENGINE_POLICY_LIMITS, bodyBytes: Buffer.byteLength(JSON.stringify(base)) }), null);
  // Every agent with an owner in `people` is kept: the body is never cut down to fit.
  const many = ids(ENGINE_POLICY_LIMITS.agents + 1, "x").map((x) => ({ agentId: x, personId: "p1" }));
  const snapshot = { workspaceId: "w", relaycastWorkspaceId: "rw", generation: 1, mode: "audit" as const, defaultScope: "everyone" as const,
    people: [person("p1")], guestGrants: [] };
  assert.equal(messagingPolicyPushBody(snapshot, many).agents.length, many.length);
});

test("the engine client never follows a redirect, so no bearer goes elsewhere", async (t) => {
  const elsewhere: { authorization?: string }[] = [];
  const target = createServer((req, res) => { elsewhere.push({ authorization: req.headers.authorization }); res.end("{}"); });
  const targetOrigin = await listen(target);
  t.after(() => close(target));
  const redirector = createServer((req, res) => {
    req.resume();
    res.writeHead(307, { location: `${targetOrigin}${req.url}` }).end();
  });
  const origin = await listen(redirector);
  t.after(() => close(redirector));
  const seen: RequestInit[] = [];
  const spy: typeof fetch = (input, init) => { seen.push(init ?? {}); return fetch(input, init); };
  const engine = relaycastMessagingPolicyEngine({ relaycastUrl: origin, internalSecret: SECRET, fetchImpl: spy });
  const body: MessagingPolicyPushBody = {
    relaycastWorkspaceId: "rw", generation: 1, mode: "off", defaultScope: "everyone", people: [], guestGrants: [], agents: [],
  };
  assert.deepEqual(await engine.put("rw", body), { kind: "error", error: "rejected", status: 307 });
  assert.deepEqual(await engine.get("rw"), { kind: "error", error: "rejected", status: 307 });
  assert.deepEqual(await engine.workspaceForKey("rk_secret"), { kind: "error", error: "rejected", status: 307 });
  assert.equal(elsewhere.length, 0, "the redirect target was never called");
  assert.deepEqual(seen.map((init) => init.redirect), ["manual", "manual", "manual"]);
});

test("a workspace another replica holds is left alone until its lease runs out", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const member = await env.tokenFor(env.memberId, a.id, a.workspaceId);
  await env.database.query("UPDATE workspace_messaging_policy_sync SET lease_until = now() + interval '1 minute' WHERE workspace_id = $1", [a.workspaceId]);
  assert.equal((await env.call(member, "PUT", env.ws(a.workspaceId, "/messaging-scope/me"), { scope: "teams" })).status, 200);
  await env.sync!.idle();
  assert.equal(env.engine.puts().length, 1);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, a.workspaceId), "busy");
  await env.database.query("UPDATE workspace_messaging_policy_sync SET lease_until = now() - interval '1 second' WHERE workspace_id = $1", [a.workspaceId]);
  await env.pass();
  assert.equal(env.engine.puts().length, 2);
});

test("stop() releases a lease still held after its short wait", async (t) => {
  const env = await setup(t, { stopWaitMs: 50 });
  const { a } = env;
  env.engine.state.delayMs = 400;
  await env.setMode(a.workspaceId, "audit");
  await waitFor(async () => (await env.syncRow(a.workspaceId))?.lease_id != null);
  await env.sync!.stop();
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.lease_id, null);
  assert.equal(row.lease_until, null);
  // A kick after stop does nothing.
  env.sync!.kick(a.workspaceId);
  await new Promise((resolve) => setTimeout(resolve, 500));
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, null, "the late answer is not recorded by the stopped run");
});

test("workspace isolation: each workspace's snapshot goes only to its own Relaycast workspace", async (t) => {
  const env = await setup(t);
  const { a } = env;
  const b = await env.organization("globex");
  const outsider = await env.addMember(b.id, "member@globex.test");
  const add = owners(env.database);
  await add.person(a.workspaceId, env.memberId, "agt_acme", a.relaycastId);
  await add.person(b.workspaceId, outsider, "agt_globex", b.relaycastId);
  await env.setMode(a.workspaceId, "audit");
  await env.setMode(b.workspaceId, "enforce");
  await env.sync!.idle();
  const acme = env.engine.stored.get(a.relaycastId)!.body;
  const globex = env.engine.stored.get(b.relaycastId)!.body;
  assert.deepEqual(acme.people.map((p) => p.personId).sort(), [a.ownerId, env.memberId].sort());
  assert.deepEqual(globex.people.map((p) => p.personId).sort(), [b.ownerId, outsider].sort());
  assert.deepEqual(acme.agents, [{ agentId: "agt_acme", personId: env.memberId }]);
  assert.deepEqual(globex.agents, [{ agentId: "agt_globex", personId: outsider }]);
  assert.equal(acme.mode, "audit");
  assert.equal(globex.mode, "enforce");

  // A change in one workspace pushes only that one.
  const pushes = env.engine.puts().length;
  const member = await env.tokenFor(env.memberId, a.id, a.workspaceId);
  assert.equal((await env.call(member, "PUT", env.ws(a.workspaceId, "/messaging-scope/me"), { scope: "teams" })).status, 200);
  await env.sync!.idle();
  await env.pass();
  const after = env.engine.puts().slice(pushes);
  assert.equal(after.length, 1);
  assert.equal(after[0]!.path, path(a.relaycastId));
  // A failure in one workspace does not hold the other back.
  assert.equal((await env.syncRow(b.workspaceId)).last_error, null);
});

function engineKeyMoves(env: { engine: { keys: Map<string, string> } }, key: string, relaycastId: string) {
  env.engine.keys.set(key, relaycastId);
}

async function waitFor(check: () => boolean | Promise<boolean>, timeoutMs = 5_000) {
  const deadline = Date.now() + timeoutMs;
  while (!(await check())) {
    if (Date.now() > deadline) throw new Error("timed out waiting");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

test("an adoption cannot follow a rebind to another engine policy", async t => {
  const env = await setup(t);
  const { workspaceId } = env.a;
  await env.setMode(workspaceId, "audit");
  await env.sync!.idle();
  await env.database.query("UPDATE workspace_messaging_policy_sync SET adopt_engine_policy = true WHERE workspace_id = $1", [workspaceId]);
  const target = "rw_acme_foreign";
  engineKeyMoves(env, "rk_acme", target);
  env.engine.preset(target, 100, "enforce");
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [workspaceId, target]);
  const denied = await env.call(BOOTSTRAP, "POST", env.ws(workspaceId, "/messaging-policy/sync/adopt"));
  assert.equal(denied.status, 409);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "failed");
  assert.equal(env.engine.putsTo(target).length, 0);
  assert.equal((await env.syncRow(workspaceId)).adopt_engine_policy, false);
});

for (const verified of [false, true]) {
  test(`returning after a failed rebind cannot overwrite the race winner (verified=${verified})`, async t => {
    const env = await setup(t);
    const { workspaceId, relaycastId } = env.a;
    await env.setMode(workspaceId, "audit");
    await env.sync!.idle();
    const acked = (await env.syncRow(workspaceId)).acked_generation as number;
    await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 10 WHERE workspace_id = $1", [workspaceId]);
    env.engine.stored.delete(relaycastId);
    env.engine.state.raceGeneration = acked - 1;
    assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "failed");
    const target = "rw_acme_other";
    if (verified) engineKeyMoves(env, "rk_acme", target);
    env.engine.preset(target, 100, "enforce");
    await env.database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [workspaceId, target]);
    await env.due(workspaceId);
    assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "failed");
    engineKeyMoves(env, "rk_acme", relaycastId);
    await env.database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [workspaceId, relaycastId]);
    await env.due(workspaceId);
    const count = env.engine.puts().length;
    await syncWorkspaceMessagingPolicy(env.deps, workspaceId);
    assert.equal(env.engine.puts().length, count);
    assert.equal(env.engine.stored.get(relaycastId)!.fingerprint, "racer");
  });
}

test("a paused worker cannot reuse an acknowledgement after another worker verified a different binding", async t => {
  const env = await setup(t);
  const { workspaceId, relaycastId } = env.a;
  await env.setMode(workspaceId, "audit");
  await env.sync!.idle();
  const acked = (await env.syncRow(workspaceId)).acked_generation as number;
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 10 WHERE workspace_id = $1", [workspaceId]);
  const rebind = async (id: string) => {
    engineKeyMoves(env, "rk_acme", id);
    await env.database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [workspaceId, id]);
    await env.due(workspaceId);
  };
  const result = await syncWorkspaceMessagingPolicy(env.deps, workspaceId, {
    afterLook: async () => {
      env.engine.stored.delete(relaycastId);
      env.engine.state.raceGeneration = acked - 1;
      assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "failed");
      const target = "rw_acme_foreign";
      env.engine.preset(target, 100, "enforce");
      await rebind(target);
      assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "failed");
      await rebind(relaycastId);
    },
  });
  assert.equal(result, "busy");
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "failed");
  assert.equal(env.engine.stored.get(relaycastId)!.fingerprint, "racer");
});

test("a CAS hold protects the raced binding but permits a fresh verified workspace", async t => {
  const env = await setup(t);
  const { workspaceId, relaycastId } = env.a;
  await env.setMode(workspaceId, "audit");
  await env.sync!.idle();
  const acked = (await env.syncRow(workspaceId)).acked_generation as number;
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 10 WHERE workspace_id = $1", [workspaceId]);
  // A competing replica records a reset race after this worker's read-only look.
  const outcome = await syncWorkspaceMessagingPolicy(env.deps, workspaceId, {
    afterLook: async () => {
      env.engine.stored.delete(relaycastId);
      env.engine.state.raceGeneration = acked - 1;
      assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "failed");
      assert.equal((await env.syncRow(workspaceId)).last_error, "foreign_policy:cas_race");
      await env.due(workspaceId);
    },
  });
  assert.equal(outcome, "backing_off");
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "backing_off");
  assert.equal(env.engine.stored.get(relaycastId)!.fingerprint, "racer");

  const target = "rw_acme_fresh";
  engineKeyMoves(env, "rk_acme", target);
  await env.database.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [workspaceId, target]);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "pushed");
  const row = await env.syncRow(workspaceId);
  assert.equal(row.verified_relaycast_workspace_id, target);
  assert.equal(row.last_error, null);
  assert.equal(env.engine.putsTo(target).at(-1)!.body!.expectedGeneration, 0);
  assert.equal(env.engine.stored.get(relaycastId)!.fingerprint, "racer");
});

test("a dirty push respects a different engine mode at the acknowledged generation", async t => {
  const env = await setup(t);
  const { workspaceId, relaycastId } = env.a;
  await env.setMode(workspaceId, "audit");
  await env.sync!.idle();
  const acked = (await env.syncRow(workspaceId)).acked_generation;
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 10 WHERE workspace_id = $1", [workspaceId]);
  env.engine.preset(relaycastId, acked, "enforce");
  const before = env.engine.puts().length;
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "failed");
  assert.equal(env.engine.puts().length, before);
  assert.equal((await env.syncRow(workspaceId)).last_error, "foreign_policy");
  assert.equal(env.engine.stored.get(relaycastId)!.mode, "enforce");
});

for (const response of ["mismatch", "lost"] as const) {
  test(`adoption during an in-flight PUT cannot outlive a CAS hold (${response})`, async t => {
    const env = await setup(t);
    const { workspaceId, relaycastId } = env.a;
    await env.setMode(workspaceId, "audit");
    await env.sync!.idle();
    const acked = (await env.syncRow(workspaceId)).acked_generation as number;
    await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 10 WHERE workspace_id = $1", [workspaceId]);
    const adopt = env.ws(workspaceId, "/messaging-policy/sync/adopt");
    const markPending = () => env.database.query("UPDATE workspace_messaging_policy_sync SET adopt_engine_policy = true WHERE workspace_id = $1", [workspaceId]);
    await markPending();
    env.engine.preset(relaycastId, acked + 2, "enforce");
    env.engine.state.raceGeneration = acked + 5;
    const engine = env.deps.engine;
    let concurrent: Awaited<ReturnType<typeof env.call>> | undefined;
    let conflict: string | undefined;
    const wrapped: MessagingPolicySyncDeps = {
      ...env.deps,
      engine: {
        ...engine,
        async put(...args) {
          concurrent = await env.call(BOOTSTRAP, "POST", adopt);
          // A replica running older code could still accept this request.
          await markPending();
          const result = await engine.put(...args);
          conflict = result.kind;
          return response === "lost" ? { kind: "error", error: "timeout", status: null } : result;
        },
      },
    };
    const before = env.engine.puts().length;
    assert.equal(await syncWorkspaceMessagingPolicy(wrapped, workspaceId), "failed");
    assert.equal(conflict, "mismatch");
    const row = await env.syncRow(workspaceId);
    assert.equal(row.last_error, "foreign_policy:cas_race");
    assert.equal(row.adopt_engine_policy, false);
    assert.equal(concurrent?.status, 409);
    assert.match(concurrent!.raw, /sync_busy/);
    await env.due(workspaceId);
    assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "backing_off");
    assert.equal(env.engine.puts().length, before + 1);
    assert.equal(env.engine.stored.get(relaycastId)!.fingerprint, "racer");
    assert.equal((await env.call(BOOTSTRAP, "POST", adopt)).status, 200);
    await env.sync!.idle();
    assert.equal(env.engine.stored.get(relaycastId)!.mode, "audit");
  });
}

for (const scenario of ["reset", "adopt", "reset after read"] as const) {
  test(`a CAS lost during ${scenario} cannot overwrite the winner on retry or on the next pass`, async t => {
    const env = await setup(t);
    const { workspaceId, relaycastId } = env.a;
    await env.setMode(workspaceId, "audit");
    await env.sync!.idle();
    const acked = (await env.syncRow(workspaceId)).acked_generation as number;
    await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 10 WHERE workspace_id = $1", [workspaceId]);
    if (scenario === "reset") {
      env.engine.stored.delete(relaycastId);
    } else if (scenario === "adopt") {
      env.engine.preset(relaycastId, acked + 2, "enforce");
      await env.database.query("UPDATE workspace_messaging_policy_sync SET adopt_engine_policy = true WHERE workspace_id = $1", [workspaceId]);
    }
    const winner = scenario === "adopt" ? acked + 5 : acked - 1;
    assert.ok(winner > 0);
    env.engine.state.raceGeneration = winner;
    const before = env.engine.puts().length;
    assert.equal(await syncWorkspaceMessagingPolicy(env.deps, workspaceId), "failed");
    const row = await env.syncRow(workspaceId);
    assert.equal(row.adopt_engine_policy, false);
    assert.equal(row.sent_generation, acked);
    assert.equal(row.last_error, "foreign_policy:cas_race");
    await env.due(workspaceId);
    await syncWorkspaceMessagingPolicy(env.deps, workspaceId);
    assert.equal(env.engine.puts().length, before + 1);
    assert.equal(env.engine.stored.get(relaycastId)!.fingerprint, "racer");
    assert.equal((await env.call(BOOTSTRAP, "POST", env.ws(workspaceId, "/messaging-policy/sync/adopt"))).status, 200);
    await env.sync!.idle();
    assert.equal(env.engine.puts().at(-1)!.body!.expectedGeneration, winner);
    assert.equal(env.engine.stored.get(relaycastId)!.mode, "audit");
    assert.equal((await env.syncRow(workspaceId)).last_error, null);
  });
}

test("a reset seen before acquiring the lease cannot authorize replacing a new lower generation", async t => {
  const env = await setup(t, { reconcileMs: 0 });
  const { workspaceId, relaycastId } = env.a;
  await env.setMode(workspaceId, "audit");
  await env.sync!.idle();
  const acked = (await env.syncRow(workspaceId)).acked_generation as number;
  env.engine.stored.delete(relaycastId);
  const outcome = await syncWorkspaceMessagingPolicy(env.deps, workspaceId, {
    afterLook: async () => { env.engine.preset(relaycastId, acked - 1, "enforce"); },
  });
  assert.equal(outcome, "failed");
  assert.equal(env.engine.stored.get(relaycastId)!.mode, "enforce");
  assert.equal((await env.syncRow(workspaceId)).last_error, "foreign_policy:cas_race");
});
