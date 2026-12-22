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
  attestedAgentOwners, createMessagingPolicySync, MESSAGING_POLICY_RETRY_MAX_MS, MESSAGING_POLICY_RETRY_MIN_MS,
  messagingPolicyRetryDelayMs, relaycastMessagingPolicyEngine, syncWorkspaceMessagingPolicy, type MessagingPolicyPushBody,
} from "../src/messaging/messaging-policy-sync.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

/**
 * The messaging policy sync worker (docs/messaging-scope.md, "Sync to the
 * engine") against a fake Relaycast engine that keeps relaycast#787's
 * contract: PUT replaces the stored snapshot, a generation at or below the
 * stored one is 409 stale_generation unless it is an identical replay (200),
 * and GET answers { generation, mode }.
 */

const BOOTSTRAP = "bootstrap-token-that-is-at-least-32-bytes";
const SECRET = "internal-secret-that-is-at-least-32-bytes";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };

type Stored = { generation: number; mode: string; fingerprint: string; body: MessagingPolicyPushBody };

/** A Relaycast engine with the #787 routes, plus a public roster whose agents claim owners in their metadata. */
async function fakeEngine(t: TestContext) {
  const stored = new Map<string, Stored>();
  const calls: { method: string; path: string; body?: MessagingPolicyPushBody }[] = [];
  const state = { missingRoute: false, delayMs: 0, failStatus: 0 };
  const server = createServer(async (req: IncomingMessage, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const raw = Buffer.concat(chunks).toString("utf8");
    const path = req.url ?? "";
    calls.push({ method: req.method ?? "", path, ...(raw && req.method === "PUT" ? { body: JSON.parse(raw) } : {}) });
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
    const current = stored.get(workspace);
    if (req.method === "GET") {
      send(200, { ok: true, data: { generation: current?.generation ?? 0, mode: current?.mode ?? "off" } });
      return;
    }
    const body = JSON.parse(raw) as MessagingPolicyPushBody;
    const fingerprint = JSON.stringify(body);
    if (current && current.generation >= body.generation) {
      if (current.generation === body.generation && current.fingerprint === fingerprint) {
        send(200, { ok: true, data: { workspace_id: workspace, generation: body.generation, mode: body.mode, replayed: true } });
        return;
      }
      send(409, { ok: false, error: { code: "stale_generation", message: "stale",
        details: { generation: current.generation, mode: current.mode } } });
      return;
    }
    stored.set(workspace, { generation: body.generation, mode: body.mode, fingerprint, body });
    send(200, { ok: true, data: { workspace_id: workspace, generation: body.generation, mode: body.mode, replayed: false } });
  });
  const origin = await listen(server);
  t.after(() => close(server));
  const puts = () => calls.filter((call) => call.method === "PUT");
  return { origin, stored, calls, puts, state };
}

async function setup(t: TestContext, options: { sync?: boolean; gateOnly?: boolean; timeoutMs?: number } = {}) {
  const engine = await fakeEngine(t);
  const database = new PGliteDatabase();
  await migrate(database);
  const logs: { event: string; fields: Record<string, unknown> }[] = [];
  const deps = {
    database,
    engine: relaycastMessagingPolicyEngine({ relaycastUrl: engine.origin, internalSecret: SECRET, timeoutMs: options.timeoutMs }),
    gateOnly: options.gateOnly ?? false,
    log: (event: string, fields: Record<string, unknown>) => { logs.push({ event, fields }); },
  };
  const sync = options.sync === false ? null : createMessagingPolicySync(deps);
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
  const store = new ControlPlaneStore(database, KEYRING, 0, { tenancy: "multi" });
  control.on("request", createApp({ config, store, features: { ...NO_FEATURES, teams: true }, messagingPolicySync: sync }));
  t.after(async () => {
    await sync?.stop();
    await close(control);
    await database.close();
  });

  const call = (token: string, method: string, path: string, body?: unknown) =>
    request(origin, path, { method, token, ...(body === undefined ? {} : { body }) });
  const organization = async (name: string) => {
    const created = await call(BOOTSTRAP, "POST", "/api/v1/organizations", { name, ownerEmail: `owner@${name}.test`, ownerName: "Owner" });
    assert.equal(created.status, 201, created.raw);
    const id = created.body.id as string;
    const workspace = await call(BOOTSTRAP, "POST", `/api/v1/organizations/${id}/workspaces`,
      { name: `${name}-ws`, relaycastApiKey: `rk_${name}`, relaycastWorkspaceId: `rw_${name}` });
    assert.equal(workspace.status, 201, workspace.raw);
    return { id, ownerId: created.body.owner.id as string, workspaceId: workspace.body.id as string, relaycastId: `rw_${name}` };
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
            next_attempt_at, lease_until FROM workspace_messaging_policy_sync WHERE workspace_id = $1`, [workspaceId])).rows[0] as Record<string, any>;
  const generation = async (workspaceId: string) => (await messagingPolicy(database, workspaceId)).generation;
  const a = await organization("acme");
  const memberId = await addMember(a.id, "member@acme.test");
  return { engine, database, store, sync, deps, logs, origin, call, organization, addMember, tokenFor, ws, setMode, pass, due, syncRow,
    generation, a, memberId };
}

/** Rows Control writes when it registers or verifies an agent for a person (only the columns the mapping reads matter). */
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
  };
}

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

test("mode off stays off: a workspace never pushed is not pushed, and no bookkeeping row is written", async (t) => {
  const env = await setup(t);
  const member = await env.tokenFor(env.memberId, env.a.id, env.a.workspaceId);
  assert.equal((await env.call(member, "PUT", env.ws(env.a.workspaceId, "/messaging-scope/me"), { scope: "only" })).status, 200);
  await env.sync!.idle();
  await env.pass();
  assert.ok(await env.generation(env.a.workspaceId) > 0);
  assert.equal(env.engine.calls.length, 0);
  assert.equal(await env.syncRow(env.a.workspaceId), undefined);
  assert.equal(await syncWorkspaceMessagingPolicy(env.deps, env.a.workspaceId), "skipped_off");
});

test("initial push after a settings write, no re-push without a change, then pushes on scope, team, membership and mode changes", async (t) => {
  const env = await setup(t);
  const { a } = env;
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  let puts = env.engine.puts();
  assert.equal(puts.length, 1, "the PATCH kicked one push");
  assert.equal(puts[0]!.path, `/internal/workspaces/${a.relaycastId}/messaging-policy`);
  const first = puts[0]!.body!;
  assert.equal(first.mode, "audit");
  assert.equal(first.generation, await env.generation(a.workspaceId));
  assert.deepEqual(first.people.map((p) => p.personId).sort(), [a.ownerId, env.memberId].sort());
  assert.deepEqual(first.agents, []);
  assert.deepEqual(Object.keys(first).sort(), ["agents", "defaultScope", "generation", "guestGrants", "mode", "people"]);
  const row = await env.syncRow(a.workspaceId);
  assert.equal(row.acked_generation, first.generation);
  assert.equal(row.acked_mode, "audit");
  assert.equal(row.last_error, null);
  assert.equal(row.lease_until, null);

  // Nothing changed: periodic passes push nothing.
  await env.pass();
  await env.pass();
  assert.equal(env.engine.puts().length, 1);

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
  assert.equal(status.body.sync.lastError, null);
  assert.equal(typeof status.body.sync.lastPushAt, "string");
});

test("the sync state is shown to the operator and to owners and admins, never to members", async (t) => {
  const env = await setup(t);
  const { a } = env;
  const adminId = await env.addMember(a.id, "admin@acme.test", "admin");
  const path = env.ws(a.workspaceId, "/messaging-policy");
  const owner = await env.call(await env.tokenFor(a.ownerId, a.id, a.workspaceId), "GET", path);
  const admin = await env.call(await env.tokenFor(adminId, a.id, a.workspaceId), "GET", path);
  const member = await env.call(await env.tokenFor(env.memberId, a.id, a.workspaceId), "GET", path);
  assert.equal(owner.body.sync.enabled, true);
  assert.equal(admin.body.sync.enabled, true);
  assert.equal(member.status, 200);
  assert.equal(member.body.sync, undefined);
  assert.deepEqual(Object.keys(member.body).sort(), ["defaultScope", "generation", "mode", "updatedAt"]);
});

test("an agent-mapping change bumps the generation and pushes the attested owners", async (t) => {
  const env = await setup(t);
  const { a } = env;
  const add = owners(env.database);
  await env.setMode(a.workspaceId, "enforce");
  await env.sync!.idle();
  assert.equal(env.engine.puts().length, 1);
  const before = await env.generation(a.workspaceId);

  await add.person(a.workspaceId, env.memberId, "agt_member_person", a.relaycastId);
  await add.hosted(a.workspaceId, a.ownerId, "agt_owner_hosted", a.relaycastId);
  await env.pass();
  let puts = env.engine.puts();
  assert.equal(puts.length, 2);
  assert.equal(await env.generation(a.workspaceId), before + 1, "the worker bumped the generation for the mapping");
  assert.equal(puts[1]!.body!.generation, before + 1);
  assert.deepEqual(puts[1]!.body!.agents, [
    { agentId: "agt_member_person", personId: env.memberId },
    { agentId: "agt_owner_hosted", personId: a.ownerId },
  ]);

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

test("only attested sources map agents: agent-claimed metadata, workspace identities, gate ids, ambiguity and former members are ignored", async (t) => {
  const env = await setup(t);
  const { a, database } = env;
  const add = owners(database);
  const otherId = await env.addMember(a.id, "other@acme.test");
  const leaverId = await env.addMember(a.id, "leaver@acme.test");

  // Attested: each source Control writes after registering, launching or verifying for the person.
  await add.person(a.workspaceId, env.memberId, "agt_person", a.relaycastId);
  await add.hosted(a.workspaceId, env.memberId, "agt_hosted", a.relaycastId);
  await add.desktop(a.workspaceId, a.id, otherId, "agt_desktop", a.relaycastId);
  await add.launch(a.workspaceId, otherId, "agt_launch", a.relaycastId);
  // Not (yet) attested: a launch that is not ready.
  await add.launch(a.workspaceId, otherId, "agt_launch_pending", a.relaycastId, "accepted");
  // Another Relaycast workspace's row (a former binding).
  await add.hosted(a.workspaceId, env.memberId, "agt_old_binding", "rw_previous");
  // A workspace agent identity's participant: owned by the workspace, not a person.
  const identity = randomUUID();
  await database.query("INSERT INTO agent_identities (id, workspace_id, organization_id, agent_name) VALUES ($1, $2, $3, 'ops-bot')",
    [identity, a.workspaceId, a.id]);
  await database.query(
    `INSERT INTO hosted_relay_participants (id, workspace_id, agent_identity_id, relaycast_workspace_id, agent_name, agent_remote_id, token_ciphertext)
     VALUES ($1, $2, $3, $4, 'ops-bot', 'agt_workspace_identity', 'sealed')`, [randomUUID(), a.workspaceId, identity, a.relaycastId]);
  // Two people for one agent id: ambiguous, so unowned.
  await add.person(a.workspaceId, otherId, "agt_contested", a.relaycastId);
  await add.hosted(a.workspaceId, env.memberId, "agt_contested", a.relaycastId);
  // A person who left: their rows stay in other tables, but they are not in `people`.
  await add.hosted(a.workspaceId, leaverId, "agt_leaver", a.relaycastId);
  const removed = await env.call(BOOTSTRAP, "DELETE", `/api/v1/organizations/${a.id}/memberships/${leaverId}`);
  assert.equal(removed.status, 204, removed.raw);

  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const body = env.engine.puts().at(-1)!.body!;
  assert.deepEqual(body.agents, [
    { agentId: "agt_desktop", personId: otherId },
    { agentId: "agt_hosted", personId: env.memberId },
    { agentId: "agt_launch", personId: otherId },
    { agentId: "agt_person", personId: env.memberId },
  ]);
  // The engine's public roster, whose agent metadata claims owners, is never read.
  assert.deepEqual(env.engine.calls.filter((call) => !call.path.includes("/messaging-policy")), []);
  assert.ok(!body.agents.some((agent) => agent.agentId === "agt_claimer"));

  // Gate-only installs: Desktop rows hold relaygate's id, not the engine's, so they are left out.
  const gated = await attestedAgentOwners(database, { workspaceId: a.workspaceId, relaycastWorkspaceId: a.relaycastId, gateOnly: true });
  assert.ok(!gated.some((owner) => owner.agentId === "agt_desktop"));
  assert.ok(gated.some((owner) => owner.agentId === "agt_hosted"));
});

test("409 stale_generation: read the engine's generation, bump past it and re-push once", async (t) => {
  const env = await setup(t);
  const { a } = env;
  // The engine already holds a newer generation (for example a restored Control database).
  env.engine.stored.set(a.relaycastId, { generation: 100, mode: "enforce", fingerprint: "other", body: {} as MessagingPolicyPushBody });
  await env.setMode(a.workspaceId, "audit");
  await env.sync!.idle();
  const puts = env.engine.puts();
  assert.equal(puts.length, 2);
  assert.ok(puts[0]!.body!.generation < 100);
  assert.equal(puts[1]!.body!.generation, 101);
  assert.ok(env.engine.calls.some((call) => call.method === "GET"));
  assert.equal(await env.generation(a.workspaceId), 101);
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, 101);
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, 101);
  assert.ok(env.logs.some((line) => line.event === "messaging_policy.sync.stale"));

  // The same generation with another body (a push Control did not record) is stale as well.
  const current = await env.generation(a.workspaceId);
  await env.database.query("UPDATE workspace_messaging_policy SET generation = generation + 1 WHERE workspace_id = $1", [a.workspaceId]);
  env.engine.stored.set(a.relaycastId, { generation: current + 1, mode: "audit", fingerprint: "different", body: {} as MessagingPolicyPushBody });
  await env.pass();
  assert.equal(env.engine.stored.get(a.relaycastId)!.generation, current + 2);
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, current + 2);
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
  // Due again and still 404: no second log line.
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
  assert.equal(messagingPolicyRetryDelayMs(1, "engine_not_found"), MESSAGING_POLICY_RETRY_MAX_MS);

  env.engine.state.failStatus = 0;
  await env.due(a.workspaceId);
  await env.pass();
  assert.equal((await env.syncRow(a.workspaceId)).acked_generation, await env.generation(a.workspaceId));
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
  assert.equal(after[0]!.path, `/internal/workspaces/${a.relaycastId}/messaging-policy`);
  // A failure in one workspace does not hold the other back.
  assert.equal((await env.syncRow(b.workspaceId)).last_error, null);
});
