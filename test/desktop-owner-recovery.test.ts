import type { IncomingMessage, ServerResponse } from "node:http";
import { encryptSecret } from "../src/crypto.js";
import type { Database, SqlExecutor } from "../src/database.js";
import type { RelaycastClient } from "../src/messaging/relaycast.js";
import { resolveBinding } from "../src/delegation/service.js";
import { handleDesktopIdentityRoutes, syncDesktopIdentities, ownerHash } from "../src/messaging/desktop-identities.js";
import { MessagingHttpError } from "../src/messaging/http.js";
import test from "node:test";
import { OwnershipConflict, recoveryRequest, restoreDesktopOwner, verifyDesktopBinding } from "../src/messaging/desktop-owner-recovery.js";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

function fixture() {
  const request = recoveryRequest.parse({
    source_id: "123e4567-e89b-42d3-a456-426614174000",
    owner_recovery: {
      agent_id: "agent", name: "alice", address: "alice@host", relay_workspace_id: "relay",
      session_kind: "codex", session_id: "thread",
      credential_hash: createHash("sha256").update("agent-secret").digest("hex"),
    },
  });
  const snapshot = {
    workspace_id: "relay", agent_id: "agent", name: "alice", address: "alice@host", source: "relay-desktop",
    session_kind: "codex", session_id: "thread", registration_revision: "a".repeat(64), principal_ref: null as string | null,
  };
  const calls: RequestInit[] = [];
  const fetchImpl = async (url: string | URL | Request, init?: RequestInit) => {
    assert.equal(url, "https://engine.test/internal/workspaces/relay/agents/agent/owner-binding");
    assert.equal(init?.redirect, "error");
    assert.equal(new Headers(init?.headers).get("authorization"), "Bearer service-secret");
    calls.push(init!);
    return Response.json({ ok: true, data: init?.method === "GET" ? snapshot
      : { agent_id: "agent", audit_id: "audit", bound: calls.length === 2 } });
  };
  const principal = createHash("sha256").update(JSON.stringify(["desktop-owner-v1", "workspace", "relay", "user"])).digest("hex");
  const approval = createHash("sha256").update(JSON.stringify([principal, request.source_id, "agent", snapshot.registration_revision])).digest("hex");
  const input = {
    approvals: [approval],
    request, workspaceId: "workspace", userId: "user", relayWorkspaceId: "relay", history: {
      agentId: "agent", name: "alice", address: "alice@host", sessionKind: "codex", sessionId: "thread", token: "agent-secret",
    },
    origin: "https://engine.test", secret: "service-secret", fetchImpl,
  };
  return { input, calls, snapshot, principal };
}

test("ownerless recovery requires an independent approval for this exact history and revision", async () => {
  const { input, snapshot, calls } = fixture();
  await assert.rejects(restoreDesktopOwner({ ...input, approvals: [] }), OwnershipConflict);
  await assert.rejects(restoreDesktopOwner({ ...input, userId: "other" }), OwnershipConflict);
  snapshot.registration_revision = "b".repeat(64);
  await assert.rejects(restoreDesktopOwner(input), OwnershipConflict);
  assert.deepEqual(calls.map(call => call.method), ["GET", "GET", "GET"]);
});

test("only a current matching audit principal verifies, even with matching agent metadata", async () => {
  const { input, snapshot, calls, principal } = fixture();
  const owner = { ...input.history, userId: input.userId, workspaceId: input.workspaceId, relayWorkspaceId: "relay" };
  assert.equal(await verifyDesktopBinding(input, owner), false);
  snapshot.principal_ref = principal;
  assert.equal(await verifyDesktopBinding(input, owner), true);
  assert.equal(await verifyDesktopBinding(input, { ...owner, userId: "other" }), false);
  assert.equal(await verifyDesktopBinding(input, { ...owner, workspaceId: "other" }), false);
  assert.equal(await verifyDesktopBinding(input, { ...owner, sessionId: "replacement" }), false);
  assert.equal(await verifyDesktopBinding(input, { ...owner, agentId: "../agent" }), false);
  assert.equal(calls.length, 5);
  assert.equal(await verifyDesktopBinding({ ...input, fetchImpl: async () => new Response(null, { status: 404 }) }, owner), false);
  await assert.rejects(verifyDesktopBinding({ ...input, fetchImpl: async () => new Response(null, { status: 503 }) }, owner));
});

test("binds the exact verified snapshot to a stable product principal, with no raw agent token", async () => {
  const { input, calls, snapshot } = fixture();
  assert.deepEqual(await restoreDesktopOwner(input), { agent_id: "agent", recovered: true, audit_id: "audit" });
  assert.deepEqual(calls.map(call => call.method), ["GET", "PUT"]);
  const body = JSON.parse(String(calls[1]?.body));
  assert.equal(body.expected_registration_revision, snapshot.registration_revision);
  assert.equal(body.expected_credential_hash, input.request.owner_recovery.credential_hash);
  assert.match(body.principal_ref, /^[a-f0-9]{64}$/);
  assert.match(body.audit_ref, /^[a-f0-9]{64}$/);
  assert.deepEqual(body.legacy_owner, { cloud_user_id: "user", cloud_workspace_id: "workspace" });
  assert.equal(String(calls[1]?.body).includes("agent-secret"), false);
  snapshot.principal_ref = body.principal_ref;
  assert.deepEqual(await restoreDesktopOwner(input), { agent_id: "agent", recovered: false, audit_id: "audit" });
  assert.equal(calls[3]?.body, calls[1]?.body);
  await assert.rejects(restoreDesktopOwner({ ...input, userId: "other" }), OwnershipConflict);
  assert.equal(calls.length, 5);
});

test("refuses changed registration, history, account labels and malformed receipts", async () => {
  const { input, calls, snapshot } = fixture();
  for (const key of ["agentId", "name", "address", "sessionKind", "sessionId", "token"]) {
    await assert.rejects(restoreDesktopOwner({ ...input, history: { ...input.history, [key]: "other" } }), OwnershipConflict);
  }
  await assert.rejects(restoreDesktopOwner({ ...input, relayWorkspaceId: "other" }), OwnershipConflict);
  assert.equal(calls.length, 0);
  assert.equal(recoveryRequest.safeParse({ ...input.request, user_id: "other" }).success, false);
  snapshot.session_id = "replacement";
  await assert.rejects(restoreDesktopOwner(input), OwnershipConflict);
  assert.equal(calls.length, 1);
  snapshot.session_id = "thread";
  await assert.rejects(restoreDesktopOwner({ ...input, fetchImpl: async () => Response.json({ ok: true, data: snapshot }) }));
  await assert.rejects(restoreDesktopOwner({ ...input, fetchImpl: async () => new Response(null, { status: 409 }) }), OwnershipConflict);
  await assert.rejects(restoreDesktopOwner({ ...input, fetchImpl: async () => new Response(null, { status: 500 }) }),
    /verification unavailable/);
});

test("a current exchanged session and an exact historical row are both mandatory", async t => {
  const { input, calls } = fixture();
  const keyring = { active: { id: "local", key: Buffer.alloc(32, 12) } };
  const row = {
    id: "row", source_id: input.request.source_id, relaycast_workspace_id: "relay",
    agent_name: "alice", agent_remote_id: "agent", address: "alice@host",
    token_ciphertext: encryptSecret(input.history.token, keyring.active),
    native_session_kind: "codex", native_session_id: "thread",
  };
  let live = false;
  let stored = false;
  let family: string | undefined;
  let receipt: unknown;
  const tx = {
    query: async (sql: string, args: unknown[]) => {
      assert.match(sql, /FOR SHARE/);
      if (sql.includes("FROM token_sessions")) return { rows: live ? [{ id: "session" }] : [] };
      assert.match(sql, /FROM desktop_relay_identities/);
      assert.deepEqual(args, ["workspace", "org", "user", "relay", input.request.source_id, "agent"]);
      return { rows: stored ? [row] : [] };
    },
  } as unknown as SqlExecutor;
  const database = { transaction: async (run: (tx: SqlExecutor) => Promise<unknown>) => run(tx) } as Database;
  const call = () => handleDesktopIdentityRoutes(
    { headers: { authorization: "Bearer token" } } as IncomingMessage, {} as ServerResponse,
    "/api/v1/workspaces/workspace/messaging/desktop-identities", "PUT", {
      workspaceAccess: async () => ({
        token: "token", principal: { userId: "user", scopes: ["cli:auth"], sessionId: "session", tokenFamilyId: family },
        workspace: { id: "workspace", organizationId: "org", relaycastWorkspaceId: "relay", relaycastApiKey: "unused" },
      }),
      requestObject: async () => input.request,
      json: (_, status, body) => { assert.equal(status, 200); receipt = body; },
      database, keyring, relaycastUrl: input.origin, relaycastInternalSecret: input.secret,
      fetchImpl: input.fetchImpl, csrfAllowed: () => true,
    });
  const refusal = (status: number) => assert.rejects(call(), (e: unknown) => e instanceof MessagingHttpError && e.status === status);
  await refusal(403);
  family = "family";
  await refusal(503);
  process.env.RELAYCAST_DESKTOP_OWNER_WORKSPACES = "workspace";
  process.env.RELAYCAST_DESKTOP_OWNER_APPROVALS = input.approvals.join(",");
  t.after(() => {
    delete process.env.RELAYCAST_DESKTOP_OWNER_WORKSPACES;
    delete process.env.RELAYCAST_DESKTOP_OWNER_APPROVALS;
  });
  await refusal(401);
  live = true;
  await refusal(409);
  assert.equal(calls.length, 0);
  stored = true;
  assert.equal(await call(), true);
  assert.deepEqual(receipt, { agent_id: "agent", recovered: true, audit_id: "audit" });
});

test("migrated sync and delegation reject forged legacy ownership, and sign-out wins before replace", async t => {
  const { input, snapshot, principal } = fixture();
  const env = {
    RELAYCAST_DESKTOP_OWNER_WORKSPACES: "other,workspace",
    RELAYCAST_URL: input.origin, RELAYCAST_INTERNAL_SECRET: input.secret, RELAYCAST_INTERNAL_SECRET_FILE: "",
  };
  const before = { ...process.env };
  Object.assign(process.env, env);
  t.after(() => {
    for (const key of Object.keys(env)) {
      if (before[key] === undefined) delete process.env[key];
      else process.env[key] = before[key];
    }
  });
  t.mock.method(globalThis, "fetch", input.fetchImpl);
  const agent = { id: "agent", name: "alice", address: "alice@host", metadata: {
    source: "relay-desktop", owner_hash: ownerHash("user"),
  } };
  const client = { authenticatedAgent: async () => agent, getAgent: async () => agent } as unknown as RelaycastClient;
  const sql: string[] = [];
  const tx = { query: async (query: string) => { sql.push(query); return { rows: [] }; } } as unknown as SqlExecutor;
  const database = { transaction: async (run: (tx: SqlExecutor) => Promise<unknown>) => run(tx) } as Database;
  const sync = () => syncDesktopIdentities({
    database, client, keyring: { active: { id: "local", key: Buffer.alloc(32, 12) } },
    access: { token: "caller", principal: { sessionId: "session", userId: "user", tokenFamilyId: "family", scopes: ["cli:auth"] },
      workspace: { id: "workspace", organizationId: "org", relaycastWorkspaceId: "relay", relaycastApiKey: "unused" } },
    sourceId: input.request.source_id,
    identities: [{ agent_id: agent.id, name: agent.name, address: agent.address, token: input.history.token,
      native_session: { kind: "codex", id: "thread" } }],
  });
  const rows = [{ source: "desktop", user_id: "user", agent_id: "agent", agent_name: "alice", address: "alice@host", verified: true }];
  const binding = () => resolveBinding({ query: async () => ({ rows }) } as unknown as SqlExecutor,
    "workspace", "relay", "agent", false);
  await assert.rejects(sync(), { status: 409 });
  assert.equal(await binding(), null);
  assert.equal(sql.length, 0);
  snapshot.principal_ref = principal;
  assert.equal((await binding())?.userId, "user");
  await assert.rejects(sync(), { status: 401 });
  assert.match(sql.at(-1)!, /FROM token_sessions[\s\S]+FOR SHARE/);
  assert.equal(sql.some(query => /DELETE|INSERT/.test(query)), false);
});
