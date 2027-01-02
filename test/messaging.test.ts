import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import test from "node:test";
import { ApiTokenStore } from "../src/admin/api-tokens.js";
import { createApp } from "../src/app.js";
import { encryptSecret, hashSecret } from "../src/crypto.js";
import type { SelfhostConfig } from "../src/config.js";
import type { Database, SqlExecutor } from "../src/database.js";
import { SendAbandoned } from "../src/messaging/http.js";
import { createRelaycastClient, RelaycastCallError } from "../src/messaging/relaycast.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { PGliteDatabase } from "./support/harness.js";

type AgentRecord = {
  id: string;
  name: string;
  token: string;
  metadata: Record<string, unknown>;
  apiKey: string;
};

type StoredMessage = {
  threadId?: string | null;
  id: string;
  conversationId: string;
  sender: string;
  text: string;
  createdAt: string;
  idempotencyKey: string;
};

type RelayState = {
  replyStatuses?: number[];
  legacyReply?: boolean;
  refuseRead?: boolean;
  agents: Map<string, AgentRecord>;
  tokenOwner: Map<string, string>;
  messages: StoredMessage[];
  byKey: Map<string, StoredMessage>;
  refused: Set<string>;
  dropped: Set<string>;
  deliveries: Array<{ id: string; sender: string; messageId?: string }>;
  acked: string[];
  registerCalls: number;
  dmCalls: number;
  takeoverCalls: number;
  revokeCalls: number;
  deleteCalls: number;
  readTokens: string[];
  dmTokens: string[];
  registerKeys: string[];
  /** The name of every POST /v1/agents call, in order. */
  registerNames: string[];
  admission: boolean;
  failRevoke: boolean;
  malformedNext: boolean;
  rejectNext: string | null;
  /** When false, a repeated Idempotency-Key stores another message. */
  dedup: boolean;
  /** The next DM waits here after it is counted and before it is stored. */
  holdDm: Promise<void> | null;
  leak: string;
};

function conversationId(left: string, right: string): string {
  return [left, right].sort().join("|");
}

function relayState(): RelayState {
  const state: RelayState = {
    agents: new Map(),
    tokenOwner: new Map(),
    messages: [],
    byKey: new Map(),
    refused: new Set(),
    dropped: new Set(),
    deliveries: [],
    acked: [],
    registerCalls: 0,
    dmCalls: 0,
    takeoverCalls: 0,
    revokeCalls: 0,
    deleteCalls: 0,
    readTokens: [],
    dmTokens: [],
    registerKeys: [],
    registerNames: [],
    admission: false,
    failRevoke: false,
    malformedNext: false,
    rejectNext: null,
    dedup: true,
    holdDm: null,
    leak: "ar_ag_should_not_leak",
  };
  seed(state, "helper", "ag_helper", "at_helper");
  seed(state, "helper2", "ag_helper2", "at_helper2");
  return state;
}

function seed(state: RelayState, name: string, id: string, token: string): void {
  state.agents.set(name, { id, name, token, metadata: { source: "seed" }, apiKey: "seed" });
  state.tokenOwner.set(token, name);
}

async function readBody(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks).toString("utf8");
}

function bearer(request: IncomingMessage): string {
  const header = request.headers.authorization ?? "";
  return header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
}

function sendJson(response: import("node:http").ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, { "content-type": "application/json" });
  response.end(JSON.stringify(body));
}

function createRelay(state: RelayState) {
  return createServer(async (request, response) => {
    const url = new URL(request.url ?? "/", "http://relaycast.internal");
    const body = await readBody(request);
    const token = bearer(request);
    const parsed = body ? JSON.parse(body) as Record<string, unknown> : {};
    const name = decodeURIComponent(url.pathname.split("/")[3] ?? "");

    if (request.method === "POST" && url.pathname === "/v1/agents") {
      state.registerCalls += 1;
      state.registerKeys.push(token);
      state.registerNames.push(String(parsed.name));
      if (state.admission) {
        sendJson(response, 409, { error: { code: "admission", message: "register_human admission is full" } });
        return;
      }
      const agentName = String(parsed.name);
      if (state.agents.has(agentName)) {
        sendJson(response, 409, { error: { code: "agent_already_exists", message: "name taken" } });
        return;
      }
      const metadata = parsed.metadata && typeof parsed.metadata === "object" ? parsed.metadata as Record<string, unknown> : {};
      const created: AgentRecord = {
        id: `ag_${state.registerCalls}`,
        name: agentName,
        token: `ar_ag_${state.registerCalls}`,
        metadata,
        apiKey: token,
      };
      state.agents.set(agentName, created);
      state.tokenOwner.set(created.token, agentName);
      sendJson(response, 201, { data: { id: created.id, name: created.name, token: created.token } });
      return;
    }

    if (request.method === "GET" && url.pathname.startsWith("/v1/agents/") && !url.pathname.endsWith("/takeover")) {
      if (state.dropped.has(name)) {
        sendJson(response, 404, { error: { code: "not_found", message: "missing" } });
        return;
      }
      const agent = state.agents.get(name);
      if (!agent) {
        sendJson(response, 404, { error: { code: "not_found", message: "missing" } });
        return;
      }
      sendJson(response, 200, { data: { id: agent.id, name: agent.name, metadata: agent.metadata } });
      return;
    }

    if (request.method === "POST" && url.pathname.endsWith("/takeover")) {
      state.takeoverCalls += 1;
      const agent = state.agents.get(name);
      if (!agent || agent.id !== parsed.expected_agent_id) {
        sendJson(response, 409, { error: { code: "agent_identity_conflict", message: "conflict" } });
        return;
      }
      const issued = `ar_ag_takeover_${state.takeoverCalls}`;
      agent.token = issued;
      state.tokenOwner.set(issued, agent.name);
      sendJson(response, 200, { data: { agent_id: agent.id, name: agent.name, token: issued } });
      return;
    }

    if (request.method === "POST" && url.pathname.endsWith("/revoke-token")) {
      state.revokeCalls += 1;
      if (state.failRevoke) {
        state.failRevoke = false;
        sendJson(response, 500, { error: { code: "unavailable", message: state.leak } });
        return;
      }
      const agent = state.agents.get(name);
      if (!agent) {
        sendJson(response, 404, { error: { code: "not_found", message: "missing" } });
        return;
      }
      state.refused.add(agent.token);
      sendJson(response, 200, { data: { ok: true } });
      return;
    }

    if (request.method === "DELETE" && url.pathname.startsWith("/v1/agents/")) {
      state.deleteCalls += 1;
      state.agents.delete(name);
      sendJson(response, 200, { data: { ok: true } });
      return;
    }

    if (request.method === "POST" && url.pathname === "/v1/dm") {
      state.dmCalls += 1;
      state.dmTokens.push(token);
      if (state.holdDm) {
        const held = state.holdDm;
        state.holdDm = null;
        await held;
      }
      const key = String(request.headers["idempotency-key"] ?? "");
      const scopedKey = `${token}\n${key}`;
      const replay = state.dedup && key ? state.byKey.get(scopedKey) : undefined;
      if (replay) {
        sendJson(response, 201, { data: { conversation_id: replay.conversationId, message: { id: replay.id, text: replay.text, agent_name: replay.sender } } });
        return;
      }
      if (state.refused.has(token) || !state.tokenOwner.has(token)) {
        sendJson(response, 401, { error: { code: "unauthorized", message: "refused" } });
        return;
      }
      const sender = state.tokenOwner.get(token)!;
      const to = String(parsed.to);
      if (!state.agents.has(to) || state.dropped.has(to)) {
        sendJson(response, 404, { error: { code: "agent_not_found", message: "missing" } });
        return;
      }
      if (state.rejectNext) {
        const code = state.rejectNext;
        state.rejectNext = null;
        sendJson(response, code === "rejected" ? 400 : 429, { error: { code, message: state.leak } });
        return;
      }
      const message: StoredMessage = {
        id: `m${state.messages.length + 1}`,
        conversationId: conversationId(sender, to),
        sender,
        text: String(parsed.text),
        createdAt: new Date(Date.UTC(2026, 10, 6, 0, 0, state.messages.length)).toISOString(),
        idempotencyKey: key,
      };
      state.messages.push(message);
      if (state.dedup && key) state.byKey.set(scopedKey, message);
      if (state.malformedNext) {
        state.malformedNext = false;
        response.writeHead(201, { "content-type": "application/json" });
        response.end("not-json");
        return;
      }
      sendJson(response, 201, {
        data: { conversation_id: message.conversationId, message: { id: message.id, text: message.text, agent_name: sender } },
      });
      return;
    }

    if (request.method === "GET" && url.pathname === "/v1/dm/conversations") {
      state.readTokens.push(token);
      const sender = state.tokenOwner.get(token);
      const peers = new Set(state.messages.flatMap((message) => {
        const [left, right] = message.conversationId.split("|");
        if (left !== sender && right !== sender) return [];
        return [left === sender ? right : left];
      }));
      sendJson(response, 200, {
        data: [...peers].map((peer) => ({
          id: conversationId(sender ?? "", peer ?? ""),
          type: "1:1",
          participants: [{ agent_name: sender }, { agent_name: peer }],
        })),
      });
      return;
    }

    if (request.method === "GET" && /\/v1\/dm\/[^/]+\/messages$/.test(url.pathname)) {
      const id = decodeURIComponent(url.pathname.split("/")[3] ?? "");
      const limit = Number(url.searchParams.get("limit") ?? "50");
      const before = url.searchParams.get("before");
      let items = state.messages.filter((message) => message.conversationId === id)
        .sort((left, right) => left.createdAt.localeCompare(right.createdAt) || left.id.localeCompare(right.id));
      if (before) {
        const index = items.findIndex((message) => message.id === before);
        items = index >= 0 ? items.slice(0, index) : [];
      }
      const after = url.searchParams.get("after");
      if (after) items = items.filter(item => BigInt(item.id) > BigInt(after));
      const page = items.slice(-limit).reverse();
      sendJson(response, 200, {
        data: page.map((message) => ({ id: message.id, thread_id: message.threadId, reply_to_message_id: null, reply_count: 0, last_reply_at: null, text: message.text, agent_name: message.sender, created_at: message.createdAt })),
      });
      return;
    }

    const replies = /^\/v1\/messages\/(\d+)\/replies$/.exec(url.pathname);
    if (replies) {
      const id = replies[1]!;
      const message = (key: string, root: string | null) => ({
        id: key, thread_id: root, reply_to_message_id: state.legacyReply ? null : root, text: "fixture", agent_name: "helper",
        created_at: "2026-01-01T00:00:00Z", conversation_id: key === "9" ? "foreign" : state.messages[0]?.conversationId,
        reply_count: 1, last_reply_at: null,
      });
      if (request.method === "POST") {
        state.dmCalls++;
        const status = state.replyStatuses?.shift() ?? 201;
        if (status !== 201) {
          sendJson(response, status, { error: { code: "refused" } });
          return;
        }
        await new Promise(resolve => setTimeout(resolve, 50));
        sendJson(response, 201, { data: { ...message("4", "1"), reply_to_message_id: id } });
      } else {
        if (state.refuseRead) {
          state.refuseRead = false;
          sendJson(response, 401, { error: { code: "unauthorized" } });
          return;
        }
        sendJson(response, 200, { data: { parent: message(id, id === "2" ? "1" : null),
          replies: id === "1" && !url.searchParams.has("after") ? [message("2", "1")] : [] } });
      }
      return;
    }

    if (request.method === "GET" && url.pathname === "/v1/deliveries") {
      sendJson(response, 200, { data: state.deliveries.map((delivery) => ({ id: delivery.id, message_id: delivery.messageId, message: { agent_name: delivery.sender } })) });
      return;
    }

    if (request.method === "POST" && url.pathname.endsWith("/ack")) {
      state.acked.push(decodeURIComponent(url.pathname.split("/")[3] ?? ""));
      sendJson(response, 200, { data: { ok: true } });
      return;
    }

    // Relaycast answers routes it does not have with this exact body; the
    // device-token mint falls back to the shared person token only on it.
    sendJson(response, 404, { error: { code: "not_found", message: "Route not found" } });
  });
}

async function listen(server: Server): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert(address && typeof address === "object");
  return `http://127.0.0.1:${address.port}`;
}

async function close(server: Server): Promise<void> {
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
}

type RequestOptions = {
  method?: string;
  token?: string;
  cookie?: string;
  body?: Record<string, unknown>;
  rawBody?: string;
  origin?: string | false;
  contentType?: string;
  secFetchSite?: string;
};

async function jsonRequest(
  baseUrl: string,
  path: string,
  options: RequestOptions = {},
): Promise<{ status: number; body: Record<string, any> }> {
  const headers: Record<string, string> = {};
  if (options.token) headers.authorization = `Bearer ${options.token}`;
  if (options.cookie) headers.cookie = options.cookie;
  const method = options.method ?? "GET";
  const hasBody = options.body !== undefined || options.rawBody !== undefined;
  if (hasBody) headers["content-type"] = options.contentType ?? "application/json";
  if (options.secFetchSite) headers["sec-fetch-site"] = options.secFetchSite;
  if (options.origin) headers.origin = options.origin;
  else if (options.cookie && method !== "GET" && options.origin !== false && !options.secFetchSite) {
    headers.origin = "https://control.internal.example";
  }
  const response = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    ...(options.rawBody !== undefined ? { body: options.rawBody } : {}),
    ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) as Record<string, any> : {} };
}

type Hooks = {
  beforeDispatch?: () => Promise<void> | void;
  afterUpstream?: () => Promise<void> | void;
  afterRemoteRegister?: () => Promise<void> | void;
  afterIdentityStaged?: () => Promise<void> | void;
  beforeMembershipRecheck?: (tx: SqlExecutor) => Promise<void> | void;
};

async function harness(
  t: { after: (fn: () => Promise<void>) => void },
  options?: { claimLeaseMs?: number; config?: Partial<SelfhostConfig> },
) {
  const state = relayState();
  const hooks: Hooks = {};
  const relaycast = createRelay(state);
  const relaycastOrigin = await listen(relaycast);
  const database = new PGliteDatabase();
  let control: Server | undefined;
  t.after(async () => {
    if (control) await close(control);
    await close(relaycast);
    await database.close();
  });
  await migrate(database);
  const config: SelfhostConfig = {
    databaseUrl: "unused-in-test",
    publicBaseUrl: "https://control.internal.example",
    relaycastUrl: relaycastOrigin,
    relaycastPublicUrl: "https://cast.selfhosted.example",
    relayhistoryUrl: "http://relayhistory.invalid",
    relayhistoryPublicUrl: "https://history.selfhosted.example",
    sessionReadApi: { url: "http://relayhistory.invalid", publicUrl: "https://history.selfhosted.example", secret: "session-read-secret-".repeat(2) },
    bootstrapToken: "bootstrap-token-that-is-at-least-32-bytes",
    encryptionKeyring: { active: { id: "test-key", key: Buffer.alloc(32, 7) } },
    internalServiceToken: "service-token-that-is-at-least-32-bytes",
    oauthRedirectUrl: "https://control.internal.example/api/v1/integrations/oauth/callback",
    dashboardUrl: "https://control.internal.example/",
    port: 3000,
    host: "127.0.0.1",
    ...options?.config,
  };
  const store = new ControlPlaneStore(database, config.encryptionKeyring, 0);
  control = createServer(createApp({
    config,
    store,
    messaging: {
      claimLeaseMs: options?.claimLeaseMs,
      beforeDispatch: () => hooks.beforeDispatch?.(),
      afterUpstream: () => hooks.afterUpstream?.(),
      afterRemoteRegister: () => hooks.afterRemoteRegister?.(),
      afterIdentityStaged: () => hooks.afterIdentityStaged?.(),
      beforeMembershipRecheck: (tx) => hooks.beforeMembershipRecheck?.(tx),
    },
  }));
  const origin = await listen(control);
  const org = await jsonRequest(origin, "/api/v1/organizations", {
    method: "POST",
    token: config.bootstrapToken,
    body: { name: "Tenant", ownerEmail: "owner@example.test", ownerName: "Owner" },
  });
  assert.equal(org.status, 201);
  const workspace = await jsonRequest(origin, `/api/v1/organizations/${org.body.id}/workspaces`, {
    method: "POST",
    token: config.bootstrapToken,
    body: { name: "Primary", relaycastWorkspaceId: "rc-first", relaycastApiKey: "rk_live_first" },
  });
  assert.equal(workspace.status, 201);
  const other = await jsonRequest(origin, `/api/v1/organizations/${org.body.id}/workspaces`, {
    method: "POST",
    token: config.bootstrapToken,
    body: { name: "Other", relaycastWorkspaceId: "rc-other", relaycastApiKey: "rk_live_other" },
  });
  assert.equal(other.status, 201);

  async function signIn(userId: string, workspaceId = workspace.body.id as string): Promise<string> {
    const started = await jsonRequest(origin, "/api/v1/auth/device/start", {
      method: "POST",
      body: { client_name: "messaging-test" },
    });
    assert.equal(started.status, 201);
    const approved = await jsonRequest(origin, "/api/v1/auth/device/approve", {
      method: "POST",
      token: config.bootstrapToken,
      body: { action: "approve", user_code: started.body.user_code, user_id: userId, workspace_id: workspaceId },
    });
    assert.equal(approved.status, 200);
    const tokenResponse = await jsonRequest(origin, "/api/v1/auth/device/token", {
      method: "POST",
      body: { device_code: started.body.device_code },
    });
    assert.equal(tokenResponse.status, 200);
    return tokenResponse.body.access_token as string;
  }

  const userId = org.body.owner.id as string;
  const accessToken = await signIn(userId);
  return {
    state, hooks, origin, config, database, orgId: org.body.id as string,
    workspaceId: workspace.body.id as string, otherWorkspaceId: other.body.id as string,
    userId, accessToken, signIn,
  };
}

function credentialPath(workspaceId: string, cloud = false): string {
  return `${cloud ? "/cloud" : ""}/api/v1/workspaces/${workspaceId}/messaging/identity/credential`;
}

function threadPath(workspaceId: string, peer: string, cloud = false): string {
  return `${cloud ? "/cloud" : ""}/api/v1/workspaces/${workspaceId}/messaging/conversations/${peer}`;
}

test("person messaging refuses explicit thread targets before top-level delivery", async (t) => {
  const fx = await harness(t);
  for (const cloud of [false, true]) {
    for (const target of [{ thread_id: "root", reply_to: "parent" }, { threadId: "root" }, { thread_id: "" }]) {
      const result = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper", cloud), {
        method: "POST", token: fx.accessToken,
        body: { text: "reply", clientMessageId: "thread-msg-1", ...target },
      });
      assert.equal(result.status, 400);
      assert.equal(result.body.error, "invalid_message");
    }
  }
  assert.equal(fx.state.registerCalls, 0);
  const sent = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST", token: fx.accessToken,
    body: { text: "ordinary", clientMessageId: "thread-msg-1", thread_id: null },
  });
  assert.equal(sent.status, 201);
});

test("person messaging round trip reads both authors and refuses the wrong caller", async (t) => {
  const fx = await harness(t);
  const agentTokens = new ApiTokenStore(fx.database);
  const agentToken = await agentTokens.create({
    workspaceId: fx.workspaceId,
    organizationId: fx.orgId,
    label: "agent",
    purpose: "agent-runtime",
    expiryDays: 1,
    neverExpires: undefined,
    actor: { kind: "user", userId: fx.userId },
  });
  const refused = await jsonRequest(fx.origin, credentialPath(fx.workspaceId, true), { method: "POST", token: agentToken.accessToken });
  assert.equal(refused.status, 403);
  assert.equal(refused.body.code, "forbidden");
  assert.equal(typeof refused.body.error, "string");
  const serviceRefused = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.config.internalServiceToken! });
  assert.equal(serviceRefused.status, 403);
  assert.equal(serviceRefused.body.code, "forbidden");
  assert.equal(typeof serviceRefused.body.error, "string");
  const unauthenticated = await jsonRequest(fx.origin, credentialPath(fx.workspaceId, true), { method: "POST" });
  assert.equal(unauthenticated.status, 401);
  assert.deepEqual(unauthenticated.body, { error: "Authentication required", code: "unauthorized" });
  const foreignCredential = await jsonRequest(fx.origin, credentialPath(fx.otherWorkspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(foreignCredential.status, 404);
  assert.deepEqual(foreignCredential.body, { error: "Workspace not found", code: "workspace_not_found" });
  const wrongWorkspace = await jsonRequest(fx.origin, `/api/v1/workspaces/${fx.otherWorkspaceId}/messaging/people`, { token: fx.accessToken });
  assert.equal(wrongWorkspace.status, 404);

  const credential = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(credential.status, 200);
  assert.equal(credential.body.identity.token, "ar_ag_1");
  assert.equal(credential.body.identity.relaycastUrl, "https://cast.selfhosted.example");
  assert.equal(fx.state.registerCalls, 1);
  const stored = await fx.database.query<{ token_ciphertext: string }>(
    "SELECT token_ciphertext FROM person_identities WHERE user_id = $1",
    [fx.userId],
  );
  assert.equal(stored.rows.length, 1);
  assert.equal(stored.rows[0]?.token_ciphertext.includes("ar_ag_1"), false);

  const people = await jsonRequest(fx.origin, `/cloud/api/v1/workspaces/${fx.workspaceId}/messaging/people`, {
    cookie: `agent_relay_session=${fx.accessToken}`,
  });
  assert.equal(people.status, 200);
  assert.equal(JSON.stringify(people.body).includes("ar_ag_1"), false);
  assert.equal(people.body.people[0].handle, `@${credential.body.identity.name}`);

  const send = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper", true), {
    method: "POST",
    cookie: `agent_relay_session=${fx.accessToken}`,
    body: { text: "hello", clientMessageId: "client-msg-1" },
  });
  assert.equal(send.status, 201);
  assert.equal(send.body.message.id, "m1");
  assert.equal(fx.state.dmCalls, 1);
  assert.equal(fx.state.messages[0]?.idempotencyKey, `selfhost-dm:${fx.userId}:client-msg-1`);
  const again = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper", true), {
    method: "POST",
    cookie: `agent_relay_session=${fx.accessToken}`,
    body: { text: "hello", clientMessageId: "client-msg-1" },
  });
  assert.equal(again.status, 200);
  assert.equal(again.body.duplicate, true);
  assert.equal(fx.state.dmCalls, 1);

  const ownerName = credential.body.identity.name as string;
  fx.state.messages.push({
    id: "m-in",
    conversationId: conversationId(ownerName, "helper"),
    sender: "helper",
    text: "from helper",
    createdAt: "2026-11-06T00:00:02.000Z",
    idempotencyKey: "",
  });
  fx.state.deliveries.push({ id: "del-helper", sender: "helper" }, { id: "del-other", sender: "helper2" });
  const thread = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper", true), {
    cookie: `agent_relay_session=${fx.accessToken}`,
  });
  assert.equal(thread.status, 200);
  assert.equal(thread.body.you, ownerName);
  assert.equal(thread.body.messages.length, 2);
  assert.equal(thread.body.messages.find((message: { text: string }) => message.text === "from helper").mine, false);
  assert.equal(thread.body.messages.find((message: { text: string }) => message.text === "hello").mine, true);
  assert.deepEqual(fx.state.acked, []);
});

test("person thread proves DM and root before nested send, replay and read without ACK", async (t) => {
  const fx = await harness(t);
  const auth = { token: fx.accessToken };
  const credential = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { ...auth, method: "POST" });
  fx.state.messages.push({ id: "1", conversationId: conversationId(credential.body.identity.name, "helper"),
    sender: "helper", text: "root", createdAt: new Date().toISOString(), idempotencyKey: "" });
  fx.state.deliveries.push({ id: "other", sender: "helper" }, { id: "reply", sender: "helper" });
  const base = threadPath(fx.workspaceId, "helper", true);
  const path = base + "/threads/1";
  const post = (reply_to: string) => jsonRequest(fx.origin, path, { ...auth, method: "POST",
    body: { thread_id: "1", reply_to, text: "nested", clientMessageId: "thread-test" } });
  assert.equal((await jsonRequest(fx.origin, base + "/events", auth)).status, 503);
  assert.equal((await jsonRequest(fx.origin, base + "/threads/9", auth)).status, 404);
  assert.equal((await post("9")).status, 404);
  assert.equal((await post("3")).status, 400);
  assert.equal(fx.state.dmCalls, 0);
  const page = await jsonRequest(fx.origin, path, auth);
  assert.equal(page.status, 200);
  assert.equal(page.body.replies[0].id, "2");
  assert.equal((await post("2")).status, 201);
  assert.equal((await post("2")).status, 200);
  assert.equal((await post("1")).status, 409);
  assert.equal(fx.state.dmCalls, 1);
  assert.deepEqual(fx.state.acked, []);
});

test("thread journal waits, retries definitive refusals and fences ambiguous or rejected sends", async (t) => {
  const fx = await harness(t);
  const auth = { token: fx.accessToken };
  const credential = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { ...auth, method: "POST" });
  fx.state.messages.push({ id: "1", conversationId: conversationId(credential.body.identity.name, "helper"),
    sender: "helper", text: "root", createdAt: new Date().toISOString(), idempotencyKey: "" });
  const path = threadPath(fx.workspaceId, "helper") + "/threads/1";
  const post = (clientMessageId: string, reply_to = "1") => jsonRequest(fx.origin, path, {
    ...auth, method: "POST", body: { thread_id: "1", reply_to, text: "test", clientMessageId },
  });
  fx.state.legacyReply = true;
  fx.state.refuseRead = true;
  const legacy = await jsonRequest(fx.origin, path, auth);
  assert.equal(legacy.status, 200);
  assert.equal(legacy.body.replies[0].reply_to_message_id, null);
  assert.equal(fx.state.takeoverCalls, 1);
  assert.equal((await post("legacy-reply", "2")).status, 400);
  assert.equal(fx.state.dmCalls, 0);
  fx.state.legacyReply = false;
  const both = await Promise.all([post("concurrent"), post("concurrent")]);
  assert.deepEqual(both.map(r => r.status).sort(), [200, 201]);
  assert.equal(fx.state.dmCalls, 1);
  for (const status of [400, 422, 429]) {
    fx.state.replyStatuses = [status];
    const key = "retryable-" + status;
    assert.equal((await post(key)).body.error, "upstream_unavailable");
    assert.equal((await post(key)).status, 201);
  }
  for (const status of [404, 500]) {
    fx.state.replyStatuses = [status];
    const calls: number = fx.state.dmCalls;
    for (let i = 0; i < 2; i++) {
      const answer = await post("terminal-" + status);
      assert.equal(answer.body.error, status === 404 ? "not_found" : "send_uncertain");
    }
    assert.equal(fx.state.dmCalls, calls + 1);
  }
  fx.state.replyStatuses = [401];
  assert.equal((await post("rotated-post")).status, 201);
  assert.equal(fx.state.takeoverCalls, 2);
});

test("person history leaves two unread threads queued across reply-only and older pages", async (t) => {
  const fx = await harness(t);
  const auth = { token: fx.accessToken };
  const credential = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { ...auth, method: "POST" });
  const dm = conversationId(credential.body.identity.name, "helper");
  for (let i = 0; i < 52; i++) {
    const id = String(100 + i);
    const threadId = i < 2 ? null : String(100 + i % 2);
    fx.state.messages.push({
      id, threadId, conversationId: dm, sender: "helper", text: threadId ? "reply" : "root",
      createdAt: new Date(i * 1000).toISOString(), idempotencyKey: "",
    });
    fx.state.deliveries.push({ id: "delivery-" + id, messageId: id, sender: "helper" });
  }
  const first = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper", true), auth);
  assert.equal(first.status, 200);
  assert.equal(first.body.messages.length, 50);
  assert.ok(first.body.messages.every((row: { text: string }) => row.text === "reply"));
  assert.equal(first.body.earlier, "102");
  const roots = threadPath(fx.workspaceId, "helper", true) + "/roots";
  const page = await jsonRequest(fx.origin, roots + "?limit=1", auth);
  assert.equal(page.status, 200);
  assert.equal(page.body.messages[0].id, "101");
  assert.equal(page.body.earlier, "101");
  const bounded = await jsonRequest(fx.origin, roots + "?before=102&after=100", auth);
  assert.deepEqual(bounded.body.messages.map((m: {id: string}) => m.id), ["101"]);
  assert.equal(bounded.body.earlier, null);
  const end = await jsonRequest(fx.origin, roots + "?before=101", auth);
  assert.deepEqual(end.body.messages.map((m: {id: string}) => m.id), ["100"]);
  assert.deepEqual(fx.state.acked, []);
  const older = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper") + "?before=102", auth);
  assert.equal(older.status, 200);
  assert.deepEqual(older.body.messages.map((row: { id: string }) => row.id), ["100", "101"]);
  assert.deepEqual(fx.state.acked, []);
});

test("parallel duplicates make one upstream call, and a fingerprint mismatch does not", async (t) => {
  const fx = await harness(t);
  const first = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(first.status, 200);
  const path = threadPath(fx.workspaceId, "helper");
  const [left, right] = await Promise.all([
    jsonRequest(fx.origin, path, { method: "POST", token: fx.accessToken, body: { text: "once", clientMessageId: "parallel-1" } }),
    jsonRequest(fx.origin, path, { method: "POST", token: fx.accessToken, body: { text: "once", clientMessageId: "parallel-1" } }),
  ]);
  assert.deepEqual([left.status, right.status].sort(), [200, 201]);
  assert.equal(fx.state.dmCalls, 1);
  assert.equal(left.body.message.id, right.body.message.id);

  const changed = await jsonRequest(fx.origin, path, {
    method: "POST",
    token: fx.accessToken,
    body: { text: "different", clientMessageId: "parallel-1" },
  });
  assert.equal(changed.status, 409);
  assert.equal(changed.body.error, "idempotency_conflict");
  const otherPeer = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper2"), {
    method: "POST",
    token: fx.accessToken,
    body: { text: "once", clientMessageId: "parallel-1" },
  });
  assert.equal(otherPeer.status, 409);
  assert.equal(otherPeer.body.error, "idempotency_conflict");
  assert.equal(fx.state.dmCalls, 1);
  assert.equal(fx.state.messages.length, 1);
});

test("a crashed or delayed send is not dispatched again without a receipt", async (t) => {
  const fx = await harness(t, { claimLeaseMs: 0 });
  fx.state.dedup = false;
  assert.equal((await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken })).status, 200);
  let crash: "before" | "after" | "" = "before";
  fx.hooks.beforeDispatch = () => {
    if (crash !== "before") return;
    crash = "";
    throw new SendAbandoned();
  };
  const path = threadPath(fx.workspaceId, "helper");
  const abandoned = await jsonRequest(fx.origin, path, {
    method: "POST",
    token: fx.accessToken,
    body: { text: "before", clientMessageId: "crash-before" },
  });
  assert.equal(abandoned.status, 502);
  assert.equal(abandoned.body.error, "send_uncertain");
  assert.equal(fx.state.dmCalls, 0);
  const retried = await jsonRequest(fx.origin, path, {
    method: "POST",
    token: fx.accessToken,
    body: { text: "before", clientMessageId: "crash-before" },
  });
  assert.equal(retried.status, 502);
  assert.equal(retried.body.error, "send_uncertain");
  assert.equal(fx.state.dmCalls, 0);
  assert.match(retried.body.message as string, /will not be sent again/);
  const fresh = await jsonRequest(fx.origin, path, {
    method: "POST",
    token: fx.accessToken,
    body: { text: "before", clientMessageId: "crash-before-new" },
  });
  assert.equal(fresh.status, 201);
  assert.equal(fx.state.dmCalls, 1);

  crash = "after";
  fx.hooks.afterUpstream = () => {
    if (crash !== "after") return;
    crash = "";
    throw new SendAbandoned();
  };
  const accepted = await jsonRequest(fx.origin, path, {
    method: "POST",
    token: fx.accessToken,
    body: { text: "after", clientMessageId: "crash-after" },
  });
  assert.equal(accepted.status, 502);
  assert.equal(accepted.body.error, "send_uncertain");
  assert.equal(fx.state.messages.length, 2);
  const reconciled = await jsonRequest(fx.origin, path, {
    method: "POST",
    token: fx.accessToken,
    body: { text: "after", clientMessageId: "crash-after" },
  });
  assert.equal(reconciled.status, 502);
  assert.equal(reconciled.body.error, "send_uncertain");
  assert.equal(fx.state.dmCalls, 2);
  assert.equal(fx.state.messages.length, 2);

  let releaseHold: () => void = () => {};
  fx.state.holdDm = new Promise<void>((resolve) => {
    releaseHold = resolve;
  });
  const delayed = jsonRequest(fx.origin, path, {
    method: "POST",
    token: fx.accessToken,
    body: { text: "held", clientMessageId: "held-msg-1" },
  });
  for (let i = 0; i < 50 && fx.state.dmCalls < 3; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.equal(fx.state.dmCalls, 3);
  const overlapped = await jsonRequest(fx.origin, path, {
    method: "POST",
    token: fx.accessToken,
    body: { text: "held", clientMessageId: "held-msg-1" },
  });
  assert.equal(overlapped.status, 502);
  assert.equal(overlapped.body.error, "send_uncertain");
  assert.equal(fx.state.dmCalls, 3);
  assert.equal(fx.state.messages.length, 2);
  releaseHold();
  const finished = await delayed;
  assert.equal(finished.status, 201);
  assert.equal(fx.state.dmCalls, 3);
  assert.equal(fx.state.messages.length, 3);
  const settled = await jsonRequest(fx.origin, path, {
    method: "POST",
    token: fx.accessToken,
    body: { text: "held", clientMessageId: "held-msg-1" },
  });
  assert.equal(settled.status, 200);
  assert.equal(settled.body.duplicate, true);
  assert.equal(settled.body.message.id, finished.body.message.id);
  assert.equal(fx.state.dmCalls, 3);
});

test("cookie writes require the existing origin guard and bearer still works", async (t) => {
  const fx = await harness(t);
  const cookie = `agent_relay_session=${fx.accessToken}`;
  const evil = await jsonRequest(fx.origin, credentialPath(fx.workspaceId, true), {
    method: "POST",
    cookie,
    origin: "https://evil.internal.example",
    contentType: "text/plain",
    rawBody: "{}",
  });
  assert.equal(evil.status, 403);
  assert.equal(evil.body.code, "csrf_rejected");
  const crossSite = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper", true), {
    method: "POST",
    cookie,
    origin: false,
    secFetchSite: "cross-site",
    body: { text: "hello", clientMessageId: "csrf-msg-1" },
  });
  assert.equal(crossSite.status, 403);
  assert.equal(crossSite.body.error, "csrf_rejected");
  const form = await jsonRequest(fx.origin, credentialPath(fx.workspaceId, true), {
    method: "POST",
    cookie,
    contentType: "application/x-www-form-urlencoded",
    rawBody: "{}",
  });
  assert.equal(form.status, 403);
  assert.equal(fx.state.registerCalls, 0);
  assert.equal(fx.state.dmCalls, 0);
  const bearer = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(bearer.status, 200);
  assert.equal(typeof bearer.body.identity.token, "string");
  const trusted = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper", true), {
    method: "POST",
    cookie,
    body: { text: "hello", clientMessageId: "csrf-msg-1" },
  });
  assert.equal(trusted.status, 201);
});

test("identity creation recovers a lost response and skips a foreign name", async (t) => {
  const fx = await harness(t);
  let lost = 1;
  fx.hooks.afterRemoteRegister = () => {
    if (lost-- > 0) throw new Error("lost response");
  };
  const failed = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(failed.status, 502);
  const rows = await fx.database.query("SELECT id FROM person_identities");
  assert.equal(rows.rows.length, 0);
  const recovered = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(recovered.status, 200);
  assert.equal(fx.state.takeoverCalls, 1);
  assert.equal(recovered.body.identity.token, "ar_ag_takeover_1");
  assert.equal((await fx.database.query("SELECT id FROM person_identities")).rows.length, 1);

  const staged = await harness(t);
  let stagedFailures = 1;
  staged.hooks.afterIdentityStaged = () => {
    if (stagedFailures-- > 0) throw new Error("rolled back");
  };
  assert.equal((await jsonRequest(staged.origin, credentialPath(staged.workspaceId), { method: "POST", token: staged.accessToken })).status, 502);
  assert.equal((await staged.database.query("SELECT id FROM person_identities")).rows.length, 0);
  const stagedRetry = await jsonRequest(staged.origin, credentialPath(staged.workspaceId), { method: "POST", token: staged.accessToken });
  assert.equal(stagedRetry.status, 200);
  assert.equal(staged.state.takeoverCalls, 1);

  const foreign = await harness(t);
  foreign.state.agents.set("owner", {
    id: "ag_foreign",
    name: "owner",
    token: "ar_ag_foreign",
    metadata: { source: "cloud-person", role: "person", cloud_workspace_id: "elsewhere", cloud_user_id: "someone-else" },
    apiKey: "rk_live_first",
  });
  const minted = await jsonRequest(foreign.origin, credentialPath(foreign.workspaceId), { method: "POST", token: foreign.accessToken });
  assert.equal(minted.status, 200);
  assert.notEqual(minted.body.identity.agentId, "ag_foreign");
  assert.equal(foreign.state.takeoverCalls, 0);

  const [left, right] = await Promise.all([
    jsonRequest(foreign.origin, credentialPath(foreign.workspaceId), { method: "POST", token: foreign.accessToken }),
    jsonRequest(foreign.origin, credentialPath(foreign.workspaceId), { method: "POST", token: foreign.accessToken }),
  ]);
  assert.equal(left.status, 200);
  assert.equal(right.status, 200);
  assert.equal(left.body.identity.token, right.body.identity.token);

  const concurrent = await harness(t);
  const [firstMint, secondMint] = await Promise.all([
    jsonRequest(concurrent.origin, credentialPath(concurrent.workspaceId), { method: "POST", token: concurrent.accessToken }),
    jsonRequest(concurrent.origin, credentialPath(concurrent.workspaceId), { method: "POST", token: concurrent.accessToken }),
  ]);
  assert.equal(firstMint.status, 200);
  assert.equal(secondMint.status, 200);
  assert.equal(firstMint.body.identity.agentId, secondMint.body.identity.agentId);
  assert.equal(firstMint.body.identity.token, secondMint.body.identity.token);
  assert.equal(concurrent.state.registerCalls, 1);
});

test("rebinding the relay workspace does not reuse the previous token or send", async (t) => {
  const fx = await harness(t);
  const minted = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  const oldToken = minted.body.identity.token as string;
  const sent = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST",
    token: fx.accessToken,
    body: { text: "in-a", clientMessageId: "rebind-msg-1" },
  });
  assert.equal(sent.status, 201);
  const rebound = await jsonRequest(fx.origin, `/api/v1/organizations/${fx.orgId}/workspaces/${fx.workspaceId}`, {
    method: "PUT",
    token: fx.config.bootstrapToken,
    body: { relaycastWorkspaceId: "rc-b", relaycastApiKey: "rk_live_b" },
  });
  assert.equal(rebound.status, 200);
  const hidden = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), { token: fx.accessToken });
  assert.equal(hidden.status, 200);
  assert.equal(hidden.body.you, null);
  assert.deepEqual(hidden.body.messages, []);
  assert.equal(fx.state.readTokens.includes(oldToken), false);
  const reminted = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(reminted.status, 200);
  assert.notEqual(reminted.body.identity.token, oldToken);
  assert.equal(fx.state.registerKeys.at(-1), "rk_live_b");
  const sendsBefore = fx.state.dmTokens.length;
  const again = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST",
    token: fx.accessToken,
    body: { text: "in-a", clientMessageId: "rebind-msg-1" },
  });
  assert.equal(again.status, 201);
  assert.notEqual(again.body.message.id, sent.body.message.id);
  assert.equal(fx.state.dmTokens.slice(sendsBefore).includes(oldToken), false);
  assert.equal(fx.state.dmTokens.at(-1), reminted.body.identity.token);
});

test("a refused token is recovered once, and a foreign replacement is not taken over", async (t) => {
  const fx = await harness(t);
  const minted = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  const token = minted.body.identity.token as string;
  const name = minted.body.identity.name as string;
  fx.state.refused.add(token);
  const sent = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST",
    token: fx.accessToken,
    body: { text: "rotated", clientMessageId: "rotate-msg-1" },
  });
  assert.equal(sent.status, 201);
  assert.equal(fx.state.takeoverCalls, 1);
  assert.equal(fx.state.messages.length, 1);
  const second = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST",
    token: fx.accessToken,
    body: { text: "again", clientMessageId: "rotate-msg-2" },
  });
  assert.equal(second.status, 201);
  assert.equal(fx.state.takeoverCalls, 1);

  const removed = await harness(t);
  const gone = await jsonRequest(removed.origin, credentialPath(removed.workspaceId), { method: "POST", token: removed.accessToken });
  removed.state.dropped.add(gone.body.identity.name as string);
  removed.state.agents.delete(gone.body.identity.name as string);
  removed.state.refused.add(gone.body.identity.token as string);
  const recreated = await jsonRequest(removed.origin, threadPath(removed.workspaceId, "helper"), {
    method: "POST",
    token: removed.accessToken,
    body: { text: "recreated", clientMessageId: "delete-msg-1" },
  });
  assert.equal(recreated.status, 201);
  assert.notEqual(recreated.body.you, "");
  assert.equal(removed.state.takeoverCalls, 0);

  const replaced = await harness(t);
  const original = await jsonRequest(replaced.origin, credentialPath(replaced.workspaceId), { method: "POST", token: replaced.accessToken });
  const agent = replaced.state.agents.get(original.body.identity.name as string);
  assert.ok(agent);
  agent.id = "ag_replaced";
  agent.metadata = { source: "cloud-person", role: "person", cloud_workspace_id: "elsewhere", cloud_user_id: "other-user" };
  replaced.state.refused.add(original.body.identity.token as string);
  const conflict = await jsonRequest(replaced.origin, threadPath(replaced.workspaceId, "helper"), {
    method: "POST",
    token: replaced.accessToken,
    body: { text: "nope", clientMessageId: "foreign-msg-1" },
  });
  assert.equal(conflict.status, 409);
  assert.equal(conflict.body.error, "foreign_identity");
  assert.equal(replaced.state.takeoverCalls, 0);
  assert.equal(replaced.state.messages.length, 0);
  assert.equal(name.length > 0, true);
});

test("removing a member revokes the human credential and drops them from the directory", async (t) => {
  const fx = await harness(t);
  const owner = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(owner.status, 200);
  const membership = await jsonRequest(fx.origin, `/api/v1/organizations/${fx.orgId}/memberships`, {
    method: "POST",
    token: fx.config.bootstrapToken,
    body: { email: "ada@example.test", name: "Ada", role: "member" },
  });
  assert.equal(membership.status, 200);
  const memberToken = await fx.signIn(membership.body.userId as string);
  const member = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: memberToken });
  assert.equal(member.status, 200);
  const memberUserId = membership.body.userId as string;
  await fx.database.query(
    "UPDATE person_identities SET relaycast_workspace_id = 'stale-binding' WHERE user_id = $1",
    [memberUserId],
  );
  const hidden = await jsonRequest(fx.origin, `/api/v1/workspaces/${fx.workspaceId}/messaging/people`, { token: fx.accessToken });
  assert.equal(hidden.body.people.some((person: { userId: string }) => person.userId === memberUserId), false);
  await fx.database.query(
    "UPDATE person_identities SET relaycast_workspace_id = 'rc-first' WHERE user_id = $1",
    [memberUserId],
  );
  const visible = await jsonRequest(fx.origin, `/api/v1/workspaces/${fx.workspaceId}/messaging/people`, { token: fx.accessToken });
  assert.equal(visible.body.people.some((person: { userId: string }) => person.userId === memberUserId), true);

  const removed = await jsonRequest(fx.origin, `/api/v1/organizations/${fx.orgId}/memberships/${memberUserId}`, {
    method: "DELETE",
    token: fx.config.bootstrapToken,
  });
  assert.equal(removed.status, 204);
  assert.equal(fx.state.revokeCalls, 1);
  assert.equal(fx.state.deleteCalls, 1);
  const directory = await jsonRequest(fx.origin, `/api/v1/workspaces/${fx.workspaceId}/messaging/people`, { token: fx.accessToken });
  assert.equal(directory.body.people.some((person: { userId: string }) => person.userId === memberUserId), false);
  assert.equal(directory.body.people.some((person: { userId: string }) => person.userId === fx.userId), true);
  const direct = await fetch(`${fx.config.relaycastUrl}/v1/dm`, {
    method: "POST",
    headers: { authorization: `Bearer ${member.body.identity.token}`, "content-type": "application/json" },
    body: JSON.stringify({ to: "helper", text: "still here" }),
  });
  assert.equal(direct.status, 401);
  const identities = await fx.database.query("SELECT id FROM person_identities WHERE user_id = $1", [memberUserId]);
  assert.equal(identities.rows.length, 0);

  const flaky = await harness(t);
  const flakyMember = await jsonRequest(flaky.origin, `/api/v1/organizations/${flaky.orgId}/memberships`, {
    method: "POST",
    token: flaky.config.bootstrapToken,
    body: { email: "bea@example.test", name: "Bea", role: "member" },
  });
  const beaToken = await flaky.signIn(flakyMember.body.userId as string);
  assert.equal((await jsonRequest(flaky.origin, credentialPath(flaky.workspaceId), { method: "POST", token: beaToken })).status, 200);
  flaky.state.failRevoke = true;
  const queued = await jsonRequest(flaky.origin, `/api/v1/organizations/${flaky.orgId}/memberships/${flakyMember.body.userId}`, {
    method: "DELETE",
    token: flaky.config.bootstrapToken,
  });
  assert.equal(queued.status, 204);
  const waiting = await flaky.database.query("SELECT id FROM person_revocations WHERE user_id = $1", [flakyMember.body.userId]);
  assert.equal(waiting.rows.length, 1);
  await jsonRequest(flaky.origin, `/api/v1/workspaces/${flaky.workspaceId}/messaging/people`, { token: flaky.accessToken });
  const drained = await flaky.database.query("SELECT id FROM person_revocations WHERE user_id = $1", [flakyMember.body.userId]);
  assert.equal(drained.rows.length, 0);
  assert.equal(flaky.state.revokeCalls, 2);

  const raced = await harness(t);
  raced.hooks.beforeMembershipRecheck = async (tx) => {
    await tx.query("DELETE FROM organization_memberships WHERE user_id = $1", [raced.userId]);
  };
  const blocked = await jsonRequest(raced.origin, credentialPath(raced.workspaceId), { method: "POST", token: raced.accessToken });
  assert.equal(blocked.status, 403);
  assert.equal(JSON.stringify(blocked.body).includes("ar_ag_"), false);
  assert.equal((await raced.database.query("SELECT id FROM person_identities")).rows.length, 0);
  assert.equal(raced.state.revokeCalls, 1);

  // Made a guest at the same moment: nothing is returned or kept, and the new identity is revoked.
  const demoted = await harness(t);
  demoted.hooks.beforeMembershipRecheck = async (tx) => {
    await tx.query("DELETE FROM organization_memberships WHERE user_id = $1", [demoted.userId]);
    await tx.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'guest')", [demoted.orgId, demoted.userId]);
  };
  const refused = await jsonRequest(demoted.origin, credentialPath(demoted.workspaceId), { method: "POST", token: demoted.accessToken });
  assert.equal(refused.status, 403);
  assert.equal(JSON.stringify(refused.body).includes("ar_ag_"), false);
  assert.equal((await demoted.database.query("SELECT id FROM person_identities")).rows.length, 0);
  assert.equal(demoted.state.revokeCalls, 1);
});

test("reads do not mint, malformed paths are 400, and send errors keep their codes", async (t) => {
  const fx = await harness(t);
  const empty = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), { token: fx.accessToken });
  assert.equal(empty.status, 200);
  assert.equal(empty.body.you, null);
  assert.deepEqual(empty.body.messages, []);
  assert.equal(empty.body.earlier, null);
  const invalid = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST",
    token: fx.accessToken,
    body: { text: "", clientMessageId: "short" },
  });
  assert.equal(invalid.status, 400);
  assert.equal(invalid.body.error, "invalid_message");
  assert.equal(fx.state.registerCalls, 0);

  for (const path of [
    `/api/v1/workspaces/%E0%A4%A/messaging/people`,
    `/cloud/api/v1/workspaces/%E0%A4%A/messaging/people`,
    `/api/v1/workspaces/${fx.workspaceId}/messaging/conversations/%E0%A4%A`,
    `/cloud/api/v1/workspaces/${fx.workspaceId}/messaging/conversations/%ZZ`,
  ]) {
    const response = await jsonRequest(fx.origin, path, { token: fx.accessToken });
    assert.equal(response.status, 400, path);
    assert.equal(response.body.error, "invalid_recipient");
  }
  assert.equal(fx.state.registerCalls, 0);

  const minted = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(minted.status, 200);
  const longOk = "a".repeat(4001);
  const maxOk = "b".repeat(16_000);
  const tooLong = "c".repeat(16_001);
  assert.equal((await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST", token: fx.accessToken, body: { text: longOk, clientMessageId: "length-msg-1" },
  })).status, 201);
  assert.equal((await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST", token: fx.accessToken, body: { text: maxOk, clientMessageId: "length-msg-2" },
  })).status, 201);
  const rejected = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST", token: fx.accessToken, body: { text: tooLong, clientMessageId: "length-msg-3" },
  });
  assert.equal(rejected.status, 400);
  assert.match(rejected.body.message as string, /16000/);

  const missing = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "missing"), {
    method: "POST", token: fx.accessToken, body: { text: "hi", clientMessageId: "missing-msg-1" },
  });
  assert.equal(missing.status, 404);
  assert.equal(missing.body.error, "recipient_not_found");
  const missingAgain = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "missing"), {
    method: "POST", token: fx.accessToken, body: { text: "hi", clientMessageId: "missing-msg-1" },
  });
  assert.equal(missingAgain.status, 404);

  fx.state.rejectNext = "rejected";
  const explicit = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST", token: fx.accessToken, body: { text: "no", clientMessageId: "reject-msg-1" },
  });
  assert.equal(explicit.status, 502);
  assert.equal(explicit.body.error, "upstream_unavailable");
  assert.equal(JSON.stringify(explicit.body).includes(fx.state.leak), false);

  fx.state.rejectNext = "rate";
  const limited = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST", token: fx.accessToken, body: { text: "later", clientMessageId: "rate-msg-1" },
  });
  assert.equal(limited.status, 502);
  assert.equal(limited.body.error, "upstream_unavailable");
  assert.equal(JSON.stringify(limited.body).includes(fx.state.leak), false);
  const callsAfterRate = fx.state.dmCalls;
  const rateRetry = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST", token: fx.accessToken, body: { text: "later", clientMessageId: "rate-msg-1" },
  });
  assert.equal(rateRetry.status, 201);
  assert.equal(fx.state.dmCalls, callsAfterRate + 1);

  fx.state.malformedNext = true;
  const uncertain = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST", token: fx.accessToken, body: { text: "maybe", clientMessageId: "malformed-msg-1" },
  });
  assert.equal(uncertain.status, 502);
  assert.equal(uncertain.body.error, "send_uncertain");
  const callsAtUncertain = fx.state.dmCalls;
  fx.state.dedup = false;
  const confirmed = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST", token: fx.accessToken, body: { text: "maybe", clientMessageId: "malformed-msg-1" },
  });
  assert.equal(confirmed.status, 502);
  assert.equal(confirmed.body.error, "send_uncertain");
  assert.equal(fx.state.dmCalls, callsAtUncertain);
  assert.equal(fx.state.messages.filter((message) => message.idempotencyKey.endsWith("malformed-msg-1")).length, 1);
  fx.state.dedup = true;

  const ownerName = minted.body.identity.name as string;
  for (let index = 0; index < 60; index += 1) {
    fx.state.messages.push({
      id: `page-${index}`,
      conversationId: conversationId(ownerName, "helper2"),
      sender: index % 2 === 0 ? ownerName : "helper2",
      text: `page ${index}`,
      createdAt: `2026-11-07T00:${String(index).padStart(2, "0")}:00.000Z`,
      idempotencyKey: "",
    });
  }
  const page = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper2"), { token: fx.accessToken });
  assert.equal(page.body.messages.length, 50);
  assert.equal(typeof page.body.earlier, "string");
  const earlier = await jsonRequest(fx.origin, `${threadPath(fx.workspaceId, "helper2")}?before=${page.body.earlier}`, { token: fx.accessToken });
  const firstIds = new Set((page.body.messages as Array<{ id: string }>).map((message) => message.id));
  const olderIds = (earlier.body.messages as Array<{ id: string }>).map((message) => message.id);
  assert.equal(olderIds.some((id) => firstIds.has(id)), false);
  assert.equal(firstIds.size + olderIds.length, 60);
});

test("register_human admission stays a typed conflict", async (t) => {
  const fx = await harness(t);
  fx.state.admission = true;
  const full = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(full.status, 409);
  assert.equal(full.body.code, "register_human_admission");
  assert.equal((await fx.database.query("SELECT id FROM person_identities")).rows.length, 0);
});

test("relaycast client creates and deletes outbound subscriptions with the workspace key", async () => {
  const key = "rk_live_subscription_key";
  const secret = `whsec_${Buffer.alloc(32, 3).toString("base64")}`;
  const calls: Array<{ method: string; url: string; authorization: string | null; body: unknown }> = [];
  let reply: () => Response = () => Response.json({ ok: true, data: { id: "sub_1" } }, { status: 201 });
  const client = createRelaycastClient({
    internalOrigin: "http://relaycast.test/",
    fetchImpl: (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({
        method: init?.method ?? "GET",
        url: String(input),
        authorization: new Headers(init?.headers).get("authorization"),
        body: typeof init?.body === "string" ? JSON.parse(init.body) : null,
      });
      return reply();
    }) as typeof fetch,
  });

  const id = await client.createSubscription(key, {
    events: ["message.created"], url: "https://control.test/hook", secret, filter: { mentions: "amp-1" },
  });
  assert.equal(id, "sub_1");
  assert.deepEqual(calls[0], {
    method: "POST",
    url: "http://relaycast.test/v1/subscriptions",
    authorization: `Bearer ${key}`,
    body: {
      events: ["message.created"], url: "https://control.test/hook", secret,
      signature_scheme: "standard-webhooks", filter: { mentions: "amp-1" },
    },
  });
  await client.createSubscription(key, { events: ["dm.received"], url: "https://control.test/hook", secret });
  assert.equal("filter" in (calls[1]!.body as Record<string, unknown>), false);

  // A response without an id is refused as an unconfirmed outcome.
  reply = () => Response.json({ ok: true, data: {} }, { status: 201 });
  await assert.rejects(client.createSubscription(key, { events: ["dm.received"], url: "https://x.test", secret }),
    (error: unknown) => error instanceof RelaycastCallError && error.outcomeUnknown && error.operation === "create_subscription");

  // An upstream failure (even one echoing the request) never puts the secret or key in the message.
  reply = () => new Response(JSON.stringify({ error: { code: "bad", detail: `${secret} ${key}` } }), { status: 422 });
  await assert.rejects(client.createSubscription(key, { events: ["dm.received"], url: "https://x.test", secret }), (error: unknown) => {
    assert.ok(error instanceof RelaycastCallError);
    assert.equal(error.status, 422);
    assert.equal(error.operation, "create_subscription");
    assert.equal(error.message.includes(secret), false);
    assert.equal(error.message.includes(key), false);
    assert.equal(String(error).includes("whsec_"), false);
    return true;
  });

  reply = () => Response.json({ ok: true, data: { deleted: true } });
  await client.deleteSubscription(key, "sub/1");
  assert.equal(calls.at(-1)!.method, "DELETE");
  assert.equal(calls.at(-1)!.url, "http://relaycast.test/v1/subscriptions/sub%2F1");
  assert.equal(calls.at(-1)!.authorization, `Bearer ${key}`);
  reply = () => Response.json({ ok: false, error: { code: "subscription_not_found" } }, { status: 404 });
  await client.deleteSubscription(key, "sub_gone");
  reply = () => Response.json({ ok: false, error: { code: "internal_error" } }, { status: 503 });
  await assert.rejects(client.deleteSubscription(key, "sub_1"),
    (error: unknown) => error instanceof RelaycastCallError && error.status === 503 && error.operation === "delete_subscription");
});

test("relaycast client looks agents up by name with the bounded names query", async () => {
  const key = "rk_live_names_key";
  const calls: Array<{ method: string; url: URL; authorization: string | null }> = [];
  const row = (name: string, address = `${name}@cloud-1`) => ({ id: `ag_${name}`, name, type: "agent", address, metadata: {} });
  let reply: (url: URL) => Response = (url) =>
    Response.json({ ok: true, data: url.searchParams.getAll("names").map(name => row(name)) });
  const client = createRelaycastClient({
    internalOrigin: "http://relaycast.test/",
    fetchImpl: (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input));
      calls.push({ method: init?.method ?? "GET", url, authorization: new Headers(init?.headers).get("authorization") });
      return reply(url);
    }) as typeof fetch,
  });

  // Repeated names params, trimmed and deduplicated, with the workspace key and no status filter.
  const found = await client.findAgentsByNames(key, [" alpha ", "beta", "alpha", "", "  "]);
  assert.deepEqual(found.map(agent => agent.name), ["alpha", "beta"]);
  assert.equal(calls.length, 1);
  assert.equal(calls[0]!.method, "GET");
  assert.equal(calls[0]!.url.pathname, "/v1/agents");
  assert.deepEqual(calls[0]!.url.searchParams.getAll("names"), ["alpha", "beta"]);
  assert.deepEqual([...calls[0]!.url.searchParams.keys()].filter(name => name !== "names"), []);
  assert.equal(calls[0]!.authorization, `Bearer ${key}`);

  // No names: no call.
  assert.deepEqual(await client.findAgentsByNames(key, []), []);
  assert.deepEqual(await client.findAgentsByNames(key, ["", " "]), []);
  assert.equal(await client.findAgentByName(key, "  "), null);
  assert.equal(calls.length, 1);

  // An engine without the names filter answers with its roster: only exact requested names survive.
  reply = () => Response.json({ ok: true, data: [row("alpha"), row("alphabet"), row("gamma"), { id: "ag_bad" }] });
  assert.deepEqual((await client.findAgentsByNames(key, ["alpha"])).map(agent => agent.name), ["alpha"]);
  assert.equal(await client.findAgentByName(key, "delta"), null);

  // More than the engine limit of 100 names is split into sequential calls.
  calls.length = 0;
  reply = (url) => Response.json({ ok: true, data: url.searchParams.getAll("names").map(name => row(name)) });
  const many = Array.from({ length: 101 }, (_, index) => `agent-${index}`);
  assert.equal((await client.findAgentsByNames(key, many)).length, 101);
  assert.deepEqual(calls.map(call => call.url.searchParams.getAll("names").length), [100, 1]);
  assert.deepEqual(calls.flatMap(call => call.url.searchParams.getAll("names")), many);

  // findAgentByName: none, one, or a duplicate name that fails closed.
  reply = () => Response.json({ ok: true, data: [] });
  assert.equal(await client.findAgentByName(key, "alpha"), null);
  reply = () => Response.json({ ok: true, data: [row("alpha", "alpha@machine")] });
  assert.equal((await client.findAgentByName(key, "alpha"))?.address, "alpha@machine");
  reply = () => Response.json({ ok: true, data: [row("alpha", "alpha@one"), row("alpha", "alpha@two")] });
  await assert.rejects(client.findAgentByName(key, "alpha"),
    (error: unknown) => error instanceof RelaycastCallError && error.status === 502 && error.outcomeUnknown);

  // A non-list answer is a broken answer (unknown outcome, like listAgents); an upstream failure is labeled find_agents.
  reply = () => Response.json({ ok: true, data: { name: "alpha" } });
  await assert.rejects(client.findAgentsByNames(key, ["alpha"]),
    (error: unknown) => error instanceof RelaycastCallError && error.status === 200 && error.outcomeUnknown);
  reply = () => Response.json({ ok: false, error: { code: "unavailable" } }, { status: 503 });
  calls.length = 0;
  await assert.rejects(client.findAgentByName(key, "alpha"),
    (error: unknown) => error instanceof RelaycastCallError && error.status === 503 && error.operation === "find_agents");
  assert.equal(calls.length, 1, "no fallback roster read");

  const hanging = createRelaycastClient({
    internalOrigin: "http://relaycast.test/",
    fetchImpl: (async (_input: string | URL | Request, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), { once: true });
    })) as typeof fetch,
  });
  const controller = new AbortController();
  setTimeout(() => controller.abort(), 10);
  await assert.rejects(hanging.findAgentsByNames(key, ["alpha"], { signal: controller.signal }),
    (error: unknown) => error instanceof RelaycastCallError && error.status === 0 && error.operation === "find_agents");
});

// ---- GET /resolve: the workspace-wide Relaycast key (Cloud parity) ----------

function resolvePath(workspaceId: string, cloud = false): string {
  return `${cloud ? "/cloud" : ""}/api/v1/workspaces/${workspaceId}/resolve`;
}

async function resolveAudits(database: Database) {
  return (await database.query<Record<string, unknown>>(
    "SELECT * FROM admin_audit_events WHERE action = 'workspace.relaycast_key.resolved' ORDER BY created_at",
  )).rows;
}

async function dropCliAuth(database: Database, token: string): Promise<void> {
  const updated = await database.query(
    "UPDATE token_sessions SET scopes = ARRAY['rth:read']::text[] WHERE access_token_hash = $1 RETURNING id",
    [hashSecret(token)],
  );
  assert.equal(updated.rows.length, 1);
}

async function addMember(fx: Awaited<ReturnType<typeof harness>>, email: string): Promise<{ userId: string; token: string }> {
  const membership = await jsonRequest(fx.origin, `/api/v1/organizations/${fx.orgId}/memberships`, {
    method: "POST",
    token: fx.config.bootstrapToken,
    body: { email, name: email, role: "member" },
  });
  assert.equal(membership.status, 200);
  const userId = membership.body.userId as string;
  return { userId, token: await fx.signIn(userId) };
}

test("resolve: an owner cli:auth bearer receives the key", async (t) => {
  const fx = await harness(t);
  await fx.database.query(
    "UPDATE workspaces SET cloud_relay_workspace_id = 'rw_a1b2c3d4' WHERE id = $1",
    [fx.workspaceId],
  );
  const resolved = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: fx.accessToken });
  assert.equal(resolved.status, 200);
  assert.deepEqual(Object.keys(resolved.body).sort(), [
    "cloudRelayWorkspaceId", "cloudWorkspaceId", "name", "organizationId", "provisioned", "relaycastApiKey",
    "relaycastWorkspaceId", "urls", "workspaceId",
  ]);
  assert.equal(resolved.body.cloudRelayWorkspaceId, "rw_a1b2c3d4");
  assert.equal(resolved.body.relaycastApiKey, "rk_live_first");
});

test("resolve: a plain member with cli:auth still receives the key", async (t) => {
  const fx = await harness(t);
  const member = await addMember(fx, "member@example.test");
  const resolved = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: member.token });
  assert.equal(resolved.status, 200);
  assert.equal(resolved.body.relaycastApiKey, "rk_live_first");
});

test("resolve: a cli:auth session cookie on /cloud receives the key", async (t) => {
  const fx = await harness(t);
  const resolved = await jsonRequest(fx.origin, resolvePath(fx.workspaceId, true), {
    cookie: `agent_relay_session=${fx.accessToken}`,
  });
  assert.equal(resolved.status, 200);
  assert.equal(resolved.body.relaycastApiKey, "rk_live_first");
});

test("resolve: a bearer without cli:auth is 403 with no key", async (t) => {
  const fx = await harness(t);
  const control = await fx.signIn(fx.userId);
  const lowScope = await fx.signIn(fx.userId);
  await dropCliAuth(fx.database, lowScope);
  assert.equal((await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: control })).status, 200);
  const denied = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: lowScope });
  assert.equal(denied.status, 403);
  assert.equal(denied.body.error, "forbidden");
  assert.equal("relaycastApiKey" in denied.body, false);
});

test("resolve: a low-scope token sent as a same-origin /cloud cookie is 403", async (t) => {
  const fx = await harness(t);
  const lowScope = await fx.signIn(fx.userId);
  await dropCliAuth(fx.database, lowScope);
  const denied = await jsonRequest(fx.origin, resolvePath(fx.workspaceId, true), {
    cookie: `agent_relay_session=${lowScope}`,
    origin: "https://control.internal.example",
    secFetchSite: "same-origin",
  });
  assert.equal(denied.status, 403);
  assert.equal(denied.body.error, "forbidden");
  assert.equal("relaycastApiKey" in denied.body, false);
});

test("resolve: a workspace sh_wk_ token is 403", async (t) => {
  const fx = await harness(t);
  const created = await new ApiTokenStore(fx.database).create({
    workspaceId: fx.workspaceId,
    organizationId: fx.orgId,
    label: "agent",
    purpose: "agent-runtime",
    expiryDays: 1,
    neverExpires: undefined,
    actor: { kind: "user", userId: fx.userId },
  });
  assert.ok(created.accessToken.startsWith("sh_wk_"));
  const denied = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: created.accessToken });
  assert.equal(denied.status, 403);
  assert.equal("relaycastApiKey" in denied.body, false);
});

test("resolve: the internal service token is 403", async (t) => {
  const fx = await harness(t);
  const denied = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: fx.config.internalServiceToken! });
  assert.equal(denied.status, 403);
  assert.equal("relaycastApiKey" in denied.body, false);
});

test("resolve: the bootstrap token is not a user and gets no key", async (t) => {
  const fx = await harness(t);
  const denied = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: fx.config.bootstrapToken });
  assert.equal(denied.status, 401);
  assert.equal("relaycastApiKey" in denied.body, false);
});

test("resolve: a token bound to workspace A cannot resolve workspace B", async (t) => {
  const fx = await harness(t);
  const boundToOther = await fx.signIn(fx.userId, fx.otherWorkspaceId);
  const own = await jsonRequest(fx.origin, resolvePath(fx.otherWorkspaceId), { token: boundToOther });
  assert.equal(own.status, 200);
  assert.equal(own.body.relaycastApiKey, "rk_live_other");
  const cross = await jsonRequest(fx.origin, resolvePath(fx.otherWorkspaceId), { token: fx.accessToken });
  assert.equal(cross.status, 404);
  assert.equal("relaycastApiKey" in cross.body, false);
});

test("resolve: a revoked token gets no key", async (t) => {
  const fx = await harness(t);
  const token = await fx.signIn(fx.userId);
  assert.equal((await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token })).status, 200);
  const revoked = await jsonRequest(fx.origin, "/api/v1/auth/token/revoke", { method: "POST", token });
  assert.equal(revoked.status, 200);
  const denied = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token });
  assert.equal(denied.status, 401);
  assert.equal("relaycastApiKey" in denied.body, false);
});

test("resolve: a removed member gets no key", async (t) => {
  const fx = await harness(t);
  const member = await addMember(fx, "leaver@example.test");
  assert.equal((await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: member.token })).status, 200);
  const removed = await jsonRequest(fx.origin, `/api/v1/organizations/${fx.orgId}/memberships/${member.userId}`, {
    method: "DELETE",
    token: fx.config.bootstrapToken,
  });
  assert.equal(removed.status, 204);
  const denied = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: member.token });
  assert.ok(denied.status === 401 || denied.status === 404, String(denied.status));
  assert.equal("relaycastApiKey" in denied.body, false);
});

test("resolve: each disclosure writes one secret-free audit row", async (t) => {
  const fx = await harness(t);
  assert.equal((await resolveAudits(fx.database)).length, 0);
  const resolved = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: fx.accessToken });
  assert.equal(resolved.status, 200);
  const rows = await resolveAudits(fx.database);
  assert.equal(rows.length, 1);
  const row = rows[0]!;
  assert.equal(row.actor_kind, "user");
  assert.equal(row.actor_id, fx.userId);
  assert.equal(row.workspace_id, fx.workspaceId);
  assert.equal(row.organization_id, fx.orgId);
  assert.match(String(row.target), /^session:[0-9a-f-]{36}$/);
  const serialized = JSON.stringify(row);
  assert.equal(serialized.includes("rk_live_first"), false);
  assert.equal(serialized.includes(fx.accessToken), false);
  assert.equal(serialized.includes(hashSecret(fx.accessToken)), false);
});

test("resolve: a refusal writes no audit row", async (t) => {
  const fx = await harness(t);
  const lowScope = await fx.signIn(fx.userId);
  await dropCliAuth(fx.database, lowScope);
  const created = await new ApiTokenStore(fx.database).create({
    workspaceId: fx.workspaceId,
    organizationId: fx.orgId,
    label: "agent",
    purpose: "agent-runtime",
    expiryDays: 1,
    neverExpires: undefined,
    actor: { kind: "user", userId: fx.userId },
  });
  for (const token of [lowScope, created.accessToken, fx.config.internalServiceToken!, fx.config.bootstrapToken]) {
    const denied = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token });
    assert.notEqual(denied.status, 200);
  }
  assert.equal((await jsonRequest(fx.origin, resolvePath(fx.otherWorkspaceId), { token: fx.accessToken })).status, 404);
  assert.equal((await resolveAudits(fx.database)).length, 0);
});

test("resolve: without SELFHOST_RELAYGATE_PUBLIC_URL the answer names no gate", async (t) => {
  const fx = await harness(t);
  const resolved = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: fx.accessToken });
  assert.equal(resolved.status, 200);
  assert.equal(resolved.body.relaycastApiKey, "rk_live_first");
  assert.deepEqual(resolved.body.urls, { relaycastUrl: "https://cast.selfhosted.example" });
});

test("resolve: gate-only answers urls.relaygateUrl and never the workspace key", async (t) => {
  const fx = await harness(t, { config: { relaygatePublicUrl: "https://gate.selfhosted.example" } });
  for (const [cloud, auth] of [
    [false, { token: fx.accessToken }],
    [true, { cookie: `agent_relay_session=${fx.accessToken}` }],
  ] as const) {
    const resolved = await jsonRequest(fx.origin, resolvePath(fx.workspaceId, cloud), auth);
    assert.equal(resolved.status, 200);
    assert.deepEqual(Object.keys(resolved.body).sort(), [
      "cloudRelayWorkspaceId", "cloudWorkspaceId", "name", "organizationId", "provisioned",
      "relaycastWorkspaceId", "urls", "workspaceId",
    ]);
    assert.equal(resolved.body.cloudRelayWorkspaceId, null);
    assert.equal("relaycastApiKey" in resolved.body, false);
    assert.deepEqual(resolved.body.urls, {
      relaycastUrl: "https://cast.selfhosted.example",
      relaygateUrl: "https://gate.selfhosted.example",
    });
    assert.equal(resolved.body.workspaceId, fx.workspaceId);
    assert.equal(resolved.body.relaycastWorkspaceId, "rc-first");
    assert.equal(JSON.stringify(resolved.body).includes("rk_live_"), false);
  }
  // A plain member, and a token bound to the other workspace, get no key either.
  const member = await addMember(fx, "gate-member@example.test");
  const asMember = await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: member.token });
  assert.equal(asMember.status, 200);
  assert.equal("relaycastApiKey" in asMember.body, false);
  const boundToOther = await fx.signIn(fx.userId, fx.otherWorkspaceId);
  const other = await jsonRequest(fx.origin, resolvePath(fx.otherWorkspaceId), { token: boundToOther });
  assert.equal(other.status, 200);
  assert.equal(JSON.stringify(other.body).includes("rk_live_"), false);
  // No key left, so no disclosure was audited; each resolve is audited as withheld.
  assert.equal((await resolveAudits(fx.database)).length, 0);
  const withheld = (await fx.database.query<Record<string, unknown>>(
    "SELECT * FROM admin_audit_events WHERE action = 'workspace.relaycast_key.withheld' ORDER BY created_at",
  )).rows;
  assert.equal(withheld.length, 4);
  assert.equal(withheld[0]!.actor_id, fx.userId);
  assert.equal(withheld[0]!.workspace_id, fx.workspaceId);
  assert.match(String(withheld[0]!.target), /^session:[0-9a-f-]{36}$/);
  assert.equal(JSON.stringify(withheld).includes("rk_live_"), false);
});

test("resolve: gate-only keeps every refusal", async (t) => {
  const fx = await harness(t, { config: { relaygatePublicUrl: "https://gate.selfhosted.example" } });
  const lowScope = await fx.signIn(fx.userId);
  await dropCliAuth(fx.database, lowScope);
  assert.equal((await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: lowScope })).status, 403);
  assert.equal((await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: fx.config.internalServiceToken! })).status, 403);
  assert.equal((await jsonRequest(fx.origin, resolvePath(fx.workspaceId), { token: fx.config.bootstrapToken })).status, 401);
  assert.equal((await jsonRequest(fx.origin, resolvePath(fx.otherWorkspaceId), { token: fx.accessToken })).status, 404);
});

// ---- POST /messaging/identity/credential on gate-only installs ---------------

async function credentialWithheldAudits(database: Database) {
  return (await database.query<Record<string, unknown>>(
    "SELECT * FROM admin_audit_events WHERE action = 'workspace.person_credential.withheld' ORDER BY created_at",
  )).rows;
}

test("person credential: without SELFHOST_RELAYGATE_PUBLIC_URL the token is still issued", async (t) => {
  const fx = await harness(t);
  const credential = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(credential.status, 200);
  assert.equal(credential.body.identity.token, "ar_ag_1");
  assert.equal(fx.state.registerCalls, 1);
  assert.equal((await credentialWithheldAudits(fx.database)).length, 0);
});

test("person credential: gate-only issues no Relaycast token", async (t) => {
  const fx = await harness(t, { config: { relaygatePublicUrl: "https://gate.selfhosted.example" } });
  const cookie = `agent_relay_session=${fx.accessToken}`;
  for (const [cloud, auth] of [
    [false, { token: fx.accessToken }],
    [true, { cookie }],
  ] as const) {
    const withheld = await jsonRequest(fx.origin, credentialPath(fx.workspaceId, cloud), { method: "POST", body: {}, ...auth });
    assert.equal(withheld.status, 403);
    assert.equal(withheld.body.code, "gate_only");
    assert.equal(typeof withheld.body.error, "string");
    assert.deepEqual(withheld.body.urls, {
      relaycastUrl: "https://cast.selfhosted.example",
      relaygateUrl: "https://gate.selfhosted.example",
    });
    assert.equal("identity" in withheld.body, false);
    assert.equal(JSON.stringify(withheld.body).includes("ar_ag_"), false);
  }
  // No person identity was registered on Relaycast or stored here.
  assert.equal(fx.state.registerCalls, 0);
  assert.equal((await fx.database.query("SELECT id FROM person_identities")).rows.length, 0);
  const audits = await credentialWithheldAudits(fx.database);
  assert.equal(audits.length, 2);
  for (const audit of audits) {
    assert.equal(audit.actor_id, fx.userId);
    assert.equal(audit.workspace_id, fx.workspaceId);
    assert.match(String(audit.target), /^session:[0-9a-f-]{36}$/);
  }
  assert.equal(JSON.stringify(audits).includes("ar_ag_"), false);

  // Every earlier refusal still answers first, and none of them is audited as withheld.
  const agentToken = await new ApiTokenStore(fx.database).create({
    workspaceId: fx.workspaceId,
    organizationId: fx.orgId,
    label: "agent",
    purpose: "agent-runtime",
    expiryDays: 1,
    neverExpires: undefined,
    actor: { kind: "user", userId: fx.userId },
  });
  const agent = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: agentToken.accessToken });
  assert.equal(agent.status, 403);
  assert.notEqual(agent.body.code, "gate_only");
  const service = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: fx.config.internalServiceToken! });
  assert.equal(service.status, 403);
  assert.notEqual(service.body.code, "gate_only");
  const lowScope = await fx.signIn(fx.userId);
  await dropCliAuth(fx.database, lowScope);
  const scoped = await jsonRequest(fx.origin, credentialPath(fx.workspaceId), { method: "POST", token: lowScope });
  assert.equal(scoped.status, 403);
  assert.equal(scoped.body.code, "forbidden");
  const foreign = await jsonRequest(fx.origin, credentialPath(fx.otherWorkspaceId), { method: "POST", token: fx.accessToken });
  assert.equal(foreign.status, 404);
  const evil = await jsonRequest(fx.origin, credentialPath(fx.workspaceId, true), {
    method: "POST",
    cookie,
    origin: "https://evil.internal.example",
    contentType: "text/plain",
    rawBody: "{}",
  });
  assert.equal(evil.status, 403);
  assert.equal(evil.body.code, "csrf_rejected");
  assert.equal((await credentialWithheldAudits(fx.database)).length, 2);
  assert.equal(fx.state.registerCalls, 0);

  // Reads are unchanged: the directory answers, and a thread has no identity yet.
  const people = await jsonRequest(fx.origin, `/api/v1/workspaces/${fx.workspaceId}/messaging/people`, { token: fx.accessToken });
  assert.equal(people.status, 200);
  assert.deepEqual(people.body.people, []);
  const thread = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), { token: fx.accessToken });
  assert.equal(thread.status, 200);
  assert.equal(thread.body.you, null);
  assert.deepEqual(thread.body.messages, []);
  assert.equal(fx.state.registerCalls, 0);
});

// ---- server-side person identity names on gate-only installs -----------------

async function storedPersonName(database: Database, userId: string): Promise<string | undefined> {
  const rows = await database.query<{ agent_name: string }>(
    "SELECT agent_name FROM person_identities WHERE user_id = $1",
    [userId],
  );
  return rows.rows[0]?.agent_name;
}

test("person identity: a default install registers the unprefixed name", async (t) => {
  const fx = await harness(t);
  const send = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST",
    token: fx.accessToken,
    body: { text: "hello", clientMessageId: "default-name-1" },
  });
  assert.equal(send.status, 201);
  assert.deepEqual(fx.state.registerNames, ["owner"]);
  assert.equal(await storedPersonName(fx.database, fx.userId), "owner");
  assert.equal(fx.state.messages.at(-1)?.sender, "owner");
});

test("person identity: gate-only registers a control- name for a conversation send", async (t) => {
  const fx = await harness(t, { config: { relaygatePublicUrl: "https://gate.selfhosted.example" } });
  const send = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST",
    token: fx.accessToken,
    body: { text: "hello", clientMessageId: "gate-name-1" },
  });
  assert.equal(send.status, 201);
  assert.equal(fx.state.registerCalls, 1);
  assert.deepEqual(fx.state.registerNames, ["control-owner"]);
  assert.equal(await storedPersonName(fx.database, fx.userId), "control-owner");
  assert.equal(fx.state.messages.at(-1)?.sender, "control-owner");
  const thread = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), { token: fx.accessToken });
  assert.equal(thread.status, 200);
  assert.equal(thread.body.you, "control-owner");
});

test("person identity: gate-only reuses an existing unprefixed identity as stored", async (t) => {
  const fx = await harness(t, { config: { relaygatePublicUrl: "https://gate.selfhosted.example" } });
  seed(fx.state, "owner", "ag_owner_existing", "at_owner_existing");
  await fx.database.query(
    `INSERT INTO person_identities
       (id, workspace_id, user_id, agent_name, agent_remote_id, token_ciphertext, relaycast_workspace_id)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [
      randomUUID(),
      fx.workspaceId,
      fx.userId,
      "owner",
      "ag_owner_existing",
      encryptSecret("at_owner_existing", fx.config.encryptionKeyring.active),
      "rc-first",
    ],
  );
  const send = await jsonRequest(fx.origin, threadPath(fx.workspaceId, "helper"), {
    method: "POST",
    token: fx.accessToken,
    body: { text: "hello", clientMessageId: "gate-existing-1" },
  });
  assert.equal(send.status, 201);
  assert.equal(fx.state.registerCalls, 0);
  assert.deepEqual(fx.state.registerNames, []);
  assert.equal(await storedPersonName(fx.database, fx.userId), "owner");
  assert.equal(fx.state.messages.at(-1)?.sender, "owner");
  assert.deepEqual(fx.state.dmTokens, ["at_owner_existing"]);
});
