import { claudeSigner, toolUseId } from "./support/claude-signer.js";
import assert from "node:assert/strict";
import { enableWorkspaceLeaderSelf } from "./support/workspace-leader-rollout.js";
import { hashSecret } from "../src/crypto.js";
import { createHash, randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { SqlExecutor } from "../src/database.js";
import { desktopCallContext } from "../src/mcp/desktop-call.js";
import { bindDesktopSession } from "../src/messaging/desktop-identities.js";
import { copilotDesktopSetup, desktopSecret, identitiesPath, installationId, MCP_PATH, tokensPath } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";

async function fixture(t: TestContext, provider = false, withSender = true, approvalsPageEnabled = false, multi = false) {
  const env = await copilotDesktopSetup(t, {}, undefined, { approvalsPageEnabled }, undefined, multi ? "multi" : "single");
  const parent = await env.desktopSignIn({ hostName: "sf-mini" });
  const sourceId = randomUUID();
  const sid = randomUUID();
  const owned = { source: "relay-desktop", owner_hash: createHash("sha256").update(env.ownerId).digest("hex") };
  const original = env.world.addAgent("codex-original", { ...owned });
  const current = env.world.addAgent("codex-current", { ...owned, alias_of: original.name });
  original.metadata.renamed_to = current.name;
  env.world.addAgent("peer");
  env.world.addAgent("other-peer");
  const identity = (agent: typeof original, kind: "codex" | "codex_sender" | "copilot", id = sid) => ({
    name: agent.name, address: `${agent.name}@cloud-${agent.id}`, agent_id: agent.id, token: agent.token,
    native_session: { kind, id },
  });
  const sync = (identities = [identity(original, "codex"), identity(current, "codex_sender")]) =>
    request(env.origin, identitiesPath(env.workspaceId), {
      method: "PUT", token: parent.accessToken, body: { source_id: sourceId, identities },
    });
  const synced = await sync(withSender ? undefined : [identity(original, "codex")]);
  assert.equal(synced.status, 200, synced.raw);
  assert.equal(synced.body.synced, withSender ? 2 : 1);
  if (multi) {
    await env.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Second tenant')", [randomUUID()]);
  }
  let bearer = parent.accessToken;
  if (provider) {
    bearer = desktopSecret();
    const registered = await request(env.origin, tokensPath(env.workspaceId), {
      method: "POST", token: parent.accessToken,
      body: { provider: "codex", installationId: installationId(), accessToken: bearer },
    });
    assert.equal(registered.status, 201, registered.raw);
  }
  const call = async (name: string, args: Record<string, unknown> = {}, threadId = sid, token = bearer) => {
    const response = await fetch(`${env.origin}${MCP_PATH}`, {
      method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json",
        accept: "application/json, text/event-stream", ...(provider ? {} : { "X-Agent-Relay-Desktop": "1" }) },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name, arguments: args, _meta: { threadId } } }),
    });
    const body = await response.json() as Record<string, any>;
    assert.equal(response.status, 200, JSON.stringify(body));
    return body.result as Record<string, any>;
  };
  return { env, parent, sourceId, sid, original, current, identity, sync, call, owned };
}

function value(result: Record<string, any>): Record<string, any> {
  assert.notEqual(result.isError, true, JSON.stringify(result));
  return result.structuredContent;
}
function error(result: Record<string, any>): string {
  assert.equal(result.isError, true, JSON.stringify(result));
  return result.content[0].text;
}

async function spawnedFixture(t: TestContext, provider=true) {
  const f = await fixture(t, provider, false, true);
  const node = "node_worker";
  const worker = f.env.world.addAgent("spawned-worker");
  const thread = randomUUID();
  const scoped = { ...f.identity(worker, "codex", thread), spawn_node_id: node };
  let tokenProofs = 0;
  const handle = f.env.world.handle;
  f.env.world.handle = async (...args) => {
    const [method, path, , token] = args;
    const result = await handle(...args);
    if (method !== "GET" || !result || result.status !== 200) return result;
    const body = result.body as { ok: boolean; data: Record<string, unknown> };
    if (path === "/v1/agent" && token === worker.token) {
      tokenProofs++;
      return { ...result, body: { ...body, data: { ...body.data, workspace_id: "rw_primary" } } };
    }
    if (path === `/v1/agents/${worker.name}`) {
      return { ...result, body: { ...body, data: { ...body.data, origin_node_id: node } } };
    }
    return result;
  };
  const ordinary = f.identity(f.original, "codex");
  const unclaimed = await f.sync([ordinary, scoped]);
  assert.equal(unclaimed.body.synced, 1);
  assert.deepEqual(unclaimed.body.skipped, [{ agent_id: worker.id, reason: "not_owned" }]);
  const claimId = randomUUID();
  await f.env.database.query(`INSERT INTO fleet_node_owners
    (id, workspace_id, organization_id, relaycast_workspace_id, node_id, node_name, user_id)
    SELECT $1, id, organization_id, relaycast_workspace_id, $2, 'test-node', $3 FROM workspaces WHERE id=$4`,
  [claimId, node, f.env.ownerId, f.env.workspaceId]);
  assert.equal((await f.sync([ordinary, scoped])).body.synced, 2);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE agent_remote_id=$1", [worker.id])).rows.length, 0);

  return { ...f, worker, thread, claimId, scoped, ordinary, tokenProofs: () => tokenProofs };
}

test("a revoked Desktop sign-in cannot restore a worker after remote verification", async t => {
  const f = await spawnedFixture(t);
  const handle = f.env.world.handle;
  let revoked = false;
  f.env.world.handle = async (...params) => {
    const response = await handle(...params);
    if (!revoked && params[1] === "/v1/agent" && params[3] === f.worker.token) {
      revoked = true;
      await f.env.database.query("UPDATE token_sessions SET revoked_at=now() WHERE user_id=$1", [f.env.ownerId]);
      await f.env.database.query("DELETE FROM spawned_desktop_actors WHERE node_claim_id=$1", [f.claimId]);
    }
    return response;
  };
  const result = await f.sync([f.ordinary, f.scoped]);
  assert.equal(revoked, true);
  assert.equal(result.status, 401, result.raw);
  assert.deepEqual((await f.env.database.query("SELECT agent_id FROM spawned_desktop_actors")).rows, []);
});

const args = { question: "Which branch?", severity: "blocking", idempotency_key: "spawned-branch" };

test("losing the node claim during the quota wait prevents a worker question", async t => {
  const f = await spawnedFixture(t);
  const db = f.env.database;
  const transaction = db.transaction.bind(db);
  let released = false;
  db.transaction = <T>(run: (tx: SqlExecutor) => Promise<T>) => transaction(tx => run({
    exec: sql => tx.exec(sql),
    query: async <R extends Record<string, unknown>>(sql: string, parameters?: unknown[]) => {
      const result = await tx.query<R>(sql, parameters);
      if (!released && sql.includes("SELECT workspace_id FROM human_inbox_quota_locks")) {
        released = true;
        await tx.query("DELETE FROM fleet_node_owners WHERE id=$1", [f.claimId]);
      }
      return result;
    },
  }));
  try {
    const response = await f.call("ask_owner_question", args, f.thread);
    assert.equal(released, true);
    assert.match(error(response), /No current workspace owner/);
    assert.deepEqual((await db.query("SELECT id FROM human_inbox_questions")).rows, []);
  } finally {
    db.transaction = transaction;
  }
});

test("a native spawned Codex agent can ask and reply only while its node claim is live", async t => {
  const f = await spawnedFixture(t);
  const { worker, thread, claimId } = f;
  const question = value(await f.call("ask_owner_question", args, thread));
  assert.equal(question.requester.agent_id, worker.id);
  assert.equal(question.severity, "blocking");
  assert.equal(value(await f.call("get_owner_question", { request_id: question.request_id }, thread)).request_id, question.request_id);
  assert.match(error(await f.call("ask_owner_question", args, randomUUID())), /not synced/);
  assert.match(error(await f.call("set_relay_agent_card", { skills: [], description: "refuse" }, thread)), /not synced/);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "refuse",
    owner_approval: { actions: [{ class: "merge", target: "acme/repo#1" }] } }, thread)), /cannot relay owner approvals/);
  const parent = f.env.world.sendAs("peer", worker.name, "Ready?");
  const sent = value(await f.call("send_relay_message", { to: "peer", text: "Ready", reply_to: parent.message.id }, thread));
  assert.equal(sent.from, worker.name);
  assert.equal(sent.conversation_id, parent.conversation_id);
  await f.env.database.query("DELETE FROM fleet_node_owners WHERE id=$1", [claimId]);
  assert.match(error(await f.call("ask_owner_question", args, thread)), /not synced/);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "refuse" }, thread)), /not synced/);
});

test("a spawned Codex agent can cancel only its own pending questions while its claim is live", async t => {
  const f = await spawnedFixture(t);
  const request = async (key: string, thread = f.thread) => value(await f.call("ask_owner_question", {
    ...args, idempotency_key: key,
  }, thread)).request_id as string;
  const ownQuestion = await request("cancel-own");
  const otherQuestion = await request("cancel-other", f.sid);
  const cancel = (request_id: string) => f.call("cancel_owner_request", { request_id }, f.thread);
  assert.match(error(await cancel(otherQuestion)), /not_found/);
  assert.equal(value(await cancel(ownQuestion)).status, "cancelled");
  assert.equal(value(await f.call("get_owner_question", { request_id: ownQuestion }, f.thread)).status, "cancelled");
  const proofs = f.tokenProofs();
  assert.match(error(await cancel("apq_1234ABCD")), /not_found/);
  assert.equal(f.tokenProofs(), proofs+1, "approval lookup proves the worker once before its transaction");

  const pending = await request("cancel-after-release");
  await f.env.database.query("DELETE FROM fleet_node_owners WHERE id=$1", [f.claimId]);
  assert.match(error(await cancel(pending)), /Request not found/);
  const state = await f.env.database.query("SELECT cancelled_at FROM human_inbox_questions WHERE id=$1", [pending]);
  assert.deepEqual(state.rows, [{ cancelled_at: null }]);
});

test("a scoped Codex worker joins, requests, polls and cancels only its own approvals", async t => {
  const f=await spawnedFixture(t);
  await f.env.database.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES ($1,true) ON CONFLICT(workspace_id) DO UPDATE SET delegation_enabled=true",[f.env.workspaceId]);
  const actions=[{class:"config_change",target:`${f.worker.id}:approval_demo=noop`}];
  const ask=(key:string,thread=f.thread)=>f.call("request_owner_approval",{actions,note:"TEST ONLY: no action will be taken",idempotency_key:key},thread);
  const joined=value(await f.call("join_relay",{},f.thread));
  assert.equal(joined.name,f.worker.name); assert.equal(joined.linked,"desktop");
  assert.equal(value(await f.call("relay_status",{},f.thread)).address,joined.address);
  const own=value(await ask("own-approval"));
  assert.equal(own.requester.agent_id,f.worker.id); assert.equal(own.status,"pending"); assert.equal(own.approval_id,null);
  assert.equal(JSON.stringify(own).includes(f.worker.token),false);
  for (const as of [f.original.name,f.worker.name]) {
    assert.match(error(await f.call("request_owner_approval",{actions,as},f.thread)),/not synced/);
  }
  assert.equal(value(await ask("own-approval")).request_id,own.request_id);
  // Main also supports self-redemption for ordinary clients. A scoped
  // worker must be rejected before even reading its own pending request.
  assert.match(error(await f.call("redeem_owner_approval", {
    request_id: own.request_id, action: actions[0],
  }, f.thread)), /No approval request/);
  const foreign=value(await ask("ordinary-approval",f.sid));
  assert.match(error(await f.call("get_owner_approval_request",{request_id:foreign.request_id},f.thread)),/No approval request/);
  assert.match(error(await f.call("cancel_owner_request",{request_id:foreign.request_id},f.thread)),/not_found/);
  assert.equal(value(await f.call("get_owner_approval_request",{request_id:own.request_id},f.thread)).status,"pending");
  assert.equal(value(await f.call("cancel_owner_request",{request_id:own.request_id},f.thread)).status,"cancelled");
  assert.equal(value(await f.call("get_owner_approval_request",{request_id:own.request_id},f.thread)).status,"cancelled");
  assert.match(error(await f.call("cancel_owner_request",{request_id:own.request_id},f.thread)),/already_decided/);
  const pending=value(await ask("released-approval"));
  await f.env.database.query("DELETE FROM fleet_node_owners WHERE id=$1",[f.claimId]);
  assert.match(error(await ask("released-approval")),/not synced/);
  assert.match(error(await f.call("get_owner_approval_request",{request_id:pending.request_id},f.thread)),/No approval request/);
  assert.match(error(await f.call("cancel_owner_request",{request_id:pending.request_id},f.thread)),/Request not found/);
  assert.deepEqual((await f.env.database.query("SELECT cancelled_at FROM delegation_approval_requests WHERE id=$1",[pending.request_id])).rows,[{cancelled_at:null}]);
  assert.deepEqual((await f.env.database.query("SELECT id FROM delegation_approvals")).rows,[]);
});

for(const change of ["claim","source","credential","journal"] as const) test(`a changed ${change} after quota acquisition prevents a scoped approval insert`,async t=>{
  const f=await spawnedFixture(t);
  await f.env.database.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES ($1,true) ON CONFLICT(workspace_id) DO UPDATE SET delegation_enabled=true",[f.env.workspaceId]);
  const database=f.env.database, transaction=database.transaction.bind(database);
  let changed=false;
  database.transaction=<T>(run:(tx:SqlExecutor)=>Promise<T>)=>transaction(tx=>run({exec:sql=>tx.exec(sql),query:async <R extends Record<string,unknown>>(sql:string,parameters?:unknown[])=>{
    const result=await tx.query<R>(sql,parameters);
    if(!changed && sql.includes("SELECT workspace_id FROM human_inbox_quota_locks")) {
      changed=true;
      if(change==="journal") await recordWorkerLaunch(tx, f, "codex", randomUUID());
      if(change==="claim") await tx.query("DELETE FROM fleet_node_owners WHERE id=$1",[f.claimId]);
      if(change==="source") await tx.query("UPDATE spawned_desktop_actors SET source_id=$2 WHERE node_claim_id=$1",[f.claimId,randomUUID()]);
      if(change==="credential") await tx.query("UPDATE token_sessions SET access_token_hash=$2 WHERE workspace_id=$1 AND id IN (SELECT token_session_id FROM desktop_mcp_credentials WHERE provider='codex')",[f.env.workspaceId,hashSecret("rotated-fixture-token")]);
    }
    return result;
  }}));
  try {
    const response=await f.call("request_owner_approval",{actions:[{class:"merge",target:"acme/repo#1"}],idempotency_key:"changed-custody"},f.thread);
    assert.equal(changed,true); assert.match(error(response),/requester_unavailable/);
    assert.deepEqual((await database.query("SELECT id FROM delegation_approval_requests")).rows,[]);
  } finally {database.transaction=transaction;}
});

test("a spawned Codex owner question refuses explicit sender selection", async t => {
  const f = await spawnedFixture(t);
  const proofs = f.tokenProofs();
  for (const as of [f.original.name, f.worker.name]) {
    assert.match(error(await f.call("ask_owner_question", { ...args, as }, f.thread)), /not synced/);
  }
  assert.equal(f.tokenProofs(), proofs);
  assert.deepEqual((await f.env.database.query("SELECT id FROM human_inbox_questions")).rows, []);
  assert.equal(value(await f.call("ask_owner_question", args, f.thread)).requester.agent_id, f.worker.id);
});

test("credential changes clear spawned Codex bindings in a retained sign-in", async t => {
  const f = await spawnedFixture(t);
  const principal = await f.env.store.authenticateAccessToken(f.parent.accessToken);
  assert.ok(principal);
  assert.equal(value(await f.call("ask_owner_question", args, f.thread)).requester.agent_id, f.worker.id);
  const revoked = await f.env.database.transaction(tx =>
    f.env.store.revokeForCredentialChange(tx, f.env.ownerId, "password_changed", principal.tokenFamilyId));
  assert.equal(revoked.desktopRelayIdentities, 2, "ordinary and spawned Desktop bindings are counted");
  assert.ok(await f.env.store.authenticateAccessToken(f.parent.accessToken), "the sign-in was retained");
  assert.deepEqual((await f.env.database.query("SELECT id FROM fleet_node_owners WHERE id=$1", [f.claimId])).rows,
    [{ id: f.claimId }]);
  assert.deepEqual((await f.env.database.query("SELECT agent_id FROM spawned_desktop_actors WHERE user_id=$1", [f.env.ownerId])).rows, []);
  assert.match(error(await f.call("ask_owner_question", args, f.thread)), /not synced/);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "refuse" }, f.thread)), /not synced/);
  assert.equal((await f.sync([f.ordinary, f.scoped])).body.synced, 2);
  assert.equal(value(await f.call("ask_owner_question", args, f.thread)).requester.agent_id, f.worker.id);
});

async function ordinaryClient(t: TestContext, f: Awaited<ReturnType<typeof fixture>>) {
  const accessToken = await f.env.deviceLogin();
  const client = new Client({ name: "codex-sender-role-test", version: "1.0.0" });
  const transport = new StreamableHTTPClientTransport(new URL(`${f.env.origin}${MCP_PATH}`),
    { requestInit: { headers: { authorization: `Bearer ${accessToken}` } } });
  await client.connect(transport);
  t.after(() => client.close());
  return { client, transport };
}

test("the sender role cannot become an ordinary transport identity or a locked database binding", async t => {
  const f = await fixture(t);
  const handle = f.env.world.handle;
  let senderProofs = 0;
  f.env.world.handle = async (...args) => {
    if (args[0] === "GET" && args[1] === "/v1/agent" && args[3] === f.current.token) senderProofs++;
    return handle(...args);
  };
  const { client } = await ordinaryClient(t, f);
  const joined = await client.callTool({ name: "join_relay", arguments: { desktop_address: f.identity(f.current, "codex_sender").address } });
  assert.match(error(joined), /reserved for its native chat/);
  assert.equal(senderProofs, 0, "ordinary linking must refuse the role before authenticating its token");
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_session_bindings")).rows.length, 0);
  const row = (await f.env.database.query<{ id: string }>("SELECT id FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.current.id])).rows[0]!;
  await assert.rejects(bindDesktopSession(f.env.database, { workspaceId: f.env.workspaceId, userId: f.env.ownerId,
    identityId: row.id, sessionHash: "sender-role-race" }), /reserved for its native chat/);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_session_bindings")).rows.length, 0);
  const original = await client.callTool({ name: "join_relay", arguments: { desktop_address: f.identity(f.original, "codex").address } });
  assert.equal(value(original).address, f.identity(f.original, "codex").address);
});

for (const recovery of ["replace", "leave"] as const) {
  test(`a stale transport link to a sender refuses authority and can ${recovery}`, async t => {
    const f = await fixture(t);
    const { client, transport } = await ordinaryClient(t, f);
    assert.ok(transport.sessionId);
    await f.env.database.query(`INSERT INTO desktop_relay_session_bindings
      (id,workspace_id,user_id,session_hash,desktop_identity_id)
      SELECT $1,workspace_id,user_id,$2,id FROM desktop_relay_identities WHERE agent_remote_id=$3`,
    [randomUUID(), createHash("sha256").update(transport.sessionId).digest("hex"), f.current.id]);
    const before = f.env.world.messages.size;
    for (const name of ["relay_status", "set_relay_agent_card", "send_relay_message"]) {
      const args = name === "set_relay_agent_card" ? { description: "must not change", skills: [] }
        : name === "send_relay_message" ? { to: "peer", text: "must not send" } : {};
      assert.match(error(await client.callTool({ name, arguments: args })), /reserved for its native chat/);
    }
    assert.equal(f.env.world.messages.size, before);
    assert.equal(f.current.metadata.card, undefined);
    if (recovery === "replace") {
      const joined = value(await client.callTool({ name: "join_relay", arguments: { desktop_address: f.identity(f.original, "codex").address } }));
      assert.equal(joined.address, f.identity(f.original, "codex").address);
    } else {
      assert.equal(value(await client.callTool({ name: "leave_relay", arguments: {} })).desktop_agent_unchanged, true);
      assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_session_bindings")).rows.length, 0);
    }
  });
}

for (const fault of ["refused", "503", "network", "lookup", "decrypt", "source"] as const) {
  test(`an optional sender ${fault} failure preserves only verified original conversations`, async t => {
    const f = await fixture(t);
    const old = f.env.world.sendAs("peer", f.original.name, "original request");
    const current = f.env.world.sendAs("peer", f.current.name, "alias request");
    // Even before adoption an invalid/unverified sender must not restore legacy new DMs.
    await f.env.database.query("UPDATE desktop_relay_identities SET codex_sender_required=false");
    const handle = f.env.world.handle;
    f.env.world.handle = async (...args) => {
      const [method, path, , token] = args;
      if (method === "GET" && path === "/v1/agent" && token === f.current.token) {
        if (fault === "network") throw new TypeError("synthetic sender network unavailable");
        if (fault === "refused" || fault === "503") return { status: fault === "refused" ? 401 : 503,
          body: { ok: false, error: { code: "synthetic_sender_failure" } } };
      }
      return handle(...args);
    };
    if (fault === "source") await f.env.database.query("UPDATE desktop_relay_identities SET source_id=$1 WHERE agent_remote_id=$2", [randomUUID(), f.current.id]);
    if (fault === "decrypt") await f.env.database.query("UPDATE desktop_relay_identities SET token_ciphertext='broken' WHERE agent_remote_id=$1", [f.current.id]);
    if (fault === "lookup") {
      const query = f.env.database.query.bind(f.env.database);
      t.mock.method(f.env.database, "query", async <R extends Record<string, unknown>>(sql: string, params?: unknown[]) => {
        if (String(sql).includes("i.native_session_kind = $3") && params?.[2] === "codex_sender") throw new Error("synthetic sender lookup unavailable");
        return query<R>(sql, params);
      });
    }
    const unavailable = ["503", "network", "lookup", "decrypt"].includes(fault);
    const reason = unavailable ? "codex_sender_unverified" : "codex_sender_invalid";
    const before = f.env.world.messages.size;
    assert.match(error(await f.call("send_relay_message", { to: "peer", text: "refuse new" })), unavailable ? /Retry shortly/ : /could not verify/);
    assert.match(error(await f.call("send_relay_message", { to: "peer", text: "refuse alias", reply_to: current.message.id })), /must belong/);
    assert.match(error(await f.call("send_relay_message", { to: "other-peer", text: "wrong peer", reply_to: old.message.id })), /must belong/);
    assert.equal(f.env.world.messages.size, before);
    const status = value(await f.call("relay_status"));
    assert.equal(status.address, f.identity(f.original, "codex").address);
    assert.equal(status.dm_sender_ready, false);
    assert.equal(status.codex_sender_reason, reason);
    assert.equal(value(await f.call("join_relay", { desktop_address: status.address })).dm_sender_ready, false);
    assert.match(error(await f.call("read_relay_conversation", { agent: "peer", conversation_id: current.conversation_id })), /must belong/);
    const history = value(await f.call("read_relay_conversation", { agent: "peer", conversation_id: old.conversation_id }));
    assert.equal(history.you, f.original.name);
    const reply = value(await f.call("send_relay_message", { to: "peer", text: "verified original", reply_to: old.message.id }));
    assert.equal(reply.from, f.original.name);
    assert.equal(reply.conversation_id, old.conversation_id);
    assert.equal(f.env.world.messages.get(reply.message_id)!.thread_id, old.message.id);
    const receipt = value(await f.call("get_relay_message_status", { message_id: reply.message_id }));
    assert.equal(receipt.you, f.original.name);
    for (const token of [f.original.token, f.current.token]) {
      assert.equal(JSON.stringify([reply, status, history, receipt]).includes(token), false);
    }
  });
}

test("a canonical verification outage still refuses before optional sender lookup or delivery", async t => {
  const f = await fixture(t);
  const parent = f.env.world.sendAs("peer", f.original.name, "canonical request");
  const before = f.env.world.messages.size;
  const handle = f.env.world.handle;
  const verified: string[] = [];
  f.env.world.handle = async (...args) => {
    const [method, path, , token] = args;
    if (method === "GET" && path === "/v1/agent") {
      verified.push(token);
      if (token === f.original.token) return { status: 503, body: { ok: false, error: { code: "synthetic_canonical_outage" } } };
    }
    return handle(...args);
  };
  assert.match(error(await f.call("relay_status")), /cannot verify/);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "must refuse", reply_to: parent.message.id })), /cannot verify/);
  assert.equal(f.env.world.messages.size, before);
  assert.ok(verified.length >= 2);
  assert.ok(verified.every(token => token === f.original.token));
});

test("an older Desktop can send as its verified original before sender-role adoption", async t => {
  const f = await fixture(t, false, false);
  const info = t.mock.method(console, "info", () => {});
  const sent = value(await f.call("send_relay_message", { to: "peer", text: "legacy compatible" }));
  assert.equal(sent.from, f.original.name);
  const status = value(await f.call("relay_status"));
  assert.equal(status.dm_sender_ready, true);
  assert.equal(status.codex_sender_reason, "legacy_original");
  const trace = info.mock.calls.find(call => call.arguments[0] === "[selfhost-mcp] relay DM sender");
  assert.equal((trace?.arguments[1] as Record<string, unknown>)?.codexSender, "legacy_original");
  assert.equal((await f.env.database.query("SELECT 1 FROM hosted_relay_participants")).rows.length, 0);
});

test("sender adoption survives omission and token rotation on the canonical registration", async t => {
  const f = await fixture(t);
  const stored = () => f.env.database.query<{ id: string; codex_sender_required: boolean }>(
    "SELECT id, codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id]);
  const adopted = (await stored()).rows[0]!;
  assert.equal(adopted.codex_sender_required, true);
  f.env.world.rotateToken(f.original.name);
  assert.equal((await f.sync([f.identity(f.original, "codex")])).status, 200);
  assert.deepEqual((await stored()).rows[0], adopted);
  const parent = f.env.world.sendAs("peer", f.original.name, "original parent");
  const writes = f.env.world.messages.size;
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "no downgrade" })), /not synced/);
  assert.equal(f.env.world.messages.size, writes);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "authorized", reply_to: parent.message.id })).from, f.original.name);
});

test("a transient canonical verification outage preserves the adopted registration and latch", async t => {
  const f = await fixture(t);
  const before = (await f.env.database.query<{ id: string; codex_sender_required: boolean }>(
    "SELECT id,codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!;
  assert.equal(before.codex_sender_required, true);
  f.env.world.failNext("GET", "/v1/agent", 503);
  assert.equal((await f.sync()).status, 503);
  assert.deepEqual((await f.env.database.query(
    "SELECT id,codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0], before);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.current.id])).rows.length, 1);
  assert.equal((await f.sync([f.identity(f.original, "codex")])).status, 200);
  const writes = f.env.world.messages.size;
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "outage must not reset adoption" })), /not synced/);
  assert.equal(f.env.world.messages.size, writes);
});

test("definite canonical refusal ends the persisted registration; same-actor legacy re-admission needs fresh credential proof", async t => {
  const f = await fixture(t);
  const before = (await f.env.database.query<{ id: string; codex_sender_required: boolean }>(
    "SELECT id,codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!;
  assert.equal(before.codex_sender_required, true);
  await bindDesktopSession(f.env.database, { workspaceId: f.env.workspaceId, userId: f.env.ownerId,
    identityId: before.id, sessionHash: "adopted-before-refusal" });
  const stale = f.identity(f.original, "codex");
  f.env.world.rotateToken(f.original.name);
  const refused = await f.sync([stale, f.identity(f.current, "codex_sender")]);
  assert.equal(refused.status, 200, refused.raw);
  assert.equal(refused.body.synced, 0);
  assert.deepEqual(refused.body.skipped.map((row: { reason: string }) => row.reason), ["unverified", "invalid_codex_sender"]);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities")).rows.length, 0);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_session_bindings")).rows.length, 0);
  const writes = f.env.world.messages.size;
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "no registration" })), /not synced/);
  assert.equal((await f.sync([stale])).body.synced, 0, "a rejected credential cannot recreate the row");
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "stale proof still refused" })), /not synced/);
  assert.equal(f.env.world.messages.size, writes);
  const readmitted = await f.sync([f.identity(f.original, "codex")]);
  assert.equal(readmitted.status, 200, readmitted.raw);
  assert.equal(readmitted.body.synced, 1);
  const after = (await f.env.database.query<{ id: string; codex_sender_required: boolean; agent_remote_id: string; source_id: string; native_session_id: string }>(
    "SELECT id,codex_sender_required,agent_remote_id,source_id,native_session_id FROM desktop_relay_identities")).rows[0]!;
  assert.notEqual(after.id, before.id);
  assert.equal(after.agent_remote_id, f.original.id);
  assert.equal(after.source_id, f.sourceId);
  assert.equal(after.native_session_id, f.sid);
  assert.equal(after.codex_sender_required, false);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_session_bindings")).rows.length, 0);
  assert.equal(value(await f.call("relay_status")).codex_sender_reason, "legacy_original");
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "freshly verified registration" })).from, f.original.name);
});

test("a rejected sender attempt adopts only its admitted canonical native thread", async t => {
  const f = await fixture(t, false, false);
  const otherSid = randomUUID();
  const other = f.env.world.addAgent("other-original", { ...f.owned, renamed_to: "future-alias" });
  const response = await f.sync([f.identity(f.original, "codex"), f.identity(other, "codex", otherSid),
    { ...f.identity(f.current, "codex_sender"), token: "at_refused_sender_token" }]);
  assert.equal(response.status, 200, response.raw);
  assert.equal(response.body.synced, 2);
  assert.deepEqual(response.body.skipped, [{ agent_id: f.current.id, reason: "unverified" }]);
  const rows = await f.env.database.query<{ agent_remote_id: string; codex_sender_required: boolean }>(
    "SELECT agent_remote_id, codex_sender_required FROM desktop_relay_identities ORDER BY agent_remote_id");
  assert.equal(rows.rows.find(row => row.agent_remote_id === f.original.id)!.codex_sender_required, true);
  assert.equal(rows.rows.find(row => row.agent_remote_id === other.id)!.codex_sender_required, false);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "attempt adopted" })), /not synced/);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "other remains legacy" }, otherSid)).from, other.name);
});

test("adoption resets when the canonical row changes native thread or native kind", async t => {
  const f = await fixture(t);
  const newSid = randomUUID();
  assert.equal((await f.sync([f.identity(f.original, "codex", newSid)])).status, 200);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "new thread legacy" }, newSid)).from, f.original.name);
  assert.equal((await f.sync([f.identity(f.original, "codex", newSid), f.identity(f.current, "codex_sender", newSid)])).status, 200);
  assert.equal((await f.env.database.query("SELECT codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!.codex_sender_required, true);
  assert.equal((await f.sync([f.identity(f.original, "copilot", newSid)])).status, 200);
  assert.equal((await f.env.database.query("SELECT codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!.codex_sender_required, false);
});

test("a replacement canonical actor starts separate adoption state", async t => {
  const f = await fixture(t);
  const previous = (await f.env.database.query<{ id: string; codex_sender_required: boolean }>(
    "SELECT id,codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!;
  assert.equal(previous.codex_sender_required, true);
  const replacement = f.env.world.addAgent("replacement-registration", { ...f.owned, renamed_to: f.current.name });
  assert.equal((await f.sync([f.identity(replacement, "codex")])).status, 200);
  const row = (await f.env.database.query<{ id: string; codex_sender_required: boolean }>(
    "SELECT id,codex_sender_required FROM desktop_relay_identities WHERE agent_remote_id=$1", [replacement.id])).rows[0]!;
  assert.notEqual(row.id, previous.id);
  assert.equal(row.codex_sender_required, false);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE id=$1", [previous.id])).rows.length, 0);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "new immutable actor" })).from, replacement.name);
});

type ConcurrentTransition = "adopt" | "sender" | "replace" | "rotate" | "foreign_pair" | "foreign_canonical" | "recheck_outage";
async function concurrentFixture(t: TestContext, transition: ConcurrentTransition) {
  const f = await fixture(t, false, false);
  const parent = f.env.world.sendAs("peer", f.original.name, "original proof must remain scoped");
  const query = f.env.database.query.bind(f.env.database);
  let transitioned = false;
  t.mock.method(f.env.database, "query", async <R extends Record<string, unknown>>(sql: string, params?: unknown[]) => {
    if (transition === "recheck_outage" && sql.includes("AS has_sender")) throw new Error("synthetic recheck unavailable");
    const result = await query<R>(sql, params);
    if (!transitioned && sql.includes("i.native_session_kind = $3") && params?.[2] === "codex_sender") {
      transitioned = true;
      assert.equal(result.rows.length, 0);
      if (transition === "adopt" || transition === "sender") {
        const synced = await f.sync([f.identity(f.original, "codex"), { ...f.identity(f.current, "codex_sender"),
          ...(transition === "adopt" ? { token: "at_rejected_concurrent_sender" } : {}) }]);
        assert.equal(synced.status, 200, synced.raw);
        if (transition === "adopt") assert.equal(synced.body.skipped[0].reason, "unverified");
      } else if (transition === "rotate") {
        f.env.world.rotateToken(f.original.name);
        assert.equal((await f.sync([f.identity(f.original, "codex")])).status, 200);
      } else if (transition !== "recheck_outage") {
        const replacement = f.env.world.addAgent("concurrent-registration", { ...f.owned, renamed_to: f.current.name });
        if (transition === "replace") {
          assert.equal((await f.sync([f.identity(replacement, "codex")])).status, 200);
        } else {
          const identities = [f.identity(replacement, "codex")];
          if (transition === "foreign_pair") {
            const alias = f.env.world.addAgent("foreign-source-sender", { ...f.owned, alias_of: replacement.name });
            replacement.metadata.renamed_to = alias.name;
            identities.push(f.identity(alias, "codex_sender"));
          }
          const synced = await request(f.env.origin, identitiesPath(f.env.workspaceId), {
            method: "PUT", token: f.parent.accessToken, body: { source_id: randomUUID(), identities },
          });
          assert.equal(synced.status, 200, synced.raw);
        }
      }
    }
    return result;
  });
  return { ...f, parent, didTransition: () => transitioned };
}

for (const transition of ["adopt", "sender", "replace", "rotate", "foreign_pair", "foreign_canonical", "recheck_outage"] as const) {
  test(`a concurrent ${transition} between original proof and missing sender cannot authorize a legacy new DM`, async t => {
    const f = await concurrentFixture(t, transition);
    const writes = f.env.world.messages.size;
    const sent = await f.call("send_relay_message", { to: "peer", text: "must not use stale legacy proof" });
    assert.equal(f.didTransition(), true);
    assert.match(error(sent), transition === "adopt" ? /not synced/
      : transition === "sender" || transition === "recheck_outage" ? /Retry shortly/ : /desktop identity changed/);
    assert.equal(f.env.world.messages.size, writes);
  });
}

for (const transition of ["replace", "rotate", "foreign_canonical"] as const) {
  for (const operation of ["reply", "history"] as const) {
    test(`a concurrent canonical ${transition} requires fresh proof for ${operation}`, async t => {
      const f = await concurrentFixture(t, transition);
      const writes = f.env.world.messages.size;
      const result = operation === "reply"
        ? await f.call("send_relay_message", { to: "peer", text: "must not reuse contradicted proof", reply_to: f.parent.message.id })
        : await f.call("read_relay_conversation", { agent: "peer", conversation_id: f.parent.conversation_id });
      assert.equal(f.didTransition(), true);
      assert.match(error(result), /desktop identity changed/);
      assert.equal(f.env.world.messages.size, writes);
    });
  }
}

for (const transition of ["sender", "recheck_outage"] as const) {
  for (const operation of ["reply", "history", "status"] as const) {
    test(`a concurrent optional ${transition} preserves verified original ${operation}`, async t => {
      const f = await concurrentFixture(t, transition);
      if (operation === "reply") {
        const sent = value(await f.call("send_relay_message", { to: "peer", text: "original still verified", reply_to: f.parent.message.id }));
        assert.equal(sent.from, f.original.name);
        assert.equal(sent.conversation_id, f.parent.conversation_id);
        assert.equal(f.env.world.messages.get(sent.message_id)!.thread_id, f.parent.message.id);
      } else if (operation === "history") {
        const history = value(await f.call("read_relay_conversation", { agent: "peer", conversation_id: f.parent.conversation_id }));
        assert.equal(history.you, f.original.name);
        assert.equal(history.messages[0].message_id, f.parent.message.id);
      } else {
        const status = value(await f.call("relay_status"));
        assert.equal(status.address, f.identity(f.original, "codex").address);
        assert.equal(status.dm_sender_ready, false);
        assert.equal(status.codex_sender_reason, "codex_sender_unverified");
      }
      assert.equal(f.didTransition(), true);
    });
  }
}

test("a sender whose registration fails verification is skipped without blocking healthy identities", async t => {
  const f = await fixture(t);
  const sid = randomUUID();
  const original = f.env.world.addAgent("refused-original", { ...f.owned });
  const sender = f.env.world.addAgent("otherwise-valid-sender", { ...f.owned });
  const response = await f.sync([f.identity(f.original, "codex"), f.identity(f.current, "codex_sender"),
    { ...f.identity(original, "codex", sid), token: "at_refused_registration" }, f.identity(sender, "codex_sender", sid)]);
  assert.equal(response.status, 200, response.raw);
  assert.equal(response.body.synced, 2);
  assert.deepEqual(response.body.skipped, [
    { agent_id: original.id, reason: "unverified" }, { agent_id: sender.id, reason: "invalid_codex_sender" },
  ]);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE agent_remote_id=$1", [sender.id])).rows.length, 0);
});

test("duplicate sender IDs cannot reject healthy registrations or report a synced ID as skipped", async t => {
  const f = await fixture(t);
  const original = f.identity(f.original, "codex");
  const sender = f.identity(f.current, "codex_sender");
  const response = await f.sync([original, sender, sender]);
  assert.equal(response.status, 200, response.raw);
  assert.deepEqual(response.body.skipped, [{ agent_id: f.current.id, reason: "invalid_codex_sender" }]);
  assert.equal(response.body.synced, 1);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "no duplicate downgrade" })), /not synced/);
  const collision = await f.sync([original, { ...original, native_session: sender.native_session }]);
  assert.equal(collision.status, 200, collision.raw);
  assert.equal(collision.body.synced, 1);
  assert.equal(collision.body.skipped, undefined);
});

for (const provider of [false, true]) {
  test(`native Codex DMs choose the current sender and exact original parent (${provider ? "provider credential" : "Desktop marker"})`, async t => {
    const f = await fixture(t, provider);
    const currentParent = f.env.world.sendAs("peer", f.current.name, "current request");
    const originalParent = f.env.world.sendAs("peer", f.original.name, "original request");
    const current = value(await f.call("send_relay_message", {
      to: "peer", text: "current answer", reply_to: currentParent.message.id,
    }));
    assert.equal(current.from, f.current.name);
    assert.equal(current.from_address, f.identity(f.current, "codex_sender").address);
    assert.equal(current.conversation_id, currentParent.conversation_id);
    assert.equal(f.env.world.messages.get(current.message_id)!.thread_id, currentParent.message.id);
    const original = value(await f.call("send_relay_message", {
      to: "peer", text: "old answer", reply_to: originalParent.message.id,
    }));
    assert.equal(original.from, f.original.name);
    assert.equal(original.from_address, f.identity(f.original, "codex").address);
    assert.equal(original.conversation_id, originalParent.conversation_id);
    assert.equal(f.env.world.messages.get(original.message_id)!.thread_id, originalParent.message.id);
    assert.equal(f.env.world.pending("peer").filter(row => row.message.id === original.message_id).length, 1);
    assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "new DM" })).from, f.current.name);
    const status = value(await f.call("relay_status"));
    assert.equal(status.address, f.identity(f.current, "codex_sender").address);
    assert.equal(status.registration_address, f.identity(f.original, "codex").address);
    assert.equal(status.dm_sender_ready, true);
    assert.equal(value(await f.call("join_relay", { desktop_address: status.address })).address, status.address);
    assert.equal(value(await f.call("join_relay", { desktop_address: status.registration_address })).address, status.address);
    assert.equal(value(await f.call("check_relay_inbox")).address, status.registration_address);
    const card = value(await f.call("set_relay_agent_card", { description: "canonical registration", skills: [] }));
    assert.equal(card.name, f.original.name);
    assert.equal(f.current.metadata.card, undefined);
    assert.equal((await f.env.database.query("SELECT 1 FROM hosted_relay_participants")).rows.length, 0);
    assert.equal(JSON.stringify([current, original, status]).includes(f.current.token), false);
    assert.equal(JSON.stringify([current, original, status]).includes(f.original.token), false);
  });
}

test("missing-sender rollout keeps original-parent replies and informative status without sending new DMs as the forwarding actor", async t => {
  const f = await fixture(t);
  assert.equal((await f.sync([f.identity(f.original, "codex")])).status, 200);
  const originalParent = f.env.world.sendAs("peer", f.original.name, "old request");
  const currentParent = f.env.world.sendAs("peer", f.current.name, "new request");
  const before = f.env.world.messages.size;
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "must refuse" })), /Update Agent Relay Desktop/);
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "must refuse", reply_to: currentParent.message.id })), /must belong to your DM/);
  assert.equal(f.env.world.messages.size, before);
  const status = value(await f.call("relay_status"));
  assert.equal(status.address, f.identity(f.original, "codex").address);
  assert.equal(status.dm_sender_ready, false);
  assert.match(status.guidance, /Update Agent Relay Desktop/);
  assert.equal(value(await f.call("join_relay")).dm_sender_ready, false);
  const reply = value(await f.call("send_relay_message", { to: "peer", text: "allowed", reply_to: originalParent.message.id }));
  assert.equal(reply.from, f.original.name);
  assert.equal(reply.conversation_id, originalParent.conversation_id);
});

test("both DM histories stay participant-authorized and paging pins the conversation selector", async t => {
  const f = await fixture(t);
  const old = f.env.world.sendAs("peer", f.original.name, "older original");
  const recent = f.env.world.sendAs("peer", f.original.name, "newer original");
  const current = f.env.world.sendAs("peer", f.current.name, "current");
  const history = value(await f.call("read_relay_conversation", { agent: "peer" }));
  assert.equal(history.you, f.current.name);
  assert.equal(history.conversation_id, current.conversation_id);
  assert.equal(history.other_conversation_id, old.conversation_id);
  const historical = value(await f.call("read_relay_conversation", {
    agent: "peer", conversation_id: history.other_conversation_id, before: recent.message.id,
  }));
  assert.equal(historical.you, f.original.name);
  assert.deepEqual(historical.messages.map((message: any) => message.message_id), [old.message.id]);
  assert.equal(historical.other_conversation_id, current.conversation_id);
  const sibling = f.env.world.addAgent("unrelated-chat", { ...f.owned });
  const unrelated = f.env.world.sendAs("peer", sibling.name, "private sibling");
  const writes = f.env.world.messages.size;
  for (const args of [
    { to: "other-peer", reply_to: old.message.id },
    { to: "peer", reply_to: unrelated.message.id },
    { to: "peer", reply_to: "999999999999" },
  ]) assert.match(error(await f.call("send_relay_message", { ...args, text: "refused" })), /must belong to your DM/);
  assert.match(error(await f.call("read_relay_conversation", { agent: "peer", conversation_id: unrelated.conversation_id })), /must belong to your DM/);
  assert.match(error(await f.call("read_relay_conversation", { agent: "other-peer", conversation_id: old.conversation_id })), /must belong to your DM/);
  assert.equal(f.env.world.messages.size, writes);
});

test("sender resolution refuses wrong source, native thread, owner, token and alias markers before a write", async t => {
  const f = await fixture(t);
  const send = () => f.call("send_relay_message", { to: "peer", text: "must not write" });
  const before = f.env.world.messages.size;
  assert.match(error(await f.call("send_relay_message", { to: "peer", text: "wrong native thread" }, randomUUID())), /not synced/);
  const duplicateId = randomUUID();
  await f.env.database.query(`INSERT INTO desktop_relay_identities
    (id,workspace_id,organization_id,user_id,source_id,relaycast_workspace_id,agent_name,agent_remote_id,address,token_ciphertext,native_session_kind,native_session_id)
    SELECT $1,workspace_id,organization_id,user_id,$2,relaycast_workspace_id,'duplicate-sender','duplicate-id','duplicate-sender@other',token_ciphertext,native_session_kind,native_session_id
      FROM desktop_relay_identities WHERE agent_remote_id=$3`, [duplicateId, randomUUID(), f.current.id]);
  assert.match(error(await send()), /could not verify/);
  await f.env.database.query("DELETE FROM desktop_relay_identities WHERE id=$1", [duplicateId]);
  f.current.metadata.alias_of = "sibling-registration";
  assert.match(error(await send()), /disagree about the rename/);
  f.current.metadata.alias_of = f.original.name;
  f.original.metadata.renamed_to = "a-different-current-sender";
  assert.match(error(await send()), /disagree about the rename/);
  f.original.metadata.renamed_to = f.current.name;
  f.current.metadata.renamed_to = "another-alias";
  assert.match(error(await send()), /disagree about the rename/);
  delete f.current.metadata.renamed_to;
  await f.env.database.query("UPDATE desktop_relay_identities SET source_id=$1 WHERE agent_remote_id=$2", [randomUUID(), f.current.id]);
  assert.match(error(await send()), /could not verify/);
  await f.env.database.query("UPDATE desktop_relay_identities SET source_id=$1,native_session_id=$2 WHERE agent_remote_id=$3",
    [f.sourceId, randomUUID(), f.current.id]);
  assert.match(error(await send()), /not synced/);
  await f.env.database.query("UPDATE desktop_relay_identities SET native_session_id=$1 WHERE agent_remote_id=$2", [f.sid, f.current.id]);
  const owner = f.current.metadata.owner_hash;
  f.current.metadata.owner_hash = "someone-else";
  assert.match(error(await send()), /could not verify/);
  f.current.metadata.owner_hash = owner;
  f.env.world.rotateToken(f.current.name);
  assert.match(error(await send()), /could not verify/);
  assert.equal(f.env.world.messages.size, before);
});

test("receipt lookup checks the original credential only after the current sender cannot see that outgoing message", async t => {
  const f = await fixture(t);
  const parent = f.env.world.sendAs("peer", f.original.name, "old conversation");
  const reply = value(await f.call("send_relay_message", { to: "peer", text: "original reply", reply_to: parent.message.id }));
  const handle = f.env.world.handle;
  const credentials: string[] = [];
  f.env.world.handle = async (...args) => {
    const [method, path, , token] = args;
    if (method === "GET" && path === `/v1/messages/${reply.message_id}/deliveries`) {
      credentials.push(token);
      if (token !== f.original.token) return { status: 404, body: { ok: false, error: { code: "not_found" } } };
      return { status: 200, body: { ok: true, data: { message_id: reply.message_id, deliveries: [
        { id: "receipt-fixture", agent_id: f.env.world.agents.get("peer")!.id, status: "delivered", state: "delivered" },
      ] } } };
    }
    return handle(...args);
  };
  const receipt = value(await f.call("get_relay_message_status", { message_id: reply.message_id }));
  assert.equal(receipt.you, f.original.name);
  assert.equal(receipt.confirmation, "available");
  assert.deepEqual(credentials, [f.current.token, f.original.token]);
});

test("call metadata cannot select the sync-only role", async t => {
  const f = await fixture(t);
  const current = f.identity(f.current, "codex_sender");
  assert.deepEqual(desktopCallContext({ method: "tools/call", params: { _meta: { threadId: f.sid,
    nativeSession: { kind: "codex_sender", id: randomUUID() } } } }, new Headers({ "X-Agent-Relay-Desktop": "1" })),
  { required: true, nativeSession: { kind: "codex", id: f.sid } });
  const offered = await request(f.env.origin, `${identitiesPath(f.env.workspaceId)}?source_id=${f.sourceId}`, { token: f.parent.accessToken });
  assert.equal(offered.body.capabilities.codex_active_sender, 1);
  const listed = value(await f.call("list_relay_agents", { status: "all" }));
  assert.equal(listed.agents.find((agent: any) => agent.address === current.address).session_kind, "codex");
});

for (const scenario of ["orphan", "wrong_thread", "duplicate_senders", "duplicate_registrations"] as const) {
  test(`sync isolates ${scenario} from healthy chats and an unrelated provider token rotation`, async t => {
    const f = await fixture(t);
    const sid = randomUUID();
    const original = f.env.world.addAgent("bad-original", { ...f.owned });
    const sender = f.env.world.addAgent("bad-sender", { ...f.owned, alias_of: original.name });
    original.metadata.renamed_to = sender.name;
    const extra = f.env.world.addAgent("bad-extra", { ...f.owned });
    const copilot = f.env.world.addAgent("healthy-copilot", { ...f.owned });
    const copilotIdentity = () => ({ ...f.identity(copilot, "codex", sid),
      native_session: { kind: "copilot" as const, id: sid } });
    const healthy = [f.identity(f.original, "codex"), f.identity(f.current, "codex_sender")];
    // Persist a valid pair first: a later malformed snapshot must remove the
    // stale sender as well as preserve unrelated identities and their links.
    assert.equal((await f.sync([...healthy, copilotIdentity(),
      f.identity(original, "codex", sid), f.identity(sender, "codex_sender", sid)])).status, 200);
    const before = (await f.env.database.query<{ id: string; token_ciphertext: string }>(
      "SELECT id, token_ciphertext FROM desktop_relay_identities WHERE agent_remote_id=$1", [copilot.id])).rows[0]!;
    f.env.world.rotateToken(copilot.name);

    const registrations = scenario === "orphan" ? [] : [f.identity(original, "codex",
      scenario === "wrong_thread" ? randomUUID() : sid)];
    if (scenario === "duplicate_registrations") registrations.push(f.identity(extra, "codex", sid));
    const senders = [f.identity(sender, "codex_sender", sid)];
    if (scenario === "duplicate_senders") senders.push(f.identity(extra, "codex_sender", sid));
    const warn = t.mock.method(console, "warn", () => {});
    const synced = await f.sync([...healthy, copilotIdentity(), ...registrations, ...senders]);
    assert.equal(synced.status, 200, synced.raw);
    assert.equal(synced.body.synced, healthy.length + 1 + registrations.length);
    assert.deepEqual(synced.body.skipped, senders.map(item => ({ agent_id: item.agent_id, reason: "invalid_codex_sender" })));
    const after = (await f.env.database.query<{ id: string; token_ciphertext: string; native_session_kind: string }>(
      "SELECT id, token_ciphertext, native_session_kind FROM desktop_relay_identities WHERE agent_remote_id=$1", [copilot.id])).rows[0]!;
    assert.equal(after.id, before.id);
    assert.equal(after.native_session_kind, "copilot");
    assert.notEqual(after.token_ciphertext, before.token_ciphertext);
    for (const item of senders) {
      assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE agent_remote_id=$1", [item.agent_id])).rows.length, 0);
    }
    assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "healthy chat still works" })).from, f.current.name);
    const writes = f.env.world.messages.size;
    assert.match(error(await f.call("send_relay_message", { to: "peer", text: "must not use invalid sender" }, sid)), /not synced|multiple desktops/);
    assert.equal(f.env.world.messages.size, writes);
    const logs = warn.mock.calls.filter(call => call.arguments[0] === "[selfhost-api] desktop identity skipped");
    assert.equal(logs.length, senders.length);
    for (const call of logs) {
      const fields = call.arguments[1] as Record<string, unknown>;
      assert.equal(fields.check, scenario === "duplicate_senders" ? "codex_sender_ambiguous" : "codex_sender_registration");
      assert.equal(fields.source_id, f.sourceId);
    }
    for (const item of [...senders, copilotIdentity()]) {
      assert.equal(JSON.stringify([synced.body, logs.map(call => call.arguments)]).includes(item.token), false);
    }
  });
}

test("rotating current sender preserves the registration row and legacy session binding; rename-back uses the registration", async t => {
  const f = await fixture(t);
  const row = (await f.env.database.query<{ id: string }>("SELECT id FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id])).rows[0]!;
  const linkAddress = f.identity(f.original, "codex").address;
  const { client } = await ordinaryClient(t, f);
  const join = (session: Client) => session.callTool({ name: "join_relay", arguments: { desktop_address: linkAddress } });
  assert.equal(value(await join(client)).address, linkAddress);
  const next = f.env.world.addAgent("newest-alias", { ...f.owned, alias_of: f.original.name });
  f.original.metadata.renamed_to = next.name;
  const updated = await f.sync([f.identity(f.original, "codex"), f.identity(next, "codex_sender")]);
  assert.equal(updated.status, 200, updated.raw);
  assert.deepEqual((await f.env.database.query(
    "SELECT id, address FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.original.id],
  )).rows, [{ id: row.id, address: linkAddress }]);
  assert.equal(value(await join(client)).already_joined, true);
  const { client: fresh } = await ordinaryClient(t, f);
  assert.equal(value(await join(fresh)).address, linkAddress);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "rotated" })).from, next.name);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_session_bindings WHERE desktop_identity_id=$1", [row.id])).rows.length, 2);
  assert.equal((await f.env.database.query("SELECT 1 FROM desktop_relay_identities WHERE agent_remote_id=$1", [f.current.id])).rows.length, 0);
  delete f.original.metadata.renamed_to;
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "renamed back" })).from, f.original.name);
});


for (const provider of [false, true]) {
  test(`workspace leadership uses the current verified Codex DM sender (provider=${provider})`, async t => {
    enableWorkspaceLeaderSelf(t);
    const f = await fixture(t, provider);
    f.original.status = "released";
    Object.assign(f.original, { workspaceKey: "rk_primary" });
    Object.assign(f.current, { workspaceKey: "rk_primary" });
    for (const tool of ["become_workspace_leader", "leave_workspace_leader"]) {
      const receipt = value(await f.call(tool));
      assert.equal(receipt.agent_id, f.current.id);
      assert.notEqual(receipt.agent_id, f.original.id);
    }
    assert.ok(f.env.world.leaderAudit.every(event => event.agent_id === f.current.id));
    await f.sync([f.identity(f.original, "codex")]);
    const warning = t.mock.method(console, "warn", () => {});
    for (const tool of ["become_workspace_leader", "leave_workspace_leader"]) {
      assert.match(error(await f.call(tool)), /sender|sync/i);
      const event = warning.mock.calls.filter(call => call.arguments[0] === "[selfhost-mcp] workspace leader membership").at(-1)!.arguments[1] as Record<string, unknown>;
      assert.equal(event.refusal_reason, "sender_unavailable");
      assert.equal(event.agent_id, f.original.id);
      assert.equal(event.agent_name, f.original.name);
      assert.equal(event.mutation_attempted, false);
    }
    assert.equal(f.env.world.leaderAudit.length, 2);
  });
}


for (const provider of [false, true]) {
  test(`workspace leader audit retains the native stored actor on initial refusal (provider=${provider})`, async t => {
    enableWorkspaceLeaderSelf(t);
    const f = await fixture(t, provider);
    Object.assign(f.original, { workspaceKey: "rk_primary" });
    Object.assign(f.current, { workspaceKey: "rk_primary" });
    const original = f.env.world.handle;
    let reason: "identity_changed" | "released" = "identity_changed";
    let actingSender = false;
    t.mock.method(f.env.world, "handle", async (...args: Parameters<typeof original>) => {
      const result = await original(...args);
      if (args[0] !== "GET" || args[1] !== "/v1/agent" || args[3] !== (actingSender ? f.current.token : f.original.token) || !result) return result;
      const body = result.body as { ok: boolean; data: Record<string, unknown> };
      return { ...result, body: { ...body, data: { ...body.data,
        ...(reason === "released" ? { status: "released" } : { id: "replacement", name: "UNTRUSTED_OBSERVED_NAME" }),
      } } };
    });
    const warning = t.mock.method(console, "warn", () => {});
    for (const value of ["identity_changed", "released"] as const) {
      reason = value;
      actingSender = value === "released";
      for (const tool of ["become_workspace_leader", "leave_workspace_leader"]) {
        assert.match(error(await f.call(tool)), /Nothing was sent/);
        const event = warning.mock.calls.filter(call => call.arguments[0] === "[selfhost-mcp] workspace leader membership").at(-1)!.arguments[1] as Record<string, unknown>;
        assert.equal(event.refusal_reason, reason);
        assert.equal(event.agent_id, actingSender ? f.current.id : f.original.id);
        assert.equal(event.agent_name, actingSender ? f.current.name : f.original.name);
        assert.equal(event.mutation_attempted, false);
      }
    }
    assert.equal(f.env.world.leaderAudit.length, 0);
    assert.doesNotMatch(JSON.stringify(warning.mock.calls), /UNTRUSTED_OBSERVED_NAME/);
  });
}

for (const provider of [false, true]) {
  test(`leadership keeps typed drift from the current Codex sender proof (provider=${provider})`, async t => {
    enableWorkspaceLeaderSelf(t);
    const f = await fixture(t, provider);
    const handle = f.env.world.handle;
    t.mock.method(f.env.world, "handle", async (...args: Parameters<typeof handle>) => {
      const result = await handle(...args);
      if (args[0] !== "GET" || args[1] !== "/v1/agent" || args[3] !== f.current.token || !result) return result;
      const body = result.body as { ok: boolean; data: Record<string, unknown> };
      return { ...result, body: { ...body, data: { ...body.data, id: "replacement", name: "UNTRUSTED_OBSERVED_NAME" } } };
    });
    const warning = t.mock.method(console, "warn", () => {});
    for (const tool of ["become_workspace_leader", "leave_workspace_leader"]) {
      assert.match(error(await f.call(tool)), /Nothing was sent/);
      const event = warning.mock.calls.filter(call => call.arguments[0] === "[selfhost-mcp] workspace leader membership").at(-1)!.arguments[1] as Record<string, unknown>;
      assert.equal(event.refusal_reason, "identity_changed");
      assert.equal(event.agent_id, f.current.id);
      assert.equal(event.agent_name, f.current.name);
      assert.equal(event.mutation_attempted, false);
    }
    assert.equal(f.env.world.leaderAudit.length, 0);
    assert.doesNotMatch(JSON.stringify(warning.mock.calls), /UNTRUSTED_OBSERVED_NAME/);
  });
}

test("verified_native sends from the correct Codex chat with multiple organizations", async t => {
  const f = await fixture(t, true, true, false, true);
  const args = { to: "peer", text: "native", expected_sender_mode: "verified_native" };
  const sent = value(await f.call("send_relay_message", args));
  assert.equal(sent.from_address, f.identity(f.current, "codex_sender").address);
  error(await f.call("send_relay_message", args, randomUUID()));
  assert.equal(f.env.world.bodies.filter(r => r.path === "/v1/dm" && r.method === "POST").length, 1);
});

test("verified_native accepts a verified Codex sender with its own as and refuses another actor", async t => {
  const f = await fixture(t, true);
  const args = { to: "peer", text: "native", expected_sender_mode: "verified_native" };
  const sent = value(await f.call("send_relay_message", { ...args, as: f.original.name }));
  assert.equal(sent.from, f.current.name);
  assert.match(error(await f.call("send_relay_message", { ...args, as: "peer" })), /Nothing was sent/);
  error(await f.call("send_relay_message", args, randomUUID()));
  assert.equal(f.env.world.bodies.filter(r => r.path === "/v1/dm" && r.method === "POST").length, 1);
});

test("verified_native is advertised and refuses ordinary and header-only calls before provisioning", async t => {
  const f = await fixture(t);
  const { client } = await ordinaryClient(t, f);
  const tool = (await client.listTools()).tools.find(entry => entry.name === "send_relay_message");
  assert.ok(tool?.inputSchema.properties?.expected_sender_mode);
  assert.match(tool.description ?? "", /OAuth connectors must omit expected_sender_mode/);
  const args = { to: "peer", text: "guarded", expected_sender_mode: "verified_native" };
  assert.match(error(await client.callTool({ name: "send_relay_message", arguments: args })), /no verified native/);
  assert.match(error(await f.call("send_relay_message", args)), /Providers > Codex.*Reinstall.*restart the chat/);
  assert.equal((await f.env.database.query("SELECT 1 FROM hosted_relay_participants")).rows.length, 0);
  assert.equal(f.env.world.bodies.some(r => r.path === "/v1/dm" && r.method === "POST"), false);
  assert.equal(value(await f.call("send_relay_message", { to: "peer", text: "legacy" })).from, f.current.name);
});
async function recordWorkerLaunch(db: SqlExecutor, f: Awaited<ReturnType<typeof spawnedFixture>>,
  cli: "codex" | "claude", invocation: string) {
  const { env, worker, scoped } = f;
  await db.query(`INSERT INTO relay_spawns
    (id,workspace_id,user_id,authority_hash,relaycast_workspace_id,actor_id,idempotency_hash,
      request_hash,agent_name,cli,node_id,state,invocation_id,worker_id,worker_address,audit)
    VALUES ($1,$2,$3,'private','rw_primary','launcher',$4,'request',$5,$6,$7,'ready',$8,$9,$10,'[]')`,
    [randomUUID(),env.workspaceId,env.ownerId,randomUUID(),worker.name,cli,scoped.spawn_node_id,
      invocation,worker.id,scoped.address]);
}

// A worker whose launcher never asked get_relay_spawn_status had no launch
// receipt, so Desktop left it out of every identity sync and each native MCP
// call it made (join_relay, relay_status, request_owner_approval) was refused
// as not synced. Desktop's receipt read now settles the launch from
// Relaycast's own record, and the worker syncs.
test("a Desktop receipt read settles a launch its launcher never polled, so its worker syncs", async t => {
  const f = await spawnedFixture(t);
  const { env, parent, sourceId, worker, scoped, thread } = f;
  const node = scoped.spawn_node_id;
  const url = identitiesPath(env.workspaceId);
  const launch = async (agent: { name: string; metadata: Record<string, unknown> },
    options: { status?: string; callerId?: string; userId?: string } = {}) => {
    const launcher = env.world.addAgent(`${agent.name}-launcher`);
    const invocation = `inv_unpolled_${randomUUID()}`;
    agent.metadata.fleet = { invocation_id: invocation, node_id: node };
    env.world.invocations.set(invocation, { id: invocation, status: options.status ?? "completed",
      caller_id: options.callerId ?? launcher.id, dispatched_node_id: node, input: { name: agent.name },
      output: { name: agent.name, spawned: true, ready: true } });
    const id = randomUUID();
    await env.database.query(`INSERT INTO relay_spawns
      (id,workspace_id,user_id,authority_hash,relaycast_workspace_id,actor_id,idempotency_hash,
        request_hash,agent_name,cli,node_id,state,invocation_id,audit)
      VALUES ($1,$2,$3,'private','rw_primary',$4,$5,'request',$6,'codex',$7,'accepted',$8,'[]')`,
    [id, env.workspaceId, options.userId ?? env.ownerId, launcher.id, randomUUID(), agent.name, node, invocation]);
    const row = async () => (await env.database.query<{ state: string; worker_id: string | null }>(
      "SELECT state, worker_id FROM relay_spawns WHERE id=$1", [id])).rows[0]!;
    return { invocation, row };
  };
  const read = async (ids: string[]) => (await request(env.origin,
    url + `?source_id=${sourceId}&spawn_node_id=${node}` + ids.map(id => `&spawn_invocation_id=${id}`).join(""),
    { method: "GET", token: parent.accessToken })).body.spawn_receipts;
  const sync = (identities: object[]) => request(env.origin, url, { method: "PUT", token: parent.accessToken,
    body: { source_id: sourceId, identities } });

  // As Desktop before a receipt: the worker is not in the sync, so its chat is not synced.
  assert.equal((await sync([f.ordinary])).body.synced, 1);
  assert.match(error(await f.call("relay_status", {}, thread)), /not synced/);
  const { invocation, row } = await launch(worker);
  // A read that names no launch settles nothing.
  assert.deepEqual(await read([]), []);
  assert.deepEqual(await row(), { state: "accepted", worker_id: null });
  assert.deepEqual(await read([invocation]), [{ relay_workspace_id: "rw_primary", invocation_id: invocation, node_id: node,
    agent_id: worker.id, name: worker.name, address: scoped.address, kind: "codex" }]);
  assert.deepEqual(await row(), { state: "ready", worker_id: worker.id });
  const synced = await sync([f.ordinary, { ...scoped, spawn_invocation_id: invocation }]);
  assert.equal(synced.body.synced, 2, synced.raw);
  assert.equal(value(await f.call("relay_status", {}, thread)).address, scoped.address);
  assert.equal((await env.database.query("SELECT 1 FROM spawned_desktop_actors WHERE agent_id=$1 AND spawn_id IS NOT NULL",
    [worker.id])).rows.length, 1);

  // Relaycast's record must be the launch's own and finished: nothing else settles.
  const running = env.world.addAgent("running-worker");
  const stillRunning = await launch(running, { status: "running" });
  const forged = env.world.addAgent("forged-worker");
  const otherCaller = await launch(forged, { callerId: env.world.addAgent("someone-else").id });
  const bobs = env.world.addAgent("bobs-worker");
  const others = await launch(bobs, { userId: await env.addMember("bob@acme.test") });
  assert.deepEqual(await read([stillRunning.invocation, otherCaller.invocation, others.invocation]), []);
  for (const pending of [stillRunning, otherCaller, others]) {
    assert.deepEqual(await pending.row(), { state: "accepted", worker_id: null });
  }
  // A Relaycast outage leaves the launch pending and still answers the read.
  const flaky = env.world.addAgent("flaky-worker");
  const outage = await launch(flaky);
  env.world.failNext("GET", `/v1/actions/spawn/invocations/${outage.invocation}`, 503);
  const answered = await request(env.origin, url + `?source_id=${sourceId}&spawn_node_id=${node}&spawn_invocation_id=${outage.invocation}`,
    { method: "GET", token: parent.accessToken });
  assert.equal(answered.status, 200, answered.raw);
  assert.deepEqual(answered.body.spawn_receipts, []);
  assert.deepEqual(await outage.row(), { state: "accepted", worker_id: null });
  assert.equal((await read([outage.invocation])).length, 1);

  // More pending launches than one read settles: launches that never settle
  // cannot keep a ready one out of every sample.
  // The ready launch is the oldest, so a newest-first cap would never reach it.
  const early = env.world.addAgent("early-worker");
  const ready = await launch(early);
  const stuck = [];
  for (let i = 0; i < 24; i++) stuck.push(await launch(env.world.addAgent(`stuck-${i}`), { status: "running" }));
  const all = [...stuck.map(entry => entry.invocation), ready.invocation];
  let reads = 0;
  while ((await ready.row()).state !== "ready") {
    assert.ok(++reads <= 40, "a ready launch past the cap was never settled");
    await read(all);
  }

  // A slow Relaycast cannot hold the read: it answers within the budget, and
  // the settlement still finishes for the next read.
  const slow = env.world.addAgent("slow-worker");
  const delayed = await launch(slow);
  const handle = env.world.handle;
  let lookups = 0;
  env.world.handle = async (...params) => {
    if (params[1] === `/v1/actions/spawn/invocations/${delayed.invocation}`) {
      lookups++;
      await new Promise(resolve => setTimeout(resolve, 8_000));
    }
    return handle(...params);
  };
  // The same read also names a launch that already has its receipt.
  const slowRead = () => request(env.origin,
    url + `?source_id=${sourceId}&spawn_node_id=${node}&spawn_invocation_id=${delayed.invocation}` +
      `&spawn_invocation_id=${ready.invocation}`,
    { method: "GET", token: parent.accessToken });
  const started = Date.now();
  const quick = await slowRead();
  assert.equal(quick.status, 200, quick.raw);
  assert.ok(Date.now() - started < 4_500, `the read waited ${Date.now() - started} ms`);
  assert.deepEqual(quick.body.spawn_receipts.map((r: { invocation_id: string }) => r.invocation_id), [ready.invocation],
    "existing receipts still come back while a lookup hangs");
  assert.ok(Array.isArray(quick.body.identities));
  // A read naming a different batch while that lookup still hangs settles
  // that batch at once.
  const disjoint = await launch(env.world.addAgent("disjoint-worker"));
  const other = await read([disjoint.invocation]);
  assert.deepEqual(other.map((r: { invocation_id: string }) => r.invocation_id), [disjoint.invocation],
    "a different batch was held behind the hung one");
  assert.deepEqual(await disjoint.row(), { state: "ready", worker_id: env.world.agents.get("disjoint-worker")!.id });
  // A read while that lookup still hangs does not start it again.
  assert.equal((await slowRead()).status, 200);
  assert.ok(Date.now() - started < 8_000, "the hang ended before the checks ran");
  assert.equal(lookups, 1, "a hung lookup was started again");
  env.world.handle = handle;
  let waited = 0;
  while ((await delayed.row()).state !== "ready") {
    assert.ok((waited += 100) <= 12_000, "the bounded settlement never finished");
    await new Promise(resolve => setTimeout(resolve, 100));
  }
});

test("only the verified launch and attested Claude session can use a scoped worker", async t => {
  const f = await spawnedFixture(t);
  const { env, parent, sourceId, worker, scoped, thread } = f;
  const invocation = randomUUID();
  const node = scoped.spawn_node_id;
  const url = identitiesPath(env.workspaceId);
  const receipts = async () => (await request(env.origin, url + `?source_id=${sourceId}&spawn_node_id=${node}`,
    { method: "GET", token: parent.accessToken })).body.spawn_receipts;
  assert.deepEqual(await receipts(), []);
  await recordWorkerLaunch(env.database, f, "claude", invocation);
  assert.deepEqual(await receipts(), [{ relay_workspace_id: "rw_primary", invocation_id: invocation, node_id: node, agent_id: worker.id,
    name: worker.name, address: scoped.address, kind: "claude" }]);
  // Older live workers remain discoverable and verifiable after the recent list fills.
  await env.database.query(`INSERT INTO relay_spawns
    (id,workspace_id,user_id,authority_hash,relaycast_workspace_id,actor_id,idempotency_hash,
      request_hash,agent_name,cli,node_id,state,invocation_id,worker_id,worker_address,audit,created_at)
    SELECT gen_random_uuid(),$1,$2,'private','rw_primary','launcher','new-'||i,'request','other-'||i,
      'codex',$3,'ready','launch-'||i,'agent-'||i,'other-'||i||'@node','[]',now()+interval '1 second'
    FROM generate_series(1,513) i`, [env.workspaceId,env.ownerId,node]);
  assert.equal((await receipts()).length, 512);
  const exact = async () => (await request(env.origin,
    url + `?source_id=${sourceId}&spawn_node_id=${node}&spawn_invocation_id=${invocation}&spawn_invocation_id=missing`,
    { method: "GET", token: parent.accessToken })).body.spawn_receipts;
  assert.deepEqual((await exact()).map((r: { invocation_id: string }) => r.invocation_id), [invocation]);
  const signer = await claudeSigner();
  const identity = { ...scoped, native_session: { kind: "claude", id: thread }, spawn_invocation_id: invocation };
  const syncWorker = (item: object) => request(env.origin, url, { method: "PUT", token: parent.accessToken,
    body: { source_id: sourceId, identities: [item],
      attestation_key: { kid: signer.kid, alg: "Ed25519", public_key: signer.publicKey } } });
  assert.equal((await syncWorker({ ...identity, spawn_invocation_id: undefined })).status, 400);
  assert.equal((await syncWorker({ ...identity, spawn_invocation_id: randomUUID() })).body.synced, 0);
  assert.equal((await syncWorker({ ...scoped, spawn_invocation_id: invocation })).body.synced, 0);
  assert.equal((await syncWorker(scoped)).body.synced, 0);
  assert.equal((await syncWorker(identity)).body.synced, 1);
  assert.match(error(await f.call("relay_status", {}, thread)), /not synced/);
  const bearer = desktopSecret();
  const registered = await request(env.origin, tokensPath(env.workspaceId), {
    method: "POST", token: parent.accessToken,
    body: { provider: "claude", installationId: installationId(), accessToken: bearer },
  });
  assert.equal(registered.status, 201, registered.raw);
  const call = async (name: string, args: object = {}, bound = false) => {
    const tuid = toolUseId();
    const proof = await signer.sign({ tool: name, sid: thread, src: sourceId, tuid,
      extra: bound ? { v: 2, workspace_id: env.workspaceId, user_id: env.ownerId, agent_id: worker.id,
        link_address: scoped.address, credential_sha256: "A".repeat(43) } : undefined });
    const response = await fetch(env.origin + MCP_PATH, {
      method: "POST", headers: { authorization: `Bearer ${bearer}`, "content-type": "application/json",
        accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name, arguments: { ...args, _agent_relay_attestation: proof }, _meta: { "claudecode/toolUseId": tuid } } }),
    });
    const result = await response.json() as Record<string, any>;
    assert.equal(response.status, 200, JSON.stringify(result));
    return result.result;
  };
  // A signed alias proof never selects an unbound worker even for the same source and session.
  assert.match(error(await call("relay_status", {}, true)), /not synced/);
  assert.equal(value(await call("join_relay")).address, scoped.address);
  assert.equal(value(await call("relay_status")).name, worker.name);
  await env.database.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES ($1,true) ON CONFLICT(workspace_id) DO UPDATE SET delegation_enabled=true",[env.workspaceId]);
  const action = { class: "config_change", target: `${worker.id}:approval_demo=noop` };
  const own = value(await call("request_owner_approval", { actions: [action], note: "Test only", idempotency_key: "claude-worker" }));
  assert.equal(own.requester.agent_id, worker.id);
  const id = { request_id: own.request_id };
  assert.equal(value(await call("get_owner_approval_request", id)).status, "pending");
  assert.match(error(await call("redeem_owner_approval", { ...id, action })), /No approval request/);
  assert.equal(value(await call("cancel_owner_request", id)).status, "cancelled");
  await env.database.query("UPDATE relay_spawns SET state='released' WHERE invocation_id=$1", [invocation]);
  assert.deepEqual(await exact(), []);
  assert.match(error(await call("relay_status")), /not synced/);
  assert.equal((await syncWorker(identity)).body.synced, 0);
  assert.deepEqual((await env.database.query("SELECT agent_id FROM spawned_claude_actors WHERE agent_id=$1", [worker.id])).rows, []);
});


test("a Codex launch needs its original claim and cannot inherit a replacement", async t => {
  const f = await spawnedFixture(t);
  const { env, scoped, thread } = f;
  const invocation = randomUUID();
  const identity = { ...scoped, spawn_invocation_id: invocation };
  // Pre-migration Codex bindings have a NULL spawn_id. The appearance of
  // a journal row must invalidate that binding without waiting for a PUT.
  assert.equal(value(await f.call("relay_status", {}, thread)).address, scoped.address);
  await recordWorkerLaunch(env.database, f, "codex", invocation);
  assert.match(error(await f.call("relay_status", {}, thread)), /not synced/);
  const sync = () => request(env.origin, identitiesPath(env.workspaceId), { method: "PUT", token: f.parent.accessToken,
    body: { source_id: f.sourceId, identities: [identity] } });
  assert.equal((await sync()).body.synced, 1);
  assert.equal(value(await f.call("join_relay", {}, thread)).address, scoped.address);
  await env.database.query("UPDATE relay_spawns SET state='releasing' WHERE invocation_id=$1", [invocation]);
  assert.match(error(await f.call("relay_status", {}, thread)), /not synced/);
  await env.database.query("UPDATE relay_spawns SET state='ready' WHERE invocation_id=$1", [invocation]);
  await env.database.query("DELETE FROM fleet_node_owners WHERE id=$1", [f.claimId]);
  await env.database.query(`INSERT INTO fleet_node_owners
    (id, workspace_id, organization_id, relaycast_workspace_id, node_id, node_name, user_id)
    SELECT $1, id, organization_id, relaycast_workspace_id, $2, 'new-node', $3 FROM workspaces WHERE id=$4`,
    [randomUUID(),scoped.spawn_node_id,env.ownerId,env.workspaceId]);
  assert.equal((await sync()).body.synced, 0);
  assert.match(error(await f.call("relay_status", {}, thread)), /not synced/);
});

test("the same native UUID in a different provider does not suppress a scoped Codex worker", async t => {
  const f = await spawnedFixture(t);
  const other = { ...f.ordinary, native_session: { kind: "claude", id: f.thread } };
  const result = await request(f.env.origin, identitiesPath(f.env.workspaceId), { method: "PUT",
    token: f.parent.accessToken, body: { source_id: f.sourceId, identities: [other, f.scoped] } });
  assert.equal(result.body.synced, 2, result.raw);
  assert.equal(value(await f.call("relay_status", {}, f.thread)).address, f.scoped.address);
});

test("a replacement claim cannot inherit a launch recorded while its transaction was waiting", async t => {
  const f = await spawnedFixture(t);
  const { env, scoped } = f;
  const db = env.database, transaction = db.transaction.bind(db);
  const invocation = randomUUID();
  await db.query("DELETE FROM fleet_node_owners WHERE id=$1", [f.claimId]);
  // Put the journal timestamp between transaction start and claim insertion.
  // The previous now() default would make this claim look as old as the launch.
  db.transaction = run => transaction(async tx => {
    await recordWorkerLaunch(tx, f, "codex", invocation);
    await tx.query("SELECT pg_sleep(0.01)");
    return run(tx);
  });
  try {
    await env.store.claimNode({ workspaceId: env.workspaceId, organizationId: env.orgId,
      relaycastWorkspaceId: "rw_primary", userId: env.ownerId, nodeId: scoped.spawn_node_id, nodeName: "replacement" });
  } finally {
    db.transaction = transaction;
  }
  const result = await request(env.origin, identitiesPath(env.workspaceId), { method: "PUT",
    token: f.parent.accessToken, body: { source_id: f.sourceId, identities: [{ ...scoped, spawn_invocation_id: invocation }] } });
  assert.equal(result.body.synced, 0, result.raw);
});
