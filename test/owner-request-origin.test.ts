import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { copilotDesktopSetup, desktopSecret, identitiesPath, installationId, MCP_PATH, tokensPath } from "./support/copilot-desktop.js";
import { PGliteDatabase, request } from "./support/harness.js";

const empty = { origin_session_id: null, origin_session_kind: null, origin_run_id: null, origin_thread_id: null };
const fields = (value: Record<string, unknown>) => Object.fromEntries(Object.keys(empty).map(key => [key, value[key]]));
const merge = { class: "merge", target: "acme/web#7" };

test("owner requests capture verified context and isolate cross-workspace claims, reads and same-key retries", async t => {
  const env = await copilotDesktopSetup(t, {}, undefined, { approvalsPageEnabled: true });
  const parent = await env.desktopSignIn({ hostName: "origin-test" });
  await env.database.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES ($1,true)", [env.workspaceId]);
  const sid = randomUUID(), source = randomUUID(), token = desktopSecret();
  const agent = env.world.addAgent("origin-agent", { source: "relay-desktop", owner_hash: createHash("sha256").update(env.ownerId).digest("hex"), session_id: "spoofed-metadata" });
  const synced = await request(env.origin, identitiesPath(env.workspaceId), { method: "PUT", token: parent.accessToken,
    body: { source_id: source, identities: [{ name: agent.name, address: `${agent.name}@cloud-${agent.id}`, agent_id: agent.id,
      token: agent.token, native_session: { kind: "codex", id: sid } }] } });
  assert.equal(synced.status, 200, synced.raw);
  assert.equal((await request(env.origin, tokensPath(env.workspaceId), { method: "POST", token: parent.accessToken,
    body: { provider: "codex", installationId: installationId(), accessToken: token } })).status, 201);
  const call = async (name: string, args: Record<string, unknown>, options: { sid?: string; token?: string; native?: boolean } = {}) => {
    const response = await fetch(`${env.origin}${MCP_PATH}`, { method: "POST", headers: {
      authorization: `Bearer ${options.token ?? token}`, "content-type": "application/json", accept: "application/json, text/event-stream",
      "mcp-session-id": "unverified-transport-id",
    }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args,
      ...(options.native === false ? {} : { _meta: { threadId: options.sid ?? sid } }) } }) });
    const body = await response.json() as any;
    assert.equal(response.status, 200, JSON.stringify(body));
    return body.result as any;
  };
  const value = (result: any) => { assert.notEqual(result.isError, true, JSON.stringify(result)); return result.structuredContent; };
  const origin = { ...empty, origin_session_id: sid, origin_session_kind: "codex", origin_thread_id: sid };
  const questionArgs = { question: "Which branch?", severity: "normal", idempotency_key: "origin-question" };
  const approvalArgs = { actions: [merge], idempotency_key: "origin-approval" };
  const question = value(await call("ask_owner_question", { ...questionArgs, origin_session_id: "spoofed", origin: { sessionId: "spoofed" } }));
  const approval = value(await call("request_owner_approval", approvalArgs));
  for (const [created, tool, table] of [[question, "get_owner_question", "human_inbox_questions"], [approval, "get_owner_approval_request", "delegation_approval_requests"]] as const) {
    assert.deepEqual(fields(created), origin);
    assert.deepEqual(fields(value(await call(tool, { request_id: created.request_id }))), origin);
    const stored = (await env.database.query(`SELECT origin_session_id, origin_session_kind, origin_run_id, origin_thread_id FROM ${table} WHERE id=$1`, [created.request_id])).rows[0]!;
    assert.deepEqual(stored, origin);
    const detail = await request(env.origin, `/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox/requests/${created.request_id}`, { cookie: parent.session });
    assert.equal(detail.status, 200, detail.raw); assert.deepEqual(fields(detail.body), origin);
  }
  const inbox = await request(env.origin, `/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox?inbox_version=1`, { cookie: parent.session });
  assert.equal(inbox.status, 200, inbox.raw);
  assert.deepEqual(inbox.body.items.map(fields), [origin, origin]);
  assert.deepEqual(fields(value(await call("request_owner_approval", { ...approvalArgs, origin_session_id: "spoofed" }))), origin);
  for (const [name, args] of [["ask_owner_question", { ...questionArgs, idempotency_key: "wrong-native" }], ["request_owner_approval", { ...approvalArgs, idempotency_key: "wrong-native" }]] as const) {
    assert.equal((await call(name, args, { sid: randomUUID() })).isError, true);
  }
  assert.equal((await env.database.query("SELECT id FROM human_inbox_questions")).rows.length, 1);
  assert.equal((await env.database.query("SELECT id FROM delegation_approval_requests")).rows.length, 1);
  // An authorized explicit desktop link names an actor, but proves no originating chat.
  const cli = await env.deviceLogin();
  value(await call("join_relay", { desktop_address: `${agent.name}@cloud-${agent.id}` }, { token: cli, native: false }));
  assert.deepEqual(fields(value(await call("ask_owner_question", questionArgs, { token: cli, native: false }))), origin);
  assert.deepEqual(fields(value(await call("request_owner_approval", approvalArgs, { token: cli, native: false }))), origin);
  const legacyQuestion = value(await call("ask_owner_question", { ...questionArgs, idempotency_key: "legacy-question", origin_session_id: sid }, { token: cli, native: false }));
  const legacyApproval = value(await call("request_owner_approval", { ...approvalArgs, idempotency_key: "legacy-approval" }, { token: cli, native: false }));
  for (const [created, tool] of [[legacyQuestion, "get_owner_question"], [legacyApproval, "get_owner_approval_request"]] as const) {
    assert.deepEqual(fields(created), empty);
    assert.deepEqual(fields(value(await call(tool, { request_id: created.request_id }, { token: cli, native: false }))), empty);
  }
  // The same owner belongs to both workspaces: only workspace binding can isolate A here.
  await env.database.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES ($1,true)", [env.otherWorkspaceId]);
  const beforeA = await Promise.all([question, approval].map(async record =>
    (await env.database.query(`SELECT * FROM ${record.kind === "question" ? "human_inbox_questions" : "delegation_approval_requests"} WHERE id=$1`, [record.request_id])).rows[0]));
  const parentB = await env.desktopSignIn({ hostName: "origin-test-b", workspaceId: env.otherWorkspaceId });
  const nativeB = desktopSecret();
  const issuedB = await request(env.origin, tokensPath(env.otherWorkspaceId), { method: "POST", token: parentB.accessToken,
    body: { provider: "codex", installationId: installationId(), accessToken: nativeB } });
  assert.equal(issuedB.status, 201, issuedB.raw);
  for (const [tool, args, created, readTool] of [
    ["ask_owner_question", questionArgs, question, "get_owner_question"],
    ["request_owner_approval", approvalArgs, approval, "get_owner_approval_request"],
  ] as const) {
    for (let replay = 0; replay < 2; replay++) {
      const refused = await call(tool, { ...args, origin_session_id: sid }, { token: nativeB, sid });
      assert.equal(refused.isError, true, JSON.stringify(refused));
    }
    const hidden = await call(readTool, { request_id: created.request_id }, { token: nativeB, sid });
    assert.equal(hidden.isError, true);
    for (const privateValue of [sid, questionArgs.question, merge.target]) assert.equal(JSON.stringify(hidden).includes(privateValue), false);
  }
  for (const table of ["human_inbox_questions", "delegation_approval_requests"]) {
    assert.equal((await env.database.query(`SELECT id FROM ${table} WHERE workspace_id=$1`, [env.otherWorkspaceId])).rows.length, 0);
  }
  // An unverified B transport may create its own records; it cannot claim A's origin or replay A's row.
  const cliB = await env.deviceLogin(env.ownerId, env.otherWorkspaceId);
  value(await call("join_relay", { name: "workspace-b-origin-agent" }, { token: cliB, native: false }));
  for (const [tool, args, created, readTool] of [
    ["ask_owner_question", questionArgs, question, "get_owner_question"],
    ["request_owner_approval", approvalArgs, approval, "get_owner_approval_request"],
  ] as const) {
    const claimed = { ...args, origin_session_id: sid, origin: { sessionId: sid, sessionKind: "codex", threadId: sid } };
    const own = value(await call(tool, claimed, { token: cliB, native: false }));
    assert.notEqual(own.request_id, created.request_id); assert.deepEqual(fields(own), empty);
    const replay = value(await call(tool, claimed, { token: cliB, native: false }));
    assert.equal(replay.request_id, own.request_id); assert.deepEqual(fields(replay), empty);
    const hidden = await call(readTool, { request_id: created.request_id }, { token: cliB, native: false });
    assert.equal(hidden.isError, true);
    for (const privateValue of [sid, questionArgs.question, merge.target]) assert.equal(JSON.stringify(hidden).includes(privateValue), false);
  }
  const afterA = await Promise.all([question, approval].map(async record =>
    (await env.database.query(`SELECT * FROM ${record.kind === "question" ? "human_inbox_questions" : "delegation_approval_requests"} WHERE id=$1`, [record.request_id])).rows[0]));
  assert.deepEqual(afterA, beforeA, "B's rejected/native and unverified/same-key calls must never mutate A");

});

test("origin migration preserves existing approval and question rows with nullable attribution", async t => {
  const db = new PGliteDatabase(); t.after(() => db.close());
  await db.exec("CREATE TABLE delegation_approval_requests(id text PRIMARY KEY); CREATE TABLE human_inbox_questions(id text PRIMARY KEY); INSERT INTO delegation_approval_requests VALUES ('old-approval'); INSERT INTO human_inbox_questions VALUES ('old-question');");
  await db.exec(await readFile(new URL("../migrations/0121_owner_request_origin.sql", import.meta.url), "utf8"));
  for (const table of ["delegation_approval_requests", "human_inbox_questions"]) {
    const rows = (await db.query(`SELECT * FROM ${table}`)).rows;
    assert.equal(rows.length, 1); assert.deepEqual(fields(rows[0]!), empty);
  }
});
