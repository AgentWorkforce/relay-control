import { assistantApi } from "../src/assistants/http.js";
import { randomUUID } from "node:crypto";
import { workspaceAssistants } from "../src/assistants/directory.js";
import { createMcpOAuthProtocol } from "../src/mcp/oauth/protocol.js";
import { McpOAuthSessions } from "../src/mcp/oauth/sessions.js";
import assert from "node:assert/strict";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { AssistantRelay } from "../src/assistants/client.js";
import { copilotDesktopSetup, MCP_PATH } from "./support/copilot-desktop.js";

test("Dot and Grok Bot through the Control MCP server", async t => {
  const env = await copilotDesktopSetup(t);
  const token = await env.deviceLogin();
  const client = new Client({ name: "assistant-relay-test", version: "1" });
  await client.connect(new StreamableHTTPClientTransport(new URL(MCP_PATH, env.origin), {
    requestInit: { headers: { authorization: "Bearer " + token } },
  }));
  t.after(() => client.close());
  const joined = await client.callTool({ name: "join_relay", arguments: { name: "private-inbox" } });
  assert.ok(joined.structuredContent, JSON.stringify(joined.content));
  const actor = { organizationId: "tenant", userId: "maya" };
  for (const provider of ["dot", "grok-bot"] as const) {
    const peer = env.world.addAgent(provider);
    const address = provider + "@cloud-" + peer.id;
    const dot = provider === "dot";
    const grantId = randomUUID();
    const bindingId = dot ? randomUUID() : grantId;
    const tokenFamilyId = randomUUID();
    const identity = { organizationId: env.orgId, workspaceId: env.workspaceId, userId: env.ownerId };
    const path = dot ? "/api/v1/mcp/relay-events" : MCP_PATH;
    const publicOrigin = "https://relay.example.test";
    const protocol = createMcpOAuthProtocol({ publicOrigin, enabledResources: [path] });
    const scopes = dot ? ["relay:events", "relay:mcp"] : ["relay:mcp"];
    const clientId = "mcpc_" + randomUUID();
    const db = env.database;
    await db.query("INSERT INTO mcp_oauth_clients(client_id,redirect_uris) VALUES ($1,$2)",
      [clientId,[dot ? "https://chatgpt.com/connector_platform_oauth_redirect" : "https://x.ai/callback"]]);
    await db.query(`INSERT INTO mcp_oauth_grants(id,client_id,user_id,organization_id,workspace_id,agent_name,
      scopes,resource,token_family_id,chatgpt_events,agent_remote_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
      [grantId,clientId,env.ownerId,env.orgId,env.workspaceId,provider,scopes,protocol.mcpResourceUrl(path),tokenFamilyId,dot,peer.id]);
    const sessions = new McpOAuthSessions(db, { protocol, tenancyMode: "multi" });
    await db.transaction(tx => sessions.issue(tx,{...identity,grantId,tokenFamilyId,scopes}));
    const participant = randomUUID();
    await db.query(`INSERT INTO hosted_relay_participants(id,workspace_id,user_id,relaycast_workspace_id,
      agent_name,agent_remote_id,token_ciphertext,chat_grant_id) VALUES ($1,$2,$3,'rw_primary',$4,$5,'unused',$6)`,
      [participant,env.workspaceId,env.ownerId,provider,peer.id,dot ? grantId : null]);
    if (dot) await db.query(`INSERT INTO mcp_chat_identities(id,grant_id,session_hash,participant_id,created_at,last_seen_at)
      VALUES ($1,$2,'chat',$3,now(),now())`, [bindingId,grantId,participant]);
    else await db.query("INSERT INTO grok_bot_routines(grant_id,credentials_ciphertext) VALUES ($1,'unused')",[grantId]);
    const binding = { provider, bindingId, address };
    const relay = new AssistantRelay(db, "crm", "test", workspaceAssistants(db, publicOrigin, {
      async owner(user) { assert.deepEqual(user,actor); return identity; },
      async inbox(user,remoteId) { assert.deepEqual(user,identity); assert.equal(remoteId,peer.id); return { address, client, senderName: "private-inbox" }; },
    }));
    const owner = relay.owner(actor);
    const app = relay.user(actor);
    await assert.rejects(owner.connect({ ...binding, address: "wrong@cloud-1000" }));
    // A hosted Events inbox may expose only a name. Never route by name alone.
    if (dot) await assert.rejects(owner.connect({ ...binding, address: peer.name }), { name: "ZodError" });
    if (!dot) {
      await assert.rejects(owner.connect(binding), /Assistant unavailable/);
      await db.query("UPDATE grok_bot_routines SET cloud_copy=true,reply_mode='answer',from_filter='other' WHERE grant_id=$1",[grantId]);
      await assert.rejects(owner.connect(binding), /sender excluded/);
      await db.query("UPDATE grok_bot_routines SET from_filter='private-inbox' WHERE grant_id=$1",[grantId]);
    }
    const api = assistantApi(relay, async token => {
      if (token === "customer") return { ...actor, role: "owner", choices: [binding] };
      if (token === "server" || token === "other") return {
        organizationId: token === "other" ? "tenant-other" : actor.organizationId, role: "partner",
      };
      return null;
    });
    async function call(token: string, path: string, data?: unknown, status = 200) {
      const res = await api(new Request("https://api.example.test/v1/" + path, {
        method: data ? "POST" : "GET", body: JSON.stringify(data),
        headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      }));
      assert.equal(res.headers.get("cache-control"), "no-store");
      assert.equal(res.status, status, path);
      return res.json();
    }
    await call("invalid", "connections", undefined, 401);
    await call("customer", "connections", undefined, 404);
    await call("server", "me/connections", binding, 404);
    await call("customer", "me/connections", { ...binding, address: "other@cloud" }, 404);
    const connection = await call("customer", "me/connections", binding, 201);
    const roster = await call("server", "connections");
    assert.ok(roster.connections.some((c: {id: string}) => c.id === connection.id));
    assert.ok(!JSON.stringify(roster).includes(address));
    assert.deepEqual(await call("other", "connections"), { connections: [] });
    const endpoint = "users/maya/connections/" + connection.id + "/requests";
    const q = { text: "Did James book?", idempotencyKey: provider, expiresAt: new Date(Date.now()+60000).toISOString() };
    await assert.rejects(app.ask(connection.id, { ...q, text: '"'.repeat(8000) }), /message limit/);
    await call("other", endpoint, q, 404);
    await call("server", endpoint, { ...q, organizationId: "other" }, 400);
    assert.deepEqual((await call("server", "users/maya/connections")).connections, [connection]);
    const first = await call("server", endpoint, q);
    await call("server", endpoint, { ...q, text: "another" }, 409);
    await call("server", "users/other/requests/" + first.id, undefined, 404);
    assert.deepEqual(await app.ask(connection.id, q), first);
    await assert.rejects(app.ask(connection.id, { ...q, text: "changed" }), /Idempotency/);
    const other = relay.user({ ...actor, organizationId: "other" });
    await assert.rejects(other.requests.get(first.id));
    await assert.rejects(other.threads.ask(first.threadId, q));
    const root = [...env.world.messages.values()].find(m => m.text.includes(first.id))!;
    const reply = env.world.sendAs(peer.name, root.agent_name, "[draft " + first.id + "] Thursday");
    assert.equal(await owner.preview(first.id), null);
    env.world.messages.get(reply.message.id)!.thread_id = root.id;
    for (const invalid of ["", "a".repeat(8001)]) {
      const malformed = env.world.sendAs(peer.name, root.agent_name, "[draft " + first.id + "]" + invalid);
      env.world.messages.get(malformed.message.id)!.thread_id = root.id;
    }
    const shown = await owner.preview(first.id);
    assert.ok(shown);
    assert.deepEqual(await app.requests.get(first.id), first);
    await assert.rejects(owner.approve(first.id, { ...shown, text: "changed" }));
    const review = "me/requests/" + first.id;
    await call("server", review + "/preview", undefined, 404);
    await call("server", review + "/approve", shown, 404);
    assert.deepEqual(await call("customer", review + "/preview"), { draft: shown });
    await call("customer", review + "/approve", { ...shown, text: "altered" }, 409);
    const before = await call("server", "users/maya/requests");
    const pending = before.requests.find((row: { id: string }) => row.id === first.id);
    assert.equal(pending.question, q.text);
    assert.equal(pending.status, "pending");
    assert.equal(pending.answer, undefined);
    assert.ok(!JSON.stringify(pending).includes("Thursday"));
    await call("customer", review + "/approve", shown);
    const released = await call("server", "users/maya/requests/" + first.id);
    assert.equal(released.answer.text, shown.text);
    assert.equal((await app.requests.get(first.id)).answer?.text, "Thursday");
    const next = await call("server", "users/maya/threads/" + first.threadId + "/requests", { ...q, text: "When?", idempotencyKey: provider + "-2" });
    assert.equal(next.threadId, first.id);
    assert.equal([...env.world.messages.values()].find(m => m.text.includes(next.id))?.thread_id, root.id);
    assert.equal(await owner.preview(next.id), null);
    const followUp = [...env.world.messages.values()].find(m => m.text.includes(next.id))!;
    const direct = env.world.sendAs(peer.name, root.agent_name, "[draft " + next.id + "] Private");
    env.world.messages.get(direct.message.id)!.thread_id = followUp.id;
    assert.equal((await owner.preview(next.id))?.text, "Private");
    assert.deepEqual(await app.requests.get(next.id), next);
    const parallel = { ...q, idempotencyKey: provider + "-parallel" };
    const sends = await Promise.allSettled([app.ask(connection.id, parallel), app.ask(connection.id, parallel)]);
    assert.ok(sends.some(r => r.status === "fulfilled"));
    const once = await app.ask(connection.id, parallel);
    assert.equal([...env.world.messages.values()].filter(m => m.text.includes(once.id)).length, 1);
    assert.equal((await call("server", "users/maya/requests/" + once.id + "/cancel", {})).status, "cancelled");
    await db.query("UPDATE assistant_requests SET expires_at=now()-interval '1 minute' WHERE id=$1",[once.id]);
    assert.equal((await app.requests.get(once.id)).status, "cancelled");
    const exp = await app.ask(connection.id, { ...q, idempotencyKey: provider + "-expiry" });
    await db.query("UPDATE assistant_requests SET expires_at=now()-interval '1 minute' WHERE id=$1",[exp.id]);
    assert.equal((await app.requests.get(exp.id)).status, "expired");
    assert.equal(await owner.preview(exp.id), null);
    await db.query("UPDATE mcp_oauth_grants SET revoked_at=now() WHERE id=$1",[grantId]);
    await assert.rejects(owner.preview(next.id), /Assistant unavailable/);
    await owner.revoke(connection.id);
    assert.equal((await app.requests.get(next.id)).status, "cancelled");
    await assert.rejects(app.threads.ask(first.id, q));
  }
});
