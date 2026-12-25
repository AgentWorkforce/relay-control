import { ChatEvents } from "../src/mcp/chatgpt-events/service.js";
import { McpOAuthAccessRefused } from "../src/mcp/oauth/admission.js";
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { MAX_CHAT_NAMES } from "../src/mcp/chatgpt-events/identities.js";
import { MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES } from "../src/mcp/claude-chat-policy.js";
import { fixture, DEFAULT_AGENT, KEYRING, ORIGIN } from "./chatgpt-events.fixture.js";

const priorClaudeFlag = process.env.CLAUDE_CHAT_IDENTITIES_ENABLED;
before(() => { process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = "true"; });
after(() => { if (priorClaudeFlag === undefined) delete process.env.CLAUDE_CHAT_IDENTITIES_ENABLED; else process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = priorClaudeFlag; });

test("ordinary Claude MCP separates chats, preserves reconnect identity, and never adopts a native sender", async t => {
  const f = await fixture(t, undefined, undefined, undefined, true, undefined, true);
  await f.database.query("UPDATE organization_memberships SET role='admin' WHERE user_id=$1", [f.owner.userId]);
  const connector = await f.anotherConnection();
  await f.database.query(`UPDATE mcp_oauth_clients SET redirect_uris=$2
    WHERE client_id=(SELECT client_id FROM mcp_oauth_grants WHERE id=$1)`,
  [connector.grantId, ["https://claude.ai/api/mcp/auth_callback"]]);
  await f.database.query("UPDATE mcp_oauth_grants SET resource=$2, chatgpt_events=false WHERE id=$1", [connector.grantId, ORIGIN + "/mcp"]);
  let requestId = 0;
  const rpc = async (method: string, name: string, args: Record<string, unknown>, session?: string, transport = "transport-one") => {
    const response = await fetch(f.base + "/mcp", { method: "POST", headers: {
      authorization: `Bearer ${connector.token}`, "content-type": "application/json", accept: "application/json, text/event-stream",
      "mcp-session-id": transport,
    }, body: JSON.stringify({ jsonrpc: "2.0", id: ++requestId, method, params: {
      name, arguments: args, ...(session === undefined ? {} : { _meta: { "com.anthropic/session": session, "claudecode/toolUseId": `toolu_${String(requestId).padStart(24, "0")}` } }),
    } }) });
    const payload = await response.json();
    return { response, payload, result: payload.result };
  };
  const call = async (name: string, args: Record<string, unknown>, session?: string, transport?: string) => {
    const out = await rpc("tools/call", name, args, session, transport);
    assert.equal(out.response.status, 200, JSON.stringify(out.payload));
    assert.equal(out.payload.error, undefined, JSON.stringify(out.payload));
    return out.result;
  };
  process.env.CLAUDE_CHAT_IDENTITIES_ENABLED="false";
  const legacyBeforeRollout=await call("join_relay",{},"legacy-before-rollout");
  assert.equal(legacyBeforeRollout.isError,undefined,JSON.stringify(legacyBeforeRollout));
  assert.equal(legacyBeforeRollout.structuredContent.name,DEFAULT_AGENT);
  process.env.CLAUDE_CHAT_IDENTITIES_ENABLED="true";
  for (let i = 0; i <= MAX_CHAT_NAMES; i++) {
    const read = await call("check_relay_inbox", {}, `read-only-chat-${i}`);
    assert.equal(read.isError, true);
    assert.match(JSON.stringify(read), /Call join_relay first/);
  }
  for (const tool of ["list_relay_tasks", "list_relay_spawn_targets"]) {
    assert.match(JSON.stringify(await call(tool, {}, "read-only-other-tools")), /Call join_relay first/);
  }
  for (const [name,args] of [
    ["release_relay_agent",{spawn_id:"00000000-0000-4000-8000-000000000001"}],
    ["update_relay_task",{task_id:"00000000-0000-4000-8000-000000000001",revision:1,title:"Must not allocate"}],
    ["unsubscribe_relay_channel",{channel:"unjoined-fixture"}],
  ] as const) {
    const result=await call(name,args,"unjoined-existing-mutation");
    assert.equal(result.isError,true);
    assert.match(JSON.stringify(result),/Call join_relay first/);
  }
  assert.equal(Number((await f.database.query<{ count: string }>("SELECT count(*) FROM mcp_chat_identities WHERE grant_id=$1", [connector.grantId])).rows[0]!.count), 0,
    "reading more than the active name limit never consumes a slot");
  const first = await call("join_relay", { description: "Claude Chat custom objective" }, "chat-one");
  assert.equal(first.isError, undefined, JSON.stringify(first));
  const a = first.structuredContent;
  assert.match(a.name, /^claude-chat-[a-f0-9]{16}$/);
  assert.equal((await call("use_relay_identity", { name: a.name }, "chat-one")).isError, undefined);
  assert.equal(f.world.agents.get(a.name)?.metadata.objective, "Claude Chat custom objective");
  assert.equal((await call("relay_status", {}, "chat-one", "new-transport")).structuredContent.name, a.name);
  const b = (await call("join_relay", {}, "chat-two")).structuredContent;
  assert.notEqual(a.name, b.name);
  const rowsBeforeRollback=Number((await f.database.query<{count:string}>("SELECT count(*) FROM mcp_chat_identities WHERE grant_id=$1",[connector.grantId])).rows[0]!.count);
  process.env.CLAUDE_CHAT_IDENTITIES_ENABLED="false";
  try{
    assert.equal((await call("relay_status",{},"chat-one")).structuredContent.name,DEFAULT_AGENT);
    assert.equal((await call("check_relay_inbox",{},"unjoined-legacy-chat")).isError,undefined);
    assert.equal(Number((await f.database.query<{count:string}>("SELECT count(*) FROM mcp_chat_identities WHERE grant_id=$1",[connector.grantId])).rows[0]!.count),rowsBeforeRollback);
  }finally{process.env.CLAUDE_CHAT_IDENTITIES_ENABLED="true";}
  assert.equal((await call("join_relay", {}, "chat-one")).structuredContent.name, a.name);
  const sharedBeforeLeave = f.world.agents.get(DEFAULT_AGENT)?.id;
  assert.equal((await call("leave_relay", {}, "never-joined-leave")).structuredContent.connector_agent_unchanged, true);
  assert.equal(f.world.agents.get(DEFAULT_AGENT)?.id, sharedBeforeLeave);
  assert.equal((await call("leave_relay", {}, "chat-one")).isError, true);
  assert.equal((await call("join_relay", {}, "chat-one")).structuredContent.name, a.name);
  f.world.nodes.set("rk_fake", [{ id: "broker", name: "broker", live: true, handlers_live: true, max_agents: 0, active_agents: 0,
    reserved_agents: 0, capabilities: [{ name: "spawn:codex", metadata: { configured: { node_kind: "broker" } } }] }]);
  const legacyLaunch = await call("spawn_relay_agent", { name: "legacy-shared-worker", cli: "codex", target_node: "broker", task: "Legacy original actor fixture" });
  assert.equal(legacyLaunch.isError, undefined, JSON.stringify(legacyLaunch));
  assert.equal((await call("join_relay", {}, "new-chat-during-original-launch")).isError, undefined);
  assert.equal((await call("release_relay_agent", { spawn_id: legacyLaunch.structuredContent.spawn_id })).structuredContent.status, "released");
  const beforeDeniedLaunch = Number((await f.database.query<{ count: string }>("SELECT count(*) FROM mcp_chat_identities WHERE grant_id=$1", [connector.grantId])).rows[0]!.count);
  await f.database.query("UPDATE organization_memberships SET role='member' WHERE user_id=$1", [f.owner.userId]);
  try {
    const denied = await rpc("tools/call", "spawn_relay_agent", { name: "member-worker", cli: "codex", target_node: "broker", task: "Must not provision" }, "member-never-joined");
    assert.ok(denied.payload.error || denied.result?.isError);
    assert.equal(Number((await f.database.query<{ count: string }>("SELECT count(*) FROM mcp_chat_identities WHERE grant_id=$1", [connector.grantId])).rows[0]!.count), beforeDeniedLaunch);
    const deniedTask = await rpc("tools/call", "spawn_relay_task_agent", {
      task_id: "00000000-0000-4000-8000-000000000001", cli: "codex", target_node: "broker",
    }, "member-task-never-joined");
    assert.ok(deniedTask.payload.error || deniedTask.result?.isError);
    assert.match(JSON.stringify(deniedTask.payload), /forbidden/);
    assert.equal(Number((await f.database.query<{ count: string }>("SELECT count(*) FROM mcp_chat_identities WHERE grant_id=$1", [connector.grantId])).rows[0]!.count), beforeDeniedLaunch);
  } finally { await f.database.query("UPDATE organization_memberships SET role='admin' WHERE user_id=$1", [f.owner.userId]); }
  const launched = await call("spawn_relay_agent", { name: "claude-continuity-worker", cli: "codex", target_node: "broker", task: "Continuity fixture" }, "chat-launch-first");
  assert.equal(launched.isError, undefined, JSON.stringify(launched));
  const launchSender = (await call("relay_status", {}, "chat-launch-first")).structuredContent.name;
  assert.match(launchSender, /^claude-chat-[a-f0-9]{16}$/);
  assert.ok([...f.world.invocations.values()].some(invocation => invocation.caller_id === f.world.agents.get(launchSender)?.id));
  f.world.sendAs("claude-continuity-worker", launchSender, "worker reply to launch actor");
  assert.ok(JSON.stringify(await call("check_relay_inbox", {}, "chat-launch-first")).includes("worker reply to launch actor"));
  for (const [tool, args, session] of [
    ["use_relay_identity", { name: "changed-launch-owner" }, "chat-launch-first"],
    ["use_relay_identity", { name: DEFAULT_AGENT }, "chat-launch-first"],
    ["release_relay_identity", { name: launchSender }, "chat-launch-first"],
    ["release_relay_identity", { name: launchSender }, "chat-two"],
  ] as const) {
    const blocked = await call(tool, args, session);
    assert.equal(blocked.isError, true, JSON.stringify(blocked));
    assert.ok(JSON.stringify(blocked).includes(launchSender));
    assert.match(JSON.stringify(blocked), /active launches/);
  }
  const spawnId = launched.structuredContent.spawn_id;
  assert.equal((await call("get_relay_spawn_status", { spawn_id: spawnId }, "chat-launch-first")).isError, undefined);
  assert.equal((await call("release_relay_agent", { spawn_id: spawnId }, "chat-launch-first")).structuredContent.status, "released");
  assert.equal((await call("use_relay_identity", { name: "changed-launch-owner" }, "chat-launch-first")).isError, undefined);
  const createdTask = await call("create_relay_task", { title: "Claude actor continuity task" }, "chat-task-first");
  assert.equal(createdTask.isError, false, JSON.stringify(createdTask));
  const taskSender = (await call("relay_status", {}, "chat-task-first")).structuredContent.name;
  assert.match(taskSender, /^claude-chat-[a-f0-9]{16}$/);
  assert.equal((await call("check_relay_inbox", {}, "chat-task-first")).isError, undefined);
  assert.equal((await call("relay_status", {}, "chat-task-first")).structuredContent.name, taskSender);
  const beforeNative = Number((await f.database.query<{ count: string }>("SELECT count(*) FROM mcp_chat_identities WHERE grant_id=$1", [connector.grantId])).rows[0]!.count);
  {
    const denied = await call("send_relay_message", { to: a.name, text: "native before join", expected_sender_mode: "verified_native" }, "never-joined-native");
    assert.equal(denied.isError, true);
    assert.equal(Number((await f.database.query<{ count: string }>("SELECT count(*) FROM mcp_chat_identities WHERE grant_id=$1", [connector.grantId])).rows[0]!.count), beforeNative);
  }
  const sent = await call("send_relay_message", { to: a.name, text: "first send before joining" }, "chat-first-send");
  assert.equal(sent.isError, undefined, JSON.stringify(sent));
  const firstSender = (await call("relay_status", {}, "chat-first-send")).structuredContent.name;
  assert.match(firstSender, /^claude-chat-[a-f0-9]{16}$/);
  assert.notEqual(firstSender, DEFAULT_AGENT);
  assert.ok([...f.world.messages.values()].some(message => message.text === "first send before joining" && message.agent_name === firstSender));
  const inboxFirst = await call("check_relay_inbox", {}, "chat-inbox-first");
  assert.equal(inboxFirst.isError, true, JSON.stringify(inboxFirst));
  assert.match(JSON.stringify(inboxFirst), /Call join_relay first/);
  assert.equal((await call("join_relay", {}, "chat-inbox-first")).isError, undefined);
  const inboxName = (await call("relay_status", {}, "chat-inbox-first")).structuredContent.name;
  assert.match(inboxName, /^claude-chat-[a-f0-9]{16}$/);
  f.world.addAgent("reply-peer");
  const incoming = f.world.sendAs("reply-peer", inboxName, "reply to this exact inbox");
  const inboxRead = await call("check_relay_inbox", {}, "chat-inbox-first");
  assert.ok(JSON.stringify(inboxRead).includes("reply to this exact inbox"), JSON.stringify(inboxRead));
  const reply = await call("send_relay_message", { to: "reply-peer", text: "same inbox reply", reply_to: incoming.message.id }, "chat-inbox-first");
  assert.equal(reply.isError, undefined, JSON.stringify(reply));
  assert.ok([...f.world.messages.values()].some(message => message.text === "same inbox reply" && message.agent_name === inboxName));
  f.world.channels.set("ops", { id: "ch_ops", name: "ops", topic: null, members: new Set(), archived: false });
  const subscribed = await call("subscribe_relay_channel", { channel: "ops", hosted: true }, "chat-channel-first");
  assert.equal(subscribed.isError, undefined, JSON.stringify(subscribed));
  const channelName = (await call("relay_status", {}, "chat-channel-first")).structuredContent.name;
  const posted = await call("post_relay_channel", { channel: "ops", text: "same channel actor", hosted: true }, "chat-channel-first");
  assert.equal(posted.isError, undefined, JSON.stringify(posted));
  assert.ok([...f.world.messages.values()].some(message => message.text === "same channel actor" && message.agent_name === channelName));
  const remote = f.world.agents.get(firstSender)!;
  f.world.agents.delete(firstSender);
  const missing = await call("join_relay", {}, "chat-first-send");
  assert.equal(missing.isError, true);
  assert.match(missing.content[0].text, /release_relay_identity.*join_relay/);
  f.world.agents.set(firstSender, remote);
  const beforeBatch = Number((await f.database.query<{ count: string }>("SELECT count(*) FROM mcp_chat_identities WHERE grant_id=$1", [connector.grantId])).rows[0]!.count);
  const batch = await fetch(f.base + "/mcp", { method: "POST", headers: { authorization: `Bearer ${connector.token}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify([1, 2].map(id => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "join_relay", arguments: {}, _meta: { "com.anthropic/session": `batch-${id}` } } }))) });
  assert.equal(batch.status, 400);
  assert.equal(Number((await f.database.query<{ count: string }>("SELECT count(*) FROM mcp_chat_identities WHERE grant_id=$1", [connector.grantId])).rows[0]!.count), beforeBatch);
  const impersonation = await call("send_relay_message", { to: a.name, text: "cannot send as sibling", as: a.name }, "chat-two");
  assert.equal(impersonation.isError, true);
  assert.match(impersonation.content[0].text, /approved|authorized|acts only/);
  const native = await call("send_relay_message", { to: a.name, text: "requires native proof", expected_sender_mode: "verified_native" }, "chat-one");
  assert.equal(native.isError, true);
  assert.match(native.content[0].text, /no verified native Desktop chat authority/);
  const desktop = await call("join_relay", { desktop_address: "desktop@machine" }, "chat-one");
  assert.equal(desktop.isError, true);
  assert.match(desktop.content[0].text, /cannot link a desktop identity/);
  const renamed = await call("use_relay_identity", { name: "claude-chat-proof" }, "chat-one");
  assert.equal(renamed.isError, undefined, JSON.stringify(renamed));
  assert.equal((await call("relay_status", {}, "chat-one")).structuredContent.name, "claude-chat-proof");
  assert.equal((await call("join_relay", {})).structuredContent.name, DEFAULT_AGENT);
  const legacy = f.world.sendAs("reply-peer", DEFAULT_AGENT, "existing connector conversation");
  const legacyFirstRead = await call("check_relay_inbox", {}, "legacy-chat");
  assert.equal(legacyFirstRead.isError, true, JSON.stringify(legacyFirstRead));
  assert.ok(!JSON.stringify(legacyFirstRead).includes("existing connector conversation"));
  assert.equal((await call("list_relay_identities", {}, "legacy-chat")).structuredContent.original_agent, DEFAULT_AGENT);
  assert.equal((await call("use_relay_identity", { name: DEFAULT_AGENT }, "legacy-chat")).isError, undefined);
  assert.ok(JSON.stringify(await call("check_relay_inbox", {}, "legacy-chat")).includes("existing connector conversation"));
  const legacyReply = await call("send_relay_message", { to: "reply-peer", text: "old inbox reply", reply_to: legacy.message.id }, "legacy-chat");
  assert.equal(legacyReply.isError, undefined, JSON.stringify(legacyReply));
  assert.equal((await call("use_relay_identity", { name: "claude-chat-proof" }, "shared-release-chat")).isError, undefined);
  const released = await call("release_relay_identity", { name: "claude-chat-proof" }, "chat-one");
  assert.equal(released.isError, undefined, JSON.stringify(released));
  assert.equal((await call("relay_status", {}, "chat-one")).structuredContent.name, DEFAULT_AGENT);
  assert.equal((await call("relay_status", {}, "shared-release-chat")).structuredContent.name, DEFAULT_AGENT);
  const afterReleaseSend = await call("send_relay_message", { to: firstSender, text: "release keeps original inbox" }, "chat-one");
  assert.equal(afterReleaseSend.isError, undefined, JSON.stringify(afterReleaseSend));
  assert.equal((await call("join_relay", {}, "chat-one")).structuredContent.name, DEFAULT_AGENT);
  assert.ok([...f.world.messages.values()].some(message => message.text === "release keeps original inbox" && message.agent_name === DEFAULT_AGENT));
  const countNames = async () => Number((await f.database.query<{ count: string }>("SELECT count(DISTINCT p.agent_name) FROM mcp_chat_identities i JOIN hosted_relay_participants p ON p.id=i.participant_id AND p.chat_grant_id=i.grant_id WHERE i.grant_id=$1 AND p.agent_name ~ '^claude-chat-[0-9a-f]{16}$'", [connector.grantId])).rows[0]!.count);
  const beforeReserved = await countNames();
  const reserved = await call("use_relay_identity", { name: "claude-chat-0000000000000001" }, "reserved-pattern-attempt");
  assert.equal(reserved.isError, true);
  assert.match(reserved.content[0].text, /reserved for automatic/);
  assert.equal(await countNames(), beforeReserved);
  const template=(await f.database.query<{ value: Record<string, unknown> }>("SELECT to_jsonb(p) AS value FROM hosted_relay_participants p WHERE p.chat_grant_id=$1 AND p.agent_name ~ '^claude-chat-[0-9a-f]{16}$' LIMIT 1",[connector.grantId])).rows[0]!.value;
  let seeded=0;
  const fillTo=async(target:number)=>{
    const missing=target-await countNames();if(missing<=0)return;
    const from=seeded+1;seeded+=missing;
    await f.database.query(`WITH seeded AS (
      INSERT INTO hosted_relay_participants SELECT (jsonb_populate_record(NULL::hosted_relay_participants,
        $1::jsonb || jsonb_build_object('id',gen_random_uuid(),'agent_name','claude-chat-'||lpad(to_hex(n),16,'0'),'agent_remote_id','quota-fixture-'||n))).*
        FROM generate_series($2::int,$3::int) AS n RETURNING id
      ) INSERT INTO mcp_chat_identities(id,grant_id,session_hash,participant_id,created_at,last_seen_at)
        SELECT gen_random_uuid(),$4,'quota-fixture-'||id,id,now(),now() FROM seeded`,[JSON.stringify(template),from,seeded,connector.grantId]);
  };
  await fillTo(MAX_CHAT_NAMES);
  const beyondOldCap=await call("join_relay",{},"after-100-automatic-chats");
  assert.equal(beyondOldCap.isError,undefined,JSON.stringify(beyondOldCap));
  const freeName=beyondOldCap.structuredContent.name;
  assert.equal(await countNames(),MAX_CHAT_NAMES+1);
  await fillTo(MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES);
  const sentBeforeCap = f.world.messages.size;
  for (const tool of ["join_relay", "send_relay_message"]) {
    const capped = await call(tool, tool === "send_relay_message" ? { to: b.name, text: "overflow must not send" } : {}, "cap-overflow");
    assert.equal(capped.isError, true);
    const message = capped.content[0].text;
    assert.match(message, /1000 automatic chat identities/);
    assert.match(message, /list_relay_identities.*release_relay_identity/);
    assert.match(message, /use_relay_identity/);
    assert.ok(message.includes(JSON.stringify(DEFAULT_AGENT)));
    assert.doesNotMatch(message, /reuse one|claude-chat-[0-9a-f]{16}/i);
  }
  assert.equal(await countNames(), MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES);
  assert.equal(f.world.messages.size, sentBeforeCap);
  const otherChat = await call("use_relay_identity", { name: freeName }, "cap-overflow");
  assert.match(otherChat.content[0].text, /reserved for automatic/);
  const original = await call("use_relay_identity", { name: DEFAULT_AGENT }, "cap-original");
  assert.equal(original.structuredContent.agent, DEFAULT_AGENT);
  const named = await call("use_relay_identity", { name: "cap-named-chat" }, "cap-named");
  assert.equal(named.structuredContent.agent, "cap-named-chat");
  assert.equal(await countNames(), MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES);
  assert.equal((await call("release_relay_identity", { name: freeName }, "cap-manager")).isError, undefined);
  const afterRelease = await call("join_relay", {}, "cap-overflow");
  assert.equal(afterRelease.isError, undefined, JSON.stringify(afterRelease));
  assert.notEqual(afterRelease.structuredContent.name, DEFAULT_AGENT);
  assert.equal(await countNames(), MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES);
  const maxName = "c".repeat(64);
  const allowed = await call("use_relay_identity", { name: maxName }, "chat-limit");
  assert.equal(allowed.structuredContent.agent, maxName);
  const tooLong = await call("use_relay_identity", { name: maxName + "x" }, "chat-limit");
  assert.equal(tooLong.isError, true);
  assert.equal((await call("relay_status", {}, "chat-limit")).structuredContent.name, maxName);
  const longDefault = "claude-" + "x".repeat(90);
  await f.database.query("UPDATE mcp_oauth_grants SET agent_name=$2, agent_remote_id=NULL WHERE id=$1", [connector.grantId, longDefault]);
  const reset = await call("use_relay_identity", { name: longDefault }, "chat-two");
  assert.equal(reset.isError, undefined, JSON.stringify(reset));
  assert.equal(reset.structuredContent.agent, longDefault);
  const resetSend = await call("send_relay_message", { to: firstSender, text: "explicit original actor persists" }, "chat-two", "reset-new-transport");
  assert.equal(resetSend.isError, undefined, JSON.stringify(resetSend));
  assert.equal((await call("join_relay", {}, "chat-two")).structuredContent.name, longDefault);
  assert.ok([...f.world.messages.values()].some(message => message.text === "explicit original actor persists" && message.agent_name === longDefault));
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=now() WHERE id=$1", [connector.grantId]);
  assert.equal((await rpc("tools/call", "relay_status", {}, "chat-two")).response.status, 401);
});


test("a grant refused during Claude context resolution is a refusal, not an outage or a shared-actor fallback", async t => {
  const f = await fixture(t);
  const connector = await f.anotherConnection();
  await f.database.query(`UPDATE mcp_oauth_clients SET redirect_uris=$2 WHERE client_id=(SELECT client_id FROM mcp_oauth_grants WHERE id=$1)`,
    [connector.grantId, ["https://claude.ai/api/mcp/auth_callback"]]);
  await f.database.query("UPDATE mcp_oauth_grants SET resource=$2,chatgpt_events=false WHERE id=$1", [connector.grantId, ORIGIN + "/mcp"]);
  const stub = t.mock.method(ChatEvents.prototype, "resolveSession", async () => { throw new McpOAuthAccessRefused(); });
  t.after(() => stub.mock.restore());
  const response = await fetch(f.base + "/mcp", { method: "POST", headers: { authorization: `Bearer ${connector.token}`,
    "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1,
    method: "tools/call", params: { name: "relay_status", arguments: {}, _meta: { "com.anthropic/session": "revoked-after-admission" } } }) });
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error.code, -32003);
  assert.equal(Number((await f.database.query<{ count: string }>("SELECT count(*) FROM hosted_relay_participants WHERE chat_grant_id=$1", [connector.grantId])).rows[0]!.count), 0);
});

test("Claude release reports detachment when another chat rebinds the same participant before cleanup", async t => {
  const f = await fixture(t);
  await f.name("old-chat", "claude-release-race");
  await f.tool("relay_events_status", {}, "original-inbox");
  const original = (await f.database.query<{ id: string; name: string; relaycast_workspace_id: string }>(
    "SELECT id,agent_name AS name,relaycast_workspace_id FROM hosted_relay_participants WHERE workspace_id=$1 AND chat_grant_id IS NULL AND agent_name=$2", [f.owner.workspaceId, DEFAULT_AGENT])).rows[0]!;
  assert.ok(original);
  const service = new ChatEvents(f.database, KEYRING, f.clock);
  const released = await service.releaseIdentity(await f.connection(), original.relaycast_workspace_id, "claude-release-race",
    async () => { await f.name("new-chat", "claude-release-race"); }, original);
  assert.equal(released.status, "detached");
});
