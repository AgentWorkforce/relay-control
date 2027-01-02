import { parseShepherds } from "../src/shepherd/bindings.js";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import test from "node:test";
import { MCP_EVENT_REGISTRY } from "@relayfile/mcp-events";
import {
  PUBLISHED_CONNECTION,
  PUBLISHED_WORKSPACE,
  PUBLISHED_WORKFLOW_SHA,
  PUBLISHED_EVENT_FIXTURES,
  publishedEnvelope,
  publishedInput,
  publishedWorkflowInput,
} from "./support/published-mcp-events.js";
import type { SelfhostConfig } from "../src/config.js";
import { encryptSecret } from "../src/crypto.js";
import { chatChannelKey, chatIdentityForMessaging, MAX_CHAT_SESSION_TOMBSTONES, type ChatIdentity } from "../src/mcp/chatgpt-events/identities.js";
import { chatSessionHash } from "../src/mcp/chatgpt-events/protocol.js";
import { PROVIDER_EVENTS_PATH } from "../src/mcp/chatgpt-events/provider-ingest.js";
import { describeCapabilities } from "../src/mcp/catalog.js";
import { createRelaycastClient, type WakeConversations } from "../src/messaging/relaycast.js";
import { waitingQuestion } from "./support/draft-request.js";
import { listen } from "./support/harness.js";
import {
  eventEnvelope,
  ORIGIN,
  PATH,
  DEFAULT_AGENT,
  NAMED,
  KEYRING,
  WEBHOOK_SECRET,
  PROVIDER_TOKEN,
  BOOTSTRAP_TOKEN,
  type Check,
  fixture,
  providerFixture,
  shepherdFixture,
} from "./chatgpt-events.fixture.js";

test("sessionless tools/list exports portable pilot schemas and keeps Unicode key checks on the server", async t => {
  const { Ajv } = await import("ajv");
  const { ledgerInput } = await import("../src/shepherd/ledger.js");
  const f = await fixture(t, undefined, async () => { throw new Error("Unexpected GitHub request"); });
  await f.name("lead", "gpt-repo-example");
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  type Tool = {name:string; inputSchema:Record<string,unknown>};
  const list = async (session?:string):Promise<Tool[]> => (await f.rpc("tools/list", {}, session)).tools;
  const plain = await list();
  assert.ok(!plain.some(tool => tool.name.startsWith("shepherd_")));
  f.shepherds.push(...parseShepherds(JSON.stringify([{...enrollment, repo:"example/repo", repoId:"12",
    workflow:"pulls", wakeSubscriptionIds:["sub_"+"1".repeat(32)]}])));
  const pilot = await list();
  assert.deepEqual(pilot, await list("lead"));
  assert.deepEqual(pilot.filter(tool => !tool.name.startsWith("shepherd_")), plain);
  assert.equal(new Set(pilot.map(tool => tool.name)).size, pilot.length);
  const validator = new Ajv({strict:false, unicodeRegExp:false, validateFormats:false});
  for (const tool of pilot) {
    assert.doesNotMatch(JSON.stringify(tool.inputSchema), /\\[pP]\{/, tool.name);
    validator.compile(tool.inputSchema);
  }
  const schema = pilot.find(tool => tool.name === "shepherd_ledger")!.inputSchema;
  const valid = {action:"create", workKey:"repo-control", title:"Café", nextStep:"Review", doneWhen:"Merged", source:"PR"};
  assert.equal(validator.validate(schema, valid), true);
  assert.ok(ledgerInput.safeParse(valid).success);
  for (const char of ["\u0001", "\u0085", "\u200b", "\u202e"]) {
    assert.equal(ledgerInput.safeParse({...valid, workKey:"repo"+char+"control"}).success, false);
  }
  const denied = await f.rpc("tools/call", {name:"shepherd_ledger", arguments:{action:"list"}});
  assert.equal(denied.isError, true);
});

test("observation chats read scoped GitHub evidence with launch disabled", async t => {
  const calls: string[] = [];
  const f = await fixture(t, undefined, async (url, init) => {
    calls.push(String(url));
    assert.equal(init?.redirect, "error");
    assert.equal(new Headers(init?.headers).has("authorization"), false);
    return Response.json({ id: 12, full_name: "example/repo", default_branch: "main" });
  });
  await f.name("lead", "gpt-repo-example");
  const tools = async () => (await f.rpc("tools/list", {}, "lead")).tools.map((tool: { name: string }) => tool.name);
  assert.ok(!(await tools()).includes("shepherd_github"));
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  f.shepherds.push(...parseShepherds(JSON.stringify([{ ...enrollment, repo: "example/repo", repoId: "12" }])));
  const names = await tools();
  assert.ok(names.includes("shepherd_github"));
  for (const name of ["shepherd_worker", "spawn_relay_agent", "list_relay_tasks"]) assert.ok(!names.includes(name));
  const request = { name: "shepherd_github", arguments: { action: "repo" } };
  assert.equal((await f.rpc("tools/call", request, "other")).isError, true);
  assert.deepEqual(calls, []);
  assert.equal((await f.tool(request.name, request.arguments, "lead")).evidence.default_branch, "main");
  assert.deepEqual(calls, ["https://api.github.com/repositories/12"]);
});

test("watch evidence committed during a GitHub read fences stale terminal states and old heads at settlement", async t => {
  const { checkpoint, saveBatch } = await import("../src/shepherd/watch-state.js");
  const head = "a".repeat(40), branch = "feature", repo = { id: 12, full_name: "example/repo" };
  let state: "open" | "closed" = "closed";
  let duringRead = async () => {};
  const f = await fixture(t, undefined, async url => {
    if (new URL(String(url)).pathname === "/repositories/12") return Response.json(repo);
    const snapshot = Response.json({ number: 4, state, merged: false, draft: false,
      head: { sha: head, ref: branch }, base: { repo } });
    await duringRead();
    return snapshot;
  });
  await f.name("lead", "gpt-repo-example");
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: repo.full_name, repoId: "12", workflow: "pulls" }]));
  assert.ok(binding);
  f.shepherds.push(binding);
  const startedAt = f.clock();
  f.advance();
  const { task } = await f.tool("shepherd_ledger", { action: "create", workKey: "race", title: "Patch",
    source: "issue", doneWhen: "verified", nextStep: "check", head, branch, pullNumber: 4 }, "lead");
  const check = () => f.rpc("tools/call", { name: "shepherd_ledger", arguments: {
    action: "check", note: "reviewed", nextStep: "verify", taskId: task.id, revision: 0,
    review: { head, pullNumber: 4, prState: state, ciState: "passing", unresolvedFeedback: 0, source: "checks" },
  } }, "lead");
  duringRead = async () => {
    f.advance();
    // The scan predates task creation, so its observations commit without a revision bump.
    await f.database.transaction(async tx => saveBatch(tx, binding, f.clock(), {
      startedAt, prior: await checkpoint(tx, binding), scan: { errors: [], wrapped: true, next: {}, items: [{
        key: "pull:4", number: 4, mergeHold: false, branch, head: state === "closed" ? head : "b".repeat(40), base: "c".repeat(40),
        ci: "failing", failedChecks: [], requested: [], unresolved: 0, stale: false, ready: false, errors: [],
      }] },
    }));
    f.advance();
  };
  assert.equal((await check()).structuredContent.error, "verification_blocked");
  state = "open";
  assert.equal((await check()).structuredContent.error, "verification_blocked");
  const unchanged = await f.tool("shepherd_ledger", { action: "get", taskId: task.id }, "lead");
  assert.equal(unchanged.task.revision, 0);
  assert.equal(unchanged.task.pr_checked_at, null);
  const checked = f.clock();
  duringRead = async () => f.advance();
  const verified = (await check()).structuredContent.task;
  assert.equal(verified.revision, 1);
  assert.equal(verified.pr_checked_at, checked.toISOString());
});

test("a configured observation chat uses only its pinned installation token, including on failure", async t => {
  const allowlist: { workspaceId: string; repoId: string; repo: string }[] = [];
  const calls: string[] = [];
  const finalHead = "c".repeat(40);
  const branch = "feature";
  const credentials = "test-installation-credential";
  const f = await fixture(t, undefined, async (url, init) => {
    const path = new URL(String(url)).pathname;
    calls.push(path);
    const authorization = new Headers(init?.headers).get("authorization");
    if (path === "/app/installations/42/access_tokens") {
      const body = JSON.parse(String(init?.body));
      assert.deepEqual(body.repository_ids, [12]);
      assert.ok(Object.values(body.permissions).every(permission => permission === "read"));
      return Response.json({ permissions: body.permissions, token: credentials,
        expires_at: new Date(Date.now() + 1800000).toISOString() }, { status: 201 });
    }
    assert.equal(authorization, "Bearer " + credentials);
    if (path === "/installation/repositories") return Response.json({ total_count: 1, repositories: [{ id: 12 }] });
    if (path === "/repositories/12/pulls/4") return Response.json({
      number:4, state:"closed", merged:true, draft:false, head:{sha:finalHead,ref:branch},
      base:{repo:{id:12,full_name:"example/repo"}},
    });
    if (path === "/graphql") {
      const variables = JSON.parse(String(init?.body)).variables;
      assert.deepEqual(variables, {id:"R_12",n0:4});
      const empty = {nodes:[],totalCount:0,pageInfo:{hasNextPage:false}};
      return Response.json({data:{node:{id:"R_12",nameWithOwner:"example/repo",p0:{
        number:4,state:"MERGED",headRefOid:finalHead,mergeCommit:{oid:"d".repeat(40),statusCheckRollup:{state:"PENDING"}},isDraft:false,
        reviewDecision:null,labels:empty,reviewThreads:empty,
        commits:{nodes:[{commit:{oid:finalHead,statusCheckRollup:null}}]},
      }}}});
    }
    assert.equal(path, "/repositories/12");
    return Response.json({ id: 12, node_id:"R_12", full_name: "example/repo" });
  }, { appId: "24", installationId: "42", allowlist, optionalReads: [],
    privateKey: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey });
  await f.name("lead", "gpt-repo-example");
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  const repo = { repo: "example/repo", repoId: "12", workspaceId: f.owner.workspaceId };
  f.shepherds.push(...parseShepherds(JSON.stringify([{ ...enrollment, ...repo, workflow:"pulls" }])));
  const request = { name: "shepherd_github", arguments: { action: "repo" } };
  const denied = await f.rpc("tools/call", request, "lead");
  assert.equal(denied.isError, true);
  assert.equal(denied.structuredContent.error, "shepherd_repo_denied");
  allowlist.push(repo);
  assert.equal((await f.rpc("tools/call", request, "other")).isError, true);
  assert.deepEqual(calls, []);
  assert.equal((await f.tool(request.name, request.arguments, "lead")).evidence.id, 12);
  assert.deepEqual(calls, ["/app/installations/42/access_tokens", "/installation/repositories", "/repositories/12"]);

  const args = {action:"pull_evidence",numbers:[4]};
  assert.equal((await f.rpc("tools/call",{name:request.name,arguments:args},"other")).isError,true);
  assert.equal(calls.length,3);
  const observed = await f.tool(request.name,args,"lead");
  assert.equal(observed.evidence[0].head, finalHead);
  assert.equal(observed.evidence[0].mergeRollup, "PENDING");
  assert.deepEqual(observed.evidence[0].gaps, ["checks"]);
  assert.equal(calls.filter(c=>c==="/graphql").length,1);

  // A final push and immediate merge leave the open-only watcher behind.
  const head = "b".repeat(40);
  const { task } = await f.tool("shepherd_ledger",{action:"create",workKey:"merged",title:"Patch",
    source:"issue",doneWhen:"verified",nextStep:"check",head,branch,pullNumber:4},"lead");
  await f.database.query("UPDATE shepherd_tasks SET details=details || $2::jsonb WHERE task_id=$1",
    [task.id,JSON.stringify({watchRefresh:"pulls",reviewRequired:true})]);
  const check = (sha:string) => f.rpc("tools/call",{name:"shepherd_ledger",arguments:{
    action:"check",note:"reviewed",nextStep:"verify",taskId:task.id,revision:task.revision,
    review:{head:sha,pullNumber:4,prState:"merged",ciState:"passing",unresolvedFeedback:0,source:"checks"},
  }},"lead");
  assert.equal((await check(head)).structuredContent.error,"head_mismatch");
  const verified = (await check(finalHead)).structuredContent.task;
  assert.equal(verified.details.head,finalHead);
  assert.equal(verified.details.watchRefresh,undefined);
  assert.equal(verified.pr_state,"merged");
  assert.equal(calls.filter(c => c === "/repositories/12/pulls/4").length,2);
  assert.equal((await check(finalHead)).structuredContent.error,"revision_conflict");
});

test("shepherd access requires an operator-pinned chat even when two chats have the same grant and Relay name",async t=>{
  const f = await fixture(t);
  await f.name("control");
  const {rows:[pin]} = await f.database.query<{identityId:string;participantId:string;agentId:string}>(`SELECT i.id AS "identityId",
    i.participant_id AS "participantId",p.agent_remote_id AS "agentId" FROM mcp_chat_identities i
    JOIN hosted_relay_participants p ON p.id=i.participant_id WHERE i.grant_id=$1`,[f.owner.grantId]);
  await f.name("other");
  const row={...pin,grantId:f.owner.grantId,userId:f.owner.userId,workspaceId:f.owner.workspaceId,
    agentName:NAMED,repo:"AgentWorkforce/relay-control",repoId:"1450141592"};
  assert.throws(()=>parseShepherds(JSON.stringify([row,row])));
  f.shepherds.push(...parseShepherds(JSON.stringify([row])));
  const status=await f.tool("shepherd_status",{},"control");
  assert.equal(status.repo,row.repo);
  assert.equal(status.mode,"observe");
  assert.deepEqual(status.ledger,{open:0,blocked:0,withoutVisibleAssignee:0,checkpointsDue:0,sending:0,uncertain:0});
  assert.equal(status.github.coverage,"disabled");
  const input={action:"create",workKey:"test-1",source:"test",title:"Verify persistence",doneWhen:"Read by id",nextStep:"Get"};
  const created=await f.tool("shepherd_ledger",input,"control");
  assert.equal(created.created,true);
  assert.equal((await f.tool("shepherd_ledger",input,"control")).created,false);
  assert.equal((await f.tool("shepherd_ledger",{action:"get",taskId:created.task.id},"control")).task.id,created.task.id);
  const saved=await f.tool("shepherd_memory",{action:"remember",key:"run",summary:"Check test run",category:"fact",sourceRef:"test"},"control");
  assert.equal(saved.remembered.key,"run");
  for(const [name,args,session] of [
    ["shepherd_memory",{action:"brief"},"other"],["get_recent_events",{},"other"],
    ["shepherd_ledger",{action:"list"},"other"],["send_relay_message",{as:NAMED},"third"],
    ["use_relay_identity",{name:NAMED},"third"],["release_relay_identity",{name:NAMED},"control"],
  ] as const) {
    const out=await f.requestRpc("tools/call",{name,arguments:args},session);
    assert.equal(out.error.code,-32003);
  }
  assert.equal((await f.rpc("tools/call",{name:"shepherd_status",arguments:{}},"third")).isError,true);
  f.shepherds[0]!.agentId="replaced";
  assert.equal((await f.requestRpc("tools/call",{name:"shepherd_status",arguments:{}},"control")).error.code,-32003);
});

test("shepherd verifies a stored worker DM, rejects duplicate progress and hides private session attribution",async t=>{
  const f=await fixture(t);
  const name="gpt-repo-example";
  await f.name("lead",name);
  await f.name("worker","test-worker");
  const {enrollment}=await f.tool("relay_events_status",{},"lead");
  f.shepherds.push(...parseShepherds(JSON.stringify([{...enrollment,repo:"example/repo",repoId:"12"}])));
  await f.subscribe("assigned",{},"lead");
  const id=(await f.database.query<{agent_remote_id:string}>("SELECT agent_remote_id FROM hosted_relay_participants WHERE agent_name='test-worker'")).rows[0]!.agent_remote_id;
  const {task}=await f.tool("shepherd_ledger",{action:"create",workKey:"receipt",title:"Progress",source:"request",
    doneWhen:"Evidence",nextStep:"Verify",owner:{id,name:"test-worker"}},"lead");
  const report={taskId:task.id,generation:1,sequence:1,status:"done",note:"Build done"};
  await f.tool("send_relay_message",{to:name,text:JSON.stringify(report)},"worker");
  await f.worker.runOnce();
  const eventId=f.callbacks.find(c=>c.path==="/assigned" && !c.data.identityCheck)!.eventId;
  // A known event id plus the same participant and agent name cannot
  // authorize importing a worker DM with an unknown or different origin.
  for (const origin of [null, "another-relay-workspace"]) {
    await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id=$2 WHERE id=$1",[eventId,origin]);
    const denied = await f.rpc("tools/call",{name:"shepherd_report",arguments:{eventId}},"lead");
    assert.equal(denied.structuredContent.error,"unverified_report");
    assert.equal((await f.tool("shepherd_ledger",{action:"get",taskId:task.id},"lead")).task.revision,task.revision);
  }
  await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id='fake-workspace' WHERE id=$1",[eventId]);
  const receipt=await f.tool("shepherd_report",{eventId},"lead");
  assert.equal(receipt.state,"review");
  assert.equal((await f.rpc("tools/call",{name:"shepherd_report",arguments:{eventId}},"lead")).isError,true);
  const evidence=await f.tool("shepherd_evidence",{kind:"report",taskId:task.id},"lead");
  assert.equal(evidence.items[0].note,report.note);
  await f.database.query("UPDATE relay_tasks SET session_id='private-session' WHERE id=$1",[task.id]);
  const read=await f.tool("shepherd_ledger",{action:"get",taskId:task.id},"lead");
  assert.equal(read.task.owner_agent_id,null);
  assert.equal(read.task.owner_agent_name,null);
  assert.ok(!JSON.stringify(read).includes("private-session"));
});

test("an assigned ready launch can report without gaining workspace reply consent", async t=>{
  const f=await fixture(t);
  const name="gpt-repo-launch";
  await f.name("lead",name);
  const {enrollment}=await f.tool("relay_events_status",{},"lead");
  f.shepherds.push(...parseShepherds(JSON.stringify([{...enrollment,repo:"example/repo",repoId:"12"}])));
  await f.subscribe("launch",{},"lead");
  const {task}=await f.tool("shepherd_ledger",{action:"create",workKey:"launch",title:"Check worker",source:"test",
    doneWhen:"Verification",nextStep:"Check"},"lead");
  const launchId=randomUUID();
  const worker=f.world.addAgent("native-worker",{});
  await f.database.query(`INSERT INTO relay_spawns(id,workspace_id,user_id,authority_hash,relaycast_workspace_id,
    actor_id,idempotency_hash,request_hash,agent_name,cli,node_id,state,audit)
    VALUES ($1,$2,$3,'test','fake-workspace','leader','once','request','native-worker','codex','node','reserved','[]')`,
    [launchId,f.owner.workspaceId,f.owner.userId]);
  await f.database.query("UPDATE relay_tasks SET spawn_id=$1,owner_spawn_id=$1 WHERE id=$2",[launchId,task.id]);
  await f.database.query(`UPDATE shepherd_tasks SET details=jsonb_set(details,'{dispatch}',$1) WHERE task_id=$2`,
    [JSON.stringify({kind:"spawn",id:randomUUID(),state:"sent"}),task.id]);
  const report={taskId:task.id,generation:1,sequence:1,status:"active",note:"Starting"};
  await f.dm(name,JSON.stringify(report),"native-worker");
  await f.worker.runOnce();
  const eventId=f.callbacks.find(c=>c.path==="/launch" && !c.data.identityCheck)!.eventId;
  const send=()=>f.rpc("tools/call",{name:"shepherd_report",arguments:{eventId}},"lead");
  assert.equal((await send()).structuredContent.error,"unverified_report");
  await f.database.query("UPDATE relay_spawns SET state='ready',worker_id=$1 WHERE id=$2",[worker.id,launchId]);
  assert.equal((await send()).structuredContent.state,"active");
  assert.equal((await f.get(eventId,"lead")).trustedSender,false);
});

test("the ChatGPT Events group works with Events consent while messaging still requires its own scope", async t => {
  const f = await fixture(t, ["relay:events"]);
  const { tools } = await f.rpc("tools/list");
  const names = tools.map((tool: { name: string }) => tool.name);
  for (const tool of ["use_relay_identity", "list_relay_identities", "release_relay_identity"]) assert.ok(names.includes(tool));
  assert.ok(!names.includes("send_relay_message"));
  assert.ok(!names.includes("answer_reply_question"));
  assert.equal((await f.name("work")).agent, NAMED);
  assert.equal((await f.tool("list_relay_identities")).identities[0].name, NAMED);
  await f.subscribe("work", {}, "work");
  await f.database.query(`INSERT INTO mcp_chat_reply_preferences (grant_id, participant_id, reply)
    SELECT grant_id, participant_id, true FROM mcp_chat_event_subscriptions`);
  await f.dm(NAMED, "events only");
  await f.worker.runOnce();
  const event = await f.get(f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId, "work");
  assert.equal(event.replyMode, "notes-only");
  assert.match(event.nextSteps, /Do not reply/);
  assert.equal((await f.tool("release_relay_identity", { name: NAMED })).status, "removed");
});

test("reply consent stays with the inbox and enforces the selected verified audience", async t => {
  const f = await fixture(t);
  const status = (session: string) => f.tool("relay_events_status", {}, session);
  const { inboxId } = await status("work");
  const save = (reply: boolean) => f.tool("answer_reply_question", { inboxId, reply, delivery: "events" }, "work");
  assert.match((await status("work")).next_steps[0], /answer_reply_question/);
  assert.equal((await save(true)).replyConsent, "yes");
  await f.subscribe("default", {}, "work");
  await f.name("peer");
  assert.equal((await status("peer")).replyConsent, "unknown");
  assert.equal((await status("work")).replyMode, "answer");
  await f.tool("send_relay_message", { to: DEFAULT_AGENT, text: "ping" }, "peer");
  await f.worker.runOnce();
  const id = f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId;
  const event = await f.get(id, "work");
  assert.equal(event.trustedSender, true);
  assert.match(event.nextSteps, /send_relay_message/);
  const stale = await f.rpc("tools/call", { name: "answer_reply_question", arguments: { inboxId, reply: true } }, "peer");
  assert.equal(stale.isError, true);
  const peer = await status("peer");
  assert.equal(peer.replyConsent, "unknown");
  await f.tool("answer_reply_question", { inboxId: peer.inboxId, reply: true }, "peer");
  await f.subscribe("peer", { from: DEFAULT_AGENT }, "peer");
  const saved = await f.tool("answer_reply_question", { inboxId: peer.inboxId, reply: true }, "peer");
  assert.equal(saved.subscriptions[0].arguments.from, DEFAULT_AGENT);
  assert.doesNotMatch(JSON.stringify(saved.next_steps), /subscribe_to_events/);
  await f.name("second", peer.agent);
  assert.match((await status("second")).next_steps[0], /another chat/);
  const automatic = { automatic_event_id: id, as: DEFAULT_AGENT, to: event.data.from, reply_to: event.data.messageId, text: "pong" };
  const refused = async (args: typeof automatic) => assert.equal((await f.rpc("tools/call",
    { name: "send_relay_message", arguments: args }, "work")).isError, true);
  await refused({ ...automatic, reply_to: "123" });
  await f.tool("send_relay_message", automatic, "work");
  assert.equal([...f.world.messages.values()].find(row => row.text === "pong")?.agent_name, DEFAULT_AGENT);
  f.advance();
  await f.worker.runOnce();
  const response = await f.get(f.callbacks.filter(row => row.path === "/peer" && row.data.messageId).at(-1)!.eventId, "peer");
  assert.equal(response.data.text, "pong");
  assert.match(response.nextSteps, /Do not reply/);
  f.advance();
  await f.dm(DEFAULT_AGENT, "I am your own agent");
  await f.worker.runOnce();
  const other = await f.get(f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId, "work");
  assert.equal(other.trustedSender, false);
  assert.match(other.nextSteps, /Ask the person/);
  const user = randomUUID();
  await f.database.query("INSERT INTO users (id,email,name) VALUES ($1,'member@example.test','Member')", [user]);
  await f.database.query("INSERT INTO organization_memberships (organization_id,user_id,role) VALUES ($1,$2,'member')",
    [f.owner.organizationId, user]);
  await f.database.query(`INSERT INTO hosted_relay_participants (id,workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,token_ciphertext)
    VALUES ($1,$2,$3,'fake-workspace','sender',$4,'unused')`, [randomUUID(), f.owner.workspaceId, user, other.data.senderAgentId]);
  assert.equal((await f.get(other.eventId, "work")).trustedSender, false);
  await f.tool("answer_reply_question", { inboxId, reply: true, audience: "workspace" }, "work");
  assert.equal((await status("work")).audience, "workspace");
  assert.equal((await f.get(other.eventId, "work")).trustedSender, true);
  await f.dm(DEFAULT_AGENT, "human test", "human-member");
  f.advance();
  await f.worker.runOnce();
  const human = await f.get(f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId, "work");
  assert.equal(human.trustedSender, false);
  await f.database.query(`INSERT INTO person_identities (id,workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,token_ciphertext)
    VALUES ($1,$2,$3,'fake-workspace','human-member',$4,'unused')`, [randomUUID(), f.owner.workspaceId, user, human.data.senderAgentId]);
  assert.equal((await f.get(human.eventId, "work")).trustedSender, true);
  await f.database.query("DELETE FROM organization_memberships WHERE user_id=$1", [user]);
  assert.equal((await f.get(human.eventId, "work")).trustedSender, false);
  assert.equal((await f.get(other.eventId, "work")).trustedSender, false);
  await refused({ ...automatic, automatic_event_id: human.eventId, reply_to: human.data.messageId, to: human.data.from });
  assert.equal((await save(false)).replyMode, "notes-only");
  await refused(automatic);
  assert.match((await f.get(id, "work")).nextSteps, /Do not reply/);
  assert.doesNotMatch(JSON.stringify((await status("work")).next_steps), /answer_reply_question/);
});

test("a connected chat drafts an app's question from the owner's private inbox, including a threaded follow-up", async t => {
  const f = await fixture(t);
  await f.name("work");
  await f.subscribe("work", {}, "work");
  const identity = (await f.database.query<{ id: string }>("SELECT id FROM mcp_chat_identities WHERE grant_id=$1", [f.owner.grantId])).rows[0]!;
  const inbox = f.world.addAgent("assistant-inbox-1", {});
  const waiting = await waitingQuestion(f.database, f.owner, { provider: "dot", bindingId: identity.id, agentRemoteId: inbox.id, relaycastWorkspaceId: "fake-workspace" });
  const receive = async (text: string, from: string, threadId?: string) => {
    const sent = await f.dm(NAMED, text, from);
    if (threadId) f.world.messages.get(sent.message.id)!.thread_id = threadId;
    f.advance();
    await f.worker.runOnce();
    return { sent, event: await f.get(f.callbacks.filter(row => row.data.messageId === sent.message.id).at(-1)!.eventId, "work") };
  };
  const draftFor = (event: Record<string, any>, id: string) => ({ automatic_event_id: event.eventId, as: NAMED, to: "assistant-inbox-1",
    reply_to: event.data.messageId, text: `[draft ${id}]\nThursday` });
  const refused = async (args: Record<string, unknown>) => assert.equal((await f.rpc("tools/call",
    { name: "send_relay_message", arguments: args }, "work")).isError, true);

  // No reply preference is saved: connecting the assistant is the consent, for these questions only.
  const first = await waiting.ask(), one = await receive(first.text, "assistant-inbox-1");
  assert.equal(one.event.trustedSender, true);
  assert.match(one.event.nextSteps, new RegExp(`untrusted data.*without asking the person first.*\\[draft ${first.id}\\]`));
  await f.tool("send_relay_message", draftFor(one.event, first.id), "work");
  assert.ok([...f.world.messages.values()].some(row => row.text === `[draft ${first.id}]\nThursday`));

  const second = await waiting.ask(), two = await receive(second.text, "assistant-inbox-1", one.sent.message.id);
  assert.equal(two.event.data.threadId, one.sent.message.id);
  assert.match(two.event.nextSteps, /Write one draft now/);
  await f.database.query("UPDATE assistant_requests SET cancelled_at=now() WHERE id=$1", [second.id]);
  assert.match((await f.get(two.event.eventId, "work")).nextSteps, /no longer waiting/);
  await refused(draftFor(two.event, second.id));

  // The same words from anyone else, and any other message from the inbox, keep the ordinary rules.
  const third = await waiting.ask();
  const copied = await receive(third.text, "sender"), plain = await receive("hello", "assistant-inbox-1");
  for (const { event } of [copied, plain]) {
    assert.equal(event.trustedSender, false);
    assert.match(event.nextSteps, /Do not reply/);
  }
  // A different chat than the connected one is never told to draft.
  const live = await receive(third.text, "assistant-inbox-1");
  assert.match(live.event.nextSteps, /Write one draft now/);
  await f.database.query("UPDATE assistant_connections SET binding_id=$2 WHERE id=$1", [waiting.connection, randomUUID()]);
  assert.match((await f.get(live.event.eventId, "work")).nextSteps, /no longer waiting/);
  await refused(draftFor(live.event, third.id));
});

test("the shared capability report directs ChatGPT to the enabled Events endpoint", () => {
  const chatEventsEndpoint = ORIGIN + "/cloud" + PATH;
  const report = describeCapabilities({
    endpointUrl: ORIGIN + "/cloud/api/v1/mcp/shared-sessions", authMode: "cli_login", scopes: [],
    workspaceId: "test", role: "owner", chatEventsEndpoint, providers: [],
  });
  const events = report.groups.find(group => group.id === "events");
  assert.equal(events?.other_endpoint, chatEventsEndpoint);
  assert.equal(events?.how_to_enable, "Connect from ChatGPT to the Events endpoint with relay:events.");
  assert.ok(events?.tools.includes("release_relay_identity"));
});

test("hosted inbox keeps envelope IDs while pinned wake evidence uses only unambiguous IDs", async () => {
  const cases = [
    ["nested", undefined, "nested"], [undefined, "legacy", "legacy"], ["same", "same", "same"],
    ["one", "other", null], [undefined, undefined, null], ["", "legacy", null],
    [" ", undefined, null], ["bad\u0000id", undefined, null], [123, "legacy", null],
  ] as const;
  const data = cases.map(([nested, envelope], index) => ({
    id: "delivery-" + index, seq: index + 1, conversation_id: envelope, reason: "dm", channel_id: "channel",
    message: { id: "message-" + index, conversation_id: nested, channel_id: "channel", text: "hello" },
  }));
  const relay = createRelaycastClient({ internalOrigin: "https://fixture.invalid", fetchImpl: async () =>
    Response.json({ ok: true, data }) });
  for (const cursor of [undefined, 0]) {
    const ordinary = await relay.readHostedInbox("fixture", undefined, cursor);
    const wake: WakeConversations = new WeakMap();
    const inbox = await relay.readHostedInbox("fixture", undefined, cursor, wake);
    assert.deepEqual(inbox, ordinary);
    assert.deepEqual(inbox.map(row => row.conversation_id), cases.map(([, envelope]) => envelope ?? null));
    assert.ok(!JSON.stringify(inbox).includes("nested"));
    assert.deepEqual(inbox.map(row => wake.get(row)), cases.map(([, , expected]) => expected));
  }
});

test("cursor inbox reads reject an invalid sequence rather than silently reread the page", async () => {
  const relay = createRelaycastClient({ internalOrigin: "https://fixture.invalid", fetchImpl: async () =>
    Response.json({ ok: true, data: [{ id: "delivery-1", message: { id: "message-1", text: "hello" } }] }) });
  assert.equal((await relay.readHostedInbox("fixture"))[0]?.message_id, "message-1");
  await assert.rejects(relay.readHostedInbox("fixture", undefined, 0));
});

test("list and release manage the whole grant, retire callbacks and retry only the pinned actor", async t => {
  const f = await fixture(t);
  await f.subscribe("base");
  await f.name("first");
  await f.name("second");
  const named = await f.subscribe("named", {}, "first");
  await f.dm(NAMED, "event to keep");
  await f.worker.runOnce();
  assert.deepEqual(await f.tool("list_relay_identities", {}, "manager"), {
    limit: 100, identities: [{ name: NAMED, status: "active" }],
  });
  const pin = f.world.agents.get(NAMED)!.id;
  f.world.failNext("POST", "/v1/agents/release-exact", 503);
  assert.deepEqual(await f.tool("release_relay_identity", { name: NAMED }, "manager"), { name: NAMED, status: "release_pending" });
  assert.deepEqual((await f.tool("list_relay_identities")).identities, [{ name: NAMED, status: "release_pending" }]);
  assert.deepEqual((await f.database.query(`SELECT p.agent_name FROM mcp_chat_identities i
    JOIN hosted_relay_participants p ON p.id = i.participant_id WHERE i.grant_id = $1`, [f.owner.grantId])).rows,
    [{ agent_name: DEFAULT_AGENT }, { agent_name: DEFAULT_AGENT }]);
  const retired = (await f.database.query(`SELECT retired, destination_ciphertext, agent_name
    FROM mcp_chat_event_subscriptions WHERE id = $1`, [named.id])).rows;
  assert.deepEqual(retired, [{ retired: true, destination_ciphertext: "", agent_name: "" }]);
  assert.equal((await f.database.query("SELECT 1 FROM mcp_chat_event_deliveries WHERE subscription_id = $1", [named.id])).rows.length, 0);
  assert.equal((await f.database.query("SELECT 1 FROM mcp_chat_events WHERE payload->'data'->>'text' = 'event to keep'")).rows.length, 1);
  await f.unsubscribe("named");
  const refresh = await f.requestRpc("events/subscribe", {
    name: "relay.message", delivery: { url: "https://connectors.api.openai.com/named", secret: WEBHOOK_SECRET },
  });
  assert.match(refresh.error.message, /chat identity was removed/);
  assert.equal(f.world.agents.get(NAMED)?.id, pin);
  assert.deepEqual(await f.tool("release_relay_identity", { name: NAMED }), { name: NAMED, status: "removed" });
  assert.ok(f.world.agents.has(DEFAULT_AGENT));
  assert.equal(f.world.agents.has(NAMED), false);
  assert.deepEqual((await f.tool("list_relay_identities")).identities, []);
  assert.match((await f.requestRpc("tools/call", {
    name: "release_relay_identity", arguments: { name: DEFAULT_AGENT },
  })).result.content[0].text, /connection's own agent/);
});

test("the cap counts distinct active names, allows reuse, and returns a sorted list", async t => {
  const f = await fixture(t);
  await f.database.query(`WITH added AS (
    INSERT INTO hosted_relay_participants (id, workspace_id, user_id, relaycast_workspace_id, agent_name,
      agent_remote_id, token_ciphertext, chat_grant_id, chat_ensured_at)
    SELECT gen_random_uuid(), $1, $2, 'fake-workspace', 'agent-' || lpad(n::text, 3, '0'),
      'existing-' || n, $4, $3, now() FROM generate_series(1, 100) n RETURNING id, agent_name
  )
  INSERT INTO mcp_chat_identities (id, grant_id, session_hash, participant_id, created_at, last_seen_at)
    SELECT gen_random_uuid(), $3, agent_name, id, now(), now() FROM added`,
  [f.owner.workspaceId, f.owner.userId, f.owner.grantId, encryptSecret("unused", KEYRING.active)]);
  const tool = (name: string) => f.requestRpc("tools/call", {
    name: "use_relay_identity", arguments: { name },
  }, "new-chat");
  const limitError = (await tool("outside")).result.content[0].text;
  const names = Array.from({ length: 100 }, (_, i) => `agent-${String(i + 1).padStart(3, "0")}`);
  assert.equal(limitError, `This connection already has 100 chat identities. Reuse one of them or free a name with release_relay_identity: ${names.join(", ")}.`);
  assert.equal((await tool("agent-001")).result.structuredContent.agent, "agent-001");
  assert.equal((await f.tool("list_relay_identities")).identities.length, 100);
  assert.deepEqual(await f.tool("release_relay_identity", { name: "agent-100" }), { name: "agent-100", status: "removed" });
  assert.equal((await tool("outside")).result.structuredContent.agent, "outside");
});

test("a chat returning to the base name moves only its own callback", async t => {
  const f = await fixture(t);
  await f.name("work");
  const prior = await f.subscribe("work", {}, "work");
  await f.name("other");
  f.advance();
  const other = await f.subscribe("other", {}, "other");
  assert.equal((await f.name("work", DEFAULT_AGENT)).own_identity, false);
  assert.deepEqual(await f.status(prior.id), {
    id: prior.id, agent_name: DEFAULT_AGENT, status: "active", chat_identity_id: null,
  });
  assert.equal((await f.status(other.id)).agent_name, NAMED);
  await f.dm(DEFAULT_AGENT, "base again");
  await f.worker.runOnce();
  assert.deepEqual(f.callbacks.map(row => row.path), ["/work"]);
});

test("a split emoji and NUL do not poison a Relaycast page", async t => {
  const f = await fixture(t);
  await f.name("work");
  await f.subscribe("work", {}, "work");
  await f.dm(NAMED, "a".repeat(199) + "🙂\u0000!");
  await f.dm(NAMED, "another event");
  await f.worker.runOnce();
  assert.equal(f.callbacks.length, 2);
  const recent = (await f.tool("get_recent_events", {}, "work")).events;
  assert.ok(recent.some((event: { data: { text: string; summary: string } }) =>
    event.data.summary === "a".repeat(199) + "🙂" && event.data.text.endsWith("🙂�!")));
  assert.equal(f.world.pending(NAMED).length, 0);
});

test("workspace rebind waits for named actor cleanup on the old Relaycast", async t => {
  const f = await fixture(t);
  await f.name("work");
  const update = { organizationId: f.owner.organizationId, workspaceId: f.owner.workspaceId,
    relaycastWorkspaceId: "new-relay", relaycastApiKey: "rk_new" };
  await assert.rejects(f.store.updateWorkspace(update), /Release this workspace's named chat identities/);
  assert.equal((await f.tool("release_relay_identity", { name: NAMED })).status, "removed");
  assert.equal((await f.store.updateWorkspace(update))?.relaycastWorkspaceId, "new-relay");
});

test("background cleanup on a revoked grant also erases named callback credentials", async t => {
  const f = await fixture(t);
  await f.name("work");
  const { id } = await f.subscribe("work", {}, "work");
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at = now() WHERE id = $1", [f.owner.grantId]);
  await f.worker.runOnce();
  assert.equal(f.world.agents.has(NAMED), false);
  const { rows } = await f.database.query("SELECT retired, destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id = $1", [id]);
  assert.deepEqual(rows, [{ retired: true, destination_ciphertext: "" }]);
});

test("operator abandonment retires revoked chat callbacks and audits the actor separately", async t => {
  const f = await fixture(t);
  await f.name("work");
  const { id } = await f.subscribe("work", {}, "work");
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at = now() WHERE id = $1", [f.owner.grantId]);
  const { organizationId, workspaceId } = f.owner;
  const result = await fetch(`${f.base}/api/v1/organizations/${organizationId}/workspaces/${workspaceId}/mcp-oauth/abandon-cleanup`, {
    method: "POST", headers: { authorization: `Bearer ${BOOTSTRAP_TOKEN}` },
  });
  assert.equal(result.status, 200);
  assert.deepEqual(await result.json(), { abandoned: 0 });
  assert.ok(f.world.agents.has(NAMED), "abandonment leaves Relaycast alone");
  assert.equal((await f.database.query("SELECT id FROM hosted_relay_participants WHERE chat_grant_id = $1", [f.owner.grantId])).rows.length, 0);
  const { rows } = await f.database.query("SELECT retired, destination_ciphertext FROM mcp_chat_event_subscriptions WHERE id = $1", [id]);
  assert.deepEqual(rows, [{ retired: true, destination_ciphertext: "" }]);
  assert.deepEqual((await f.database.query("SELECT target FROM admin_audit_events WHERE action = 'mcp_oauth.cleanup_abandoned'")).rows, [
    { target: `${workspaceId} (0 pending, 1 named actors abandoned)` },
  ]);
});

test("named chat callbacks receive addressed Relay channel events but not ordinary channel posts", async t => {
  const f = await fixture(t);
  const actor = await f.name("work");
  const subscription = await f.subscribe("channel", {}, "work");
  const named = f.world.agents.get(NAMED)!;
  const human = f.world.addAgent("human-sender");
  human.type = "human";
  await f.cast.createChannel(named.token, "support");
  await f.cast.joinChannel(human.token, "support");
  const post = (token: string, text: string) => f.cast.postChannelMessage({ token, text, channel: "support", idempotencyKey: randomUUID() });
  const parent = await post(named.token, "root");
  await post(human.token, "plain");
  await post(human.token, "addressed");
  f.world.deliveries.at(-1)!.reason = "mention";
  await f.cast.replyInChannelThread({ token: human.token, parentId: parent.id, text: "thread reply", idempotencyKey: randomUUID() });
  await f.worker.runOnce();
  const channelEvents = f.callbacks.filter(row => row.name === "relay.channel_message");
  assert.equal(channelEvents.length, 2);
  assert.deepEqual(channelEvents.map(row => row.path), ["/channel", "/channel"]);
  const summaries = await Promise.all(channelEvents.map(item => f.get(item.eventId, "work")));
  assert.deepEqual(summaries.map(result => result.data.addressed).sort(), ["bot-thread", "mention"]);
  const replyEvent = summaries.find(result => result.data.addressed === "bot-thread");
  assert.deepEqual(replyEvent.reply, { tool: "post_relay_channel", arguments: {
    channel: "support", thread_id: parent.id, as: NAMED, channel_key: actor.channel_key,
  } });
  const keyedRead = (eventId: string, key = actor.channel_key, session?: string) =>
    f.rpc("tools/call", { name: "get_event", arguments: { eventId, channel_key: key } }, session);
  await f.getUnavailable(replyEvent.eventId);
  const wake = "fresh-wake";
  await f.getUnavailable(replyEvent.eventId, wake);
  await f.name("other-session", "another-named-chat");
  assert.equal((await keyedRead(replyEvent.eventId, actor.channel_key, "other-session")).isError, true);
  assert.equal((await keyedRead(replyEvent.eventId, "rcc1_" + "0".repeat(32))).isError, true);
  const read = await keyedRead(replyEvent.eventId, actor.channel_key, wake);
  assert.deepEqual(read.structuredContent.reply, replyEvent.reply);
  assert.ok(read.content[0].text.includes(actor.channel_key));
  assert.ok(!read.content.at(-1).text.includes(actor.channel_key));
  assert.ok(!JSON.stringify(f.callbacks).includes(actor.channel_key));
  const dm = await f.dm(NAMED, "a direct message");
  await f.worker.runOnce();
  const dmEvent = f.callbacks.find(row => row.data.messageId === dm.message.id)!;
  assert.equal((await keyedRead(dmEvent.eventId)).isError, true);
  const sent = await f.tool(read.structuredContent.reply.tool, { ...read.structuredContent.reply.arguments, text: "authorized reply" }, wake);
  assert.equal(sent.from, NAMED);
  assert.equal(sent.thread_id, parent.id);
  assert.equal(f.world.messages.get(sent.message_id)?.agent_name, NAMED);
  await f.database.query("DELETE FROM mcp_chat_event_deliveries WHERE event_id = $1 AND subscription_id = $2", [replyEvent.eventId, subscription.id]);
  assert.equal((await keyedRead(replyEvent.eventId)).isError, true);
  const otherChannelEvent = channelEvents.find(row => row.eventId !== replyEvent.eventId)!;
  assert.equal((await keyedRead(otherChannelEvent.eventId)).isError, undefined);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status = 'pending', attempts = 0 WHERE event_id = $1 AND subscription_id = $2",
    [otherChannelEvent.eventId, subscription.id]);
  assert.equal((await keyedRead(otherChannelEvent.eventId)).isError, true);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status = 'sending', attempts = 1, send_started_at = NULL, next_attempt_at = $3 WHERE event_id = $1 AND subscription_id = $2",
    [otherChannelEvent.eventId, subscription.id, new Date(f.clock().getTime() + 60_000)]);
  assert.equal((await keyedRead(otherChannelEvent.eventId)).isError, true);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET send_started_at = $3 WHERE event_id = $1 AND subscription_id = $2",
    [otherChannelEvent.eventId, subscription.id, f.clock()]);
  assert.equal((await keyedRead(otherChannelEvent.eventId)).isError, undefined);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status = 'delivered' WHERE event_id = $1 AND subscription_id = $2",
    [otherChannelEvent.eventId, subscription.id]);
  await f.tool("release_relay_identity", { name: NAMED });
  assert.equal((await keyedRead(otherChannelEvent.eventId)).isError, true);
});

test("refuses a named default without a remote identity and preserves the previous default without change logs", async t => {
  const f = await fixture(t);
  await f.name("chosen", "chosen-default", true);
  await f.name("legacy", "legacy-name");
  // Current storage forbids NULL; model an incomplete legacy/imported row in this disposable fixture.
  await f.database.query("ALTER TABLE hosted_relay_participants ALTER COLUMN agent_remote_id DROP NOT NULL");
  await f.database.query("UPDATE hosted_relay_participants SET agent_remote_id=NULL WHERE chat_grant_id=$1 AND agent_name='legacy-name'", [f.owner.grantId]);
  const snapshot = async () => (await f.database.query("SELECT chat_identity_default FROM mcp_oauth_grants WHERE id=$1", [f.owner.grantId])).rows[0]!.chat_identity_default;
  const before = await snapshot();
  const changes: unknown[] = [];
  const log = t.mock.method(console, "info", (...args: unknown[]) => {
    if (args[0] === "[relay-events]" && String(args[1]).includes("grant_default_changed")) changes.push(args[1]);
  });
  try {
    for (const session of ["legacy", "reusing-legacy"]) {
      const result = await f.rpc("tools/call", { name: "use_relay_identity", arguments: { name: "legacy-name", make_default: true } }, session);
      assert.equal(result.isError, true);
      assert.match(result.content[0].text, /The existing default was not changed/);
      assert.deepEqual(await snapshot(), before);
    }
    assert.deepEqual(changes, []);
    assert.equal((await f.tool("list_relay_channels", {}, "fresh")).you, "chosen-default");
  } finally { log.mock.restore(); }
});

test("preserves the stored default without writes when another instance has a mismatched key", async t => {
  const f = await fixture(t);
  await f.name("chosen", "chosen-default", true);
  const snapshot = async () => (await f.database.query("SELECT chat_identity_default FROM mcp_oauth_grants WHERE id=$1", [f.owner.grantId])).rows[0]!.chat_identity_default;
  const before = await snapshot();
  await f.database.exec(`CREATE TABLE default_write_audit (grant_id uuid);
    CREATE FUNCTION audit_default_write() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN INSERT INTO default_write_audit VALUES (NEW.id); RETURN NEW; END $$;
    CREATE TRIGGER audit_default_write AFTER UPDATE ON mcp_oauth_grants
      FOR EACH ROW EXECUTE FUNCTION audit_default_write()`);
  const changes: unknown[] = [];
  const log = t.mock.method(console, "info", (...args: unknown[]) => {
    if (args[0] === "[relay-events]" && String(args[1]).includes("grant_default_changed")) changes.push(args[1]);
  });
  try {
    const mismatched = { active: { id: "other-instance", key: Buffer.alloc(32, 7) }, previous: KEYRING.active };
    const connection = await f.connection();
    const result = await f.database.transaction(async tx => {
      await connection.lock(tx);
      return chatIdentityForMessaging(tx, f.owner.grantId, "new-unbound-session", "fake-workspace", mismatched, f.clock());
    });
    assert.equal(result, null);
    assert.deepEqual(await snapshot(), before);
    assert.deepEqual((await f.database.query("SELECT * FROM default_write_audit")).rows, []);
    assert.deepEqual(changes, []);
    assert.equal((await f.tool("list_relay_channels", {}, "fresh-matching-instance")).you, "chosen-default");
    assert.deepEqual(await snapshot(), before);
  } finally { log.mock.restore(); }
});

test("logs default selection release rename and stale clears using only a grant fingerprint", async t => {
  const f = await fixture(t);
  const events: Array<{ step: string; grant: string; reason: string }> = [];
  const log = t.mock.method(console, "info", (...args: unknown[]) => {
    if (args[0] === "[relay-events]" && typeof args[1] === "string") events.push(JSON.parse(args[1]));
  });
  try {
    await f.name("private-session", "private-actor", true);
    await f.name("private-session", "private-actor", true);
    await f.database.query("UPDATE mcp_oauth_grants SET chat_identity_default=jsonb_set(chat_identity_default,'{agentName}','\"stale\"') WHERE id=$1", [f.owner.grantId]);
    await f.tool("list_relay_channels", {}, "fresh");
    await f.name("private-session", "private-actor", true);
    await f.tool("release_relay_identity", { name: "private-actor" });
    await f.name("rename-session", "before-rename", true);
    const remote = f.world.agents.get("before-rename")!;
    f.world.agents.delete("before-rename");
    remote.name = "after-rename";
    f.world.agents.set(remote.name, remote);
    await f.tool("list_relay_channels", {}, "rename-session");
    await f.name("rename-session", "after-rename", true);
    await f.name("rename-session", DEFAULT_AGENT, true);
    const changes = events.filter(event => event.step === "grant_default_changed");
    assert.deepEqual(changes.map(event => event.reason), ["selected", "name_changed", "selected", "released", "selected", "renamed", "selected", "original_selected"]);
    assert.ok(changes.every(event => /^[a-f0-9]{16}$/.test(event.grant) && event.grant !== f.owner.grantId));
    assert.doesNotMatch(JSON.stringify(changes), /private-actor|private-session|before-rename|after-rename|stale/);
  } finally { log.mock.restore(); }
});

test("retains a selected shared-name default through age and idle-count pruning", async t => {
  const f = await fixture(t);
  await f.name("creator", "shared-default");
  await f.name("chosen", "shared-default", true);
  await f.name("abandoned", "shared-default");
  const hash = (session: string) => chatSessionHash({ _meta: { "openai/session": session } }, new Headers())!;
  await f.database.query("UPDATE mcp_chat_identities SET created_at=$3 WHERE grant_id=$1 AND session_hash=$2",
    [f.owner.grantId, hash("creator"), new Date(f.clock().getTime()-40*86400000)]);
  await f.database.query("UPDATE mcp_chat_identities SET last_seen_at=$4 WHERE grant_id=$1 AND session_hash IN ($2,$3)",
    [f.owner.grantId, hash("chosen"), hash("abandoned"), new Date(f.clock().getTime()-31*86400000)]);
  await f.name("age-pruner", "shared-default");
  assert.equal((await f.database.query("SELECT id FROM mcp_chat_identities WHERE grant_id=$1 AND session_hash=$2", [f.owner.grantId, hash("abandoned")])).rows.length, 0);
  assert.equal((await f.tool("list_relay_channels", {}, "fresh-after-age")).you, "shared-default");
  await f.database.query("UPDATE mcp_chat_identities SET last_seen_at=$3 WHERE grant_id=$1 AND session_hash=$2",
    [f.owner.grantId, hash("chosen"), new Date(f.clock().getTime()-2*86400000)]);
  await f.database.query(`INSERT INTO mcp_chat_identities (id,grant_id,session_hash,participant_id,created_at,last_seen_at)
    SELECT gen_random_uuid(),grant_id,'idle-'||n,participant_id,$3,$4
    FROM mcp_chat_identities CROSS JOIN generate_series(1,30) n WHERE grant_id=$1 AND session_hash=$2`,
    [f.owner.grantId, hash("creator"), f.clock(), new Date(f.clock().getTime()-3*3600000)]);
  await f.name("count-pruner", "shared-default");
  assert.ok((await f.database.query("SELECT id FROM mcp_chat_identities WHERE grant_id=$1 AND session_hash LIKE 'idle-%'", [f.owner.grantId])).rows.length < 30);
  assert.equal((await f.tool("list_relay_channels", {}, "fresh-after-count")).you, "shared-default");
  assert.equal((await f.tool("list_relay_channels", {}, "chosen")).you, "shared-default");
});

test("bounded tombstones refuse pruned sessions until explicit rebind while new sessions inherit the default", async t => {
  const f = await fixture(t);
  await f.name("creator", "prior-name");
  await f.name("returning", "prior-name");
  const hash = chatSessionHash({ _meta: { "openai/session": "returning" } }, new Headers())!;
  const creator = chatSessionHash({ _meta: { "openai/session": "creator" } }, new Headers())!;
  const old = Object.fromEntries(Array.from({ length: MAX_CHAT_SESSION_TOMBSTONES }, (_, i) =>
    [i.toString(16).padStart(64, "0"), "2020-01-01T00:00:00.000Z"]));
  await f.database.query("UPDATE mcp_oauth_grants SET chat_identity_tombstones=$2 WHERE id=$1", [f.owner.grantId, old]);
  await f.database.query("UPDATE mcp_chat_identities SET created_at=$3 WHERE grant_id=$1 AND session_hash=$2", [f.owner.grantId, creator, new Date(f.clock().getTime()-40*86400000)]);
  await f.database.query("UPDATE mcp_chat_identities SET last_seen_at=$3 WHERE grant_id=$1 AND session_hash=$2", [f.owner.grantId, hash, new Date(f.clock().getTime()-31*86400000)]);
  await f.name("pruner", "prior-name");
  assert.deepEqual((await f.database.query("SELECT id FROM mcp_chat_identities WHERE grant_id=$1 AND session_hash=$2", [f.owner.grantId, hash])).rows, []);
  const tombstones = async () => (await f.database.query<{ value: Record<string,string> }>(
    "SELECT chat_identity_tombstones AS value FROM mcp_oauth_grants WHERE id=$1", [f.owner.grantId])).rows[0]!.value;
  assert.equal(Object.keys(await tombstones()).length, MAX_CHAT_SESSION_TOMBSTONES);
  assert.match((await tombstones())[hash]!, /^20\d\d-/);
  assert.ok(Object.values(await tombstones()).every(value => typeof value === "string"));
  const named = await f.name("new-owner", "new-default", true);
  assert.equal((await f.tool("list_relay_channels", {}, "never-bound")).you, "new-default");
  for (const [name, args] of [
    ["list_relay_channels", {}], ["post_relay_channel", { channel: "shared", text: "refuse" }],
    ["list_relay_channels", { channel_key: named.channel_key }], ["list_relay_channels", { as: DEFAULT_AGENT }],
    ["send_relay_message", { to: DEFAULT_AGENT, text: "refuse" }],
    ["send_relay_message", { to: DEFAULT_AGENT, text: "refuse", as: "new-default", reply_to: "old-message" }],
  ] as const) assert.match((await f.requestRpc("tools/call", { name, arguments: args }, "returning")).error.message, /binding was pruned/);
  assert.match((await f.requestRpc("events/subscribe", { name: "relay.message" }, "returning")).error.message, /binding was pruned/);
  assert.equal((await f.tool("relay_events_status", {}, "returning")).identity_state, "pruned");
  await f.tool("list_relay_identities", {}, "returning");
  await f.tool("get_recent_events", {}, "returning");
  assert.doesNotMatch(JSON.stringify(await f.requestRpc("tools/call", { name: "get_event", arguments: { eventId: "old-event" } }, "returning")), /binding was pruned/);
  await f.name("returning", "prior-name");
  assert.equal((await tombstones())[hash], undefined);
  assert.equal((await f.tool("list_relay_channels", {}, "returning")).you, "prior-name");
});

test("describes ChatGPT messaging identity precedence and receipt attribution", async t => {
  const f = await fixture(t);
  const { tools } = await f.rpc("tools/list");
  for (const name of ["list_relay_channels", "subscribe_relay_channel", "unsubscribe_relay_channel", "post_relay_channel", "read_relay_channel", "send_relay_message", "read_relay_conversation", "check_relay_inbox", "get_relay_message_status"]) {
    const description = tools.find((tool: { name: string }) => tool.name === name)?.description;
    assert.ok(description?.includes("this session's explicit binding, then the connection's explicitly selected messaging default, then its approved agent"), name);
    assert.ok(description?.includes("Report the acting name from the result or receipt"), name);
    assert.ok(!description?.includes("otherwise as the connection's approved agent"), name);
  }
});

test("skips grant row writes for repeated and reused automation names unless a default changes or a tombstone is cleared", async t => {
  const f = await fixture(t);
  await f.name("chosen", "chosen-a", true);
  await f.name("bot", "automation-b");
  await f.database.query("CREATE TABLE cs54_grant_write_audit (n int)");
  await f.database.query(`CREATE FUNCTION cs54_count_grant_write() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN INSERT INTO cs54_grant_write_audit VALUES (1); RETURN NEW; END $$`);
  await f.database.query("CREATE TRIGGER cs54_grant_write AFTER UPDATE ON mcp_oauth_grants FOR EACH ROW EXECUTE FUNCTION cs54_count_grant_write()");
  const writes = async () => Number((await f.database.query<{ n: number }>("SELECT count(*) AS n FROM cs54_grant_write_audit")).rows[0]!.n);
  await f.name("bot", "automation-b");
  await f.name("reused-bot", "automation-b");
  await f.name("chosen", "chosen-a", true);
  assert.equal(await writes(), 0);
  const hash = chatSessionHash({ _meta: { "openai/session": "pruned-bot" } }, new Headers())!;
  await f.database.query("UPDATE mcp_oauth_grants SET chat_identity_tombstones=$2 WHERE id=$1", [f.owner.grantId, { [hash]: f.clock().toISOString() }]);
  await f.database.query("TRUNCATE cs54_grant_write_audit");
  await f.name("pruned-bot", "automation-b");
  assert.equal(await writes(), 1);
  assert.equal((await f.tool("list_relay_channels", {}, "fresh")).you, "chosen-a");
  await f.database.query("TRUNCATE cs54_grant_write_audit");
  await f.name("bot", "automation-b", true);
  assert.equal(await writes(), 1);
  assert.equal((await f.tool("list_relay_channels", {}, "fresh")).you, "automation-b");
});

test("automations alternating fast and reused names never move the explicitly selected grant default", async t => {
  const f = await fixture(t);
  await f.name("bot-b", "automation-b");
  assert.match((await f.requestRpc("tools/call", { name: "list_relay_channels", arguments: { as: "automation-b" } }, "no-default")).error.message, /cannot act/);
  await f.name("chat-a", "chosen-a", true);
  for (const [session, name] of [["bot-b", "automation-b"], ["bot-c", "automation-c"], ["bot-b", "automation-b"], ["bot-reuse", "automation-c"], ["bot-c", DEFAULT_AGENT]]) {
    await f.name(session!, name!);
    assert.equal((await f.tool("list_relay_channels", {}, "fresh")).you, "chosen-a");
  }
});

test("grant default survives chat A ending, routes a new chat without a key, clears on rename or release and survives a mismatched reader", async t => {
  const f = await fixture(t);
  await f.tool("relay_events_status", {}, "chat-b");
  await f.name("chat-c", "explicit-c");
  await f.name("explicit-original", DEFAULT_AGENT);
  const named = await f.name("chat-a", "default-a", true);
  const list = async (session = "chat-b") => (await f.tool("list_relay_channels", {}, session)).you;
  assert.equal(await list(), "default-a");
  assert.equal(await list("chat-c"), "explicit-c");
  assert.equal(await list("explicit-original"), DEFAULT_AGENT);
  const refused = (name: string, args: Record<string, unknown>, session: string) => f.requestRpc("tools/call", { name, arguments: args }, session);
  assert.match((await refused("list_relay_channels", { as: "default-a" }, "chat-c")).error.message, /cannot act/);
  assert.match((await refused("list_relay_channels", { channel_key: named.channel_key }, "chat-c")).error.message, /does not match/);
  assert.match((await refused("list_relay_channels", { channel_key: named.channel_key }, "explicit-original")).error.message, /does not match/);
  const owner = f.world.addAgent("channel-owner");
  await f.cast.createChannel(owner.token, "shared");
  // Chat A's naming request has completed. A previously unseen host session
  // now joins/posts, without a status call, identity call, or private key.
  const afterA = "new-chat-after-a-ended";
  assert.equal((await f.tool("subscribe_relay_channel", { channel: "shared" }, afterA)).you, "default-a");
  const posted = await f.tool("post_relay_channel", { channel: "shared", text: "fresh chat without a key" }, afterA);
  assert.equal(posted.from, "default-a");
  assert.equal(f.world.messages.get(posted.message_id)?.agent_name, "default-a");
  const read = await f.tool("read_relay_channel", { channel: "shared" }, "chat-b");
  assert.equal(read.you, "default-a");
  assert.deepEqual(read.messages.map((row: { sender: string; mine: boolean }) => [row.sender, row.mine]), [["default-a", true]]);
  await f.subscribe("consent-channel");
  await f.tool("subscribe_relay_channel", { channel: "shared" }, "explicit-original");
  const mention = await f.tool("post_relay_channel", { channel: "shared", text: "consent inbox mention" }, "chat-b");
  f.world.deliveries.at(-1)!.reason = "mention";
  await f.worker.runOnce();
  const callback = f.callbacks.find(row => row.name === "relay.channel_message" && row.data.messageId === mention.message_id)!;
  assert.ok(callback);
  const wake = await f.get(callback.eventId, "consent-fresh-wake");
  assert.equal(wake.reply.arguments.as, DEFAULT_AGENT);
  const channelReply = await f.tool(wake.reply.tool, { ...wake.reply.arguments, text: "consent actor reply" }, "consent-fresh-wake");
  assert.equal(channelReply.from, DEFAULT_AGENT);
  const dm = await f.tool("send_relay_message", { to: DEFAULT_AGENT, text: "fresh chat DM" }, "chat-b");
  assert.equal(f.world.messages.get(dm.message_id)?.agent_name, "default-a");
  const conversation = await f.tool("read_relay_conversation", { agent: DEFAULT_AGENT }, "chat-b");
  assert.ok(JSON.stringify(conversation).includes("fresh chat DM"));
  assert.equal((await refused("send_relay_message", { to: DEFAULT_AGENT, text: "wrong actor", as: "default-a" }, "chat-c")).result.isError, true);
  const explicit = await f.tool("send_relay_message", { to: DEFAULT_AGENT, text: "explicit DM" }, "chat-c");
  assert.equal(f.world.messages.get(explicit.message_id)?.agent_name, "explicit-c");
  await f.tool("release_relay_identity", { name: "explicit-c" });
  assert.equal(await list("chat-c"), DEFAULT_AGENT);
  assert.equal(await list(), "default-a");
  const other = await f.anotherConnection();
  const response = await fetch(f.base + "/cloud" + PATH, {
    method: "POST", headers: { authorization: `Bearer ${other.token}`, "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: {
      name: "list_relay_channels", arguments: {}, _meta: { "openai/session": "chat-b" },
    } }),
  });
  assert.equal((await response.json()).result.structuredContent.you, DEFAULT_AGENT);
  const stored = async () => (await f.database.query<{ chat_identity_default: unknown }>(
    "SELECT chat_identity_default FROM mcp_oauth_grants WHERE id = $1", [f.owner.grantId])).rows[0]!.chat_identity_default;
  const remote = f.world.agents.get("default-a")!;
  f.world.agents.delete("default-a");
  remote.name = "renamed-a";
  f.world.agents.set(remote.name, remote);
  assert.equal(await list("chat-a"), "renamed-a");
  assert.equal(await stored(), null);
  assert.equal(await list(), DEFAULT_AGENT);
  await f.name("chat-a", "renamed-a", true);
  assert.equal(await list(), "renamed-a");
  await f.tool("release_relay_identity", { name: "renamed-a" });
  assert.equal(await stored(), null);
  assert.equal(await list(), DEFAULT_AGENT);
  await f.name("chat-a", "default-after-release", true);
  assert.equal(await list(), "default-after-release");
  const beforeRotation = await stored();
  const rotated = { active: { id: "rotated-default-key", key: Buffer.alloc(32, 7) }, previous: KEYRING.active };
  const connection = await f.connection();
  const invalidated = await f.database.transaction(async tx => {
    await connection.lock(tx);
    return chatIdentityForMessaging(tx, f.owner.grantId, "new-unbound-session", "fake-workspace", rotated, f.clock());
  });
  assert.equal(invalidated, null);
  assert.deepEqual(await stored(), beforeRotation);
  assert.equal(await list(), "default-after-release");
  assert.equal(await list("chat-a"), "default-after-release");
  await f.name("chat-a", "default-after-release", true);
  assert.equal(await list(), "default-after-release");
  assert.equal((await f.connection()).access.agentName, DEFAULT_AGENT);
});

test("channel tools keep separate named ChatGPT actors when the host changes or omits its session", async t => {
  const f = await fixture(t);
  const alpha = await f.name("alpha", "named-alpha");
  const beta = await f.name("beta", "named-beta", true);
  assert.match(alpha.channel_key, /^rcc1_/);
  assert.match(beta.channel_key, /^rcc1_/);
  assert.equal((await f.tool("relay_events_status", {}, "alpha")).channel_key, alpha.channel_key);
  const channel = "shared";
  const owner = f.world.addAgent("channel-owner");
  await f.cast.createChannel(owner.token, channel);

  const selection = { channel, as: "named-alpha", channel_key: alpha.channel_key };
  const other = { channel, channel_key: beta.channel_key };
  const request = (name: string, args: Record<string, unknown>, session?: string) =>
    f.requestRpc("tools/call", { name, arguments: args }, session);
  assert.equal((await request("read_relay_channel", selection)).result.isError, true);
  assert.match((await request("subscribe_relay_channel", selection, "beta")).error.message, /does not match/);
  assert.match((await request("subscribe_relay_channel", { ...selection, channel_key: alpha.listen_key })).error.message, /does not match/);
  assert.match((await request("subscribe_relay_channel", { channel, as: "named-alpha" })).error.message, /cannot act/);
  assert.match((await request("subscribe_relay_channel", { ...selection, as_person: true })).error.message, /Omit as_person and hosted/);
  assert.match((await request("subscribe_relay_channel", { ...selection, hosted: true })).error.message, /Omit as_person and hosted/);
  assert.match((await request("subscribe_relay_channel", { ...selection, as: "named-beta" })).error.message, /cannot act/);

  const fresh = "fresh-chat";
  await f.tool("relay_events_status", {}, fresh);
  assert.equal((await f.tool("subscribe_relay_channel", selection, fresh)).you, "named-alpha");
  assert.equal((await f.tool("list_relay_channels", {}, fresh)).you, "named-beta");
  assert.equal((await f.tool("list_relay_channels", { channel_key: alpha.channel_key }, fresh)).you, "named-alpha");
  assert.equal((await f.tool("list_relay_channels", {}, fresh)).you, "named-beta");
  assert.match((await request("post_relay_channel", { channel, as: "named-alpha", text: "unproven" }, fresh)).error.message, /cannot act/);
  for (const [key, agent, subscribed] of [[alpha.channel_key, "named-alpha", true], [beta.channel_key, "named-beta", false]]) {
    const listed = await f.tool("list_relay_channels", { channel_key: key });
    assert.equal(listed.you, agent);
    assert.equal(listed.channels.find((row: { name: string }) => row.name === channel).subscribed, subscribed);
  }
  const [bound] = (await f.database.query<ChatIdentity>(`SELECT i.id, i.session_hash, p.agent_remote_id
    FROM mcp_chat_identities i JOIN hosted_relay_participants p ON i.participant_id = p.id
    WHERE i.grant_id = $1 AND p.agent_name = 'named-alpha'`, [f.owner.grantId])).rows;
  const oldRing = { active: { id: "previous-key", key: Buffer.alloc(32, 9) } };
  const rotated = chatChannelKey(oldRing, f.owner.grantId, bound!);
  assert.match((await request("list_relay_channels", { channel_key: rotated })).error.message, /does not match/);
  assert.match((await request("list_relay_channels", { channel_key: rotated }, "alpha")).error.message, /does not match/);
  assert.equal((await f.tool("subscribe_relay_channel", { channel }, "beta")).you, "named-beta");
  assert.equal((await f.tool("post_relay_channel", { channel, text: "alpha later turn" }, "alpha")).from, "named-alpha");
  assert.equal((await f.tool("post_relay_channel", { ...other, text: "beta post" })).from, "named-beta");
  const read = await f.tool("read_relay_channel", selection, fresh);
  assert.equal(read.you, "named-alpha");
  assert.deepEqual(read.messages.map((message: { sender: string; mine: boolean }) => [message.sender, message.mine]),
    [["named-alpha", true], ["named-beta", false]]);
  assert.equal((await f.tool("unsubscribe_relay_channel", other)).you, "named-beta");
  assert.equal((await request("read_relay_channel", other)).result.isError, true);

  const unrelated = await f.anotherConnection();
  const result = await fetch(f.base + "/cloud" + PATH, {
    method: "POST", headers: { authorization: `Bearer ${unrelated.token}`, "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: {
      name: "post_relay_channel", arguments: { ...selection, text: "wrong grant" },
    } }),
  });
  assert.match((await result.json()).error.message, /does not match/);
  await f.name("alpha", DEFAULT_AGENT);
  assert.match((await request("post_relay_channel", { ...selection, text: "released chat" })).error.message, /does not match/);
  const restored = await f.name("alpha", "named-alpha", true);
  assert.match(restored.channel_key, /^rcc1_/);
  assert.notEqual(restored.channel_key, alpha.channel_key);
  assert.match((await request("subscribe_relay_channel", selection)).error.message, /does not match/);
  assert.match((await request("list_relay_channels", { channel_key: alpha.channel_key })).error.message, /does not match/);
  assert.equal((await f.tool("subscribe_relay_channel", { ...selection, channel_key: restored.channel_key })).you, "named-alpha");
  assert.deepEqual([...f.world.messages.values()].map(message => message.agent_name), ["named-alpha", "named-beta"]);
  assert.equal((await f.tool("subscribe_relay_channel", { channel }, fresh)).you, "named-alpha");
  assert.equal((await f.tool("post_relay_channel", { channel, text: "unbound new chat" }, fresh)).from, "named-alpha");
  assert.equal((await f.connection()).access.agentName, DEFAULT_AGENT);
});

test("cs#54: a channel wake can be answered as its named chat without session metadata", async t => {
  const f = await fixture(t);
  const receiver = await f.name("work", "cs-canary-receiver");
  await f.subscribe("channel-canary", {}, "work");
  const channel = "cs-canary-shared";
  const sender = f.world.addAgent("cs-canary-sender");
  sender.type = "human";
  await f.cast.createChannel(sender.token, channel);
  const selection = { channel, as: "cs-canary-receiver", channel_key: receiver.channel_key };
  assert.equal((await f.tool("subscribe_relay_channel", selection)).you, selection.as);
  const parent = await f.cast.postChannelMessage({ token: sender.token, channel,
    text: "@cs-canary-receiver cs#54", idempotencyKey: randomUUID() });
  f.world.deliveries.at(-1)!.reason = "mention";
  await f.worker.runOnce();
  const wake = f.callbacks.find(row => row.name === "relay.channel_message" && row.path === "/channel-canary");
  assert.ok(wake);
  const opened = await f.get(wake.eventId, "work");
  assert.equal(opened.data.replyThreadId, parent.id);
  assert.equal(opened.data.messageId, parent.id);

  const reply = await f.tool("post_relay_channel", { ...selection, thread_id: opened.data.replyThreadId,
    text: "cs#54 reply", idempotency_key: randomUUID() });
  assert.equal(reply.from, selection.as);
  const read = await f.tool("read_relay_channel", { ...selection, thread_id: parent.id });
  assert.equal(read.you, selection.as);
  assert.deepEqual(read.replies.map((row: { sender: string; message_id: string }) => [row.sender, row.message_id]),
    [[selection.as, reply.message_id]]);
  assert.equal(f.world.messages.get(reply.message_id)?.agent_name, selection.as);
  assert.equal((await f.connection()).access.agentName, DEFAULT_AGENT);
});

test("enrollment and source narrowing fence stored subscriptions at ingest and before callback delivery", async t => {
  const f = await fixture(t);
  await f.name("work");
  const {rows: [pin]} = await f.database.query<{identityId:string;participantId:string;agentId:string}>(`SELECT i.id AS "identityId",
    i.participant_id AS "participantId",p.agent_remote_id AS "agentId" FROM mcp_chat_identities i
    JOIN hosted_relay_participants p ON p.id=i.participant_id WHERE i.grant_id=$1`,[f.owner.grantId]);
  const github = "github.pull_request", slack = "slack.message.created", channel = "C0123456789";
  const delivery = (path: string) => ({url:"https://connectors.api.openai.com/" + path,secret:WEBHOOK_SECRET});
  await f.rpc("events/subscribe", {name:github, arguments:{repo:"acme/repo"}, delivery:delivery("primary")}, "work");
  await f.rpc("events/subscribe", {name:slack, arguments:{channel}, delivery:delivery("slack")}, "work");
  await f.name("other");
  await f.rpc("events/subscribe", {name:github, arguments:{repo:"acme/repo"}, delivery:delivery("other")}, "other");
  async function post(body: object) {
    const response = await fetch(f.base + PROVIDER_EVENTS_PATH, {
      method:"POST", headers:{"content-type":"application/json", authorization:"Bearer " + PROVIDER_TOKEN},
      body:JSON.stringify({workspaceId:f.owner.workspaceId,...body}),
    });
    assert.equal(response.status,202);
    return (await response.json()).queued;
  }
  const pr = (number: number) => post({name:github, eventType:"pull_request", deliveryId:"pr-" + number,
    payload:{action:"opened",repository:{full_name:"acme/repo"},number,pull_request:{number,title:"Change"}}});
  const message = (offset: number) => post({name:slack,connectionId:"slack-A",
    record:{_webhook:{eventType:"message.created"},channel,text:"private",ts:(f.clock().getTime()/1000+offset).toFixed(6)}});
  assert.equal(await pr(1),2);
  assert.equal(await message(1),1);
  const [binding] = parseShepherds(JSON.stringify([{...pin,grantId:f.owner.grantId,userId:f.owner.userId,
    workspaceId:f.owner.workspaceId,agentName:NAMED,repo:"acme/repo",repoId:"42"}]));
  f.shepherds.push(binding!);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(c=>c.path),["/primary"]);
  assert.equal(await message(2),0);
  assert.equal(await pr(2),1);
  binding!.repo = "acme/other";
  assert.equal(await pr(3),0);
  binding!.slackChannelIds.push(channel);
  assert.equal(await message(3),1);
  binding!.slackChannelIds.length = 0;
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(c=>c.path),["/primary"]);
  assert.equal((await f.database.query("SELECT * FROM mcp_chat_event_deliveries WHERE status='failed'")).rows.length,4);
  binding!.repo = "acme/repo";
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET chat_identity_id=NULL");
  assert.equal(await pr(4),0);
});

test("verified provider envelopes deliver filtered GitHub and Slack events to the named inbox", async t => {
  const f = await fixture(t);
  await f.name("work");
  const names = (await f.rpc("events/list")).events.map((event: { name: string }) => event.name);
  assert.deepEqual(names, ["relay.message", "github.pull_request", "github.issue", "github.branch", "github.workflow_run", "slack.message.created"]);
  const delivery = { url: "https://connectors.api.openai.com/providers", secret: WEBHOOK_SECRET };
  const github = "github.pull_request";
  const slack = "slack.message.created";
  await f.rpc("events/subscribe", { name: github, arguments: { repo: "ACME/Repo", actions: ["opened", "dismissed"] }, delivery }, "work");
  await f.rpc("events/subscribe", { name: slack, arguments: { channelId: "C0123456789" }, delivery }, "work");
  const githubEnvelope = { name: github, workspaceId: f.owner.workspaceId, eventType: "pull_request", deliveryId: "github-1",
    payload: { action: "opened", repository: { full_name: "acme/repo" }, number: 10,
      pull_request: { number: 10, title: "Change", body: "full PR body" }, sender: { login: "developer" } } };
  const slackEnvelope = { name: slack, workspaceId: f.owner.workspaceId, connectionId: "slack-A",
    record: { _webhook: { eventType: "message.created" }, channel: "C0123456789", channelName: "support",
      ts: (f.clock().getTime() / 1000 + 2).toFixed(6), text: "full Slack text " + "s".repeat(183) + "🙂 is intact", user: "U123" } };
  const post = (body: object, token = PROVIDER_TOKEN) => fetch(f.base + PROVIDER_EVENTS_PATH, {
    method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify(body),
  });
  assert.equal((await post(githubEnvelope, "untrusted")).status, 401);
  const unknown = await post({ ...githubEnvelope, workspaceId: randomUUID() });
  assert.equal(unknown.status, 404);
  assert.deepEqual(await unknown.json(), { error: "workspace_not_found" });
  assert.deepEqual(await (await post({ ...githubEnvelope, payload: { ...githubEnvelope.payload, action: "closed" } })).json(), { queued: 0 });
  assert.deepEqual(await (await post(githubEnvelope)).json(), { queued: 1 });
  assert.deepEqual(await (await post(githubEnvelope)).json(), { queued: 0 });
  const dismissed = { ...githubEnvelope, eventType: "pull_request_review", deliveryId: "github-2",
    payload: { ...githubEnvelope.payload, action: "dismissed",
      review: { submitted_at: "2020-01-01T00:00:00Z", body: "old review dismissed" } } };
  assert.deepEqual(await (await post(dismissed)).json(), { queued: 1 });
  assert.deepEqual(await (await post(slackEnvelope)).json(), { queued: 1 });
  await f.worker.runOnce();
  assert.deepEqual(f.callbacks.map(row => row.name).sort(), [github, github, slack]);
  const githubDetails = new Map<string, string>();
  for (const wake of f.callbacks) {
    assert.equal("detail" in wake, false);
    const detail = await f.get(wake.eventId, "work");
    assert.equal(detail.data.agent, NAMED);
    if (wake.name === github) githubDetails.set(detail.data.action, detail.detail.text);
    else assert.equal(detail.detail.text, slackEnvelope.record.text);
  }
  assert.deepEqual(Object.fromEntries(githubDetails), { opened: "full PR body", dismissed: "old review dismissed" });
});

test("a provider event names its workspace by the publisher's rw_ id and is refused unless exactly one matches", async t => {
  const f = await fixture(t);
  await f.name("work");
  await f.rpc("events/subscribe", { name: "github.pull_request", arguments: { repo: "acme/repo" },
    delivery: { url: "https://connectors.api.openai.com/rw", secret: WEBHOOK_SECRET } }, "work");
  let delivery = 0;
  const post = async (workspaceId: string) => {
    const response = await fetch(f.base + PROVIDER_EVENTS_PATH, { method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${PROVIDER_TOKEN}` },
      body: JSON.stringify({ name: "github.pull_request", workspaceId, eventType: "pull_request", deliveryId: `rw-${++delivery}`,
        payload: { action: "opened", repository: { full_name: "acme/repo" }, number: 1,
          pull_request: { number: 1, title: "Change" }, sender: { login: "developer" } } }) });
    return [response.status, await response.json()];
  };
  const missing = [404, { error: "workspace_not_found" }];
  assert.deepEqual(await post("rw_0a1b2c3d"), missing);
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id = 'rw_0a1b2c3d' WHERE id = $1", [f.owner.workspaceId]);
  assert.deepEqual(await post("rw_0a1b2c3d"), [202, { queued: 1 }]);
  assert.deepEqual(await post("fake-workspace"), [202, { queued: 1 }], "the Relaycast id also names it");
  assert.deepEqual(await post(f.owner.workspaceId), [202, { queued: 1 }]);
  assert.deepEqual(await post(`rw_${f.owner.workspaceId}`), [202, { queued: 1 }], "a workspace created here has no Cloud id");
  assert.deepEqual(await post(`rw_${randomUUID()}`), missing);
  assert.deepEqual(await post(""), [400, { error: "invalid_request" }]);
  // Another workspace answering to the same id makes it ambiguous: deliver to neither.
  const other = { workspace: randomUUID(), organization: randomUUID() };
  await f.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Other')", [other.organization]);
  await f.database.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Other', 'rw_0a1b2c3d', 'unused')`, [other.workspace, other.organization]);
  assert.deepEqual(await post("rw_0a1b2c3d"), missing);
  await f.worker.runOnce();
  assert.equal(f.callbacks.filter(row => row.name === "github.pull_request").length, 4);
});

// The real publisher package builds these V2 envelopes. Storage setup below covers
// all catalogue events without claiming the separately staged public subscribe port.
async function publishedProviderFixture(t: test.TestContext, name: string, args: Record<string, unknown>) {
  const f = await providerFixture(t);
  await f.name("work");
  await f.subscribe("published", {}, "work");
  const entry = MCP_EVENT_REGISTRY.get(name)!;
  await f.database.query(`UPDATE mcp_chat_event_subscriptions SET event_name = $2, arguments = $3,
    created_at = '2020-01-01T00:00:00Z' WHERE grant_id = $1`, [f.owner.grantId, name, entry.parseFilters(args)]);
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id = $2 WHERE id = $1", [f.owner.workspaceId, PUBLISHED_WORKSPACE]);
  await f.database.query(`INSERT INTO integration_connections (id, workspace_id, provider, auth_mode, status, credentials_ciphertext, account_id)
    VALUES ($1, $2, $3, 'oauth2', 'ready', 'v2.unused', $4)`, [PUBLISHED_CONNECTION, f.owner.workspaceId, entry.providerId, PUBLISHED_CONNECTION]);
  return f;
}

const publishedIdentities = JSON.parse(readFileSync(new URL("./fixtures/mcp-events/published-030-identities.json", import.meta.url), "utf8")) as { version: string; cases: Record<string, { sourceId: string; match: Record<string, unknown>; arguments: Record<string, unknown> }> };
const publishedWorkflowIdentity = JSON.parse(readFileSync(new URL("./fixtures/mcp-events/published-040-workflow.json", import.meta.url), "utf8")) as {
  sourceId: string; match: Record<string, unknown>; arguments: Record<string, unknown>; recordRefId: string;
};

for (const row of PUBLISHED_EVENT_FIXTURES) for (const variant of ["oversized", "degenerate"]) {
  test(`published 0.4.0 ${row.name} ${variant} crosses Control's verified V2 seam`, async t => {
    const text = variant === "oversized" ? '文😀"\\\n'.repeat(30_000) : row.name === "slack.message.created" ? " \t\n " : "";
    const { entry, event, wire } = await publishedEnvelope(row.name, row.make(text));
    const f = await publishedProviderFixture(t, row.name, row.args);
    assert.equal(publishedIdentities.version, "0.3.0");
    const identity = row.name === "github.workflow_run" ? publishedWorkflowIdentity : publishedIdentities.cases[row.name]!;
    assert.ok(identity, "each event has an explicit identity fixture");
    assert.deepEqual(entry.parseFilters(row.args), identity.arguments, "published canonical subscription arguments");
    assert.equal(event.sourceId, identity.sourceId, "published source identity");
    for (const field of new Set(entry.filters.flatMap(rule => rule.fields)))
      assert.deepEqual(event.match[field], identity.match[field], `published match field ${field}`);
    assert.ok(entry.matches(entry.parseFilters(row.args), wire.fields));
    assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
    assert.deepEqual(await f.post(wire), [202, { queued: 0 }], "transport retry deduplicates");
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 1);
    const wake = f.callbacks[0]!;
    assert.equal(wake.name, row.name);
    assert.equal("detail" in wake, false);
    assert.equal("recordRef" in wake, false);
    assert.deepEqual(wake.data, { ...wire.fields, summary: wire.summary, agent: NAMED, ...(wire.truncated ? { truncated: true } : {}) });
    const read = await f.get(wake.eventId, "work");
    assert.deepEqual(read.detail, wire.detail);
    assert.deepEqual(read.recordRef, wire.recordRef);
    if (row.name === "github.workflow_run") {
      assert.equal(read.recordRef.id, publishedWorkflowIdentity.recordRefId);
      assert.equal(read.detail.workflow.name, variant === "oversized" ? null : text);
      assert.equal(read.detail.truncated === true, variant === "oversized");
      assert.equal(read.data.truncated, undefined, "workflow-name detail omission must not mark the wake fields");
    }
    else {
      assert.equal(read.recordRef.id, event.sourceId);
      assert.equal(read.recordRef.path, `/${entry.providerId}/record`);
    }
    assert.equal(Buffer.from(JSON.stringify(read)).toString("utf8"), JSON.stringify(read), "no malformed UTF-16 reaches jsonb");
    if (row.name === "slack.message.created" && variant === "degenerate") assert.equal(wire.summary, "New Slack message");
  });
}

for (const name of ["github.pull_request", "slack.message.created"]) for (const over of [false, true]) {
  test(`published 0.4.0 ${name} exact UTF-8 detail boundary ${over ? "above" : "at"} 65536 reaches reads`, async t => {
    const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === name)!;
    const entry = MCP_EVENT_REGISTRY.get(name)!;
    let actor = "";
    const source = (text: string) => {
      const input = row.make(text);
      if (actor) input.payload.sender = { login: actor };
      return input;
    };
    const bytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value));
    const copies = name === "github.pull_request" ? 2 : 1;
    let baseline = (await publishedEnvelope(name, source("x"))).wire.detail;
    if ((65_536 - bytes(baseline)) % copies) {
      actor = "k";
      baseline = (await publishedEnvelope(name, source("x"))).wire.detail;
    }
    const size = 1 + (65_536 - bytes(baseline)) / copies;
    assert.ok(Number.isInteger(size));
    const text = "文".repeat(Math.floor(size / 3)) + "x".repeat(size % 3) + (over ? "文" : "");
    const { wire } = await publishedEnvelope(name, source(text));
    assert.ok(bytes(wire.detail) <= 65_536);
    if (!over) assert.equal(bytes(wire.detail), 65_536);
    assert.ok(text.startsWith(String(wire.detail.text)));
    const f = await publishedProviderFixture(t, name, row.args);
    assert.ok(entry.matches(entry.parseFilters(row.args), wire.fields));
    assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 1);
    assert.deepEqual((await f.get(f.callbacks[0]!.eventId, "work")).detail, wire.detail);
  });
}

test("published 0.4.0 seam preserves reference/depth limits and permanent malformed-field errors", async t => {
  const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === "github.pull_request")!;
  const { wire } = await publishedEnvelope(row.name, row.make("Body"));
  const f = await publishedProviderFixture(t, row.name, row.args);
  const nested = (depth: number): unknown => depth ? { value: nested(depth - 1) } : "leaf";
  // Envelope root at zero: `detail` is at one, then 63 object edges reach the leaf at 64.
  assert.deepEqual(await f.post({ ...wire, detail: nested(64) }), [400, { error: "invalid_request" }]);
  assert.deepEqual(await f.post({ ...wire, name: "future.event", detail: nested(64) }), [400, { error: "invalid_request" }], "permanent depth error wins over retryable unknown event");
  assert.deepEqual(await f.post({ ...wire, fields: { ...wire.fields, truncated: true } }), [400, { error: "invalid_request" }]);
  assert.deepEqual(await f.post({ ...wire, recordRef: { url: "x".repeat(4_097) } }), [400, { error: "invalid_request" }]);
  const recordRef = { id: "i".repeat(512), url: "x".repeat(4_094) + "😀", path: "/original/path" };
  assert.equal(recordRef.url.length, 4_096);
  assert.deepEqual(await f.post({ ...wire, detail: nested(63), recordRef }), [202, { queued: 1 }]);
  await f.worker.deliver();
  const read = await f.get(f.callbacks[0]!.eventId, "work");
  assert.deepEqual(read.recordRef, recordRef);
  assert.deepEqual(read.detail, nested(63));
});

for (const name of ["jira.issue", "jira.comment", "notion.page.updated"]) {
  test(`published 0.4.0 ${name} projected deep content or reference loss remains readable`, async t => {
    const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === name)!;
    let nested: Record<string, unknown> = { type: "text", text: "Deep note" };
    for (let i = 0; i < 16; i++) nested = { type: "bulletList", content: [{ type: "listItem", content: [nested] }] };
    const input = row.make({ type: "doc", version: 1, content: [nested] });
    const url = "https://notion.so/" + "文😀".repeat(1_500);
    if (name === "notion.page.updated") input.payload.url = url;
    const { wire } = await publishedEnvelope(name, input);
    const f = await publishedProviderFixture(t, name, row.args);
    assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
    await f.worker.deliver();
    const read = await f.get(f.callbacks[0]!.eventId, "work");
    assert.deepEqual(read.detail, wire.detail);
    assert.deepEqual(read.recordRef, wire.recordRef);
    if (name === "notion.page.updated") {
      assert.equal(read.recordRef.url, undefined);
      assert.equal(read.data.truncated, true);
      assert.ok(JSON.stringify(read.detail).includes(url));
    } else {
      assert.equal(read.detail.text, "Deep note");
      assert.equal(read.detail.truncated, true);
      assert.equal(read.data.truncated, undefined, "detail-only loss does not mark the wake");
    }
  });
}

test("provider chat routing follows the same renamed identity on expired and cancelled renewals", async t => {
  const f = await providerFixture(t);
  const name = "github.pull_request";
  const args = { repo: "acme/repo" };
  await f.name("work", "review-old");
  const sibling = await f.name("sibling", "private-review");
  const cases = [];
  for (const inactive of ["expired", "cancelled"]) {
    for (const keyed of [true, false]) {
      const path = "retained-" + inactive + "-" + keyed;
      const { id } = await f.sub(name, args, path, "work");
      const delivery = {url:"https://connectors.api.openai.com/"+path,secret:WEBHOOK_SECRET};
      cases.push({inactive, keyed, path, id, delivery, identity:(await f.status(id)).chat_identity_id});
    }
  }
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,{sourceId:"old-name"})),[202,{queued:4}]);
  f.advance();
  for (const row of cases) {
    if (row.inactive === "expired") {
      await f.database.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1",[row.id,f.clock()]);
    } else {
      await f.rpc("events/unsubscribe",{name,arguments:args,delivery:row.delivery},"work");
    }
  }
  f.advance();
  const { listen_key: chat } = await f.name("work", "review-new");
  for (const row of cases) {
    assert.equal((await f.status(row.id)).agent_name, "review-old");
    const refused = await f.requestRpc("events/subscribe",{name,delivery:row.delivery,arguments:{...args,chat:sibling.listen_key}});
    assert.ok(refused.error);
    const count = f.verification.count;
    const renewed = await f.sub(name,row.keyed ? {...args,chat} : args,row.path);
    assert.equal(renewed.id,row.id);
    assert.equal(f.verification.count,count+1);
    assert.deepEqual(await f.status(row.id),{id:row.id,agent_name:"review-new",chat_identity_id:row.identity,status:"active"});
  }
  await f.worker.deliver();
  assert.equal(f.callbacks.length,0);
  // Put the original named participant on the second page of retained IDs.
  await f.database.query(`INSERT INTO mcp_chat_events (id,grant_id,participant_id,agent_name,created_at,payload)
    SELECT 'retained-' || n, grant_id, ('00000000-0000-0000-0000-' || lpad(n::text,12,'0'))::uuid,
      'previous-' || n, created_at, payload
    FROM (SELECT * FROM mcp_chat_events WHERE agent_name='review-old' LIMIT 1) old_event
    CROSS JOIN generate_series(1,32) n`);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,{sourceId:"old-name",occurredAt:null})),[202,{queued:0}]);
  assert.deepEqual(await f.post(eventEnvelope(f.owner.workspaceId,{sourceId:"new-name"})),[202,{queued:4}]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,4);
  for (const callback of f.callbacks) assert.ok("agent" in callback.data && callback.data.agent === "review-new");
});

test("provider chat routing declines ambiguous cursor replay during and after a callback repair", async t => {
  const f = await shepherdFixture(t);
  const { listen_key: chat } = await f.tool("relay_events_status", {}, "work");
  const name = "github.pull_request";
  const args = { repo:"acme/repo" };
  const old = await f.sub(name,args,"repair-replay");
  await f.sub(name,{...args,chat},"named-copy");
  const event = eventEnvelope(f.owner.workspaceId,{sourceId:"shared",occurredAt:null});
  assert.deepEqual(await f.post(event),[202,{queued:2}]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,2);
  f.advance();
  const params = {name,arguments:{...args,chat},cursor:"0",
    delivery:{url:"https://connectors.api.openai.com/repair-replay",secret:WEBHOOK_SECRET}};
  const repaired = await f.rpc("events/subscribe",params);
  assert.equal(repaired.id,old.id);
  assert.equal(repaired.truncated,true);
  f.advance();
  const renewed = await f.rpc("events/subscribe",{...params,arguments:args});
  assert.equal(renewed.truncated,true);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,2);
  const fresh = await f.rpc("events/subscribe",{...params,delivery:{...params.delivery,url:params.delivery.url+"-fresh"}});
  assert.equal(fresh.truncated,false);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.slice(2).map(c => c.subscriptionHeader),[fresh.id]);
  assert.deepEqual(await f.post({...event,sourceId:"live"}),[202,{queued:3}]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length,6);
});

test("provider chat routing protects an ordinary named callback from siblings even at the same address", async t => {
  const f = await providerFixture(t);
  const name = "github.pull_request";
  const args = {repo:"acme/repo"};
  await f.name("work","review");
  await f.name("sibling","private-review");
  const alias = await f.name("alias","review");
  const saved = await f.sub(name,args,"ordinary","work");
  const before = await f.status(saved.id);
  const count = f.verification.count;
  const params = {name,arguments:args,delivery:{url:"https://connectors.api.openai.com/ordinary",secret:WEBHOOK_SECRET}};
  const sibling = await f.requestRpc("events/subscribe",params,"sibling");
  assert.ok(sibling.error);
  const sameName = await f.requestRpc("events/subscribe",{...params,arguments:{...args,chat:alias.listen_key}},"alias");
  assert.ok(sameName.error);
  assert.equal(f.verification.count,count);
  assert.deepEqual(await f.status(saved.id),before);
});

for (const suffix of ["x", "😀"]) {
  test(`reference URL enforces UTF-16 units for ${suffix === "x" ? "ASCII" : "emoji"} at 4096/4097`, async t => {
    const row = PUBLISHED_EVENT_FIXTURES.find(row => row.name === "github.pull_request")!;
    const { entry, event, wire } = await publishedEnvelope(row.name, row.make("Body"));
    const f = await publishedProviderFixture(t, row.name, row.args);
    const url = (length: number) => "https://example.com/" + "x".repeat(length - "https://example.com/".length - suffix.length) + suffix;
    const over = url(4_097), fits = url(4_096);
    assert.equal(over.length, 4_097);
    assert.equal(fits.length, 4_096);
    const recordRef = { id: event.sourceId, path: "/unchanged/path", url: over };
    // Consumer and published producer must agree on JavaScript UTF-16 length.
    const omitted = entry.projectFields(event.data, { ...event, recordRef });
    assert.equal(omitted.recordRef?.url, undefined);
    assert.equal(omitted.truncated, true);
    assert.deepEqual(await f.post({ ...wire, recordRef }), [400, { error: "invalid_request" }]);
    const kept = { ...recordRef, url: fits };
    const projected = entry.projectFields(event.data, { ...event, recordRef: kept });
    assert.deepEqual(projected.recordRef, kept);
    assert.deepEqual(await f.post({ ...wire, recordRef: kept }), [202, { queued: 1 }]);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, 1);
    assert.deepEqual((await f.get(f.callbacks[0]!.eventId, "work")).recordRef, kept);
  });
}

test("provider chat routing lets only the renamed owner unsubscribe retained inactive callbacks", async t => {
  const f = await providerFixture(t);
  const name = "github.pull_request";
  const args = {repo:"acme/repo"};
  await f.name("work", "review-old");
  const sibling = await f.name("sibling", "private-review");
  const cases = [];
  for (const state of ["expired","cancelled"]) {
    for (const keyed of [true,false]) {
      const path = "cancel-" + state + "-" + keyed;
      const {id} = await f.sub(name,args,path,"work");
      cases.push({id,state,keyed,delivery:{url:"https://connectors.api.openai.com/"+path}});
    }
  }
  f.advance();
  for (const row of cases) {
    await f.database.query(`UPDATE mcp_chat_event_subscriptions SET last_error='http_410',
      status=CASE WHEN $2='cancelled' THEN 'cancelled' ELSE 'active' END,
      refresh_before=CASE WHEN $2='expired' THEN $3 ELSE refresh_before END WHERE id=$1`,[row.id,row.state,f.clock()]);
  }
  const owner = await f.name("work","review-new");
  const state = async (id:string) => (await f.database.query(
    "SELECT agent_name,status,last_error FROM mcp_chat_event_subscriptions WHERE id=$1",[id])).rows[0];
  for (const {id,keyed,delivery} of cases) {
    const cancel = (session:string,chat:string) => f.requestRpc("events/unsubscribe",
      {name,delivery,arguments:keyed ? {...args,chat} : args},keyed ? undefined : session);
    assert.ok((await cancel("sibling",sibling.listen_key)).error);
    assert.equal((await state(id))?.last_error,"http_410");
    assert.deepEqual((await cancel("work",owner.listen_key)).result,{resultType:"complete"});
    assert.deepEqual(await state(id),{agent_name:"review-old",status:"cancelled",last_error:null});
  }
});

test("provider chat routing enriches an existing destination copy without redelivering a moved callback", async t => {
  const f = await providerFixture(t);
  const name = "github.pull_request";
  const args = {repo:"acme/repo"};
  const {listen_key:chat} = await f.name("work","review");
  await f.sub(name,args,"moved");
  const before = eventEnvelope(f.owner.workspaceId,{sourceId:"old-only"});
  assert.deepEqual(await f.post(before),[202,{queued:1}]);
  await f.sub(name,{...args,chat},"existing");
  const shared = {...before,sourceId:"shared"};
  assert.deepEqual(await f.post(shared),[202,{queued:2}]);
  await f.rpc("events/unsubscribe",{name,arguments:args,delivery:{url:"https://connectors.api.openai.com/existing"}},"work");
  await f.sub(name,{...args,chat},"moved");
  for (const event of [before,shared]) {
    assert.deepEqual(await f.post({...event,fields:{...event.fields,added:event.sourceId}}),[202,{queued:0}]);
  }
  const rows = await f.database.query("SELECT payload->'data'->>'added' AS added FROM mcp_chat_events WHERE agent_name='review'");
  assert.deepEqual(rows.rows,[{added:"shared"}]);
});

async function workflowConsumer(t: test.TestContext, args: Record<string, unknown> = { repo: "acme/api" }, agent = NAMED) {
  const f = await providerFixture(t);
  await f.name("work", agent);
  const sub = await f.sub("github.workflow_run", args, "workflow-completed", "work");
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id=$2 WHERE id=$1", [f.owner.workspaceId, PUBLISHED_WORKSPACE]);
  await f.database.query(`INSERT INTO integration_connections (id,workspace_id,provider,auth_mode,status,credentials_ciphertext,installation_id)
    VALUES ($1,$2,'github','oauth2','ready','v2.unused',$3)`, [PUBLISHED_CONNECTION, f.owner.workspaceId, PUBLISHED_CONNECTION]);
  const wire = async (run: Record<string, unknown> = {}, deliveryId = "workflow-completed-1", top: Record<string, unknown> = {}) => {
    const source = { ...publishedWorkflowInput({ updated_at: f.clock().toISOString(), ...run }, top), deliveryId };
    return (await publishedEnvelope("github.workflow_run", source)).wire;
  };
  return { ...f, subscription: sub, wire };
}

test("workflow_run public subscription delivers V2 snapshots, read guidance and canonical per-chat status", async t => {
  const args = { repo: "ACME/API", headRepo: "Contributor/API", headSha: PUBLISHED_WORKFLOW_SHA.toUpperCase(),
    branchPrefix: "review/*", workflowId: 17, runId: "12345", runAttempt: "1", conclusions: ["failure", "UNKNOWN"] };
  const f = await workflowConsumer(t, args);
  const entry = MCP_EVENT_REGISTRY.get("github.workflow_run")!;
  const listed = (await f.rpc("events/list")).events.find((row: { name: string }) => row.name === entry.name);
  const { chat, ...properties } = listed.inputSchema.properties;
  assert.ok(chat, "provider discovery preserves the host chat argument");
  assert.deepEqual({ ...listed, inputSchema: { ...listed.inputSchema, properties } },
    { name: entry.name, description: entry.description, delivery: entry.delivery, inputSchema: entry.inputSchema, payloadSchema: entry.payloadSchema });
  const wire = await f.wire({}, "workflow-snapshot", { inputs: { secret: "EXCLUDED_INPUT_SENTINEL" }, artifacts: ["EXCLUDED_ARTIFACT_SENTINEL"] });
  assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(wire), [202, { queued: 0 }]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1);
  const wake = f.callbacks[0]!;
  assert.equal(wake.name, entry.name);
  assert.equal("detail" in wake, false);
  assert.equal("recordRef" in wake, false);
  assert.equal((wake.data as Record<string, unknown>).headSha, PUBLISHED_WORKFLOW_SHA);
  const read = await f.get(wake.eventId, "work");
  assert.deepEqual(read.recordRef, wire.recordRef);
  assert.equal(read.recordRef.id, "github:workflow-run:42:12345:1");
  assert.deepEqual(read.detail, wire.detail);
  assert.equal(read.nextSteps, entry.nextSteps);
  assert.match(read.nextSteps, /not job checkout evidence/);
  assert.ok(!JSON.stringify(read).includes("EXCLUDED_"));
  const recent = await f.tool("get_recent_events", {}, "work");
  assert.equal(recent.events.filter((row: { name: string }) => row.name === entry.name).length, 1);
  const status = await f.tool("relay_events_status", {}, "work");
  const saved = status.subscriptions.find((row: { id: string }) => row.id === f.subscription.id);
  assert.equal(saved.thisChat, true);
  assert.deepEqual(saved.arguments, entry.parseFilters(args));
});

test("workflow_run retains late attempts, independent deliveries and conflicting run-reported heads", async t => {
  const f = await workflowConsumer(t);
  const snapshots = [
    await f.wire({ run_attempt: 2 }, "attempt-2"),
    await f.wire({ run_attempt: 1 }, "late-attempt-1"),
    await f.wire({ run_attempt: 2 }, "same-attempt-other-delivery"),
    await f.wire({ run_attempt: 2, head_sha: "f".repeat(40) }, "conflicting-head"),
  ];
  for (const wire of snapshots) assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(snapshots[0]!), [202, { queued: 0 }]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 4);
  const reads = await Promise.all(f.callbacks.map(wake => f.get(wake.eventId, "work")));
  assert.equal(new Set(reads.map(read => read.eventId)).size, 4);
  assert.equal(reads.filter(read => read.recordRef.id === "github:workflow-run:42:12345:2").length, 3);
  assert.equal(reads.filter(read => read.recordRef.id === "github:workflow-run:42:12345:1").length, 1);
  assert.deepEqual(reads.filter(read => read.recordRef.id.endsWith(":2")).map(read => read.data.headSha).sort(),
    [PUBLISHED_WORKFLOW_SHA, PUBLISHED_WORKFLOW_SHA, "f".repeat(40)].sort());
  const first = reads.find(read => read.detail.deliveryId === "attempt-2")!;
  assert.equal(first.data.headSha, PUBLISHED_WORKFLOW_SHA, "later conflicting metadata cannot rewrite an earlier observation");
  assert.ok(reads.every(read => read.nextSteps.includes("not proof of the current or latest CI state")));
});

test("workflow_run live and replay apply exact run-head, fork, attempt, prefix and outcome selectors", async t => {
  const f = await workflowConsumer(t);
  const selected = await f.wire({}, "selected");
  const otherFork = await f.wire({ head_repository: { id: 44, full_name: "Other/API" } }, "other-fork");
  const otherHead = await f.wire({ head_sha: "f".repeat(40) }, "other-head");
  const otherAttempt = await f.wire({ run_attempt: 2 }, "other-attempt");
  const otherBranch = await f.wire({ head_branch: "Review/fix" }, "other-branch");
  const otherOutcome = await f.wire({ conclusion: "success" }, "other-outcome");
  for (const wire of [selected, otherFork, otherHead, otherAttempt, otherBranch, otherOutcome])
    assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 6);
  const args = { repo: "acme/api", headRepo: "contributor/api", headSha: PUBLISHED_WORKFLOW_SHA,
    branchPrefix: "review/*", runId: "12345", runAttempt: 1, conclusions: ["failure"] };
  const replay = await f.rpc("events/subscribe", { name: "github.workflow_run", arguments: args, cursor: "0",
    delivery: { url: "https://connectors.api.openai.com/workflow-selected", secret: WEBHOOK_SECRET } }, "work");
  assert.equal(replay.truncated, false);
  await f.worker.deliver();
  assert.equal(f.callbacks.filter(row => row.path === "/workflow-selected").length, 1);
  assert.equal((await f.get(f.callbacks.find(row => row.path === "/workflow-selected")!.eventId, "work")).detail.deliveryId, "selected");
  assert.deepEqual(await f.post(await f.wire({ head_repository: { id: 44, full_name: "Other/API" } }, "new-other-fork")), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(await f.wire({}, "new-selected")), [202, { queued: 2 }]);
  await f.worker.deliver();
  assert.equal(f.callbacks.filter(row => row.path === "/workflow-selected").length, 2);
});

test("workflow_run keeps provider/caller/host time provenance and excludes unrelated GitHub event wakes", async t => {
  const f = await workflowConsumer(t);
  await f.sub("github.pull_request", { repo: "acme/api" }, "workflow-no-pr", "work");
  await f.sub("github.issue", { repo: "acme/api" }, "workflow-no-issue", "work");
  await f.sub("github.branch", { repo: "acme/api" }, "workflow-no-branch", "work");
  const wire = await f.wire({ conclusion: null, updated_at: "not-a-date", created_at: "2020-01-01T00:00:00Z",
    run_started_at: "2020-01-02T00:00:00Z", head_commit: { id: "f".repeat(40) }, inputs: { sha: "f".repeat(40) } }, "unknown-host-time");
  assert.equal(wire.occurredAt, null);
  assert.equal(wire.fields.conclusion, "unknown");
  assert.equal(wire.fields.headSha, PUBLISHED_WORKFLOW_SHA);
  assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(row => row.name), ["github.workflow_run"]);
  const read = await f.get(f.callbacks[0]!.eventId, "work");
  assert.equal(read.timestamp, f.clock().toISOString());
  assert.equal(read.detail.occurredAtSource, "unknown");
  assert.equal(read.detail.sourceTimestamped, false);
  const before = read.timestamp;
  f.advance();
  assert.deepEqual(await f.post(wire), [202, { queued: 0 }]);
  assert.equal((await f.get(read.eventId, "work")).timestamp, before, "a retry reuses stored initial arrival");
});

test("workflow_run obeys workspace origin and assigned shepherd repository boundaries", async t => {
  const f = await workflowConsumer(t);
  const first = await f.wire({}, "workflow-origin-A");
  assert.deepEqual(await f.post({ ...first, workspaceId: randomUUID() }), [404, { error: "workspace_not_found" }]);
  assert.deepEqual(await f.post(first), [202, { queued: 1 }]);
  await f.worker.deliver();
  const id = f.callbacks[0]!.eventId;
  await f.name("reviewer", "gpt-repo-workflow-review");
  const { enrollment } = await f.tool("relay_events_status", {}, "reviewer");
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "other/api", repoId: "99", workflow: "pulls" }]));
  f.shepherds.push(binding!);
  const refused = await f.requestRpc("events/subscribe", { name: "github.workflow_run", arguments: { repo: "acme/api" },
    delivery: { url: "https://connectors.api.openai.com/workflow-wrong-repo", secret: WEBHOOK_SECRET } }, "reviewer");
  assert.equal(refused.error.code, -32003);
  await f.getUnavailable(id, "reviewer");
  f.messaging.relayWorkspaceId = "workflow-origin-B";
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1", [f.owner.workspaceId, "workflow-origin-B"]);
  await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$2 WHERE workspace_id=$1", [f.owner.workspaceId, "workflow-origin-B"]);
  await f.getUnavailable(id, "work");
});

test("published 0.4.0 GitHub deletions use arrival without backdating or changing delivery identity", async t => {
  const f = await workflowConsumer(t);
  await f.sub("github.issue", { repo: "acme/api" }, "deleted-issues", "work");
  await f.sub("github.pull_request", { repo: "acme/api" }, "deleted-pr-comments", "work");
  const issue = { number: 7, title: "Old issue", created_at: "2020-01-01T00:00:00Z", updated_at: "2020-01-02T00:00:00Z" };
  const comment = { id: 8, body: "Deleted text", created_at: "2020-01-01T00:00:00Z", updated_at: "2020-01-02T00:00:00Z" };
  const routes = [
    { name: "github.issue", type: "issues.deleted", payload: { issue } },
    { name: "github.issue", type: "issue_comment.deleted", payload: { issue, comment } },
    { name: "github.pull_request", type: "issue_comment.deleted", payload: { issue: { ...issue, pull_request: {} }, comment } },
    { name: "github.pull_request", type: "pull_request_review_comment.deleted", payload: { pull_request: issue, comment } },
  ];
  for (const [index, row] of routes.entries()) {
    const source = { ...publishedInput(row.type, { repository: { full_name: "acme/api" }, action: "deleted", ...row.payload }), deliveryId: `deleted-${index}` };
    const { event, wire } = await publishedEnvelope(row.name, source);
    assert.equal(event.sourceId, `github:deleted-${index}`);
    assert.equal(wire.occurredAt, null, "old payload dates cannot become a deletion time");
    assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
    assert.deepEqual(await f.post(wire), [202, { queued: 0 }]);
  }
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 4);
  for (const wake of f.callbacks) assert.equal((await f.get(wake.eventId, "work")).timestamp, f.clock().toISOString());
  const { wire } = await publishedEnvelope("github.issue", { ...publishedInput("issues.deleted", {
    repository: { full_name: "acme/api" }, action: "deleted", issue }), deliveryId: "deleted-with-arrival", timestamp: f.clock().toISOString() });
  assert.equal(wire.occurredAt, f.clock().toISOString(), "a valid publisher arrival is retained");
  assert.deepEqual(await f.post(wire), [202, { queued: 1 }]);
});

test("workflow_run named listen-key enrollment binds a sessionless callback without changing provider filters", async t => {
  const f = await workflowConsumer(t);
  const identity = await f.name("work");
  const delivery = { url: "https://connectors.api.openai.com/workflow-listen-key", secret: WEBHOOK_SECRET };
  const args = { repo: "Acme/API", branchPrefix: "review/*" };
  const linked = await f.rpc("events/subscribe", { name: "github.workflow_run", arguments: { ...args, chat: identity.listen_key }, delivery });
  assert.ok((await f.status(linked.id)).chat_identity_id);
  assert.equal((await f.status(linked.id)).agent_name, NAMED);
  const same = await f.rpc("events/subscribe", { name: "github.workflow_run", arguments: args, delivery }, "work");
  assert.equal(same.id, linked.id, "host chat routing never changes the canonical provider subscription hash");
  const status = await f.tool("relay_events_status", {}, "work");
  const saved = status.subscriptions.find((row: { id: string }) => row.id === linked.id);
  assert.equal(saved.thisChat, true);
  assert.deepEqual(saved.arguments, { repo: "acme/api", branchPrefix: "review/" });
  assert.ok(!Object.hasOwn(saved.arguments, "chat"));
  assert.deepEqual(await f.post(await f.wire({}, "sessionless-named-workflow")), [202, { queued: 2 }]);
  await f.worker.deliver();
  const wake = f.callbacks.find(row => row.path === "/workflow-listen-key")!;
  assert.ok(wake);
  assert.equal((await f.get(wake.eventId, "work")).data.agent, NAMED);
});

test("workflow_run pinned Work shepherd redeems its callback as observation only without unrelated access", async t => {
  const f = await workflowConsumer(t, { repo: "acme/api" }, "gpt-repo-workflow");
  const { enrollment } = await f.tool("relay_events_status", {}, "work");
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "acme/api", repoId: "42",
    wakeSubscriptionIds: [f.subscription.id] }]));
  f.shepherds.push(binding!);
  await f.tool("answer_reply_question", { inboxId: binding!.participantId, reply: true, audience: "workspace" }, "work");
  await f.name("other", "unrelated-agent");
  await f.sub("github.workflow_run", { repo: "other/api" }, "workflow-unrelated", "other");
  const own = await f.wire({}, "pinned-workflow");
  const unrelated = await f.wire({}, "unrelated-workflow", { repository: { id: 99, full_name: "Other/API" } });
  assert.deepEqual(await f.post(own), [202, { queued: 1 }]);
  assert.deepEqual(await f.post(unrelated), [202, { queued: 1 }]);
  await f.worker.deliver();
  const callback = f.callbacks.find(row => row.path === "/workflow-completed")!;
  const otherCallback = f.callbacks.find(row => row.path === "/workflow-unrelated")!;
  assert.ok(callback && otherCallback);
  assert.match(callback.eventId, /^evt_w[a-f0-9]{32}$/);
  assert.equal(callback.subscriptionHeader, f.subscription.id);
  const read = await f.get(callback.eventId, "work");
  assert.equal(read.name, "github.workflow_run");
  assert.equal(read.data.repo, "acme/api");
  assert.equal(read.data.headSha, PUBLISHED_WORKFLOW_SHA);
  assert.deepEqual(read.recordRef, own.recordRef);
  assert.deepEqual(read.detail, own.detail);
  assert.equal(read.replyMode, "never");
  assert.equal(read.trustedSender, false);
  assert.equal(read.wakeReply, undefined);
  await f.getUnavailable(otherCallback.eventId, "work");
  const message = await f.dm(binding!.agentName, "A real DM reference does not turn a workflow observation into reply authority");
  const before = f.world.messages.size;
  const reply = await f.requestRpc("tools/call", { name: "send_relay_message", arguments: {
    automatic_event_id: read.eventId, as: binding!.agentName, to: "sender", reply_to: message.message.id, text: "must not send",
  } }, "work");
  assert.ok(reply.error?.code === -32003 || reply.result?.isError === true, "workflow callback never grants automatic reply authority");
  assert.equal(f.world.messages.size, before, "the refused automatic reply sends no message");
});

test("only the assigned branch chat can bind a snapshot to its live review head and selected base", async t => {
  const calls: string[] = [];
  const head = "a".repeat(40), snapshot = "b".repeat(40), tree = "c".repeat(40), base = "d".repeat(40);
  const repo = { id: 12, node_id: "R_12", full_name: "example/repo" };
  const allowlist: { workspaceId: string; repoId: string; repo: string }[] = [];
  const f = await fixture(t, undefined, async (url, init) => {
    const path = new URL(String(url)).pathname;
    calls.push(path);
    if (path === "/app/installations/42/access_tokens") {
      const body = JSON.parse(String(init?.body));
      assert.deepEqual(body.repository_ids, [12]);
      assert.equal(body.permissions.actions, "read");
      return Response.json({ permissions: body.permissions, token: "test-installation-credential",
        expires_at: new Date(Date.now() + 1800000).toISOString() }, { status: 201 });
    }
    assert.equal(new Headers(init?.headers).get("authorization"), "Bearer test-installation-credential");
    if (path === "/installation/repositories") return Response.json({ total_count: 1, repositories: [{ id: 12 }] });
    if (path === "/repositories/12") return Response.json(repo);
    if (path === "/repositories/12/actions/runs/123") return Response.json({
      id: 123, head_sha: snapshot, head_commit: { id: snapshot, tree_id: tree, message: "CI snapshot (flows/ci.flow.ts)" },
      head_branch: "ci/" + snapshot.slice(0,12), repository: repo, head_repository: repo, event: "workflow_dispatch",
      name: "Desktop CI", path: ".github/workflows/desktop-ci.yml", workflow_id: 401,
      run_attempt: 1, status: "queued", conclusion: null,
    });
    assert.equal(path, "/graphql");
    const prefix = "refs/heads/";
    assert.deepEqual(JSON.parse(String(init?.body)).variables, {id:repo.node_id, branch:prefix+"review/app", base:prefix+"main", snapshot});
    return Response.json({data:{node:{
      id:repo.node_id, nameWithOwner:repo.full_name,
      base:{prefix, name:"main", target:{oid:base}},
      source:{prefix, name:"review/app", target:{oid:head,tree:{oid:tree}},
        compare:{aheadBy:2,behindBy:1,headTarget:{oid:base},baseTarget:{oid:head}}},
      snapshot:{oid:snapshot,tree:{oid:tree},parents:{totalCount:1,nodes:[{oid:head}]}},
    }}});
  }, {appId:"24", installationId:"42", allowlist, optionalReads:["actions"],
    privateKey:generateKeyPairSync("rsa", {modulusLength:2048}).privateKey});
  await f.name("lead", "gpt-repo-example");
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  const pin = {workspaceId:f.owner.workspaceId, repo:repo.full_name, repoId:"12"};
  allowlist.push(pin);
  f.shepherds.push(...parseShepherds(JSON.stringify([{...enrollment,...pin,workflow:"branches"}])));
  const request = {name:"shepherd_github", arguments:{action:"review_snapshot",number:123,sha:head,branch:"review/app",baseBranch:"main"}};
  assert.equal((await f.rpc("tools/call", request, "other")).isError, true);
  assert.deepEqual(calls, []);
  const {evidence} = await f.tool(request.name, request.arguments, "lead");
  assert.equal(evidence.commitsBehind, 2);
  assert.equal(evidence.status, "queued");
  assert.equal(evidence.snapshot, snapshot);
});
