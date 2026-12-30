import { loadMcpOAuthConfig } from "../src/mcp/oauth/config.js";
import { sweepLedger, type FollowUp } from "../src/shepherd/ledger.js";
import { installTestWriter } from "./support/shepherd-writer-functions.js";
import { advanceWriter, freezeWriter } from "../src/shepherd/effect-fence.js";
import { parseShepherds } from "../src/shepherd/bindings.js";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import test from "node:test";
import type { SelfhostConfig } from "../src/config.js";
import { decryptSecret, encryptSecret } from "../src/crypto.js";
import { ChatEventsWorker } from "../src/mcp/chatgpt-events/worker.js";
import { ShepherdReconciler } from "../src/shepherd/reconcile.js";
import { ChatEvents } from "../src/mcp/chatgpt-events/service.js";
import { migrate } from "../src/migrations.js";
import { beforeWorkspaceIsolation } from "./support/workspace-isolation.js";
import {
  eventEnvelope,
  DEFAULT_AGENT,
  KEYRING,
  WEBHOOK_SECRET,
  type Check,
  fixture,
  providerFixture,
  shepherdFixture,
  rotatingWakeFixture,
} from "./chatgpt-events.fixture.js";

test("history binds encrypted messages to the original Relaycast realm at capture, send, gate and ingest", async t => {
  const { enqueueHistory, HistoryPump, HISTORY_CHECK } = await import("../src/shepherd/history.js");
  const { eventRecord, deliveryRequest } = await import("../src/shepherd/history-records.js");
  const f = await shepherdFixture(t);
  const aud = f.config.relayhistoryPublicUrl;
  f.config.relayhistoryAudiences = [aud];
  f.config.introspectSecret = randomUUID();
  const secrets = { gate: randomUUID(), ingest: randomUUID() };
  f.config.shepherdHistorySecrets = secrets;
  f.binding.historySync = "messages";
  const owner = { ...f.binding, organizationId: f.owner.organizationId };
  const original = "fake-workspace";
  const moved = "replacement-workspace";
  const rebind = async (realm:string) => f.database.transaction(async tx => {
    await tx.query("UPDATE workspaces SET relaycast_workspace_id=$1 WHERE id=$2", [realm, owner.workspaceId]);
    await tx.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$1 WHERE id=$2", [realm, owner.participantId]);
  });
  const capture = async (messageId:string) => {
    const record = eventRecord(owner, { name:"relay.message", trustedSender:true, timestamp:f.clock().toISOString(),
      data:{messageId, agent:owner.agentName, senderAgentId:"verified", text:"Realm-specific status"} })!;
    await f.database.transaction(tx => enqueueHistory(tx, f.binding, [record], f.clock(), KEYRING, aud, original));
    return record;
  };
  const rows = async () => (await f.database.query<{status:string; payload_ciphertext:string|null; consumed_at:Date|null}>(
    "SELECT status,payload_ciphertext,consumed_at FROM shepherd_history_outbox")).rows;
  const check = async (token:string, stage:"gate"|"ingest") => {
    const res = await fetch(f.base+HISTORY_CHECK, {method:"POST", headers:{"content-type":"application/json",
      authorization:"Bearer "+secrets[stage]}, body:JSON.stringify({token,aud,stage:stage==="gate" ? "gate" : undefined})});
    return (await res.json() as {active:boolean}).active;
  };
  const checks:boolean[] = [], bodies:string[] = [];
  const pump = new HistoryPump(f.database, f.config, async (_url, init) => {
    const token = new Headers(init?.headers).get("authorization")!.slice(7);
    bodies.push(String(init?.body));
    if (bodies.length === 1) await rebind(moved);
    checks.push(await check(token, "gate"));
    await rebind(moved);
    checks.push(await check(token, "ingest"));
    return new Response(null, {status:403});
  });
  await capture("before-move");
  await rebind(moved);
  await capture("stale-producer");
  assert.equal((await rows()).length, 1);
  await pump.runOnce();
  assert.deepEqual(await rows(), [{status:"refused", payload_ciphertext:null, consumed_at:null}]);
  await rebind(original);
  const legacy = await capture("missing-binding");
  await f.database.query("UPDATE shepherd_history_outbox SET payload_ciphertext=$1 WHERE event_id=$2",
    [encryptSecret(JSON.stringify(legacy), KEYRING.active), legacy.eventId]);
  await pump.runOnce();
  assert.equal(bodies.length, 0);
  const beforeGate = await capture("before-gate");
  await pump.runOnce();
  await rebind(original);
  const beforeIngest = await capture("before-ingest");
  await pump.runOnce();
  assert.deepEqual(bodies, [beforeGate, beforeIngest].map(record => JSON.stringify(deliveryRequest(owner,[record]))));
  assert.deepEqual(checks, [false,false,true,false]);
  assert.equal((await rows()).length, 4);
  assert.ok((await rows()).every(r => r.status==="refused" && !r.payload_ciphertext && !r.consumed_at));
});

test("History discovery follows the connected grant while writes require an assigned session", async t => {
  const f = await shepherdFixture(t);
  const name = "save_shepherd_history";
  const args = { kind: "handoff", key: "handoff-1", summary: "Check CI", source: "review" };
  const list = async (session?: string) => (await f.rpc("tools/list", {}, session)).tools.filter(
    (tool: { name: string }) => tool.name === name,
  );
  const denied = async (session?: string) =>
    assert.equal((await f.rpc("tools/call", { name, arguments: args }, session)).isError, true);
  assert.deepEqual(await list(), []);
  await denied("work");
  f.binding.historySync = "activity";
  for (const field of ["workspaceId", "userId", "grantId"] as const) {
    const original = f.binding[field];
    f.binding[field] = randomUUID();
    assert.deepEqual(await list(), [], field);
    f.binding[field] = original;
  }
  const catalog = await list();
  assert.equal(catalog.length, 1);
  for (const value of [f.binding.identityId, f.binding.participantId, f.binding.repo, f.binding.agentName,
    f.binding.workspaceId, f.binding.userId, f.binding.grantId]) assert.ok(!JSON.stringify(catalog).includes(value));
  assert.deepEqual(await list("work"), catalog);
  await denied();
  await denied("unassigned");
  f.binding.historySync = "messages";
  assert.deepEqual(await list("unassigned"), catalog);
  assert.deepEqual((await f.database.query("SELECT 1 FROM shepherd_history_outbox")).rows, []);
  assert.equal((await f.tool(name, args, "work")).queued, true);
});

test("Events-only consent excludes History even for a configured grant", async t => {
  const f = await fixture(t, ["relay:events"]);
  const { workspaceId, userId, grantId } = f.owner;
  f.shepherds.push(...parseShepherds(JSON.stringify([{
    workspaceId, userId, grantId, identityId: randomUUID(), participantId: randomUUID(),
    agentName: "gpt-repo-example", agentId: "example", repo: "acme/repo", repoId: "42", historySync: "activity",
  }])));
  assert.ok(!(await f.rpc("tools/list")).tools.some((tool: { name: string }) => tool.name === "save_shepherd_history"));
});

test("pinned history captures explicit notes and opted-in trusted DMs before callback", async t => {
  const f = await fixture(t);
  const agent = "gpt-repo-history";
  await f.name("lead", agent);
  await f.name("peer", "test-peer");
  const status = () => f.tool("relay_events_status", {}, "lead");
  const { enrollment, inboxId } = await status();
  const [binding] = parseShepherds(JSON.stringify([{ ...enrollment, repo: "example/repo", repoId: "12" }]));
  assert.ok(binding);
  f.shepherds.push(binding);
  const tool = "save_shepherd_history";
  const available = async (session: string) => (await f.rpc("tools/list", {}, session)).tools.some(
    (entry: { name: string }) => entry.name === tool,
  );
  assert.deepEqual((await status()).session_history, { mode: "disabled" });
  assert.equal(await available("lead"), false);
  const rows = async () => (await f.database.query<{ payload_ciphertext: string }>(
    "SELECT payload_ciphertext FROM shepherd_history_outbox WHERE workspace_id=$1 AND identity_id=$2",
    [binding.workspaceId, binding.identityId],
  )).rows.map(row => decryptSecret(row.payload_ciphertext, KEYRING));
  assert.deepEqual(await rows(), []);
  binding.historySync = "activity";
  assert.equal(await available("lead"), true);
  assert.equal(await available("peer"), true);
  assert.equal((await f.tool("relay_events_status", {}, "peer")).session_history, undefined);
  const activity = (await status()).session_history;
  assert.equal(activity.mode, "activity");
  assert.ok(activity.session_id);
  const note = { kind: "decision", key: "repo-decision-1", summary: "Preserve branch order", source: "review 17" };
  assert.ok((await f.rpc("tools/call", { name: tool, arguments: note }, "peer")).isError);
  const first = await f.tool(tool, note, "lead");
  assert.equal(first.queued, true);
  assert.equal(first.session_id, activity.session_id);
  assert.deepEqual(await f.tool(tool, note, "lead"), first);
  assert.equal((await rows()).filter(row => row.includes(note.summary)).length, 1);
  await f.tool("answer_reply_question", { inboxId, reply: true, audience: "workspace" }, "lead");
  await f.subscribe("history", {}, "lead");
  const send = (text: string) => f.tool("send_relay_message", { to: agent, text }, "peer");
  await send("activity mode excluded");
  await f.worker.runOnce();
  binding.historySync = "messages";
  assert.equal((await status()).session_history.mode, "messages");
  await f.dm(agent, "unverified excluded");
  f.advance();
  await f.worker.runOnce();
  const incoming = "Verified test update";
  let queuedAtCallback = false;
  f.callback.onSend = async event => {
    if (event.data.messageId) queuedAtCallback = (await rows()).some(row => row.includes(incoming));
  };
  await send(incoming);
  f.advance();
  await f.worker.runOnce();
  assert.equal(queuedAtCallback, true);
  const id = f.callbacks.filter(row => row.data.messageId).at(-1)!.eventId;
  const verified = await f.get(id, "lead");
  assert.equal(verified.trustedSender, true);
  await f.tool("send_relay_message", {
    as: agent, automatic_event_id: id, to: verified.data.from, reply_to: verified.data.messageId, text: "Verified response",
  }, "lead");
  await f.tool("send_relay_message", { to: "test-peer", text: "manual send excluded" }, "lead");
  const stored = await rows();
  assert.equal(stored.filter(row => row.includes(incoming)).length, 1);
  assert.equal(stored.filter(row => row.includes("Verified response")).length, 1);
  assert.doesNotMatch(stored.join(" "), /activity mode excluded|unverified excluded|manual send excluded/);
});

for (const gated of [false, true]) test(`history requires gate and one body-bound ingest check, rechecks authorization and waits for admission (gated=${gated})`,async t=>{
  const {HistoryPump,HISTORY_CHECK}=await import("../src/shepherd/history.js");
  const {createHash}=await import("node:crypto");
  const f=await fixture(t);
  const direct = f.config.relayhistoryPublicUrl;
  const gateOrigin = "https://gate.example.test";
  const aud = gated ? gateOrigin : direct;
  f.config.sessionGate = {
    organizationIds: gated ? [f.owner.organizationId] : [randomUUID()],
    url: "http://unused-gate.test", publicUrl: gateOrigin,
  };
  f.config.relayhistoryAudiences = [direct, gateOrigin];
  f.config.introspectSecret=randomUUID();
  const secrets={gate:randomUUID(),ingest:randomUUID()};
  f.config.shepherdHistorySecrets=secrets;
  await f.name("lead","gpt-repo-history");
  const {enrollment}=await f.tool("relay_events_status",{},"lead");
  const [pin]=parseShepherds(JSON.stringify([{...enrollment,repo:"example/repo",repoId:"12",historySync:"activity"}]));
  f.shepherds.push(pin!);
  const save=(key:string)=>f.tool("save_shepherd_history",{kind:"decision",summary:"Use exact receipts",source:"test",key},"lead");
  await save("decision-123");
  const otherPump=new HistoryPump(f.database,{...f.config,mcpOAuth:{...f.config.mcpOAuth!,shepherds:[{...pin!,identityId:randomUUID()}]}});
  assert.equal(await otherPump.runOnce(),false);
  await otherPump.stop();
  const check=async (token:string, stage?:string, audience=aud, path=HISTORY_CHECK, credential:string=stage==="gate"?secrets.gate:secrets.ingest)=>{
    const res=await fetch(f.base+path,{method:"POST",headers:{"content-type":"application/json",
      authorization:"Bearer "+credential},body:JSON.stringify({token,aud:audience,stage})});
    return res.json() as Promise<Record<string,unknown>>;
  };
  const attempts:{body:string;token:string}[]=[];
  const outcomes:unknown[]=[];
  const pump=new HistoryPump(f.database,f.config,async (url,init)=>{
    const token=new Headers(init?.headers).get("authorization")!.slice(7);
    const body=String(init?.body);
    attempts.push({body,token});
    const {batch}=JSON.parse(body);
    if(attempts.length===3) {
      // A matching receipt without redemption must not settle the outbox.
      return Response.json({protocolVersion:1,receiptId:"rhr_"+"1".repeat(64),batchId:batch.batch_id,
        acceptedRevisionIds:[batch.records[0].revision_id],unsupportedRevisionIds:[],acceptanceLevel:"durable"},
        {headers:{"x-relay-admission":JSON.stringify({version:1,state:"admitted"})}});
    }
    f.config.shepherdHistoryRequiresMTLS = true;
    assert.equal((await check(token,"gate")).error,"unauthorized");
    assert.equal((await check(token)).error,"unauthorized");
    f.config.shepherdHistoryRequiresMTLS = false;
    assert.equal((await check(token,"gate",aud,HISTORY_CHECK,secrets.ingest)).error,"forbidden");
    assert.equal((await check(token,"gate",aud,HISTORY_CHECK,f.config.introspectSecret!)).error,"unauthorized");
    const wrong=await check(token,"gate","https://wrong.example");
    const early=await check(token);
    const gate=await check(token,"gate");
    assert.equal((await check(token,undefined,aud,HISTORY_CHECK,secrets.gate)).error,"forbidden");
    const used=await check(token);
    const replay=await check(token);
    outcomes.push([url,wrong.active,early.active,gate.active,used.active,replay.active,
      gate.sha256===createHash("sha256").update(body).digest("hex"),used.bytes===Buffer.byteLength(body),
      used.sub===pin!.userId,used.workspace===pin!.workspaceId,typeof gate.email,used.email,used.scope]);
    return Response.json({protocolVersion:1,receiptId:"rhr_"+"1".repeat(64),batchId:batch.batch_id,
      acceptedRevisionIds:[batch.records[0].revision_id],unsupportedRevisionIds:[],acceptanceLevel:"durable"},
      {status:attempts.length===1?202:200,headers:{"x-relay-admission":JSON.stringify({version:1,state:attempts.length===1?"queued":"admitted"})}});
  });
  const stored=async()=> (await f.database.query("SELECT status,payload_ciphertext,token_hash FROM shepherd_history_outbox ORDER BY created_at")).rows;
  await pump.runOnce();
  const expected=[aud+"/v1/delivery/batches",false,false,true,true,false,true,true,true,true,"string",undefined,"shepherd:batch"];
  assert.deepEqual(outcomes,[expected]);
  assert.equal((await stored())[0]?.status,"pending");
  await f.database.query("UPDATE shepherd_history_outbox SET due_at=now()");
  await pump.runOnce();
  assert.deepEqual(outcomes,[expected,expected]);
  assert.equal(attempts[0]?.body,attempts[1]?.body);
  assert.ok(attempts[0]?.token!==attempts[1]?.token);
  assert.deepEqual(await stored(),[{status:"delivered",payload_ciphertext:null,token_hash:null}]);
  for (const mode of ["selected","new"] as const) {
    f.config.defaultSharingMode=mode;
    await save("restricted-"+mode);
    await pump.runOnce();
    assert.equal(attempts.length,2);
  }
  delete f.config.defaultSharingMode;
  const refused = await f.rpc("tools/call", {name:"save_shepherd_history",arguments:{
    kind:"decision",key:"restricted-selected",summary:"Use exact receipts",source:"test"}}, "lead");
  assert.equal(refused.isError,true);
  // A routing change must never relabel a queued note, even when both
  // destinations are allowed by the installation.
  await save("changed-route");
  const previousGate = f.config.sessionGate;
  f.config.sessionGate = {...previousGate, organizationIds: gated ? [] : [f.owner.organizationId]};
  await pump.runOnce();
  assert.equal(attempts.length,2);
  assert.equal((await stored()).filter(r=>r.status==="refused").length,3);
  f.config.sessionGate = previousGate;
  await save("changed-site");
  f.config.relayhistoryPublicUrl="https://new.example.test";
  f.config.relayhistoryAudiences=[f.config.relayhistoryPublicUrl];
  await pump.runOnce();
  assert.equal(attempts.length,2);
  f.config.relayhistoryPublicUrl=direct;
  f.config.relayhistoryAudiences=[direct, gateOrigin];
  await save("decision-456");
  await pump.runOnce();
  assert.equal((await stored()).filter(r=>r.status==="pending" && !r.token_hash).length,1);
  await f.database.query("UPDATE shepherd_history_outbox SET due_at=now()");
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=now()");
  await pump.runOnce();
  assert.equal(attempts.length,3);
  assert.equal((await stored()).filter(r=>r.status==="refused").length,5);
  await pump.stop();
});

for (const back of ["listed", "exception"] as const) test(`history of an organization refused it for now waits, and is authorized again once it is back (${back})`, async t => {
  const { HistoryPump, HISTORY_CHECK } = await import("../src/shepherd/history.js");
  const f = await fixture(t);
  const direct = f.config.relayhistoryPublicUrl, gateOrigin = "https://gate.example.test";
  const aud = back === "listed" ? gateOrigin : direct;
  const org = f.owner.organizationId;
  const gate = { url: "http://unused-gate.test", publicUrl: gateOrigin };
  const served = back === "listed" ? { ...gate, organizationIds: [org] }
    : { ...gate, organizationIds: [], exceptOrganizationIds: [org] };
  // The rollback list: this organization was left out.
  const refused = { ...gate, organizationIds: [randomUUID()], unlistedUnavailable: true as const };
  f.config.sessionGate = served;
  f.config.relayhistoryAudiences = [direct, gateOrigin];
  f.config.introspectSecret = randomUUID();
  const secrets = { gate: randomUUID(), ingest: randomUUID() };
  f.config.shepherdHistorySecrets = secrets;
  await f.name("lead", "gpt-repo-history");
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  f.shepherds.push(parseShepherds(JSON.stringify([{ ...enrollment, repo: "example/repo", repoId: "12", historySync: "activity" }]))[0]!);
  const save = (key: string) => f.tool("save_shepherd_history", { kind: "decision", summary: "Use exact receipts", source: "test", key }, "lead");
  const check = async (token: string, stage?: "gate") => {
    const res = await fetch(f.base + HISTORY_CHECK, { method: "POST", headers: { "content-type": "application/json",
      authorization: "Bearer " + secrets[stage ?? "ingest"] }, body: JSON.stringify({ token, aud, stage }) });
    return (await res.json() as { active: boolean }).active;
  };
  const due = () => f.database.query("UPDATE shepherd_history_outbox SET due_at=now() WHERE status='pending'");
  const rows = async () => (await f.database.query<{ status: string; attempts: number; kept: boolean; leased: boolean; waits: boolean }>(
    `SELECT status,attempts,payload_ciphertext IS NOT NULL AS kept,token_hash IS NOT NULL AS leased,due_at>now()+interval '1 minute' AS waits
     FROM shepherd_history_outbox ORDER BY created_at,event_id`)).rows;
  const sent: string[] = [], checks: boolean[] = [];
  const pump = new HistoryPump(f.database, f.config, async (url, init) => {
    sent.push(String(url));
    const token = new Headers(init?.headers).get("authorization")!.slice(7);
    // The first send is under way when the organization is left out.
    if (sent.length === 1) f.config.sessionGate = refused;
    checks.push(await check(token, "gate"), await check(token));
    if (sent.length === 1) return new Response(null, { status: 401 });
    const { batch } = JSON.parse(String(init?.body));
    return Response.json({ protocolVersion: 1, receiptId: "rhr_" + "1".repeat(64), batchId: batch.batch_id,
      acceptedRevisionIds: [batch.records[0].revision_id], unsupportedRevisionIds: [], acceptanceLevel: "durable" },
      { headers: { "x-relay-admission": JSON.stringify({ version: 1, state: "admitted" }) } });
  });
  t.after(() => pump.stop());

  await save("before");
  await pump.runOnce();
  assert.deepEqual(checks, [false, false]);
  // More rounds than the 12 attempts a record has.
  for (let round = 0; round < 13; round += 1) {
    await due();
    assert.equal(await pump.runOnce(), true);
  }
  assert.equal(sent.length, 1);
  assert.deepEqual(await rows(), [{ status: "pending", attempts: 1, kept: true, leased: false, waits: true }]);

  // One saved meanwhile waits for the gate, where this organization's sessions are.
  assert.equal((await save("meanwhile")).queued, true);
  await due();
  await pump.runOnce();
  await pump.runOnce();
  assert.equal(sent.length, 1);
  assert.deepEqual((await rows()).map(row => [row.status, row.kept]), [["pending", true], ["pending", true]]);

  f.config.sessionGate = served;
  await due();
  await pump.runOnce();
  await pump.runOnce();
  // An exception's direct reader never gets what was queued for the gate.
  assert.deepEqual(sent.slice(1), back === "listed" ? [aud, aud].map(origin => origin + "/v1/delivery/batches") : [aud + "/v1/delivery/batches"]);
  assert.deepEqual(checks.slice(2), sent.slice(1).flatMap(() => [true, true]));
  assert.deepEqual((await rows()).map(row => row.status).sort(), back === "listed" ? ["delivered", "delivered"] : ["delivered", "refused"]);

  // Waiting never outlives a revoked authorization or the 24 hours.
  await save("late");
  const late = sent.length;
  f.config.sessionGate = refused;
  await pump.runOnce();
  await f.database.query("UPDATE shepherd_history_outbox SET created_at=now()-interval '25 hours',due_at=now() WHERE status='pending'");
  const sweep = new HistoryPump(f.database, f.config, async () => { throw new Error("unexpected send"); });
  await sweep.runOnce();
  await sweep.stop();
  assert.equal((await rows()).filter(row => row.status === "failed" && !row.kept).length, 1);
  await save("revoked");
  await pump.runOnce();
  await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=now()");
  f.config.sessionGate = served;
  await due();
  await pump.runOnce();
  assert.equal(sent.length, late);
  assert.equal((await rows()).some(row => row.kept), false);
});

test("only an authenticated queued receipt for this batch extends the History retry window", async t => {
  const { HistoryPump, HISTORY_CHECK } = await import("../src/shepherd/history.js");
  const { historyReceiptId } = await import("../src/shepherd/history-records.js");
  const f = await fixture(t);
  const aud = f.config.relayhistoryPublicUrl;
  f.config.relayhistoryAudiences = [aud];
  f.config.introspectSecret = randomUUID();
  const secrets = { gate: randomUUID(), ingest: randomUUID() };
  f.config.shepherdHistorySecrets = secrets;
  await f.name("lead", "gpt-repo-queue");
  const { enrollment } = await f.tool("relay_events_status", {}, "lead");
  f.shepherds.push(...parseShepherds(JSON.stringify([{
    ...enrollment, repo: "example/repo", repoId: "12", historySync: "activity",
  }])));
  let mode = "queued";
  let agedRedemption: boolean | undefined;
  const requests: string[] = [];
  const tokens = new Set<string>();
  const pump = new HistoryPump(f.database, f.config, async (_url, init) => {
    const token = new Headers(init?.headers).get("authorization")!.slice(7);
    tokens.add(token);
    const body = String(init?.body);
    requests.push(body);
    const request = JSON.parse(body);
    const receiptId = historyReceiptId(f.owner, request);
    for (const stage of ["gate", "ingest"] as const) {
      if (mode === "gate-only" && stage === "ingest") break;
      if (mode === "aged-lease" && stage === "ingest") {
        // A legacy lease may still be live after the capture window closes.
        await f.database.query("UPDATE shepherd_history_outbox SET created_at=now()-interval '24 hours' WHERE status='pending'");
      }
      const response = await fetch(f.base + HISTORY_CHECK, {
        method: "POST", headers: { authorization: "Bearer " + secrets[stage], "content-type": "application/json" },
        body: JSON.stringify({ token, aud, ...(stage === "gate" ? { stage } : {}) }),
      });
      const active = (await response.json() as { active: boolean }).active;
      if (mode === "aged-lease" && stage === "ingest") agedRedemption = active;
      if (!active) throw new Error("inactive");
    }
    if (mode === "delivered") return Response.json({
      protocolVersion: 1, receiptId, batchId: request.batch.batch_id, acceptanceLevel: "durable",
      acceptedRevisionIds: [request.batch.records[0].revision_id], unsupportedRevisionIds: [],
    }, { headers: { "x-relay-admission": '{"version":1,"state":"admitted"}' } });
    const headers = { "x-relay-admission": mode === "bad-header" ? '{"version":2,"state":"queued"}' : '{"version":1,"state":"queued"}' };
    if (mode === "oversized") return new Response(" ".repeat(65537) + JSON.stringify({ receiptId, state: "queued" }), { status: 202, headers });
    return Response.json({
      state: mode === "bad-state" ? "admitted" : "queued",
      receiptId: mode === "other-batch" ? "rhr_" + "0".repeat(64) : receiptId,
    }, { status: mode === "unavailable" ? 503 : 202, headers });
  });
  t.after(() => pump.stop());
  const enqueue = async (key: string) => {
    await f.tool("save_shepherd_history", { kind: "decision", source: "fixture", summary: "Review admission", key }, "lead");
    await f.database.query("UPDATE shepherd_history_outbox SET attempts=11, due_at=now() WHERE status='pending'");
  };
  const forceDue = () => f.database.query("UPDATE shepherd_history_outbox SET due_at=now() WHERE status='pending'");
  const rows = async () => (await f.database.query(`SELECT status,attempts,token_hash IS NULL AS cleared,
    payload_ciphertext IS NOT NULL AS retained, settled_at IS NOT NULL AS settled,
    due_at BETWEEN now()+interval '14 minutes' AND now()+interval '15 minutes' AS backed_off
    FROM shepherd_history_outbox WHERE status='pending'`)).rows;
  await enqueue("valid-queued");
  assert.equal(await pump.runOnce(true), false, "ordinary work deferred during startup");
  assert.equal(requests.length, 0);
  await f.database.query("UPDATE shepherd_history_outbox SET created_at=now()-interval '24 hours'+interval '20 seconds' WHERE status='pending'");
  for (const attempts of [12, 13]) {
    assert.ok(await pump.runOnce(attempts === 12));
    assert.deepEqual(await rows(), [{ status: "pending", attempts, cleared: true, retained: true, settled: false, backed_off: true }]);
    assert.equal(await pump.runOnce(), false);
    await forceDue();
  }
  mode = "delivered";
  assert.ok(await pump.runOnce());
  assert.equal(tokens.size, 3);
  assert.equal(new Set(requests).size, 1);
  assert.equal((await f.database.query("SELECT 1 FROM shepherd_history_outbox WHERE status='delivered' AND payload_ciphertext IS NULL")).rows.length, 1);
  let failures = 0;
  for (const invalid of ["gate-only", "bad-state", "other-batch", "bad-header", "unavailable", "oversized"]) {
    mode = invalid;
    await enqueue("invalid-" + invalid);
    if (mode === "gate-only") {
      await f.database.query("UPDATE shepherd_history_outbox SET attempts=9 WHERE status='pending'");
      const before = (await f.database.query("SELECT now() AS start_at")).rows[0]!.start_at;
      assert.ok(await pump.runOnce());
      const proof = await f.database.query(`SELECT attempts, gate_checked_at IS NOT NULL AS checked,
        consumed_at IS NULL AS unconsumed, token_hash IS NULL AS cleared,
        due_at BETWEEN $1::timestamptz + interval '2560 seconds' AND now() + interval '2560 seconds' AS ordinary
        FROM shepherd_history_outbox WHERE status='pending'`, [before]);
      assert.deepEqual(proof.rows, [{ attempts: 10, checked: true, unconsumed: true, cleared: true, ordinary: true }]);
      await f.database.query("UPDATE shepherd_history_outbox SET attempts=11,due_at=now() WHERE status='pending'");
    }
    assert.ok(await pump.runOnce());
    assert.deepEqual(await rows(), [], invalid);
    assert.equal((await f.database.query(`SELECT 1 FROM shepherd_history_outbox WHERE status='failed' AND attempts=12
      AND token_hash IS NULL AND payload_ciphertext IS NULL AND settled_at IS NOT NULL`)).rows.length, ++failures);
  }
  mode = "aged-lease";
  await enqueue("expired-during-lease");
  assert.ok(await pump.runOnce());
  assert.equal(agedRedemption, false);
  assert.deepEqual(await rows(), []);
  mode = "queued";
  await enqueue("age-limit");
  await pump.runOnce();
  assert.equal((await rows()).length, 1);
  await f.database.query("UPDATE shepherd_history_outbox SET created_at=now()-interval '24 hours',due_at=now() WHERE status='pending'");
  const sent = requests.length;
  assert.equal(await pump.runOnce(), false, "no new lease between hourly sweeps");
  assert.equal(requests.length, sent);
  // New leases require age < 24h, but the hourly purge requires age > 24h.
  // Several PGlite queries can share a millisecond. Move this pending row
  // strictly past the cutoff without waiting for the wall clock to tick.
  const expired = await f.database.query(`UPDATE shepherd_history_outbox SET created_at=created_at-interval '1 second',token_hash='expired-fixture',due_at=now()
    WHERE status='pending' AND attempts=12 AND payload_ciphertext IS NOT NULL RETURNING event_id`);
  assert.equal(expired.rows.length, 1);
  const sweep = new HistoryPump(f.database, f.config, async () => { throw new Error("unexpected send"); });
  assert.equal(await sweep.runOnce(), false);
  assert.deepEqual(await rows(), []);
  assert.deepEqual((await f.database.query(`SELECT status,attempts,settled_at IS NOT NULL AS settled,
    token_hash IS NULL AND payload_ciphertext IS NULL AS cleared FROM shepherd_history_outbox WHERE event_id=$1`,
    [expired.rows[0]!.event_id])).rows, [{ status: "failed", attempts: 12, settled: true, cleared: true }]);
  await sweep.stop();
});

test("History service credentials must be present and independent", async () => {
  const {loadShepherdHistorySecrets: load}=await import("../src/config.js");
  const general=randomUUID(),gate=randomUUID(),ingest=randomUUID();
  const env={RELAYGATE_SHEPHERD_HISTORY_SECRET:gate,RELAYHISTORY_SELFHOST_SHEPHERD_SECRET:ingest};
  assert.deepEqual(load(env,general),{gate,ingest});
  for(const value of [undefined, "", "short", general, gate, " "+general+" ", ingest+" invalid"]) {
    assert.throws(()=>load({...env,RELAYHISTORY_SELFHOST_SHEPHERD_SECRET:value},general),/separate gate/);
  }
  assert.throws(()=>load(env,gate),/separate gate/);
});

test("rotating shepherd wake survives a lost callback ACK without granting early access or extending expiry", async t => {
  const f = await rotatingWakeFixture(t);
  const session = "deduplicating-receiver";
  let early: Awaited<ReturnType<typeof f.requestRpc>>;
  f.callback.onSend = async event => {
    if (event.path !== "/shepherd") return;
    early = await f.requestRpc("tools/call", { name: "get_event", arguments: { eventId: event.eventId } }, session);
    throw new Error("receiver accepted the callback but the ACK was lost");
  };
  const { alias, canonical, reply } = await f.deliver("check delivery");
  assert.equal(early.result.isError, true);
  assert.match(early.result.content[0].text, /delivery pending.*same get_event/);
  await f.deny(session, "send_relay_message", reply);
  const claim = async () => (await f.database.query(`SELECT token_hash, attempt, expires_at, session_hash
    FROM shepherd_wake_claims WHERE event_id=$1`, [canonical])).rows[0]!;
  const first = await claim();
  assert.equal(first.session_hash, null);
  assert.equal(first.attempt, 1);
  f.callback.onSend = async () => {};
  f.advance(5_000);
  // An ordinary key rotation keeps the original alias while the previous key is retained.
  await new ChatEventsWorker({ ...f.worker.options, keyring: {
    active: { id: "next-key", key: Buffer.alloc(32, 9) }, previous: KEYRING.active,
  } }).deliver();
  const retries = f.callbackRequests.filter(r => r.webhookId === canonical);
  assert.equal(retries.length, 2);
  assert.equal(retries[0]!.body, retries[1]!.body);
  assert.deepEqual(await claim(), { ...first, attempt: 2 });
  reply.automatic_event_id = (await f.get(alias, session)).eventId;
  assert.notEqual(reply.automatic_event_id, canonical);
  f.advance(10 * 60_000 - 5_000);
  await f.deny(session, "send_relay_message", reply);
  await f.noNewIdentity();
});

test("rotating shepherd wake retries fail closed after a destination refresh or original expiry", async t => {
  const f = await rotatingWakeFixture(t);
  f.callback.status = 503;
  const initial = await f.deliver("first");
  const { id } = await f.subscribe("shepherd", {}, "work");
  assert.equal(id, f.subscription.id);
  f.callback.status = 202;
  f.advance(5_000);
  await f.worker.deliver();
  assert.equal(f.callbackRequests.filter(r => r.webhookId === initial.canonical).length, 1);
  await f.deny("refreshed", "get_event", { eventId: initial.alias });
  f.callback.status = 503;
  const expired = await f.deliver("second");
  f.callback.status = 202;
  f.advance(10 * 60_000);
  await f.worker.deliver();
  assert.equal(f.callbackRequests.filter(r => r.webhookId === expired.canonical).length, 1);
  await f.deny("late", "get_event", { eventId: expired.alias });
});

test("rotating shepherd wake does not revive an old alias if the event is ingested again after retention", async t => {
  const f = await rotatingWakeFixture(t);
  const { alias, canonical } = await f.deliver("retained message");
  f.advance(11 * 60_000);
  await f.database.transaction(async tx => {
    await tx.query("CREATE TEMP TABLE wake_replay ON COMMIT DROP AS SELECT * FROM mcp_chat_events WHERE id=$1", [canonical]);
    await tx.query("DELETE FROM mcp_chat_events WHERE id=$1", [canonical]);
    await tx.query("INSERT INTO mcp_chat_events SELECT * FROM wake_replay");
    // Real re-ingestion starts a new journal position with no observations
    // from the retained-away event. The payload ID alone cannot revive them.
    await tx.query(`UPDATE mcp_chat_events SET wake_started_at=NULL,wake_read_at=NULL,
      wake_reply_reserved_at=NULL,wake_reply_message_id=NULL,wake_stalled_at=NULL WHERE id=$1`, [canonical]);
    await tx.query("INSERT INTO mcp_chat_event_deliveries(event_id,subscription_id,next_attempt_at) VALUES ($1,$2,$3)",
      [canonical, f.subscription.id, f.clock()]);
  });
  await f.worker.deliver();
  const copies = f.callbackRequests.filter(row => row.webhookId === canonical);
  assert.equal(copies.length, 2);
  const newAlias = JSON.parse(copies[1]!.body).eventId;
  assert.notEqual(newAlias, alias);
  await f.deny("retained", "get_event", { eventId: alias });
  assert.notEqual((await f.get(newAlias, "new-receiver")).eventId, canonical);
});

test("rotating shepherd wake waits for a replacement pin without burning attempts and reads mentions only", async t => {
  const f = await rotatingWakeFixture(t);
  const named = f.world.agents.get(f.agent)!;
  const human = f.world.addAgent("human-sender");
  human.type = "human";
  await f.cast.createChannel(named.token, "support");
  await f.cast.joinChannel(human.token, "support");
  f.binding.wakeSubscriptionIds = ["sub_" + "a".repeat(32)];
  await f.cast.postChannelMessage({ token: human.token, text: "addressed", channel: "support", idempotencyKey: randomUUID() });
  f.world.deliveries.at(-1)!.reason = "mention";
  await f.worker.runOnce();
  await f.worker.deliver();
  assert.equal(f.callbacks.filter(c => c.name === "relay.channel_message").length, 0);
  const pending = await f.database.query(`SELECT d.status,d.attempts FROM mcp_chat_event_deliveries d
    JOIN mcp_chat_events e ON e.id=d.event_id WHERE d.subscription_id=$1 AND e.payload->>'name'='relay.channel_message'`,[f.subscription.id]);
  assert.deepEqual(pending.rows, [{ status: "pending", attempts: 0 }]);
  f.binding.wakeSubscriptionIds = [f.subscription.id];
  await f.worker.deliver();
  const callbacks = f.callbacks.filter(c => c.name === "relay.channel_message");
  assert.equal(callbacks.length, 1);
  const event = await f.get(callbacks[0]!.eventId, "mention-wake");
  assert.equal(event.data.addressed, "mention");
  assert.equal(event.replyMode, "never");
  await f.deny("mention-wake", "send_relay_message", { as: f.agent, to: human.name, text: "no",
    reply_to: event.data.messageId, automatic_event_id: event.eventId });
});

for (const provider of [false, true]) for (const route of ["after send", "queued then refresh", "never refreshed", "same participant moved"] as const) {
  test(`workspace isolation ${provider ? "provider" : "relay message"}: ${route}`, async t => {
    const f = await providerFixture(t);
    const args = { channelId: "D0123456789" };
    const subscribe = () => provider ? f.sub("slack.message.created", args, "isolation") : f.subscribe("isolation");
    const sub = await subscribe();
    const body = `workspace-isolation-${provider}-${route}`;
    if (provider) await f.post(eventEnvelope(f.owner.workspaceId, { name: "slack.message.created", provider: "slack", sourceId: body,
      fields: { channel: args.channelId, messageId: body }, detail: { text: body } }));
    else { const sent = await f.dm(DEFAULT_AGENT, body); f.world.messages.get(sent.message.id)!.created_at = f.clock().toISOString(); await f.tool("get_recent_events"); }
    const eventId = (await f.database.query<{id:string}>("SELECT id FROM mcp_chat_events WHERE check_subscription_id IS NULL ORDER BY created_at DESC LIMIT 1")).rows[0]!.id;
    if (route === "after send") await f.worker.deliver();
    const sentBefore = f.callbacks.length;
    f.messaging.relayWorkspaceId = "isolation-B";
    await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1", [f.owner.workspaceId, "isolation-B"]);
    if (route !== "never refreshed") await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$2 WHERE workspace_id=$1", [f.owner.workspaceId,"isolation-B"]);
    if (route === "queued then refresh" || route === "after send") await subscribe();
    const service = new ChatEvents(f.database, KEYRING, f.clock, true);
    const oauth = await f.connection();
    assert.equal(await service.getEvent(oauth, null, "isolation-B", eventId), null, "own read cannot cross the live workspace");
    assert.deepEqual((await service.recent(oauth, null, "isolation-B", {limit:50,since:"0"})).events, []);
    await f.worker.deliver();
    assert.equal(f.callbacks.length, sentBefore, "no message content is sent after the move");
    if (route !== "after send") {
      const row = (await f.database.query("SELECT status,send_started_at FROM mcp_chat_event_deliveries WHERE event_id=$1 AND subscription_id=$2", [eventId,sub.id])).rows[0]!;
      assert.equal(row.status, "failed", "withheld rows must not pin the cursor");
      assert.equal(row.send_started_at,null);
    }
    await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1", [f.owner.workspaceId]);
    await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='fake-workspace' WHERE workspace_id=$1", [f.owner.workspaceId]);
    f.messaging.relayWorkspaceId = "fake-workspace";
    const back = await service.getEvent(oauth, null, "fake-workspace", eventId);
    assert.equal(Boolean(back && "data" in back), !provider || route === "after send", "only actually delivered provider facts reopen; messages reopen");
    await f.worker.deliver();
    assert.equal(f.callbacks.length,sentBefore,"a withheld wake never revives on move back");
  });
}


for (const value of [null,"","   "]) test(`workspace isolation unknown live binding ${JSON.stringify(value)} defers without attempts`,async t=>{
 const f=await providerFixture(t);const sub=await f.sub("slack.message.created",{channelId:"D0123456789"},"unknown");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",fields:{channel:"D0123456789"},sourceId:"unknown"}));
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2,relaycast_api_key_ciphertext=CASE WHEN $2::text IS NULL THEN NULL ELSE relaycast_api_key_ciphertext END WHERE id=$1",[f.owner.workspaceId,value]);
 await f.worker.deliver();assert.equal(f.callbacks.length,0);
 const row=(await f.database.query("SELECT status,attempts,next_attempt_at,send_started_at FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!;
 assert.equal(row.status,"pending");assert.equal(row.attempts,0);assert.equal(row.send_started_at,null);assert.equal(+new Date(row.next_attempt_at as string | Date),+f.clock()+60_000);
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace',relaycast_api_key_ciphertext=$2 WHERE id=$1",[f.owner.workspaceId,encryptSecret("rk_fake",KEYRING.active)]);
 f.advance(60_000);await f.worker.deliver();assert.equal(f.callbacks.length,1);
});


test("workspace isolation stale subscriptions cannot wake new provider facts before refresh",async t=>{
 const f=await providerFixture(t);const args={channelId:"D0123456789"};
 await f.sub("slack.message.created",args,"stale-provider");
 f.messaging.relayWorkspaceId="provider-B";
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1",[f.owner.workspaceId,"provider-B"]);
 await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$2 WHERE workspace_id=$1",[f.owner.workspaceId,"provider-B"]);
 const publish=(sourceId:string)=>f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId,fields:{channel:args.channelId}}));
 assert.deepEqual(await publish("stale-B"),[202,{queued:0}]);await f.worker.deliver();assert.equal(f.callbacks.length,0);
 await f.sub("slack.message.created",args,"stale-provider");assert.deepEqual(await publish("fresh-B"),[202,{queued:1}]);
 await f.worker.deliver();assert.equal(f.callbacks.length,1);
});

test("workspace isolation provider withholding survives unsubscribe and cursor replay",async t=>{
 const f=await providerFixture(t);const args={channelId:"D0123456789"};const sub=await f.sub("slack.message.created",args,"withheld");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"withheld",fields:{channel:args.channelId}}));
 const id=(await f.database.query("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!.event_id as string;
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='withheld-B' WHERE id=$1",[f.owner.workspaceId]);await f.worker.deliver();
 await f.database.query("DELETE FROM mcp_chat_event_subscriptions WHERE id=$1",[sub.id]);
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
 await f.rpc("events/subscribe",{name:"slack.message.created",arguments:args,cursor:"0",delivery:{url:"https://connectors.api.openai.com/withheld-replay",secret:WEBHOOK_SECRET}});
 await f.worker.deliver();assert.equal(f.callbacks.length,0);
 assert.equal(await new ChatEvents(f.database,KEYRING,f.clock,true).getEvent(await f.connection(),null,"fake-workspace",id),null);
 assert.equal((await f.database.query("SELECT count(*)::int AS n FROM mcp_chat_event_deliveries WHERE event_id=$1",[id])).rows[0]!.n,0);
});

test("workspace isolation successful provider delivery elsewhere survives withholding and subscription cleanup",async t=>{
 const f=await providerFixture(t);const args={channelId:"D0123456789"};
 const first=await f.sub("slack.message.created",args,"delivered-first");const second=await f.sub("slack.message.created",args,"withheld-second");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"delivered-elsewhere",fields:{channel:args.channelId}}));
 await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE subscription_id=$1",[second.id,new Date(+f.clock()+60_000)]);
 await f.worker.deliver();assert.equal(f.callbacks.length,1);const id=f.callbacks[0]!.eventId;
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='elsewhere-B' WHERE id=$1",[f.owner.workspaceId]);f.advance(60_000);await f.worker.deliver();
 assert.ok((await f.database.query("SELECT withheld_after_move_at,provider_delivered_at FROM mcp_chat_events WHERE id=$1",[id])).rows[0]!.withheld_after_move_at);
 await f.database.query("DELETE FROM mcp_chat_event_subscriptions WHERE id=ANY($1::text[])",[[first.id,second.id]]);
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
 assert.ok(await new ChatEvents(f.database,KEYRING,f.clock,true).getEvent(await f.connection(),null,"fake-workspace",id));
});

test("workspace isolation Relay messages received before rebind refresh are history, never later wakes",async t=>{
 const f=await fixture(t);await f.subscribe("relay-stale");
 f.messaging.relayWorkspaceId="relay-B";await f.database.query("UPDATE workspaces SET relaycast_workspace_id='relay-B' WHERE id=$1",[f.owner.workspaceId]);
 await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='relay-B' WHERE workspace_id=$1",[f.owner.workspaceId]);
 const sent=await f.dm(DEFAULT_AGENT,"while subscription stale");f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
 await f.worker.runOnce();assert.equal(f.callbacks.length,0);
 f.advance(10_000);await f.subscribe("relay-stale");await f.worker.runOnce();assert.equal(f.callbacks.length,0);
 const fresh=await f.dm(DEFAULT_AGENT,"after refreshed binding");f.world.messages.get(fresh.message.id)!.created_at=f.clock().toISOString();
 await f.worker.runOnce();assert.equal(f.callbacks.length,1);assert.equal(f.callbacks[0]!.data.messageId,fresh.message.id);
});


for (const boundary of ["scope", "dispatch"] as const) test(`workspace isolation binding becomes unknown before ${boundary}: claim refunded`,async t=>{
 const f=await providerFixture(t);const sub=await f.sub("slack.message.created",{channelId:"D0123456789"},"unknown-claim");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"unknown-claim",fields:{channel:"D0123456789"}}));
 const query=f.database.query.bind(f.database);let changed=false;
 t.mock.method(f.database,"query",async(sql:string,params:unknown[]=[])=>{
   if(!changed && (boundary==="scope" ? sql.includes("SELECT s.grant_id") && sql.includes("AND d.attempts = $4") : sql.includes("SET send_started_at = COALESCE"))){
     changed=true;await query("UPDATE workspaces SET relaycast_workspace_id='' WHERE id=$1",[f.owner.workspaceId]);
   }
   return query(sql,params);
 });
 await f.worker.deliver();assert.equal(changed,true);assert.equal(f.callbacks.length,0);
 const row=(await query("SELECT status,attempts,send_started_at FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!;
 assert.equal(row.status,"pending");assert.equal(row.attempts,0);assert.equal(row.send_started_at,null);
});

test("workspace isolation unknown binding defers only until subscription expiry",async t=>{
 const f=await providerFixture(t);const sub=await f.sub("slack.message.created",{channelId:"D0123456789"},"unknown-expiry");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"unknown-expiry",fields:{channel:"D0123456789"}}));
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='' WHERE id=$1",[f.owner.workspaceId]);
 await f.worker.deliver();await f.database.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1",[sub.id,f.clock()]);
 f.advance(60_000);await f.worker.deliver();
 const row=(await f.database.query("SELECT status,attempts FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!;
 assert.equal(row.status,"failed");assert.equal(row.attempts,0);assert.equal(f.callbacks.length,0);
});


test("workspace isolation legacy subscription needs refresh without inventing an event origin",async t=>{
 const f=await providerFixture(t);const args={channelId:"D0123456789"};const sub=await f.sub("slack.message.created",args,"legacy-realm");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"legacy-realm",fields:{channel:args.channelId}}));
 await f.database.query("UPDATE mcp_chat_event_subscriptions SET relay_workspace_id=NULL WHERE id=$1",[sub.id]);
 await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id=NULL WHERE grant_id=$1",[f.owner.grantId]);
 await f.worker.deliver();assert.equal(f.callbacks.length,0);
 assert.equal((await f.database.query("SELECT attempts FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!.attempts,0);
 await f.sub("slack.message.created",args,"legacy-realm");f.advance(60_000);await f.worker.deliver();assert.equal(f.callbacks.length,1);
 const row=(await f.database.query("SELECT relay_workspace_id,provider_relay_workspace_id FROM mcp_chat_events WHERE id=$1",[f.callbacks[0]!.eventId])).rows[0]!;
 assert.equal(row.relay_workspace_id,null,"a refresh never rewrites historical origin");assert.equal(row.provider_relay_workspace_id,"fake-workspace");
});


test("workspace isolation fresh Relay messages resume on a return without waking intervening history",async t=>{
 const f=await fixture(t);await f.subscribe("return-fresh");
 const old=await f.dm(DEFAULT_AGENT,"old unread message in A");f.world.messages.get(old.message.id)!.created_at=f.clock().toISOString();
 f.messaging.relayWorkspaceId="return-B";await f.database.query("UPDATE workspaces SET relaycast_workspace_id='return-B' WHERE id=$1",[f.owner.workspaceId]);
 await f.worker.runOnce();assert.equal(f.callbacks.length,0);
 f.advance(10_000);f.messaging.relayWorkspaceId="fake-workspace";await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
 await f.worker.runOnce();assert.equal(f.callbacks.length,0);
 f.advance();const fresh=await f.dm(DEFAULT_AGENT,"fresh after return");f.world.messages.get(fresh.message.id)!.created_at=f.clock().toISOString();
 await f.worker.runOnce();assert.equal(f.callbacks.length,1);assert.equal(f.callbacks[0]!.data.messageId,fresh.message.id);
});


test("workspace isolation settles a distant retry immediately and releases its owed cursor",async t=>{
 const f=await providerFixture(t);const args={channelId:"D0123456789"};const sub=await f.sub("slack.message.created",args,"distant-retry");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"distant-retry",fields:{channel:args.channelId}}));
 await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE subscription_id=$1",[sub.id,new Date(+f.clock()+2*86_400_000)]);
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='retry-B' WHERE id=$1",[f.owner.workspaceId]);await f.worker.deliver();
 const row=(await f.database.query("SELECT status,attempts FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!;
 assert.equal(row.status,"failed");assert.equal(row.attempts,0);assert.equal(f.callbacks.length,0);
 await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='retry-B' WHERE workspace_id=$1",[f.owner.workspaceId]);f.messaging.relayWorkspaceId="retry-B";
 const renewed=await f.sub("slack.message.created",args,"distant-retry");assert.equal(renewed.cursor,"1");
});


for (const route of ["after send", "queued then refresh", "never refreshed", "same participant moved"] as const) {
 test(`workspace isolation rotating wake: ${route}`,async t=>{
  const f=await rotatingWakeFixture(t);const text="rotating-origin-A";
  await f.tool("send_relay_message",{to:f.agent,text},"peer");
  const message=[...f.world.messages.values()].find(row=>row.text===text)!;message.created_at=f.clock().toISOString();
  await f.tool("get_recent_events",{},"work");
  const canonical=(await f.database.query("SELECT id FROM mcp_chat_events WHERE payload->'data'->>'messageId'=$1",[message.id])).rows[0]!.id as string;
  let alias:string|undefined, replyId:string|undefined;
  if(route==="after send"){
   await f.worker.deliver();alias=f.callbacks.at(-1)!.eventId;
   replyId=(await f.get(alias,"moving-wake-receiver")).eventId;
   assert.notEqual(replyId,canonical);
  }
  const before=f.callbacks.length;
  f.messaging.relayWorkspaceId="wake-B";await f.database.query("UPDATE workspaces SET relaycast_workspace_id='wake-B' WHERE id=$1",[f.owner.workspaceId]);
  if(route!=="never refreshed") await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='wake-B' WHERE workspace_id=$1",[f.owner.workspaceId]);
  if(route==="after send" || route==="queued then refresh") await f.subscribe("shepherd",{},"work");
  await f.worker.deliver();assert.equal(f.callbacks.length,before);
  await f.deny("work","get_event",{eventId:canonical});
  if(alias){
   await f.deny("moving-wake-receiver","get_event",{eventId:alias});
   await f.deny("moving-wake-receiver","send_relay_message",{automatic_event_id:replyId,as:f.agent,to:"test-peer",reply_to:message.id,text:"must stay closed"});
  }else assert.equal((await f.database.query("SELECT count(*)::int AS n FROM shepherd_wake_claims WHERE event_id=$1",[canonical])).rows[0]!.n,0);
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
  await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='fake-workspace' WHERE workspace_id=$1",[f.owner.workspaceId]);f.messaging.relayWorkspaceId="fake-workspace";
  assert.equal((await f.get(canonical,"work")).data.text,text,"the canonical message opens to its own identity after return");
  await f.noNewIdentity();
 });
}

test("workspace isolation rotating aliases refuse unknown-origin reads and replies independently of delivery proof",async t=>{
 const f=await rotatingWakeFixture(t);const {alias,canonical,reply}=await f.deliver("read-boundary-proof");
 await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id=NULL WHERE id=$1",[canonical]);
 await f.deny("origin-receiver","get_event",{eventId:alias});
 assert.equal((await f.database.query("SELECT session_hash FROM shepherd_wake_claims WHERE event_id=$1",[canonical])).rows[0]!.session_hash,null);
 await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id='fake-workspace' WHERE id=$1",[canonical]);
 reply.automatic_event_id=(await f.get(alias,"origin-receiver")).eventId;
 await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id=NULL WHERE id=$1",[canonical]);
 await f.deny("origin-receiver","send_relay_message",reply);
 assert.equal((await f.database.query("SELECT replied_at FROM shepherd_wake_claims WHERE event_id=$1",[canonical])).rows[0]!.replied_at,null);
});

for(const origin of [null,"another-relay-workspace"]) test(`workspace isolation cannot issue a rotating alias for origin ${origin}`,async t=>{
 const f=await rotatingWakeFixture(t);const {canonical}=await f.deliver("issue-boundary-proof");
 await f.database.query("DELETE FROM shepherd_wake_claims WHERE event_id=$1",[canonical]);
 await f.database.query("UPDATE mcp_chat_events SET relay_workspace_id=$2 WHERE id=$1",[canonical,origin]);
 await f.database.query("UPDATE mcp_chat_event_deliveries SET status='sending' WHERE event_id=$1",[canonical]);
 const row=(await f.database.query<{event_id:string;event_seq:string;subscription_id:string;destination_ciphertext:string;attempts:number;cursor:string}>(`
   SELECT (p.seq-1)::text AS cursor,d.event_id,p.seq::text AS event_seq,d.subscription_id,s.destination_ciphertext,d.attempts
   FROM mcp_chat_event_deliveries d JOIN mcp_chat_event_positions p ON p.event_id=d.event_id
   JOIN mcp_chat_event_subscriptions s ON s.id=d.subscription_id WHERE d.event_id=$1`,[canonical])).rows[0]!;
 const {issueWake}=await import("../src/mcp/chatgpt-events/shepherd-wake.js");
 assert.equal(await issueWake(f.database,f.binding,"fake-workspace",row,f.clock(),KEYRING),null);
 assert.equal((await f.database.query("SELECT count(*)::int AS n FROM shepherd_wake_claims WHERE event_id=$1",[canonical])).rows[0]!.n,0);
});

async function reportFixture(t: test.TestContext, watch = {}) {
  const f = await rotatingWakeFixture(t);
  f.binding.mode = "lead";
  const peer = f.world.agents.get("test-peer")!;
  const ledger = async (command: Record<string, unknown>) =>
    (await f.tool("shepherd_ledger", command, "work")).task;
  const task = await ledger({ action: "create", workKey: "receipt", ...watch, title: "Progress", source: "request",
    doneWhen: "Check independent evidence", nextStep: "Verify", owner: { id: peer.id, name: "test-peer" } });
  const taskId = task.id;
  const read = () => ledger({ action: "get", taskId });
  const progress = (sequence: number, fields = {}) =>
    JSON.stringify({ taskId, generation: 1, sequence, status: "active", note: "Checking", ...fields });
  const reserve = async () => ledger({ action: "reserve_dispatch", taskId, revision: (await read()).revision });
  let parent: string | undefined;
  const sent = async () => {
    const current = await read();
    const { message_id } = await f.tool("send_relay_message", { to: current.owner_agent_name,
      text: current.details.dispatch.manualRoot + "\nCheck progress" }, "work");
    parent = message_id;
    return ledger({ action: "receipt", taskId, revision: current.revision, dispatchId: current.details.dispatch.id,
      delivery: "sent", messageId: message_id, note: "Accepted by Relay" });
  };
  const threaded = (text: string) => f.deliver(text, true, parent);
  return { ...f, ledger, taskId, peer, read, progress, reserve, sent, threaded };
}

async function assignmentFixture(t: test.TestContext, watch = {}, replies = false) {
  const f = await reportFixture(t,watch);
  const worker = { id: f.peer.id, name: "test-peer" };
  f.binding.writerEpoch = "1";
  f.binding.assignmentWorkers = [worker];
  if (replies) f.binding.stagingWriterReplies = true;
  await installTestWriter(f.database, f.binding);
  const { reply, alias } = await f.deliver("Worker available. Do not quote this private request.");
  const parentId = reply.reply_to;
  const send = { action: "send", taskId: f.taskId, revision: (await f.read()).revision, parentId };
  const request = (args: typeof send) =>
    f.requestRpc("tools/call", { name: "shepherd_assign", arguments: args }, "work");
  const responses = () => [...f.world.messages.values()].filter(m =>
    m.agent_id === f.binding.agentId && m.thread_id === parentId);
  const effects = async () => (await f.database.query(
    "SELECT kind,state,evidence_id FROM shepherd_effects WHERE task_id=$1 ORDER BY kind", [f.taskId])).rows;
  // The mock transport deduplicates. Count actual attempts as well as deliveries.
  const posts = () => f.world.bodies.filter(b => b.method === "POST" && b.path === "/v1/messages/" + parentId + "/replies");
  return { ...f, alias, parentId, recipient: worker, send, request, responses, effects, posts };
}

test("writer assignment requires an enrolled owner, a primary session and a worker-authored DM root with this lead", async t => {
  const f = await assignmentFixture(t);
  assert.deepEqual(parseShepherds(JSON.stringify([f.binding])), [f.binding]);
  for (const change of [
    { writerEpoch: undefined },
    { assignmentWorkers: [f.recipient, { ...f.recipient, name: "different" }] },
    { assignmentWorkers: [f.recipient, { id: "second", name: "TEST-PEER" }] },
    { assignmentWorkers: [{ id: f.binding.agentId, name: f.agent }] },
  ]) assert.throws(() => parseShepherds(JSON.stringify([{ ...f.binding, ...change }])));
  await f.get(f.alias, "assignment-wake");
  for (const session of ["peer", "unnamed", "assignment-wake"])
    await f.deny(session, "shepherd_assign", f.send);

  const deny = (extra = {}) => f.deny("work", "shepherd_assign", { ...f.send, ...extra });
  for (const workers of [undefined, [{ ...f.recipient, id: "different" }], [{ ...f.recipient, name: "different" }]]) {
    f.binding.assignmentWorkers = workers;
    await deny();
  }
  f.binding.assignmentWorkers = [f.recipient];
  const other = (await f.dm(f.agent, "Unassigned worker")).message.id;
  const otherInbox = (await f.dm("sender", "Different DM", "test-peer")).message.id;
  const leadRoot = (await f.dm("test-peer", "Lead-authored root", f.agent)).message.id;
  const nested = (await f.tool("send_relay_message", { to: f.agent, reply_to: f.parentId, text: "Reply" }, "peer")).message_id;
  const before = f.world.messages.size;
  for (const parentId of [other, otherInbox, nested, leadRoot]) await deny({ parentId });
  await deny({ revision: f.send.revision + 1 });
  await deny({ action: "recover" });
  await freezeWriter(f.database, { binding: f.binding, epoch: "1" });
  await deny();
  assert.equal(f.world.messages.size, before);
  assert.deepEqual(await f.effects(), []);
  assert.equal((await f.read()).revision, f.send.revision);
});

for (const afterSend of [false,true]) test("writer assignment rechecks the subscription " +
  (afterSend ? "before settlement" : "before admission"), async t => {
  const f = await assignmentFixture(t);
  let expired = false;
  f.messaging.onRequest = async () => {
    if (expired || (afterSend && !f.responses().length)) return;
    await f.database.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1",
      [f.subscription.id,f.clock()]);
    expired = true;
  };
  const result = await f.request(f.send);
  assert.equal(expired,true);
  if (afterSend) {
    assert.equal(result.result.structuredContent.error,"assignment_uncertain");
    assert.equal(f.posts().length,1);
    assert.deepEqual(await f.effects(),[{kind:"assignment",state:"sending",evidence_id:null}]);
    assert.equal((await f.read()).details.dispatch.state,"sending");
  } else {
    assert.equal(result.result.structuredContent.error,"assignment_unavailable");
    assert.equal(f.posts().length,0);
    assert.deepEqual(await f.effects(),[]);
    assert.equal((await f.read()).revision,f.send.revision);
  }
});

test("writer assignment refuses a worker whose Relay Events automation cannot answer threaded DMs", async t => {
  const f = await assignmentFixture(t);
  const workerSub = await f.subscribe("worker-events",{},"peer");
  await f.deny("work","shepherd_assign",f.send);
  assert.equal(f.posts().length,0);
  assert.deepEqual(await f.effects(),[]);
  assert.equal((await f.read()).revision,f.send.revision);
  // Active rows can outlive delivery. The exact cutoff is already expired.
  const refresh = (delta:number) => f.database.query(
    "UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1 AND status='active' AND NOT retired",
    [workerSub.id,new Date(+f.clock()+delta)]);
  await refresh(1);
  await f.deny("work","shepherd_assign",f.send);
  assert.equal(f.posts().length,0);
  await refresh(0);
  const sent = await f.tool("shepherd_assign",f.send,"work");
  assert.equal(sent.state,"sent");
  assert.equal(f.posts().length,1);
});

test("writer assignment waits for a resumable DM automation when its replacement expires", async t => {
  const f = await assignmentFixture(t);
  const older = await f.subscribe("older-worker",{},"peer");
  f.advance(1000);
  const latest = await f.subscribe("newer-worker",{},"peer");
  const status = async () => (await f.database.query<{status:string}>(
    "SELECT status FROM mcp_chat_event_subscriptions WHERE id=$1",[older.id])).rows[0]!.status;
  assert.equal(await status(),"superseded");
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$2 WHERE id=$1",
    [latest.id,f.clock()]);
  await f.deny("work","shepherd_assign",f.send);
  assert.equal(f.posts().length,0);
  assert.deepEqual(await f.effects(),[]);
  await f.worker.runOnce();
  assert.equal(await status(),"active");
});

test("writer assignment sends once under contention and keeps reminders and progress on the original worker thread", async t => {
  const f = await assignmentFixture(t);
  let committed: Awaited<ReturnType<typeof f.effects>> | undefined;
  f.messaging.onRequest = async path => {
    if (path === "/v1/messages/" + f.parentId + "/replies") committed = await f.effects();
  };
  const outcomes = await Promise.all([f.request(f.send), f.request(f.send)]);
  assert.deepEqual(committed, [{ kind: "assignment", state: "sending", evidence_id: null }]);
  assert.equal(f.posts().length, 1);
  const successes = outcomes.filter(r => !r.error && !r.result.isError);
  assert.equal(successes.length, 1, JSON.stringify(outcomes));
  const sent = successes[0]!.result.structuredContent;
  const task = await f.read();
  const { dispatch } = task.details;
  assert.equal(sent.state, "sent");
  assert.equal(sent.taskId, f.taskId);
  assert.equal(sent.revision, task.revision);
  assert.equal(dispatch.state, "sent");
  assert.equal(dispatch.receipt, sent.messageId);
  assert.equal(dispatch.assignmentThread, f.parentId);
  assert.equal(f.responses().length, 1);
  const assignment = f.responses()[0]!;
  assert.equal(assignment.id, sent.messageId);
  assert.equal(assignment.text.split("\n")[0], "Task " + f.taskId + ", generation 1, dispatch " + dispatch.id + ".");
  for (const field of ["Progress", "Verify", "Check independent evidence", "sequence"])
    assert.ok(assignment.text.includes(field), field);
  assert.doesNotMatch(assignment.text, /private request/);
  assert.deepEqual(await f.effects(), [{ kind: "assignment", state: "sent", evidence_id: "relay-reply:" + sent.messageId }]);
  await f.deny("work", "shepherd_assign", { ...f.send, revision: sent.revision });
  await f.deliver(f.progress(1));
  assert.equal((await f.read()).revision, sent.revision);
  await f.deliver(f.progress(1), true, f.parentId);
  assert.equal((await f.read()).details.sequence, 1);
  f.advance(16 * 60_000);
  await new ShepherdReconciler(f.database, f.shepherds, undefined, f.worker.options).runOnce(f.clock());
  assert.equal(f.responses().length, 2);
  assert.match(f.responses()[1]!.text, /Reminder reference/);
  assert.equal((await f.read()).details.followUps, 1);
  // A due wake and the report may reach this batch in either order.
  await f.tool("send_relay_message", {
    to: f.agent, reply_to: f.parentId, text: f.progress(2, { status: "done" }),
  }, "peer");
  await f.worker.runOnce();
  assert.equal((await f.read()).state, "review");
});

test("writer assignment branch checks preserve silent-worker reminders", async t => {
  const f = await assignmentFixture(t,{branch:"review/check"});
  await f.tool("shepherd_assign",f.send,"work");
  f.advance(16 * 60_000);
  await new ShepherdReconciler(f.database,f.shepherds,undefined,f.worker.options).runOnce(f.clock());
  const history = await f.database.query("SELECT details->>'reason' AS reason FROM shepherd_history WHERE task_id=$1 AND action='wake'",[f.taskId]);
  assert.deepEqual(history.rows,[{reason:"check_branch"}]);
  assert.equal((await f.read()).details.followUps,1);
  assert.equal(f.responses().length,2);
});

test("writer assignment ignores earlier reports on the same worker DM root", async t => {
  const f = await assignmentFixture(t);
  const early = await f.deliver(f.progress(1,{status:"done"}),true,f.parentId);
  await f.tool("shepherd_assign",f.send,"work");
  await f.deny("work","shepherd_report",{eventId:early.canonical});
  assert.equal((await f.read()).details.sequence,0);
  await f.deliver(f.progress(1),true,f.parentId);
  assert.equal((await f.read()).details.sequence,1);
});

test("writer assignment sweep settles a lost reply during freeze and sends nothing else", async t => {
  const f = await assignmentFixture(t);
  f.world.failNext("POST", "/v1/messages/" + f.parentId + "/replies", 503, { after: true });
  assert.equal((await f.request(f.send)).result.structuredContent.error, "assignment_uncertain");
  await freezeWriter(f.database,{binding:f.binding,epoch:"1"});
  const run = () => new ShepherdReconciler(f.database,f.shepherds,undefined,f.worker.options).runOnce(f.clock());
  await run();
  assert.equal((await f.read()).details.dispatch.state,"sending");
  f.advance(11 * 60_000);
  await run();
  const receipt = f.responses()[0]!.id;
  assert.equal((await f.read()).details.dispatch.receipt,receipt);
  assert.deepEqual(await f.effects(),[{kind:"assignment",state:"sent",evidence_id:"relay-reply:"+receipt}]);
  await run();
  assert.equal(f.posts().length,1);
});

test("a frozen staging writer can verify a lost assignment after revocation without sending", async t => {
  const f = await assignmentFixture(t,{},true);
  f.world.failNext("POST", "/v1/messages/" + f.parentId + "/replies", 503, { after:true });
  assert.equal((await f.request(f.send)).result.structuredContent.error,"assignment_uncertain");
  const writer = {binding:f.binding,epoch:"1"};
  await freezeWriter(f.database,writer);
  await f.consent(false);
  const recover = {...f.send,action:"recover",revision:(await f.read()).revision};
  const receipt = await f.tool("shepherd_assign",recover,"work");
  assert.equal(receipt.messageId,f.responses()[0]!.id);
  assert.equal(f.posts().length,1);
  assert.equal(await advanceWriter(f.database,writer,f.binding),"2");
});

test("writer assignment reconciles a lost response even during freeze without repeating the send", async t => {
  const f = await assignmentFixture(t);
  const writer = { binding: f.binding, epoch: "1" };
  f.world.failNext("POST", "/v1/messages/" + f.parentId + "/replies", 503, { after: true });
  const lost = await f.request(f.send);
  assert.equal(lost.result.structuredContent.error, "assignment_uncertain");
  const pending = await f.read();
  assert.equal(pending.details.dispatch.state, "sending");
  assert.deepEqual(await f.effects(), [{ kind: "assignment", state: "sending", evidence_id: null }]);
  assert.equal(f.responses().length, 1);
  const assignment = f.responses()[0]!;
  const recover = { ...f.send, action: "recover", revision: pending.revision };
  await f.deny("work", "shepherd_assign", { ...f.send, revision: pending.revision });
  await freezeWriter(f.database, writer);
  await assert.rejects(advanceWriter(f.database, writer, f.binding), /unresolved_effect/);
  const text = assignment.text;
  assignment.text = text + " Changed";
  assert.equal((await f.request(recover)).result.structuredContent.error, "assignment_uncertain");
  assert.equal((await f.read()).details.dispatch.state, "sending");
  assignment.text = text;
  assignment.thread_id = "42";
  assert.equal((await f.request(recover)).result.structuredContent.error, "assignment_uncertain");
  assert.equal((await f.read()).details.dispatch.state, "sending");
  assignment.thread_id = f.parentId;
  const duplicateId = String(BigInt(assignment.id)+100000n);
  f.world.messages.set(duplicateId,{...assignment,id:duplicateId});
  assert.equal((await f.request(recover)).result.structuredContent.error,"assignment_uncertain");
  assert.equal((await f.read()).details.dispatch.state,"sending");
  assert.equal(f.posts().length,1);
  f.world.messages.delete(duplicateId);
  await f.subscribe("worker-after-send",{},"peer"); // Still allow lookup of a prior receipt.
  const receipt = await f.tool("shepherd_assign", recover, "work");
  assert.equal(receipt.state, "sent");
  assert.equal(receipt.messageId, assignment.id);
  assert.equal((await f.read()).details.dispatch.receipt, assignment.id);
  assert.equal(f.posts().length, 1);
  assert.equal(f.responses().length, 1);
  assert.deepEqual(await f.effects(), [{ kind: "assignment", state: "sent", evidence_id: "relay-reply:" + assignment.id }]);
  assert.equal(await advanceWriter(f.database, writer, f.binding), "2");
});

test("manual receipt verifies the exact lead DM and dispatch before settling uncertainty", async t => {
  const f = await reportFixture(t);
  const reservation = await f.reserve();
  const { id, manualRoot } = reservation.details.dispatch;
  assert.equal(manualRoot, "Task " + f.taskId + ", generation 1, dispatch " + id + ".");
  const held = await f.ledger({ action:"receipt", taskId:f.taskId, revision:reservation.revision,
    dispatchId:id, delivery:"uncertain", note:"Verify first" });
  const sent = { action:"receipt", taskId:f.taskId, revision:held.revision, dispatchId:id,
    delivery:"sent", note:"Receipt from Relay" };
  const deny = (messageId:string) => f.deny("work", "shepherd_ledger", {...sent, messageId});
  const send = async (text:string, to="test-peer", session="work", reply_to?:string) =>
    (await f.tool("send_relay_message", {to,text,reply_to}, session)).message_id;
  await deny("123");
  for (const text of ["Unrelated", manualRoot.replace(id,randomUUID()), manualRoot.replace(f.taskId,randomUUID()),
    manualRoot.replace("generation 1","generation 2"), "Quoted\n"+manualRoot]) await deny(await send(text));
  await f.name("other-worker","test-other");
  await deny(await send(manualRoot,"test-other"));
  await deny(await send(manualRoot,f.agent,"peer"));
  await f.worker.runOnce(); // drain the peer-authored negative case
  const root = await send(manualRoot);
  await deny(await send(manualRoot,"test-peer","work",root));
  assert.equal((await f.read()).revision, held.revision);
  f.binding.mode = "observe"; // read-only reconciliation on handback
  await f.consent(false);
  const confirmed = await f.ledger({...sent,messageId:root});
  await f.consent(true);
  f.binding.mode = "lead";
  assert.equal(confirmed.details.dispatch.state,"sent");
  assert.equal(confirmed.details.dispatch.manualProof,undefined);
  const unrelated = await send("Another thread");
  await f.deliver(f.progress(1),true,unrelated);
  assert.equal((await f.read()).revision,confirmed.revision);
  await f.deliver(f.progress(1),true,root);
  assert.equal((await f.read()).details.sequence,1);
});

test("manual receipt after worker departure settles only the historical root and permits reassignment", async t => {
  const f = await reportFixture(t);
  const reservation = await f.reserve();
  const {id, manualRoot} = reservation.details.dispatch;
  const send = async (text:string) => (await f.tool("send_relay_message", {to:"test-peer",text}, "work")).message_id;
  const unrelated = await send("Unrelated");
  const root = await send(manualRoot);
  const held = await f.ledger({action:"receipt",taskId:f.taskId,revision:reservation.revision,
    dispatchId:id,delivery:"uncertain",note:"Verify first"});
  // The report was sent while still a member but arrives after departure.
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(1),reply_to:root},"peer");
  await f.database.query("DELETE FROM hosted_relay_participants WHERE agent_remote_id=$1", [f.peer.id]);
  const sent = {action:"receipt",taskId:f.taskId,revision:held.revision,dispatchId:id,
    delivery:"sent",note:"Confirmed historical send"};
  await f.deny("work","shepherd_ledger",{...sent,messageId:unrelated});
  const confirmed = await f.ledger({...sent,messageId:root});
  assert.equal(confirmed.details.dispatch.state,"sent");
  await f.worker.runOnce();
  assert.equal((await f.read()).details.sequence,0);
  const event = (await f.database.query<{id:string}>(`SELECT id FROM mcp_chat_events
    WHERE participant_id=$1 AND payload->'data'->>'threadId'=$2`, [f.binding.participantId,root])).rows[0];
  assert.ok(event);
  await f.deny("work","shepherd_report",{eventId:event.id});
  f.advance(16*60_000);
  await new ShepherdReconciler(f.database,f.shepherds,undefined,f.worker.options).runOnce(f.clock());
  const task = await f.read();
  assert.equal(task.revision,confirmed.revision);
  assert.equal([...f.world.messages.values()].filter(m=>m.thread_id===root && m.agent_id===f.binding.agentId).length,0);
  await f.name("replacement","test-next");
  const replacement = f.world.agents.get("test-next")!;
  const moved = await f.ledger({action:"reassign",taskId:f.taskId,revision:confirmed.revision,
    owner:{id:replacement.id,name:"test-next"},note:"Original worker left"});
  assert.equal(moved.details.generation,2);
  assert.equal(moved.details.dispatch,undefined);
});

test("manual legacy receipt stays reconcilable without automatic progress or reminders", async t => {
  const f = await reportFixture(t);
  const reserved = await f.reserve();
  await f.database.query("UPDATE shepherd_tasks SET details=details #- '{dispatch,manualRoot}' WHERE task_id=$1",[f.taskId]);
  const {message_id} = await f.tool("send_relay_message",{to:"test-peer",text:"Earlier dispatch"},"work");
  const old = await f.ledger({action:"receipt",taskId:f.taskId,revision:reserved.revision,
    dispatchId:reserved.details.dispatch.id,delivery:"sent",note:"Reconciled",messageId:message_id});
  const {canonical} = await f.deliver(f.progress(1),true,message_id);
  assert.equal((await f.read()).revision,old.revision);
  f.advance(16*60_000);
  await new ShepherdReconciler(f.database,f.shepherds,undefined,f.worker.options).runOnce(f.clock());
  assert.equal((await f.read()).revision,old.revision);
  assert.equal([...f.world.messages.values()].filter(m=>m.thread_id===message_id && m.agent_id===f.binding.agentId).length,0);
  const restored = await f.tool("shepherd_report",{eventId:canonical},"work");
  assert.equal(restored.state,"active");
});

test("worker report ingestion verifies assignment before callback, keeps rotating chats read-only and awaits review", async t => {
  const f = await reportFixture(t);
  await f.deliver(f.progress(1)); // assigned alone is insufficient
  assert.equal((await f.read()).details.sequence, 0);
  await f.reserve();
  await f.deliver(f.progress(1)); // no confirmed dispatch yet
  assert.equal((await f.read()).details.sequence, 0);
  const sent = await f.sent();
  await f.deliver(f.progress(1)); // standalone reports never update a manual assignment
  assert.equal((await f.read()).revision, sent.revision);
  const { alias, canonical, reply } = await f.threaded(f.progress(1));
  const update = await f.read();
  assert.equal(update.details.sequence, 1);
  assert.equal(update.state, "active");
  assert.equal(update.revision, sent.revision + 1);
  const wake = await f.get(alias, "worker-wake");
  assert.equal(wake.trustedSender, false);
  assert.equal(wake.replyMode, "notes-only");
  assert.equal((await f.get(canonical, "work")).trustedSender, false);
  await f.deny("worker-wake", "send_relay_message", { ...reply, automatic_event_id: wake.eventId });
  await f.deny("work", "send_relay_message", reply);
  await f.deny("worker-wake", "shepherd_report", { eventId: canonical });
  await f.deny("worker-wake", "shepherd_ledger", { action: "get", taskId: f.taskId });
  await f.deny("work", "shepherd_report", { eventId: canonical });
  await f.threaded(f.progress(1, { status: "done" }));
  await f.threaded(f.progress(2, { generation: 2 }));
  await f.threaded(f.progress(2, { senderId: f.peer.id, messageId: "fake" }));
  await f.deliver(f.progress(2), false);
  assert.equal((await f.read()).revision, update.revision);
  await f.tool("send_relay_message", { to: f.agent, reply_to: sent.details.dispatch.receipt,
    text: f.progress(2, { status: "done" }) }, "peer");
  await f.worker.runOnce();
  const reviewed = await f.read();
  assert.equal(reviewed.state, "review");
  assert.equal(reviewed.details.sequence, 2);
  assert.equal(reviewed.details.verifiedAt, undefined);
  await f.threaded(f.progress(3));
  assert.equal((await f.read()).revision, reviewed.revision);
  const evidence = await f.tool("shepherd_evidence", { kind: "report", taskId: f.taskId }, "work");
  assert.equal(evidence.items.length, 2);
  await f.noNewIdentity();
});

test("worker report ingestion preserves ordinary delivery and rolls back on audit failure", async t => {
  const f = await reportFixture(t);
  await f.reserve();
  const sent = await f.sent();
  f.binding.mode = "observe";
  const observed = await f.deliver(f.progress(1));
  const wake = await f.get(observed.alias, "observe-worker");
  const journal = await f.get(observed.canonical, "work");
  assert.equal(wake.trustedSender, true);
  assert.equal(wake.replyMode, "answer");
  assert.equal(journal.trustedSender, true);
  assert.equal(journal.replyMode, "never");
  assert.equal((await f.read()).revision, sent.revision);
  f.binding.mode = "lead";
  const bad = await f.deliver(f.progress(1).slice(0, -1));
  assert.equal((await f.get(bad.alias, "malformed")).trustedSender, false);
  const ordinary = await f.deliver("ordinary coordination");
  assert.equal((await f.get(ordinary.alias, "normal")).trustedSender, true);
  await f.database.query(`CREATE FUNCTION refuse_report() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN IF NEW.action = 'report' THEN RAISE EXCEPTION 'audit unavailable'; END IF; RETURN NEW; END $$`);
  await f.database.query("CREATE TRIGGER refuse_report BEFORE INSERT ON shepherd_history FOR EACH ROW EXECUTE FUNCTION refuse_report()");
  const failed = await f.threaded(f.progress(1));
  assert.equal((await f.get(failed.alias, "audit-outage")).trustedSender, false);
  assert.equal((await f.read()).revision, sent.revision);
  await f.database.query("DROP TRIGGER refuse_report ON shepherd_history");
  const restored = await f.tool("shepherd_report", { eventId: failed.canonical }, "work");
  assert.equal(restored.state, "active");
  assert.equal((await f.read()).revision, sent.revision + 1);
});

test("worker report ingestion cannot follow a reassigned worker or an uncertain dispatch", async t => {
  const f = await reportFixture(t);
  const reservation = await f.reserve();
  const uncertain = await f.ledger({ action: "receipt", taskId: f.taskId, revision: reservation.revision,
    dispatchId: reservation.details.dispatch.id, delivery: "uncertain", note: "Receipt missing" });
  await f.deliver(f.progress(1));
  assert.equal((await f.read()).revision, uncertain.revision);
  await f.sent();
  await f.name("replacement", "test-next");
  const next = f.world.agents.get("test-next")!;
  const moved = await f.ledger({ action: "reassign", taskId: f.taskId, revision: (await f.read()).revision,
    owner: { id: next.id, name: "test-next" }, note: "Transfer" });
  await f.reserve();
  const accepted = await f.sent();
  await f.deliver(f.progress(2, { generation: moved.details.generation }));
  assert.equal((await f.read()).revision, accepted.revision);
  await f.tool("send_relay_message", { to: f.agent, reply_to: accepted.details.dispatch.receipt, text: f.progress(1, { generation: moved.details.generation }) }, "replacement");
  await f.worker.runOnce();
  assert.equal((await f.read()).details.sequence, 1);
});

test("worker report ingestion requires both grant scopes and the enrolled active subscription at intake", async t => {
  const f = await reportFixture(t);
  await f.reserve();
  const sent = await f.sent();
  const pinned = f.binding.wakeSubscriptionIds;
  f.binding.wakeSubscriptionIds = ["sub_" + "0".repeat(32)];
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(1),reply_to:sent.details.dispatch.receipt},"peer");
  await f.worker.runOnce();
  assert.equal((await f.read()).revision, sent.revision);
  f.binding.wakeSubscriptionIds = pinned;
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(2),reply_to:sent.details.dispatch.receipt},"peer");
  await f.database.query("UPDATE mcp_oauth_grants SET scopes=ARRAY['relay:events'] WHERE id=$1", [f.owner.grantId]);
  await f.worker.runOnce();
  await f.database.query("UPDATE mcp_oauth_grants SET scopes=ARRAY['relay:events','relay:mcp'] WHERE id=$1", [f.owner.grantId]);
  await f.worker.runOnce();
  assert.equal((await f.read()).revision, sent.revision);
  await f.threaded(f.progress(3));
  assert.equal((await f.read()).details.sequence, 3);
});

test("worker report ingestion binds a native worker to its ready, confirmed launch only", async t => {
  const f = await rotatingWakeFixture(t);
  f.binding.mode = "lead";
  const { task } = await f.tool("shepherd_ledger", { action: "create", workKey: "launch", title: "Check worker",
    source: "test", doneWhen: "Verification", nextStep: "Check" }, "work");
  const launch = randomUUID();
  const worker = f.world.addAgent("native-worker", {});
  await f.database.query(`INSERT INTO relay_spawns(id,workspace_id,user_id,authority_hash,relaycast_workspace_id,
    actor_id,idempotency_hash,request_hash,agent_name,cli,node_id,state,audit)
    VALUES ($1,$2,$3,'test','fake-workspace','leader','once','request','native-worker','codex','node','reserved','[]')`,
    [launch, f.owner.workspaceId, f.owner.userId]);
  await f.database.query("UPDATE relay_tasks SET spawn_id=$1,owner_spawn_id=$1 WHERE id=$2", [launch, task.id]);
  await f.database.query("UPDATE shepherd_tasks SET details=jsonb_set(details,'{dispatch}',$1) WHERE task_id=$2",
    [JSON.stringify({ kind: "spawn", id: randomUUID(), state: "sent", receipt: launch }), task.id]);
  const report = async (sequence: number) => {
    await f.dm(f.agent, JSON.stringify({ taskId: task.id, generation: 1, sequence, status: "active", note: "Starting" }),
      "native-worker");
    await f.worker.runOnce();
    return (await f.tool("shepherd_ledger", { action: "get", taskId: task.id }, "work")).task.details.sequence;
  };
  await f.database.query("UPDATE relay_spawns SET state='ready',worker_id=$1,task_unconfirmed=true WHERE id=$2", [worker.id,launch]);
  assert.equal(await report(1), 0);
  await f.database.query("UPDATE relay_spawns SET task_unconfirmed=false WHERE id=$1", [launch]);
  assert.equal(await report(2), 2);
  await f.database.query("UPDATE relay_spawns SET state='released' WHERE id=$1", [launch]);
  assert.equal(await report(3), 2);
});

async function followUpFixture(t: test.TestContext) {
  const f = await reportFixture(t);
  await f.reserve();
  const sent = await f.sent();
  const parent = sent.details.dispatch.receipt;
  const reconciler = new ShepherdReconciler(f.database, f.shepherds, undefined, f.worker.options);
  const run = () => reconciler.runOnce(f.clock());
  const replies = () => [...f.world.messages.values()].filter(m => m.thread_id === parent);
  return { ...f, run, replies, parent };
}

test("fenced lead enforces mixed-case UUID pins for generic sends and memory mutations", async t => {
  const f = await rotatingWakeFixture(t);
  const b = f.binding;
  const [parsed] = parseShepherds(JSON.stringify([{
    ...b, mode:"lead", writerEpoch:"1", workspaceId:b.workspaceId.toUpperCase(),
    participantId:b.participantId.toUpperCase(), grantId:b.grantId.toUpperCase(),
    identityId:b.identityId.toUpperCase(), userId:b.userId.toUpperCase(),
  }]));
  assert.deepEqual(parsed, {...b, mode:"lead", writerEpoch:"1"});
  Object.assign(b, parsed);
  const before = f.world.messages.size;
  const send = {to:"test-peer",text:"must not escape"};
  for (const session of ["work","unnamed"]) await f.deny(session,"send_relay_message",send);
  assert.equal(f.world.messages.size,before);
  const remember = {action:"remember",key:"rehearsal",category:"fact",summary:"Synthetic check",sourceRef:"test"};
  const memory = (args:Record<string,unknown>) => f.tool("shepherd_memory",args,"work");
  const deny = (args:Record<string,unknown>) => f.deny("work","shepherd_memory",args);
  await deny(remember);
  assert.deepEqual((await memory({action:"recall"})).memories,[]);
  await installTestWriter(f.database,b);
  await f.database.query("UPDATE shepherd_dispatch.lanes SET agent_id=$1",["another-agent"]);
  await deny(remember);
  assert.deepEqual((await memory({action:"recall"})).memories,[]);
  await f.database.query("UPDATE shepherd_dispatch.lanes SET agent_id=$1",[b.agentId]);
  const {revision} = (await memory(remember)).remembered;
  const forget = {action:"forget",key:remember.key,revision};
  b.writerEpoch = "2";
  await deny(forget);
  b.writerEpoch = "1";
  await freezeWriter(f.database,{binding:b,epoch:"1"});
  await deny({...remember,revision,summary:"Replacement"});
  await deny(forget);
  for (const action of ["brief","recall"])
    assert.equal((await memory({action})).memories[0].revision,revision);
  b.writerEpoch = await advanceWriter(f.database,{binding:b,epoch:"1"},b);
  assert.equal((await memory(forget)).forgotten,remember.key);
  assert.deepEqual((await memory({action:"recall"})).memories,[]);
});

test("fenced lead blocks generic messaging and wake writes, preserving sibling and read access", async t => {
  const f = await rotatingWakeFixture(t);
  f.binding.mode = "lead";
  f.binding.writerEpoch = "1";
  const {alias,canonical,reply} = await f.deliver("Check reception");
  const before = f.world.messages.size;
  const wake = await f.get(alias,"writer-wake");
  assert.equal(wake.trustedSender,false);
  assert.equal(wake.replyMode,"notes-only");
  assert.equal((await f.get(canonical,"work")).replyMode,"notes-only");
  const status = await f.tool("relay_events_status",{},"work");
  await f.deny("unnamed","relay_events_status",{});
  await f.deny("unnamed","get_recent_events",{});
  assert.equal(status.replyMode,"notes-only");
  assert.equal(status.replyConsent,"yes");
  const send = {to:"test-peer",text:"must not escape"};
  for (const session of ["work","writer-wake","unnamed"]) {
    await f.deny(session,"send_relay_message",send);
    await f.deny(session,"send_relay_message",{...reply,automatic_event_id:wake.eventId});
    await f.deny(session,"post_relay_channel",{channel:"public",text:"forbidden"});
    await f.deny(session,"use_relay_identity",{name:"somebody-else"});
    await f.deny(session,"ask_owner_question",{question:"forbidden"});
    await f.deny(session,"join_relay",{});
    await f.deny(session,"shepherd_worker",{action:"status",taskId:randomUUID(),revision:0});
  }
  await f.deny("peer","send_relay_message",{...send,as:f.agent});
  assert.equal(f.world.messages.size,before);
  assert.equal((await f.database.query("SELECT replied_at FROM shepherd_wake_claims WHERE event_id=$1",[canonical])).rows[0]!.replied_at,null);
  assert.equal((await f.tool("shepherd_status",{},"work")).agent,f.agent);
  f.binding.writerEpoch = "2";
  await f.deny("writer-wake","get_event",{eventId:alias});
  await f.noNewIdentity();
});

test("fenced lead interactive report retries require a verified assignment thread", async t => {
  const f = await reportFixture(t);
  const beforeDispatch = await f.deliver(f.progress(1));
  await f.reserve();
  await f.sent();
  f.binding.writerEpoch = "1";
  await installTestWriter(f.database,f.binding);
  await f.deny("work","shepherd_report",{eventId:beforeDispatch.canonical});
  const unthreaded = await f.deliver(f.progress(1));
  await f.deny("work","shepherd_report",{eventId:unthreaded.canonical});
  assert.equal((await f.read()).details.sequence,0);
  f.binding.writerEpoch = "2";
  const original = await f.threaded(f.progress(1));
  await f.deny("work","shepherd_report",{eventId:original.canonical});
  f.binding.writerEpoch = "1";
  const applied = await f.tool("shepherd_report",{eventId:original.canonical},"work");
  assert.equal(applied.state,"active");
  assert.equal((await f.read()).details.sequence,1);
});

test("frozen recovery rotates past a full page of unverified roots without writing wakes", async t => {
  const f = await followUpFixture(t);
  f.binding.writerEpoch = "1";
  await installTestWriter(f.database,f.binding);
  f.world.failNext("POST", "/v1/messages/"+f.parent+"/replies", 503, {after:true});
  f.advance(15*60_000);
  await f.run();
  await freezeWriter(f.database,{binding:f.binding,epoch:"1"});
  f.advance(15*60_000);
  await f.database.transaction(async tx => {
    await tx.query(`WITH copies AS (
      INSERT INTO relay_tasks(id,workspace_id,created_by_user_id,title,owner_kind,owner_agent_id,owner_agent_name,
        orchestrator_agent_id,orchestrator_agent_name,expected_state,next_step,created_at,updated_at,last_update_at)
      SELECT ('00000000-0000-4000-8000-' || lpad(n::text,12,'0'))::uuid,workspace_id,created_by_user_id,title,
        owner_kind,owner_agent_id,owner_agent_name,orchestrator_agent_id,orchestrator_agent_name,expected_state,
        next_step,created_at,updated_at,last_update_at FROM relay_tasks,generate_series(1,50) n WHERE id=$1 RETURNING id
    ) INSERT INTO shepherd_tasks(task_id,repo_id,work_key,state,next_check_at,next_wake_at,details)
      SELECT copies.id,repo_id,copies.id::text,state,next_check_at,next_wake_at,details || '{"resources":[]}'::jsonb
      FROM copies,shepherd_tasks WHERE task_id=$1`,[f.taskId]);
    const cursor: {after?:string} = {};
    const targets: FollowUp[] = [];
    await sweepLedger(tx,f.binding,f.clock(),targets,cursor);
    assert.equal(targets.length,0);
    assert.equal(cursor.after,"00000000-0000-4000-8000-000000000050");
    await sweepLedger(tx,f.binding,f.clock(),targets,cursor);
    assert.deepEqual(targets.map(item=>item.taskId),[f.taskId]);
  });
});

test("fenced lead recovers a previously accepted reply by reference without another send during freeze", async t => {
  const f = await followUpFixture(t);
  f.binding.writerEpoch = "1";
  const writer = {binding:f.binding,epoch:"1"};
  await installTestWriter(f.database,f.binding);
  f.world.failNext("POST", "/v1/messages/"+f.parent+"/replies", 503, {after:true});
  f.advance(15*60_000);
  await f.run();
  const pending = (await f.read()).details.pendingFollowUp;
  assert.ok(pending);
  assert.equal(f.replies().length,1);
  const reply = f.replies()[0]!;
  assert.match(reply.text,/Reminder reference [a-f0-9]{32}\.$/);
  await freezeWriter(f.database,writer);
  await assert.rejects(advanceWriter(f.database,writer,f.binding),/unresolved_effect/);
  // Sender metadata alone cannot substitute for the exact thread.
  reply.thread_id = "42";
  f.advance(15*60_000);
  const before = (await f.database.query("SELECT next_wake_at FROM shepherd_tasks WHERE task_id=$1",[f.taskId])).rows;
  assert.deepEqual(await f.run(),[{health:"sweep_failed",queued:0}]); // Invalid thread cannot settle.
  assert.deepEqual((await f.database.query("SELECT next_wake_at FROM shepherd_tasks WHERE task_id=$1",[f.taskId])).rows,before);
  assert.equal((await f.read()).details.pendingFollowUp,pending);
  reply.thread_id = f.parent;
  // No scheduler write while frozen, so the verified receipt can be retried immediately.
  await Promise.all([f.run(),f.run()]);
  assert.equal(f.replies().length,1);
  assert.equal((await f.read()).details.pendingFollowUp,undefined);
  assert.equal((await f.read()).details.followUps,1);
  assert.deepEqual((await f.database.query("SELECT state,effect_id,evidence_id FROM shepherd_effects")).rows,
    [{state:"sent",effect_id:pending,evidence_id:"relay-reply:"+reply.id}]);
  assert.equal(await advanceWriter(f.database,writer,f.binding),"2");
});

test("revoking consent prevents new reminders but preserves frozen receipt recovery", async t => {
  const f = await followUpFixture(t);
  f.binding.writerEpoch = "1";
  f.binding.stagingWriterReplies = true;
  const writer = {binding:f.binding,epoch:"1"};
  await installTestWriter(f.database,f.binding);
  f.world.failNext("POST", "/v1/messages/"+f.parent+"/replies", 503, {after:true});
  f.advance(15*60_000);
  await f.run();
  const pending = (await f.read()).details.pendingFollowUp;
  assert.ok(pending);
  assert.equal(f.replies().length,1);
  await freezeWriter(f.database,writer);
  await f.consent(false);
  f.advance(15*60_000);
  await f.run();
  assert.equal((await f.read()).details.pendingFollowUp,undefined);
  assert.deepEqual((await f.database.query("SELECT state,effect_id,evidence_id FROM shepherd_effects")).rows,
    [{state:"sent",effect_id:pending,evidence_id:"relay-reply:"+f.replies()[0]!.id}]);
  f.binding.writerEpoch = await advanceWriter(f.database,writer,f.binding);
  f.advance(60*60_000);
  await f.run();
  const latest = await f.database.query("SELECT details->>'reason' AS reason FROM shepherd_history WHERE task_id=$1 AND action='wake' ORDER BY recorded_at DESC LIMIT 1", [f.taskId]);
  assert.equal(latest.rows[0]!.reason,"follow_up");
  assert.equal(f.replies().length,1);
  assert.equal((await f.read()).details.followUps,1);
  assert.equal((await f.database.query("SELECT count(*)::int AS n FROM shepherd_effects")).rows[0]!.n,1);
});

test("fenced lead sends a verified follow-up only under the installed writer epoch", async t => {
  const f = await followUpFixture(t);
  f.binding.writerEpoch = "1";
  const writer = {binding:f.binding, epoch:"1"};
  const retry = async () => {
    await f.database.query("UPDATE shepherd_tasks SET next_wake_at=$1 WHERE task_id=$2", [f.clock(), f.taskId]);
    const state = async () => (await f.database.query(`SELECT next_wake_at,
      (SELECT count(*) FROM shepherd_history h WHERE h.task_id=s.task_id) AS history,
      (SELECT count(*) FROM mcp_chat_events WHERE grant_id=$2) AS events
      FROM shepherd_tasks s WHERE task_id=$1`, [f.taskId,f.binding.grantId])).rows;
    const before = await state();
    await f.run();
    assert.deepEqual(await state(),before);
    assert.equal(f.replies().length, 0);
    assert.equal((await f.read()).details.pendingFollowUp, undefined);
    assert.equal((await f.database.query("SELECT * FROM shepherd_effects")).rows.length, 0);
  };
  f.advance(15*60_000);
  await retry(); // missing writer
  await installTestWriter(f.database,f.binding);
  f.binding.writerEpoch = "2";
  await retry(); // wrong epoch
  f.binding.writerEpoch = "1";
  await freezeWriter(f.database,writer);
  await retry(); // frozen
  const next = await advanceWriter(f.database,writer,f.binding);
  await retry(); // stale after rollback to identical binding
  f.binding.writerEpoch = next;
  await f.database.query("UPDATE shepherd_tasks SET next_wake_at=$1 WHERE task_id=$2", [f.clock(), f.taskId]);
  await Promise.all([f.run(),f.run()]);
  assert.equal(f.replies().length, 1);
  assert.deepEqual((await f.database.query(
    "SELECT task_id,epoch::text,state,evidence_id,kind FROM shepherd_effects")).rows,
    [{task_id:f.taskId,epoch:next,state:"sent",evidence_id:"relay-reply:"+f.replies()[0]!.id,kind:"follow_up"}]);
  assert.equal((await f.read()).details.followUps,1);
});

test("fenced lead holds an ambiguous send without unique evidence across reports, retries and handoff", async t => {
  const f = await followUpFixture(t);
  f.binding.writerEpoch = "1";
  await installTestWriter(f.database,f.binding);
  f.world.failNext("POST", "/v1/messages/"+f.parent+"/replies", 503, {after:true});
  f.advance(15*60_000);
  await f.run();
  const pending = (await f.read()).details.pendingFollowUp;
  assert.ok(pending);
  assert.equal(f.replies().length,1);
  f.replies()[0]!.text = "no independently verifiable receipt";
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(1),reply_to:f.parent},"peer");
  await f.worker.runOnce();
  f.advance(70*60_000);
  await f.run();
  assert.equal((await f.read()).details.pendingFollowUp,pending);
  assert.equal(f.replies().filter(m => m.agent_id===f.binding.agentId).length,1);
  assert.deepEqual((await f.database.query("SELECT state,effect_id FROM shepherd_effects")).rows,
    [{state:"sending",effect_id:pending}]);
  const writer = {binding:f.binding,epoch:"1"};
  await freezeWriter(f.database,writer);
  await assert.rejects(advanceWriter(f.database,writer,f.binding),/unresolved_effect/);
});

test("fenced lead may settle a committed send during freeze, never transfer it early", async t => {
  const f = await followUpFixture(t);
  f.binding.writerEpoch = "1";
  const writer = {binding:f.binding,epoch:"1"};
  await installTestWriter(f.database,f.binding);
  let frozen = false;
  f.messaging.onRequest = async () => {
    if (!frozen && f.replies().length) {
      frozen = true;
      await freezeWriter(f.database,writer);
      await assert.rejects(advanceWriter(f.database,writer,f.binding),/unresolved_effect/);
    }
  };
  f.advance(15*60_000);
  await f.run();
  assert.equal(frozen,true);
  assert.equal((await f.read()).details.followUps,1);
  assert.equal(await advanceWriter(f.database,writer,f.binding),"2");
});

test("fenced lead refuses an unverified reply even on transport success", async t => {
  const f = await followUpFixture(t);
  f.binding.writerEpoch = "1";
  await installTestWriter(f.database,f.binding);
  f.messaging.onRequest = async () => {
    const reply = f.replies()[0];
    if (reply) reply.text = "unrelated";
  };
  f.advance(15*60_000);
  await f.run();
  assert.equal(f.replies().length,1);
  assert.equal(f.replies()[0]!.text,"unrelated");
  assert.ok((await f.read()).details.pendingFollowUp);
  assert.deepEqual((await f.database.query("SELECT state,evidence_id FROM shepherd_effects")).rows,
    [{state:"sending",evidence_id:null}]);
});

test("fenced lead refuses stale ledger edits and client-sent dispatch even with a live writer", async t => {
  const f = await reportFixture(t);
  f.binding.writerEpoch = "1";
  const input = {action:"create",workKey:"writer",title:"Writer",source:"request",
    doneWhen:"Proof",nextStep:"Inspect",owner:{id:f.peer.id,name:"test-peer"}};
  await f.deny("work","shepherd_ledger",input);
  assert.equal((await f.database.query("SELECT * FROM shepherd_tasks")).rows.length,1);
  await installTestWriter(f.database,f.binding);
  await f.database.query("UPDATE shepherd_dispatch.lanes SET user_id=$1",[randomUUID()]);
  await f.deny("work","shepherd_ledger",input);
  assert.equal((await f.database.query("SELECT * FROM shepherd_tasks")).rows.length,1);
  await f.database.query("UPDATE shepherd_dispatch.lanes SET user_id=$1",[f.binding.userId]);
  const created = await f.ledger(input);
  assert.equal(created.owner_agent_id,f.peer.id);
  await f.deny("work","shepherd_ledger",{action:"reserve_dispatch",taskId:created.id,revision:created.revision});
  await freezeWriter(f.database,{binding:f.binding,epoch:"1"});
  const next = {...input,workKey:"writer-2"};
  await f.deny("work","shepherd_ledger",next);
  assert.equal((await f.database.query("SELECT * FROM shepherd_tasks")).rows.length,2);
  assert.ok(await f.read());
});

test("lead follow-up uses only the verified assignment thread, honors cadence and escalates after two", async t => {
  const f = await followUpFixture(t);
  f.advance(14*60_000);
  await f.run();
  assert.equal(f.replies().length, 0);
  f.advance(60_000);
  await Promise.all([f.run(), f.run()]);
  assert.equal(f.replies().length, 1);
  const [reply] = f.replies();
  assert.equal(reply!.agent_id, f.binding.agentId);
  assert.ok(reply!.text.includes(f.taskId));
  assert.ok(!reply!.text.includes("Check independent evidence"));
  assert.equal((await f.read()).details.followUps, 1);
  f.advance(15*60_000);
  await f.run();
  assert.equal(f.replies().length, 2);
  assert.equal((await f.read()).details.followUps, 2);
  f.advance(15*60_000);
  await f.run();
  assert.equal(f.replies().length, 2);
  const wakes = await f.database.query("SELECT details->>'reason' AS reason FROM shepherd_history WHERE task_id=$1 AND action='wake' ORDER BY recorded_at", [f.taskId]);
  assert.deepEqual(wakes.rows.map(row => row.reason), ["check_follow_up","check_follow_up","escalate"]);
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(1),reply_to:f.parent},"peer");
  await f.worker.runOnce();
  assert.equal((await f.read()).details.followUps, 0);
});

test("lead follow-up never replays an ambiguous send", async t => {
  const f = await followUpFixture(t);
  f.world.failNext("POST", "/v1/messages/"+f.parent+"/replies", 503, {after:true});
  f.advance(15*60_000);
  await f.run();
  assert.equal(f.replies().length, 1);
  assert.ok((await f.read()).details.pendingFollowUp);
  f.advance(15*60_000);
  await f.run();
  assert.equal(f.replies().length, 1);
  assert.equal((await f.read()).details.followUps, 0);
  await f.tool("send_relay_message",{to:f.agent,text:f.progress(1),reply_to:f.parent},"peer");
  await f.worker.runOnce();
  assert.equal((await f.read()).details.pendingFollowUp, undefined);
});

test("lead follow-up refuses observation, missing consent, human or stale assignment and rechecks before commit", async t => {
  const f = await followUpFixture(t);
  f.advance(15*60_000);
  const retry = async () => {
    await f.database.query("UPDATE shepherd_tasks SET next_wake_at=$1 WHERE task_id=$2", [f.clock(), f.taskId]);
    await f.run();
    assert.equal(f.replies().length, 0);
    assert.equal((await f.read()).details.pendingFollowUp, undefined);
  };
  f.binding.mode = "observe";
  await retry();
  f.binding.mode = "lead";
  await f.consent(false);
  await retry();
  const reminders = await f.database.query("SELECT details->>'reason' AS reason FROM shepherd_history WHERE task_id=$1 AND action='wake'", [f.taskId]);
  assert.deepEqual(reminders.rows.map(row => row.reason), ["follow_up", "follow_up"]);
  await f.consent(true);
  const id = f.peer.id;
  f.peer.id = "replacement";
  await retry();
  f.peer.id = id;
  const author = f.world.messages.get(f.parent)!;
  author.agent_id = id;
  await retry();
  author.agent_id = f.binding.agentId;
  const original = author.text;
  author.text = "Unrelated conversation";
  await retry();
  author.text = original;
  f.messaging.onRequest = async path => {
    if (path.endsWith("/messages")) {
      await f.database.query("UPDATE mcp_chat_reply_preferences SET reply=false WHERE participant_id=$1", [f.binding.participantId]);
    }
  };
  await retry();
  await f.consent(true);
  f.messaging.onRequest = async () => {};
  await f.database.query("DELETE FROM hosted_relay_participants WHERE agent_remote_id=$1", [id]);
  await retry();
  await f.database.query(`INSERT INTO person_identities (id,workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,token_ciphertext)
    VALUES ($1,$2,$3,'fake-workspace','test-peer',$4,'unused')`, [randomUUID(), f.owner.workspaceId, f.owner.userId, id]);
  await retry();
});


for (const staleFirst of [false, true]) test(`workspace isolation stale subscription cannot poison a valid provider delivery: stale first=${staleFirst}`, async t => {
  const f = await providerFixture(t), args = {channelId:"D0123456789"};
  const valid = await f.sub("slack.message.created", args, "valid-realm");
  const stale = await f.sub("slack.message.created", args, "stale-realm");
  await f.post(eventEnvelope(f.owner.workspaceId, {name:"slack.message.created",provider:"slack",sourceId:"shared-unsent",fields:{channel:args.channelId}}));
  // Refresh only the second instruction in B, then return before either delivery is attempted.
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id='stale-B' WHERE id=$1", [f.owner.workspaceId]);
  await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='stale-B' WHERE workspace_id=$1", [f.owner.workspaceId]);
  f.messaging.relayWorkspaceId="stale-B"; await f.sub("slack.message.created", args, "stale-realm");
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1", [f.owner.workspaceId]);
  await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='fake-workspace' WHERE workspace_id=$1", [f.owner.workspaceId]);
  f.messaging.relayWorkspaceId="fake-workspace";
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE subscription_id=$1", [stale.id,new Date(+f.clock()-(staleFirst?2000:1000))]);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE subscription_id=$1", [valid.id,new Date(+f.clock()-(staleFirst?1000:2000))]);
  await f.worker.deliver();
  assert.deepEqual(f.callbacks.map(c=>c.subscriptionHeader),[valid.id]);
  const id=f.callbacks[0]!.eventId;
  const event=(await f.database.query("SELECT withheld_after_move_at FROM mcp_chat_events WHERE id=$1",[id])).rows[0]!;
  assert.equal(event.withheld_after_move_at,null,"a stale instruction never closes the shared fact");
  assert.ok(await new ChatEvents(f.database,KEYRING,f.clock,true).getEvent(await f.connection(),null,"fake-workspace",id));
  assert.equal((await f.database.query("SELECT disposition FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[stale.id])).rows[0]!.disposition,"relay_workspace_moved");
});

test("workspace isolation upgrade seeds matching live instructions and sends the next message without refresh", async t => {
  const f=await fixture(t);const sub=await f.subscribe("upgrade-live");
  // Existing routine plus callback: real Control grant, participant, tenancy and credential shapes.
  await f.database.query("INSERT INTO grok_bot_routines(grant_id,credentials_ciphertext) VALUES($1,$2)",[f.owner.grantId,encryptSecret("{}",KEYRING.active)]);
  await beforeWorkspaceIsolation(f.database);
  assert.deepEqual(await migrate(f.database),["0161_mcp_event_workspace_isolation.sql"]);
  assert.equal((await f.database.query("SELECT relay_workspace_id FROM mcp_chat_event_subscriptions WHERE id=$1",[sub.id])).rows[0]!.relay_workspace_id,"fake-workspace");
  assert.equal((await f.database.query("SELECT relay_workspace_id FROM grok_bot_routines WHERE grant_id=$1",[f.owner.grantId])).rows[0]!.relay_workspace_id,"fake-workspace");
  const sent=await f.dm(DEFAULT_AGENT,"next message after plain upgrade");f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
  await f.worker.runOnce();assert.equal(f.callbacks.length,1);assert.equal(f.callbacks[0]!.data.messageId,sent.message.id);
  assert.deepEqual(await migrate(f.database),[],"a second migration pass changes no rows");
  const counts=async()=>({subscriptions:(await f.database.query("SELECT count(*)::int AS n FROM mcp_chat_event_subscriptions WHERE relay_workspace_id IS NOT NULL")).rows[0]!.n,
    routines:(await f.database.query("SELECT count(*)::int AS n FROM grok_bot_routines WHERE relay_workspace_id IS NOT NULL")).rows[0]!.n});
  assert.deepEqual(await counts(),{subscriptions:1,routines:1});
  const before=(await f.database.query("SELECT ctid::text,relay_workspace_id,relay_rebound_at FROM mcp_chat_event_subscriptions ORDER BY id")).rows;
  const routineBefore=(await f.database.query("SELECT ctid::text,relay_workspace_id,relay_rebound_at FROM grok_bot_routines ORDER BY grant_id")).rows;
  const seed=readFileSync(new URL("../migrations/0161_mcp_event_workspace_isolation.sql",import.meta.url),"utf8").split("-- BEGIN MATCHING INSTRUCTION SEED")[1]!.split("-- END MATCHING INSTRUCTION SEED")[0]!;
  await f.database.exec(seed);await f.database.exec(seed);
  assert.deepEqual((await f.database.query("SELECT ctid::text,relay_workspace_id,relay_rebound_at FROM mcp_chat_event_subscriptions ORDER BY id")).rows,before,"repeating seed rewrites zero callback rows");
  assert.deepEqual((await f.database.query("SELECT ctid::text,relay_workspace_id,relay_rebound_at FROM grok_bot_routines ORDER BY grant_id")).rows,routineBefore,"repeating seed rewrites zero routine rows");
});

test("workspace isolation first verified refresh of an unknown instruction does not turn intervening messages into history",async t=>{
  const f=await fixture(t);await f.subscribe("first-refresh");
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET relay_workspace_id=NULL WHERE grant_id=$1",[f.owner.grantId]);
  const sent=await f.dm(DEFAULT_AGENT,"before first known snapshot");f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
  f.advance(10_000);await f.subscribe("first-refresh");await f.worker.runOnce();
  assert.equal(f.callbacks.length,1);assert.equal(f.callbacks[0]!.data.messageId,sent.message.id);
  assert.equal((await f.database.query("SELECT relay_rebound_at FROM mcp_chat_event_subscriptions WHERE grant_id=$1",[f.owner.grantId])).rows[0]!.relay_rebound_at,null);
});

test("workspace isolation legacy originless queued message is closed and settled without inventing provenance",async t=>{
  const f=await fixture(t);const sub=await f.subscribe("legacy-queued");
  const sent=await f.dm(DEFAULT_AGENT,"queued before origin metadata");f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
  await f.tool("get_recent_events");const row=(await f.database.query<{event_id:string}>("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!;
  await beforeWorkspaceIsolation(f.database);await migrate(f.database);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET next_attempt_at=$2 WHERE event_id=$1",[row.event_id,new Date(+f.clock()+86_400_000)]);
  await f.worker.deliver();assert.equal(f.callbacks.length,0);await f.getUnavailable(row.event_id);
  const delivery=(await f.database.query("SELECT status,disposition,attempts FROM mcp_chat_event_deliveries WHERE event_id=$1",[row.event_id])).rows[0]!;
  assert.deepEqual(delivery,{status:"failed",disposition:"event_origin_unknown",attempts:0});
  const realm=(await f.database.query("SELECT relay_workspace_id FROM mcp_chat_events WHERE id=$1",[row.event_id])).rows[0]!.relay_workspace_id;
  assert.equal(realm,null);
  const renewed=await f.rpc("events/subscribe",{name:"relay.message",delivery:{url:"https://connectors.api.openai.com/legacy-queued",secret:WEBHOOK_SECRET}});
  assert.equal(renewed.cursor,"1","settled unknown historical rows do not hold the subscription cursor");
});

test("workspace isolation source-rebind race refuses journaling and History capture",async t=>{
 const f=await fixture(t);const agent="gpt-repo-history-peer-audit";
 await f.name("lead",agent);const {enrollment}=await f.tool("relay_events_status",{},"lead");
 const [b]=parseShepherds(JSON.stringify([{...enrollment,repo:"example/repo",repoId:"12",historySync:"messages"}]));f.shepherds.push(b!);
 await f.subscribe("history-peer-audit",{},"lead");
 await f.tool("answer_reply_question",{inboxId:b!.participantId,reply:true,audience:"own"},"lead");
 const sender=f.world.addAgent("history-old-realm-owner",{});
 await f.database.query(`INSERT INTO desktop_relay_identities(id,workspace_id,organization_id,user_id,relaycast_workspace_id,source_id,agent_name,agent_remote_id,address,token_ciphertext)
   VALUES($1,$2,$3,$4,'fake-workspace',$5,$6,$7,'test@desktop',$8)`,[randomUUID(),f.owner.workspaceId,f.owner.organizationId,f.owner.userId,randomUUID(),sender.name,sender.id,encryptSecret(sender.token,KEYRING.active)]);
 const body="original-A body captured after live binding becomes B";
 const sent=await f.dm(agent,body,sender.name);f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
 let changed=false;
 f.messaging.onRequest=async path=>{
   if(changed || path!=="/v1/deliveries")return;changed=true;
   f.messaging.relayWorkspaceId="history-race-B";
   await f.database.query("UPDATE workspaces SET relaycast_workspace_id='history-race-B' WHERE id=$1",[f.owner.workspaceId]);
   await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='history-race-B' WHERE workspace_id=$1",[f.owner.workspaceId]);
   await f.subscribe("history-peer-audit",{},"lead");
 };
 await f.worker.runOnce();assert.equal(changed,true);assert.equal(f.callbacks.length,0);
 const rows=(await f.database.query("SELECT event_id FROM shepherd_history_outbox WHERE identity_id=$1",[b!.identityId])).rows;
 assert.equal(rows.length,0,"A text must not enter History after the live source became B");
 assert.equal((await f.database.query("SELECT id FROM mcp_chat_events WHERE payload->'data'->>'messageId'=$1",[sent.message.id])).rows.length,0,"do not acknowledge or journal a source read that lost its binding");
});


for(const live of [null,"","different-workspace"]) test(`workspace isolation upgrade leaves disagreeing or unknown instructions unset: ${JSON.stringify(live)}`,async t=>{
  const f=await fixture(t);const sub=await f.subscribe("upgrade-untrusted");
  await f.database.query("INSERT INTO grok_bot_routines(grant_id,credentials_ciphertext) VALUES($1,$2)",[f.owner.grantId,encryptSecret("{}",KEYRING.active)]);
  await beforeWorkspaceIsolation(f.database);
  await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2,relaycast_api_key_ciphertext=CASE WHEN $2::text IS NULL THEN NULL ELSE relaycast_api_key_ciphertext END WHERE id=$1",[f.owner.workspaceId,live]);
  await migrate(f.database);
  assert.equal((await f.database.query("SELECT relay_workspace_id FROM mcp_chat_event_subscriptions WHERE id=$1",[sub.id])).rows[0]!.relay_workspace_id,null);
  assert.equal((await f.database.query("SELECT relay_workspace_id FROM grok_bot_routines WHERE grant_id=$1",[f.owner.grantId])).rows[0]!.relay_workspace_id,null);
  await f.worker.deliver();assert.equal(f.callbacks.length,0);
});



test("workspace isolation rebound report cannot bypass canonical event read",async t=>{
 const f=await fixture(t);const name="gpt-repo-peer-audit";
 await f.name("lead",name);await f.name("worker","peer-audit-worker");
 const {enrollment}=await f.tool("relay_events_status",{},"lead");
 f.shepherds.push(...parseShepherds(JSON.stringify([{...enrollment,repo:"example/repo",repoId:"12"}])));
 await f.subscribe("peer-audit",{},"lead");
 const owner=(await f.database.query<{agent_remote_id:string}>("SELECT agent_remote_id FROM hosted_relay_participants WHERE agent_name='peer-audit-worker'")).rows[0]!;
 const {task}=await f.tool("shepherd_ledger",{action:"create",workKey:"peer-audit",title:"Progress",source:"test",doneWhen:"Evidence",nextStep:"Verify",owner:{id:owner.agent_remote_id,name:"peer-audit-worker"}},"lead");
 const report={taskId:task.id,generation:1,sequence:1,status:"done",note:"report from original Relay realm"};
 await f.tool("send_relay_message",{to:name,text:JSON.stringify(report)},"worker");await f.worker.runOnce();
 const eventId=f.callbacks.find(c=>c.path==="/peer-audit" && !c.data.identityCheck)!.eventId;
 f.messaging.relayWorkspaceId="peer-audit-B";
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='peer-audit-B' WHERE id=$1",[f.owner.workspaceId]);
 await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='peer-audit-B' WHERE workspace_id=$1",[f.owner.workspaceId]);
 const read=await f.rpc("tools/call",{name:"get_event",arguments:{eventId}},"lead");assert.equal(read.isError,true);
 const applied=await f.rpc("tools/call",{name:"shepherd_report",arguments:{eventId}},"lead");
 assert.equal(applied.isError,true,JSON.stringify(applied));
 assert.equal((await f.tool("shepherd_ledger",{action:"get",taskId:task.id},"lead")).task.revision,task.revision);
 f.messaging.relayWorkspaceId="fake-workspace";
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
 await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id='fake-workspace' WHERE workspace_id=$1",[f.owner.workspaceId]);
 assert.equal((await f.tool("shepherd_report",{eventId},"lead")).state,"review","original fact reopens only when the connection returns");

});




for(const route of ["replacement","delete-old","create-in-B"] as const) test(`workspace isolation no replay of withheld message through ${route}`,async t=>{
 const f=await fixture(t);const old=await f.subscribe("old-move");const sent=await f.dm(DEFAULT_AGENT,"withheld original message");
 f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();await f.tool("get_recent_events");
 const id=(await f.database.query<{event_id:string}>("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[old.id])).rows[0]!.event_id;
 const move=async(realm:string)=>{f.messaging.relayWorkspaceId=realm;await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1",[f.owner.workspaceId,realm]);await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$2 WHERE workspace_id=$1",[f.owner.workspaceId,realm]);};
 await move("replay-B");await f.worker.deliver();f.advance(10_000);
 if(route==="create-in-B")await f.subscribe("replacement-move");
 await move("fake-workspace");f.advance(10_000);
 await f.rpc("events/subscribe",{name:"relay.message",cursor:"0",delivery:{url:"https://connectors.api.openai.com/replacement-move",secret:WEBHOOK_SECRET}});
 if(route==="delete-old")await f.unsubscribe(old.id);
 await f.worker.deliver();assert.equal(f.callbacks.length,0,"an older cursor cannot revive a withheld message for another callback");
 assert.equal((await f.get(id)).data.text,"withheld original message","own historical read remains open after return");
});

test("workspace isolation decision and durable mark use the same binding snapshot",async t=>{
 const f=await providerFixture(t);const sub=await f.sub("slack.message.created",{channelId:"D0123456789"},"atomic-move");
 await f.post(eventEnvelope(f.owner.workspaceId,{name:"slack.message.created",provider:"slack",sourceId:"atomic-move",fields:{channel:"D0123456789"}}));
 const id=(await f.database.query<{event_id:string}>("SELECT event_id FROM mcp_chat_event_deliveries WHERE subscription_id=$1",[sub.id])).rows[0]!.event_id;
 await f.database.query("UPDATE workspaces SET relaycast_workspace_id='atomic-B' WHERE id=$1",[f.owner.workspaceId]);
 const transact=f.database.transaction.bind(f.database);let returned=false;
 t.mock.method(f.database,"transaction",async(run:any)=>transact(tx=>run({...tx,query:async(sql:string,args:unknown[]=[])=>{
   const result=await tx.query(sql,args);
   if(!returned && sql.includes("AS subscribed")){
     returned=true;await tx.query("UPDATE workspaces SET relaycast_workspace_id='fake-workspace' WHERE id=$1",[f.owner.workspaceId]);
   }
   return result;
 }})));
 await f.worker.deliver();assert.equal(returned,true,"interleave return after the move-decision statement");assert.equal(f.callbacks.length,0);
 assert.ok((await f.database.query("SELECT withheld_after_move_at FROM mcp_chat_events WHERE id=$1",[id])).rows[0]!.withheld_after_move_at);
 assert.equal(await new ChatEvents(f.database,KEYRING,f.clock,true).getEvent(await f.connection(),null,"fake-workspace",id),null);
});

test("workspace isolation unread pre-move message cannot wake a new instruction after return",async t=>{
 const f=await fixture(t);await f.subscribe("original-unread");const sent=await f.dm(DEFAULT_AGENT,"unread before move");
 f.world.messages.get(sent.message.id)!.created_at=f.clock().toISOString();
 for(const realm of ["unread-B","fake-workspace"]){
   f.messaging.relayWorkspaceId=realm;await f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2 WHERE id=$1",[f.owner.workspaceId,realm]);
   await f.database.query("UPDATE hosted_relay_participants SET relaycast_workspace_id=$2 WHERE workspace_id=$1",[f.owner.workspaceId,realm]);
 }
 f.advance(10_000);await f.subscribe("replacement-unread");await f.worker.runOnce();assert.equal(f.callbacks.length,0);
 const id=(await f.database.query<{id:string}>("SELECT id FROM mcp_chat_events WHERE payload->'data'->>'messageId'=$1",[sent.message.id])).rows[0]!.id;
 assert.equal((await f.get(id)).data.text,"unread before move");
 f.advance(10_000);const fresh=await f.dm(DEFAULT_AGENT,"fresh after connection returned");f.world.messages.get(fresh.message.id)!.created_at=f.clock().toISOString();
 await f.worker.runOnce();assert.equal(f.callbacks.length,1);assert.equal(f.callbacks[0]!.data.messageId,fresh.message.id);
});


test("workspace isolation connection cutoff records actual moves and survives unknown intervals",async t=>{
 const f=await fixture(t);
 const move=(realm:string|null)=>f.database.query("UPDATE workspaces SET relaycast_workspace_id=$2,relaycast_api_key_ciphertext=CASE WHEN $2::text IS NULL THEN NULL ELSE $3 END WHERE id=$1",[f.owner.workspaceId,realm,encryptSecret("rk_fake",KEYRING.active)]);
 const state=async()=>(await f.database.query<{mcp_relay_last_workspace_id:string|null;mcp_relay_wake_after:Date|null}>("SELECT mcp_relay_last_workspace_id,mcp_relay_wake_after FROM workspaces WHERE id=$1",[f.owner.workspaceId])).rows[0]!;
 await move(null);await move("fake-workspace");assert.equal((await state()).mcp_relay_wake_after,null,"a transient unknown binding is not a move");
 await move("");await move("cutoff-B");const left=await state();assert.equal(left.mcp_relay_last_workspace_id,"cutoff-B");assert.ok(left.mcp_relay_wake_after);
 await move(null);await move("fake-workspace");const back=await state();assert.equal(back.mcp_relay_last_workspace_id,"fake-workspace");assert.ok(+new Date(back.mcp_relay_wake_after!)>=+new Date(left.mcp_relay_wake_after!));
});

async function trialFixture(t:test.TestContext, expired=false) {
  const f = await reportFixture(t,{workKey:"assignment-trial:other"});
  const parentId = (await f.deliver("Trial worker ready")).reply.reply_to;
  const worker = {id:f.peer.id,name:"test-peer"};
  const create = {action:"create", workKey:"assignment-trial:one", owner:worker,
    title:"Synthetic assignment trial", source:"request", doneWhen:"Check independent evidence", nextStep:"Verify"};
  const task = await f.ledger(create);
  const start = Math.floor(f.clock().getTime()/1000)*1000 - (expired ? 120000 : 30000);
  const trial = {taskId:task.id,parentId,startsAt:new Date(start).toISOString(),expiresAt:new Date(start+(expired ? 60000 : 600000)).toISOString()};
  Object.assign(f.binding,{writerEpoch:"1",assignmentWorkers:[worker],assignmentTrial:trial});
  await installTestWriter(f.database,f.binding);
  const send = {action:"send",taskId:task.id,revision:task.revision,parentId};
  return {...f,trial,create,task,send,workerPin:worker,
    current:()=>f.ledger({action:"get",taskId:task.id}),
    replies:()=>[...f.world.messages.values()].filter(m=>m.agent_id===f.binding.agentId && m.thread_id===parentId)};
}

test("assignment trial pins a single synthetic task and accepts only the verified ACK",async t=>{
  const f=await trialFixture(t);
  const before=await f.read();
  await f.deny("work","shepherd_assign",{...f.send,taskId:f.taskId,revision:before.revision});
  await f.deny("work","shepherd_assign",{...f.send,parentId:"999"});
  await f.deny("work","shepherd_ledger",{...f.create,workKey:"another"});
  await f.deny("work","shepherd_ledger",{action:"close",taskId:f.taskId,revision:before.revision,outcome:"done",note:"Verify",evidence:["test"]});
  assert.equal(f.replies().length,0);
  const close={action:"close",taskId:f.task.id,outcome:"done",note:"Verified",evidence:["test"]};
  await f.deny("work","shepherd_ledger",{...close,revision:f.task.revision});
  const sent=await f.tool("shepherd_assign",f.send,"work");
  assert.equal(sent.state,"sent");
  assert.equal(f.replies().length,1);
  const text=f.replies()[0]!.text;
  assert.doesNotMatch(text,/Check independent evidence|Verify/);
  const ack=JSON.parse(text.split("\n").at(-1)!);
  assert.deepEqual(ack,{taskId:f.task.id,generation:1,sequence:1,status:"done",note:"Acknowledged"});
  await f.deliver(JSON.stringify({...ack,note:"wrong"}),true,f.trial.parentId);
  assert.equal((await f.current()).details.sequence,0);
  await f.deliver(JSON.stringify(ack),true,f.trial.parentId);
  assert.equal((await f.current()).state,"review");
  await f.deny("work","shepherd_assign",{...f.send,revision:(await f.current()).revision});
  f.advance(20*60000);
  await new ShepherdReconciler(f.database,f.shepherds,undefined,f.worker.options).runOnce(f.clock());
  assert.equal(f.replies().length,1);
  assert.deepEqual(await f.read(),before);
  await f.ledger({...close,revision:(await f.current()).revision});
  assert.equal((await f.current()).next_check_at,null);
});

test("assignment trial refuses expired sends and cannot be dropped from the installed writer",async t=>{
  const f=await trialFixture(t,true);
  await f.deny("work","shepherd_assign",f.send);
  delete f.binding.assignmentTrial;
  await f.deny("work","shepherd_assign",f.send);
  assert.equal(f.replies().length,0);
});

test("assignment trial retains read-only receipt recovery past expiry and freeze",async t=>{
  const f=await trialFixture(t);
  const path="/v1/messages/"+f.trial.parentId+"/replies";
  f.world.failNext("POST",path,503,{after:true});
  const result=await f.requestRpc("tools/call",{name:"shepherd_assign",arguments:f.send},"work");
  assert.equal(result.result.structuredContent.error,"assignment_uncertain");
  await freezeWriter(f.database,{binding:f.binding,epoch:"1"});
  f.advance(11*60_000);
  await new ShepherdReconciler(f.database,f.shepherds,undefined,f.worker.options).runOnce(f.clock());
  assert.equal((await f.current()).details.dispatch.receipt,f.replies()[0]!.id);
  assert.equal(f.world.bodies.filter(b=>b.method==="POST" && b.path===path).length,1);
});

test("assignment trial needs a bounded window, one worker, staging intake and disabled wake replies",async t=>{
  const f=await trialFixture(t);
  const env={SELFHOST_ENVIRONMENT:"staging",SELFHOST_MCP_EVENTS:"on",SELFHOST_REPO_SHEPHERDS:JSON.stringify([f.binding]),
    SELFHOST_SHEPHERD_CI_INTAKE_WORKSPACE:f.binding.workspaceId};
  const load=(change={})=>loadMcpOAuthConfig({...env,...change},()=>undefined);
  assert.deepEqual(load().shepherds?.[0]?.assignmentTrial,f.trial);
  for(const change of [{SELFHOST_ENVIRONMENT:"production"},{SELFHOST_SHEPHERD_CI_INTAKE_WORKSPACE:randomUUID()},
    {SELFHOST_SHEPHERD_WRITER_REPLY_WORKSPACE:f.binding.workspaceId}])assert.throws(()=>load(change));
  const test=(change:object)=>parseShepherds(JSON.stringify([{...f.binding,...change}]));
  assert.throws(()=>test({assignmentWorkers:undefined}));
  assert.throws(()=>test({assignmentWorkers:[f.workerPin,{id:"extra",name:"extra"}]}));
  for(const patch of [{startsAt:f.trial.expiresAt},{parentId:"bad"},{taskId:"bad"},
    {expiresAt:new Date(Date.parse(f.trial.startsAt)+7201000).toISOString()}])
    assert.throws(()=>test({assignmentTrial:{...f.trial,...patch}}));
});

test("assignment trial rolls back when the grant clock still precedes the database deadline",async t=>{
  const f=await trialFixture(t,true);
  // Simulate the stale timestamp sampled before waiting for the ledger lock.
  f.advance(-90000);
  assert.ok(f.clock().getTime() < Date.parse(f.trial.expiresAt));
  const before=await f.current();
  await f.deny("work","shepherd_assign",f.send);
  assert.deepEqual(await f.current(),before);
  assert.equal(f.replies().length,0);
  const pending=await f.database.query("SELECT state FROM shepherd_effects WHERE task_id=$1",[f.task.id]);
  assert.deepEqual(pending.rows,[]);
});
