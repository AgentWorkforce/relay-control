import { recoverWakeReceipt } from "../src/shepherd/wake-receipt.js";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { loadMcpOAuthConfig } from "../src/mcp/oauth/config.js";
import { chatSessionHash } from "../src/mcp/chatgpt-events/protocol.js";
import { freezeWriter, advanceWriter, requireDispatchWriter } from "../src/shepherd/effect-fence.js";
import { installTestWriter } from "./support/shepherd-writer-functions.js";
import { rotatingWakeFixture, shepherdFixture } from "./chatgpt-events.fixture.js";

// Real GET /v1/deliveries puts the conversation on the message only.
function nestedInbox(f: Awaited<ReturnType<typeof shepherdFixture>>) {
  const handle=f.world.handle;
  f.world.handle=async (...args)=>{
    const response=await handle(...args);
    if (args[1]==="/v1/deliveries" && response?.status===200) {
      const {data}=response.body as {data:{conversation_id?:string|null}[]};
      for (const delivery of data) delete delivery.conversation_id;
    }
    return response;
  };
}

test("only pinned observer DMs retain the nested conversation for a later writer", async t=>{
  const f=await shepherdFixture(t);
  nestedInbox(f);
  const deliver=async (text:string)=>{
    f.advance();
    await f.dm(f.agent,text);
    await f.worker.runOnce();
    const row=(await f.database.query<{payload:{data:{conversationId:string|null;messageId:string}}}>(
      "SELECT payload FROM mcp_chat_events WHERE participant_id=$1 AND payload#>>'{data,text}'=$2",
      [f.binding.participantId,text])).rows[0]!;
    const source=f.world.messages.get(row.payload.data.messageId)!.conversation_id;
    assert.ok(source);
    return {source,stored:row.payload.data.conversationId};
  };
  assert.equal((await deliver("unscoped")).stored,null);
  f.binding.wakeSubscriptionIds=[f.subscription.id];
  const observer=await deliver("queued");
  assert.equal(observer.stored,observer.source);
  assert.equal((await deliver('{"taskId":"test","generation":1,"sequence":2}')).stored,null);
});

async function setup(t: test.TestContext, app = false) {
  const repo = app ? "relay-app" : "relay-control";
  const f = await rotatingWakeFixture(t, undefined, "gpt-repo-" + repo + "-shepherd");
  nestedInbox(f);
  const b = f.binding;
  b.repo = "AgentWorkforce/" + repo;
  b.repoId = app ? "1455893451" : "1450141592";
  b.workflow = app ? "branches" : "pulls";
  b.mode = "lead";
  b.writerEpoch = "1";
  if (app) {
    b.wakeOnlyIdentityId = randomUUID();
    await f.database.query(`INSERT INTO mcp_chat_identities (id, grant_id, session_hash, participant_id, created_at, last_seen_at)
      SELECT $1, grant_id, $2, participant_id, now(), now() FROM mcp_chat_identities WHERE id=$3`,
      [b.wakeOnlyIdentityId,chatSessionHash({_meta:{"openai/session":"secondary"}},new Headers()),b.identityId]);
  }
  const raw = JSON.stringify([b]);
  const config = (enable?: string, environment = "staging", bindings = raw) =>
    loadMcpOAuthConfig({ SELFHOST_ENVIRONMENT: environment, SELFHOST_MCP_EVENTS: "on",
      SELFHOST_SHEPHERD_CI_INTAKE_WORKSPACE: b.workspaceId, SELFHOST_SHEPHERD_WRITER_REPLY_WORKSPACE: enable,
      SELFHOST_REPO_SHEPHERDS: bindings }, () => undefined).shepherds![0]!;
  assert.equal(config().stagingWriterReplies, undefined);
  assert.equal(config(randomUUID()).stagingWriterReplies, undefined);
  assert.equal(config(b.workspaceId,"production").stagingWriterReplies, undefined);
  assert.equal(config(b.workspaceId,"staging",JSON.stringify([{...b,repoId:"123"}])).stagingWriterReplies,undefined);
  assert.throws(()=>config(b.workspaceId,"staging",JSON.stringify([{...b,stagingWriterReplies:true}])));
  const before = await f.deliver("read only");
  Object.assign(b,config(b.workspaceId));
  assert.equal(b.stagingWriterReplies,true);
  await installTestWriter(f.database,b);
  await f.deny("work","get_event",{eventId:before.alias});
  const receipts = async () => (await f.database.query("SELECT event_id,receipt_id FROM shepherd_dispatch.wake_replies")).rows;
  return {...f,receipts,writer:{binding:b,epoch:"1"}};
}

for (const session of ["work","secondary","rotating"]) test("writer replies only to its verified wake once: "+session, async t=>{
  const f=await setup(t,session==="secondary");
  const {alias,reply,canonical}=await f.deliver("status?");
  const event=await f.get(alias,session);
  const conversation=f.world.messages.get(reply.reply_to!)!.conversation_id;
  assert.ok(conversation);
  assert.equal(event.data.conversationId,conversation);
  assert.equal(event.trustedSender,true);
  assert.equal(event.replyMode,"answer");
  const input={...reply,automatic_event_id:event.eventId};
  await f.deny(session,"send_relay_message",{as:f.agent,to:reply.to,text:"manual"});
  await f.deny(session,"send_relay_message",{...input,reply_to:"123"});
  await f.deny(session==="work"?"other":"work","send_relay_message",input);
  assert.deepEqual(await f.receipts(),[]);
  const sent=await f.tool("send_relay_message",input,session);
  assert.deepEqual(await f.receipts(),[{event_id:canonical,receipt_id:"relay-reply:"+sent.message_id}]);
  await f.deny(session,"send_relay_message",input);
  assert.equal((await f.database.query("SELECT wake_reply_message_id FROM mcp_chat_events WHERE id=$1",[canonical])).rows[0]?.wake_reply_message_id,sent.message_id);
});

for (const cause of ["missing","conflicting"]) test("verified DM stays notes-only with "+cause+" conversation IDs", async t=>{
  const f=await setup(t);
  const handle=f.world.handle;
  f.world.handle=async (...args)=>{
    const response=await handle(...args);
    if (args[1]==="/v1/deliveries" && response?.status===200) {
      const {data}=response.body as {data:{conversation_id?:string;message:{conversation_id?:string|null}}[]};
      for (const delivery of data) {
        if (cause==="missing") delete delivery.message.conversation_id;
        else delivery.conversation_id="other-conversation";
      }
    }
    return response;
  };
  const {alias,reply}=await f.deliver(cause+" conversation");
  const event=await f.get(alias,"rotating");
  assert.equal(event.data.conversationId,null);
  assert.equal(event.replyMode,"notes-only");
  await f.deny("rotating","send_relay_message",{...reply,automatic_event_id:event.eventId});
  assert.deepEqual(await f.receipts(),[]);
});

test("freeze after a read prevents both the reservation and the external send",async t=>{
  const f=await setup(t);
  const {alias,reply}=await f.deliver("status?");
  const event=await f.get(alias,"work");
  await f.database.transaction(tx=>requireDispatchWriter(tx,f.binding));
  await assert.rejects(f.database.transaction(tx=>requireDispatchWriter(tx,{...f.binding,stagingWriterReplies:undefined})),
    /writer_fenced/);
  await freezeWriter(f.database,f.writer);
  const before=f.world.messages.size;
  await f.deny("work","send_relay_message",{...reply,automatic_event_id:event.eventId});
  assert.equal(f.world.messages.size,before);
  assert.deepEqual(await f.receipts(),[]);
});

for (const expired of [false,true]) test("operator recovers an independently verified reply without resend, expired journal="+expired,async t=>{
  const f=await setup(t);
  const {alias,reply,canonical}=await f.deliver("status?");
  const event=await f.get(alias,"work");
  await f.database.exec(`CREATE FUNCTION fail_reply_record() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN RAISE EXCEPTION 'simulated receipt failure'; END $$;
    CREATE TRIGGER fail_record BEFORE UPDATE OF wake_reply_message_id ON mcp_chat_events
    FOR EACH ROW EXECUTE FUNCTION fail_reply_record()`);
  const before=f.world.messages.size;
  const input={...reply,automatic_event_id:event.eventId};
  await f.deny("work","send_relay_message",input);
  await f.deny("work","send_relay_message",input);
  assert.equal(f.world.messages.size,before+1);
  assert.deepEqual(await f.receipts(),[{event_id:canonical,receipt_id:null}]);
  f.advance(3600000);
  await f.database.exec("DROP TRIGGER fail_record ON mcp_chat_events");
  const sent=[...f.world.messages.values()].find(m=>m.agent_name===f.agent)!;
  const proof={event:canonical,subscription:f.subscription.id,conversation:event.data.conversationId,
    peerId:event.data.senderAgentId,peerName:event.data.from,parent:event.data.messageId,receipt:sent.id};
  const recover=()=>recoverWakeReceipt(f.database,f.worker.options,f.binding,proof);
  await assert.rejects(recover,/wake_receipt_unverified/);
  await freezeWriter(f.database,f.writer);
  await assert.rejects(advanceWriter(f.database,f.writer,f.binding),/unresolved_effect/);
  if(expired) await f.database.query("DELETE FROM mcp_chat_events WHERE id=$1",[canonical]);
  sent.text="different text";
  await assert.rejects(recover,/writer_fenced/);
  sent.text=input.text;
  // Keep the displayed sender and exact text intact. Neither proves the
  // remote sender identity or that this receipt belongs to the original DM.
  const {agent_id,thread_id}=sent;
  assert.equal(thread_id,proof.parent);
  sent.agent_id=proof.peerId;
  await assert.rejects(recover,/wake_receipt_unverified/);
  sent.agent_id=agent_id;
  sent.thread_id=null;
  await assert.rejects(recover,/wake_receipt_unverified/);
  sent.thread_id=thread_id;
  assert.deepEqual(await f.receipts(),[{event_id:canonical,receipt_id:null}]);
  assert.deepEqual(await recover(),{journal:expired?"expired":"recorded"});
  assert.deepEqual(await f.receipts(),[{event_id:canonical,receipt_id:"relay-reply:"+sent.id}]);
  const journal=await f.database.query("SELECT wake_reply_message_id FROM mcp_chat_events WHERE id=$1",[canonical]);
  assert.deepEqual(journal.rows,expired?[]:[{wake_reply_message_id:sent.id}]);
  await assert.rejects(recover);
  assert.equal(f.world.messages.size,before+1);
  assert.equal(await advanceWriter(f.database,f.writer,f.binding),"2");
});

test("writer never replies to worker reports, reply chains, private drafts or unverified senders",async t=>{
  const f=await setup(t);
  const root=await f.deliver("hello");
  for(const incoming of [
    await f.deliver('{"taskId":"test","generation":1,"sequence":2}'),
    await f.deliver("thread",true,root.reply.reply_to),
    await f.deliver("outside",false),
  ]){
    const event=await f.get(incoming.alias,"work");
    assert.equal(event.trustedSender,false);
    await f.deny("work","send_relay_message",{...incoming.reply,automatic_event_id:event.eventId});
  }
  const {waitingQuestion}=await import("./support/draft-request.js");
  const inbox=f.world.addAgent("assistant-inbox-1",{});
  const waiting=await waitingQuestion(f.database,f.owner,{provider:"dot",bindingId:f.binding.identityId,
    agentRemoteId:inbox.id,relaycastWorkspaceId:"fake-workspace"});
  const question=await waiting.ask();
  f.advance();
  await f.dm(f.agent,question.text,"assistant-inbox-1");
  await f.worker.runOnce();
  const draft=await f.get(f.callbacks.filter(row=>row.data.messageId).at(-1)!.eventId,"work");
  assert.equal(draft.replyMode,"notes-only");
  await f.deny("work","send_relay_message",{automatic_event_id:draft.eventId,as:f.agent,to:draft.data.from,
    reply_to:draft.data.messageId,text:"draft"});
  assert.deepEqual(await f.receipts(),[]);
});

test("wrong parent sender stops before reserve and altered reply text leaves the writer on hold",async t=>{
  const f=await setup(t);
  const {alias,canonical,reply}=await f.deliver("verify");
  const event=await f.get(alias,"work");
  const input={...reply,automatic_event_id:event.eventId};
  const root=f.world.messages.get(reply.reply_to!)!;
  const sender=root.agent_id;
  root.agent_id="different";
  await f.deny("work","send_relay_message",input);
  assert.deepEqual(await f.receipts(),[]);
  root.agent_id=sender;
  root.thread_id="123";
  await f.deny("work","send_relay_message",input);
  root.thread_id=null;
  await f.database.query("UPDATE mcp_chat_events SET payload=jsonb_set(payload,'{data,conversationId}',to_jsonb($2::text)) WHERE id=$1",
    [canonical,"different-conversation"]);
  await f.deny("work","send_relay_message",input);
  await f.database.query("UPDATE mcp_chat_events SET payload=jsonb_set(payload,'{data,conversationId}',to_jsonb($2::text)) WHERE id=$1",
    [canonical,event.data.conversationId]);
  assert.deepEqual(await f.receipts(),[]);
  let sends=0;
  f.messaging.onRequest=async path=>{
    if(path.endsWith("/replies")) sends++;
    const sent=[...f.world.messages.values()].find(row=>row.agent_name===f.agent);
    if(sent) sent.text="changed";
  };
  await f.deny("work","send_relay_message",input);
  await f.deny("work","send_relay_message",input);
  assert.equal(sends,1);
  assert.deepEqual(await f.receipts(),[{event_id:canonical,receipt_id:null}]);
});

test("the primary can revoke consent after redemption, but no writer session can enable it",async t=>{
  const f=await setup(t,true);
  const {alias,reply}=await f.deliver("verify");
  const event=await f.get(alias,"secondary");
  assert.equal(event.replyMode,"answer");
  const revoke={inboxId:f.binding.participantId,reply:false};
  await f.deny("secondary","answer_reply_question",revoke);
  await f.deny("work","answer_reply_question",{...revoke,inboxId:randomUUID()});
  const result=await f.tool("answer_reply_question",revoke,"work");
  assert.equal(result.replyMode,"notes-only");
  await f.deny("work","answer_reply_question",{...revoke,reply:true,audience:"workspace"});
  await f.deny("work","answer_reply_question",{...revoke,reply:true});
  await f.deny("secondary","send_relay_message",{...reply,automatic_event_id:event.eventId});
  assert.deepEqual(await f.receipts(),[]);
  assert.equal((await f.get((await f.deliver("again")).alias,"work")).replyMode,"notes-only");
});
