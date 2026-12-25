import { createRelaycastClient } from "../src/messaging/relaycast.js";
import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { acknowledgeClaudeDelivery, repairClaudeAcknowledgements } from "../src/messaging/claude-chat-acknowledgements.js";
import type { ClaudeDeliveryScope } from "../src/messaging/claude-chat-delivery-attempts.js";

function reserveRows(rows: Array<{ message_id: string; delivery_id: string }>) {
  const queue=rows.map(row=>({...row,ack_attempts:0,reservation_at:"2026-12-25 00:00:00+00"}));
  return {pendingAcknowledgements:async()=>{const row=queue.shift();return row?[row]:[];},
    acknowledgementAttempted:async()=>true};
}

test("an ordinary 200ms ACK completes within the repair network budget", async () => {
  let marked = false;
  assert.equal(await acknowledgeClaudeDelivery({ send: async () => { await delay(200); },
    mark: async () => { marked = true; return true; } }), "acknowledged");
  assert.equal(marked, true);
});

test("the ACK network deadline does not time out a subsequent durable receipt write", async () => {
  let marked = false;
  assert.equal(await acknowledgeClaudeDelivery({ timeoutMs: 20, send: async () => {},
    mark: async () => { await delay(60); marked = true; return true; } }), "acknowledged");
  assert.equal(marked, true);
});

function missingDelivery(status: number, code: string) {
  return createRelaycastClient({
    internalOrigin: "https://relay.test",
    fetchImpl: async () => Response.json({ ok: false, error: { code } }, { status }),
  });
}

test("an exact delivery_not_found is recorded as unavailable, never ACK success", async () => {
  for (const [status, code, expected] of [
    [404, "delivery_not_found", "unavailable"],
    [404, "route_not_found", "pending"],
    [410, "delivery_not_found", "pending"],
    [503, "delivery_not_found", "pending"],
  ] as const) {
    const marks:string[] = [];
    const client = missingDelivery(status, code);
    const result = await acknowledgeClaudeDelivery({
      send: signal => client.acknowledgeDelivery("fixture", "123", signal),
      mark: async outcome => { marks.push(outcome); return true; },
    });
    assert.equal(result, expected, String(status) + " " + code);
    assert.deepEqual(marks, expected==="pending"?[]:[expected]);
  }
});

test("unclassified failures stay pending and a hung sender cannot hold the caller", async () => {
  for (const status of [404, 410, 401, 403, 409, 500, 503]) {
    let marks = 0;
    const result = await acknowledgeClaudeDelivery({
      send: async () => { throw Object.assign(new Error("fixture"), { status }); },
      mark: async () => { marks++; return true; },
    });
    assert.equal(result, "pending");
    assert.equal(marks, 0);
  }
  let signal:AbortSignal|undefined;
  const started=Date.now();
  assert.equal(await acknowledgeClaudeDelivery({timeoutMs:20,send:s=>{signal=s;return new Promise(()=>{});},mark:async()=>{throw new Error("must not mark");}}),"pending");
  assert.ok(Date.now()-started<1000);assert.equal(signal?.aborted,true);
});

test("unknown outcomes, other operations and lookalike errors cannot prove unavailability",async()=>{
  for(const variant of ["unknown","operation","lookalike"]){
    const typed=await missingDelivery(404,"delivery_not_found").acknowledgeDelivery("fixture","gone").catch(error=>error);
    const error=variant==="lookalike"?Object.assign(new Error("lookalike"),{status:404,code:"delivery_not_found",operation:typed.operation,outcomeUnknown:false}):
      Object.assign(typed,variant==="unknown"?{outcomeUnknown:true}:{operation:"unknown"});
    assert.equal(await acknowledgeClaudeDelivery({send:async()=>{throw error;},mark:async()=>{throw new Error("Must not record terminal ACK outcome");}}),"pending");
  }
});

test("ACK repair has a hard request budget and never exceeds four attempts", async () => {
  let sends=0,marks=0;
  const scope={} as ClaudeDeliveryScope;
  const started=Date.now();
  await repairClaudeAcknowledgements({scope,observe:()=>{},attempts:{
    ...reserveRows(Array.from({length:100},(_,i)=>({message_id:String(i),delivery_id:String(i)}))),
    acknowledged:async()=>{marks++;return true;},
    unavailable:async()=>{throw new Error("No definitive lookup miss");},
  },send:async()=>{sends++;await new Promise(()=>{});}});
  assert.ok(Date.now()-started<1500);assert.ok(sends>0&&sends<=4);assert.equal(marks,0);
});

test("ACK repair records each completed receipt and observations cannot fail it", async () => {
  const marked:string[]=[];
  await repairClaudeAcknowledgements({scope:{} as ClaudeDeliveryScope,observe:()=>{throw new Error("sink");},attempts:{
    ...reserveRows([{message_id:"1",delivery_id:"gone"},{message_id:"2",delivery_id:"ok"},{message_id:"3",delivery_id:"retry"}]),
    acknowledged:async(s,id)=>{marked.push(s.messageId+":"+id);return true;},
    unavailable:async(s,id)=>{marked.push("unavailable:"+s.messageId+":"+id);return true;},
  },send:async id=>{if(id==="gone")return missingDelivery(404, "delivery_not_found").acknowledgeDelivery("fixture", id);if(id==="retry")throw new Error("temporary");}});
  assert.deepEqual(marked,["unavailable:1:gone","2:ok"]);
});

test("an unavailable ACK is never counted as repaired",async()=>{
  const events:Array<[string,number|undefined]>=[];
  await repairClaudeAcknowledgements({scope:{} as ClaudeDeliveryScope,observe:(event,count)=>events.push([event,count]),attempts:{
    ...reserveRows([{message_id:"1",delivery_id:"gone"}]),
    acknowledged:async()=>{throw new Error("Must not record ACK success");},unavailable:async()=>true,
  },send:()=>missingDelivery(404,"delivery_not_found").acknowledgeDelivery("fixture","gone")});
  assert.deepEqual(events,[["ack_unavailable",1]]);
});

test("a losing ACK writer is unchanged and cannot count a repair",async()=>{
  const events:string[]=[];
  assert.equal(await acknowledgeClaudeDelivery({send:async()=>{},mark:async()=>false}),"unchanged");
  await repairClaudeAcknowledgements({scope:{} as ClaudeDeliveryScope,observe:event=>events.push(event),attempts:{
    ...reserveRows([{message_id:"1",delivery_id:"race"}]),acknowledged:async()=>false,unavailable:async()=>false,
  },send:async()=>{}});
  assert.deepEqual(events,[]);
});


test("a hanging ACK charges only the row actually sent",async()=>{
  const rows=Array.from({length:4},(_,i)=>({message_id:String(i+1),delivery_id:String(i+1)}));
  const sent:string[]=[],charged:string[]=[];const reserve=reserveRows(rows);
  await repairClaudeAcknowledgements({scope:{} as ClaudeDeliveryScope,observe:()=>{},attempts:{...reserve,
    acknowledgementAttempted:async(scope,row)=>{assert.equal(scope.messageId,row.message_id);charged.push(row.message_id);return true;},
    acknowledged:async()=>{throw new Error("No confirmed ACK");},unavailable:async()=>{throw new Error("No scoped miss");},
  },send:async id=>{sent.push(id);await new Promise(()=>{});}});
  assert.deepEqual(sent,["1"]);assert.deepEqual(charged,["1"]);
  assert.deepEqual((await reserve.pendingAcknowledgements()).map(r=>r.message_id),["2"]);
});

test("a reservation completing after the request budget never charges or sends",async()=>{
  let release!:(rows:Awaited<ReturnType<ReturnType<typeof reserveRows>["pendingAcknowledgements"]>>)=>void;
  let sent=0,charged=0;const reserved=new Promise<Awaited<ReturnType<ReturnType<typeof reserveRows>["pendingAcknowledgements"]>>>(resolve=>{release=resolve;});
  await repairClaudeAcknowledgements({scope:{} as ClaudeDeliveryScope,observe:()=>{},attempts:{
    pendingAcknowledgements:()=>reserved,acknowledgementAttempted:async()=>{charged++;return true;},
    acknowledged:async()=>true,unavailable:async()=>true,
  },send:async()=>{sent++;}});
  release([{message_id:"1",delivery_id:"1",ack_attempts:0,reservation_at:"2026-12-25 00:00:00+00"}]);
  await delay(5);assert.equal(sent,0);assert.equal(charged,0);
});

test("an ACK is not started without a full network timeout remaining",async()=>{
  let sent=0,charged=0;
  await repairClaudeAcknowledgements({scope:{} as ClaudeDeliveryScope,observe:()=>{},attempts:{
    pendingAcknowledgements:async()=>{await delay(200);return [{message_id:"1",delivery_id:"1",ack_attempts:0,reservation_at:"2026-12-25 00:00:00+00"}];},
    acknowledgementAttempted:async()=>{charged++;return true;},acknowledged:async()=>true,unavailable:async()=>true,
  },send:async()=>{sent++;}});
  assert.equal(sent,0);assert.equal(charged,0);
});

test("fast catch-up sends at most four and leaves later rows unreserved",async()=>{
  let sent=0,charged=0;const reserve=reserveRows(Array.from({length:5},(_,i)=>({message_id:String(i),delivery_id:String(i)})));
  await repairClaudeAcknowledgements({scope:{} as ClaudeDeliveryScope,observe:()=>{},attempts:{...reserve,
    acknowledgementAttempted:async()=>{charged++;return true;},acknowledged:async()=>true,unavailable:async()=>true,
  },send:async()=>{sent++;}});
  assert.equal(sent,4);assert.equal(charged,4);
  assert.deepEqual((await reserve.pendingAcknowledgements()).map(r=>r.message_id),["4"]);
});
