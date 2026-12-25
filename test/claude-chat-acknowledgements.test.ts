import { createRelaycastClient } from "../src/messaging/relaycast.js";
import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { acknowledgeClaudeDelivery, repairClaudeAcknowledgements } from "../src/messaging/claude-chat-acknowledgements.js";
import type { ClaudeDeliveryScope } from "../src/messaging/claude-chat-delivery-attempts.js";

test("an ordinary 200ms ACK completes within the repair network budget", async () => {
  let marked = false;
  assert.equal(await acknowledgeClaudeDelivery({ send: async () => { await delay(200); },
    mark: async () => { marked = true; } }), true);
  assert.equal(marked, true);
});

test("the ACK network deadline does not time out a subsequent durable receipt write", async () => {
  let marked = false;
  assert.equal(await acknowledgeClaudeDelivery({ timeoutMs: 20, send: async () => {},
    mark: async () => { await delay(60); marked = true; } }), true);
  assert.equal(marked, true);
});

function missingDelivery(status: number, code: string) {
  return createRelaycastClient({
    internalOrigin: "https://relay.test",
    fetchImpl: async () => Response.json({ ok: false, error: { code } }, { status }),
  });
}

test("only a Relaycast delivery_not_found ACK confirms absence", async () => {
  for (const [status, code, expected] of [
    [404, "delivery_not_found", true],
    [404, "route_not_found", false],
    [410, "delivery_not_found", false],
    [503, "delivery_not_found", false],
  ] as const) {
    let marks = 0;
    const client = missingDelivery(status, code);
    const result = await acknowledgeClaudeDelivery({
      send: signal => client.acknowledgeDelivery("fixture", "123", signal),
      mark: async () => { marks++; },
    });
    assert.equal(result, expected, String(status) + " " + code);
    assert.equal(marks, expected ? 1 : 0);
  }
});

test("unclassified failures stay pending and a hung sender cannot hold the caller", async () => {
  for (const status of [404, 410, 401, 403, 409, 500, 503]) {
    let marks = 0;
    const result = await acknowledgeClaudeDelivery({
      send: async () => { throw Object.assign(new Error("fixture"), { status }); },
      mark: async () => { marks++; },
    });
    assert.equal(result, false);
    assert.equal(marks, 0);
  }
  let signal:AbortSignal|undefined;
  const started=Date.now();
  assert.equal(await acknowledgeClaudeDelivery({timeoutMs:20,send:s=>{signal=s;return new Promise(()=>{});},mark:async()=>{throw new Error("must not mark");}}),false);
  assert.ok(Date.now()-started<1000);assert.equal(signal?.aborted,true);
});

test("ACK repair has a hard request budget and never exceeds four attempts", async () => {
  let sends=0,marks=0;
  const scope={} as ClaudeDeliveryScope;
  const started=Date.now();
  await repairClaudeAcknowledgements({scope,observe:()=>{},attempts:{
    pendingAcknowledgements:async()=>Array.from({length:100},(_,i)=>({message_id:String(i),delivery_id:String(i)})),
    acknowledged:async()=>{marks++;},
  },send:async()=>{sends++;await new Promise(()=>{});}});
  assert.ok(Date.now()-started<1500);assert.ok(sends>0&&sends<=4);assert.equal(marks,0);
});

test("ACK repair records each completed receipt and observations cannot fail it", async () => {
  const marked:string[]=[];
  await repairClaudeAcknowledgements({scope:{} as ClaudeDeliveryScope,observe:()=>{throw new Error("sink");},attempts:{
    pendingAcknowledgements:async()=>[{message_id:"1",delivery_id:"gone"},{message_id:"2",delivery_id:"ok"},{message_id:"3",delivery_id:"retry"}],
    acknowledged:async(s,id)=>{marked.push(s.messageId+":"+id);},
  },send:async id=>{if(id==="gone")return missingDelivery(404, "delivery_not_found").acknowledgeDelivery("fixture", id);if(id==="retry")throw new Error("temporary");}});
  assert.deepEqual(marked,["1:gone","2:ok"]);
});
