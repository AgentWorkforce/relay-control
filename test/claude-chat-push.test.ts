import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { WebSocketServer } from "ws";
import { openClaudeChatNodeSocket, RefusedClaudeChatNodeCredential } from "../src/messaging/claude-chat-node-socket.js";
import { openDirectWake } from "../src/messaging/claude-chat-direct-wake.js";
import { listen, close } from "./support/harness.js";
import { createRelaycastClient } from "../src/messaging/relaycast.js";

test("native socket error events reject with Error during registration and after ready",async()=>{
  for(const registered of [false,true]){
    let message:(text:unknown)=>void=()=>{},failed:()=>void=()=>{},closed=false;
    let ready!:()=>void;const registration=new Promise<void>(resolve=>{ready=resolve;});
    const node={nodeId:"node_direct_fixture",nodeName:"direct",token:"nt_fixture"};
    const opening=openDirectWake({node,agentId:"fixture",instanceId:"fixture",socket:async()=>({
      send(){ready();},close(){closed=true;},onMessage(callback){message=callback;},
      onClose(){},onError(callback){failed=callback;},
    })});
    await registration;
    if(registered)message(JSON.stringify({type:"reply",id:`register-${node.nodeId}`,ok:true}));
    const rejected=registered?(await opening).events[Symbol.asyncIterator]().next():opening;
    Reflect.apply(failed,undefined,[new Event("error")]);
    await assert.rejects(rejected,error=>error instanceof Error);
    assert.equal(closed,true);
  }
});

test("a synchronous registration send failure safely consumes the closed ready promise", async () => {
  let closed: (() => void) | undefined;
  await assert.rejects(openDirectWake({
    node: { nodeId: "node_direct_fixture", nodeName: "direct", token: "nt_fixture" },
    agentId: "fixture", instanceId: "fixture", socket: async () => ({
      send() { throw new Error("synchronous send failed"); }, close() { closed?.(); },
      onMessage() {}, onError() {}, onClose(callback) { closed = callback; },
    }),
  }), /synchronous send failed/);
  await new Promise<void>(resolve => setImmediate(resolve));
});

test("direct push credential minting validates the immutable recipient and sends only its agent credential",async()=>{
  const calls:Array<{url:string;init?:RequestInit}>=[];
  const client=createRelaycastClient({internalOrigin:"https://relay.test",fetchImpl:async(input,init)=>{
    calls.push({url:String(input),init});
    return Response.json({ok:true,data:{node_id:"node_direct_chat-one",node_name:"direct",token:"nt_test"}});
  }});
  assert.deepEqual(await client.mintDirectNodeCredential("agent-test","chat-one"),{nodeId:"node_direct_chat-one",nodeName:"direct",token:"nt_test"});
  assert.equal(new URL(calls[0]!.url).pathname,"/v1/agent/node-token");
  assert.equal(calls[0]!.init!.method,"POST");
  assert.equal(new Headers(calls[0]!.init!.headers).get("authorization"),"Bearer agent-test");
  assert.equal(calls[0]!.init!.redirect,"error");
  await assert.rejects(client.mintDirectNodeCredential("agent-test","foreign-chat"));
});

test("a real node socket registers before ready and wakes only its recipient without inbox requests", { timeout: 10_000 }, async t => {
  const server = createServer((_request, response) => { response.writeHead(500); response.end(); });
  const sockets = new WebSocketServer({ noServer: true });
  const frames: Record<string, unknown>[] = [];
  let upgrades = 0, ready!: () => void;
  const registered = new Promise<void>(resolve => { ready = resolve; });
  server.on("upgrade", (request, socket, head) => {
    upgrades++;
    const url = new URL(request.url!, "http://local.test");
    assert.equal(url.pathname, "/v1/node/ws");
    assert.equal(url.searchParams.has("token"), false);
    assert.equal(request.headers.authorization, "Bearer nt_disposable_test");
    sockets.handleUpgrade(request, socket, head, ws => {
      ws.on("message", raw => {
        const frame = JSON.parse(raw.toString()); frames.push(frame);
        if (frame.type === "node.register") {
          assert.equal(frame.node_id, "node_direct_chat-one");
          assert.deepEqual(frame.capabilities, []);
          ws.send(JSON.stringify({ type: "reply", id: frame.id, ok: true }));
          ready();
        }
      });
    });
  });
  const origin = await listen(server);
  t.after(async () => { for (const ws of sockets.clients) ws.terminate(); sockets.close(); await close(server); });
  const opening = openDirectWake({
    node: { nodeId: "node_direct_chat-one", nodeName: "direct", token: "nt_disposable_test" },
    agentId: "chat-one", instanceId: "route-generation",
    socket: () => openClaudeChatNodeSocket(origin, "nt_disposable_test"),
  });
  await registered;
  const source = await opening;
  t.after(() => source.close());
  const wake = source.events[Symbol.asyncIterator]().next();
  for (const ws of sockets.clients) ws.send(JSON.stringify({ type: "deliver", agent_id: "chat-one", payload: { text: "test body" } }));
  assert.equal((await wake).done, false);
  assert.equal(upgrades, 1);
  assert.deepEqual(frames.map(frame => frame.type), ["node.register"]);
});

test("node credential refusal is distinguished from redirects and never follows them", { timeout: 10_000 }, async t => {
  let destinationHits = 0;
  const destination = createServer((_request, response) => { destinationHits++; response.end(); });
  const destinationOrigin = await listen(destination);
  let status = 401;
  const source = createServer((_request, response) => { response.writeHead(status, { location: destinationOrigin }); response.end(); });
  const origin = await listen(source);
  t.after(async () => { await close(source); await close(destination); });
  await assert.rejects(openClaudeChatNodeSocket(origin, "nt_disposable_test"), RefusedClaudeChatNodeCredential);
  status = 302;
  await assert.rejects(openClaudeChatNodeSocket(origin, "nt_disposable_test"), /unavailable/);
  assert.equal(destinationHits, 0);
});
