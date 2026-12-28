import type { DirectNodeCredential } from "./claude-chat-push-credentials.js";
import { observeClaudeChat, type ClaudeChatObserver } from "./claude-chat-observation.js";
export type DirectSocket = {
  send(text: string): void; close(): void;
  onMessage(callback: (text: unknown) => void): void;
  onClose(callback: () => void): void; onError(callback: () => void): void;
};
export class DirectWakeCredentialRefused extends Error { constructor(){super("Claude Chat push unavailable");} }
export class DirectWakeHeartbeatTimeout extends Error { override name="TimeoutError"; constructor(){super("Claude Chat push heartbeat timed out");} }
export class DirectWakeHandshakeTimeout extends Error { override name="TimeoutError"; constructor(){super("Claude Chat push registration timed out");} }
export type DirectWake = { events: AsyncIterable<void>; close(): void };
/** Delivery notifications only: no delivery.ack, action, registration or message send. */
export async function openDirectWake(input: { node: DirectNodeCredential; agentId: string; instanceId: string;
  socket(): Promise<DirectSocket>; heartbeatMs?: number; handshakeMs?: number; heartbeatTimeoutMs?: number }): Promise<DirectWake> {
  const socket = await input.socket();
  let closed=false, dirty=false, wake: (()=>void)|null=null, failure: Error|null=null;
  let heartbeat: ReturnType<typeof setInterval>|undefined;
  let heartbeatDeadline: ReturnType<typeof setTimeout>|undefined;
  let pendingHeartbeat:string|null=null, heartbeatSequence=0;
  const readyId=`register-${input.node.nodeId}`;
  let accepted!:()=>void, rejected!:(error:Error)=>void;
  const ready=new Promise<void>((resolve,reject)=>{accepted=resolve;rejected=reject;});
  // A synchronous register send failure can close before `await ready` runs.
  void ready.catch(()=>{});
  const notify=()=>{wake?.();wake=null;};
  const close=()=>{if(closed)return;closed=true;if(heartbeat)clearInterval(heartbeat);if(heartbeatDeadline)clearTimeout(heartbeatDeadline);socket.close();notify();};
  const fail=(reason:Error=new Error("Claude Chat push unavailable"))=>{failure=reason;rejected(failure);close();};
  const timeout=setTimeout(()=>fail(new DirectWakeHandshakeTimeout()),input.handshakeMs??10_000);
  socket.onClose(()=>{rejected(new Error("Claude Chat push closed"));close();});
  // Native WebSocket listeners receive an Event, not an Error reason.
  socket.onError(()=>fail());
  socket.onMessage(raw=>{
    if(closed)return;
    if(typeof raw!=="string"||raw.length>4*1024*1024){fail();return;}
    let value:Record<string,unknown>;
    try{value=JSON.parse(raw);}catch{fail();return;}
    if(!value||typeof value!=="object"||Array.isArray(value)){fail();return;}
    if(pendingHeartbeat!==null&&value.id===pendingHeartbeat){
      const data=value.data&&typeof value.data==="object"&&!Array.isArray(value.data)?value.data as Record<string,unknown>:{};
      if(value.v!==1||value.type!=="reply"||value.ok!==true||data.agent_presence!==true||data.agent_id!==input.agentId){fail();return;}
      if(heartbeatDeadline)clearTimeout(heartbeatDeadline);
      heartbeatDeadline=undefined;pendingHeartbeat=null;return;
    }
    if(value.id===readyId&&(value.type==="reply"||value.type==="error")){
      if(value.ok!==true){
        const detail=value.error && typeof value.error==="object" ? value.error as Record<string,unknown> : {};
        const code=typeof value.code==="string"?value.code:detail.code;
        fail(value.ok===false&&code==="node_token_invalid"?new DirectWakeCredentialRefused():undefined);return;
      }
      accepted();return;
    }
    if(value.type==="deliver"){
      if(value.agent_id!==input.agentId){fail();return;}
      dirty=true;notify();
    }
    // Other control frames cannot become application messages or authority.
  });
  try {
    socket.send(JSON.stringify({v:1,id:readyId,type:"node.register",node_id:input.node.nodeId,name:input.node.nodeName,
      capabilities:[],max_agents:1,tags:["implicit","direct"],version:"claude-chat-inbox/1",
      provider:{name:"default",instance_id:input.instanceId}}));
    await ready;
    heartbeat=setInterval(()=>{
      if(closed||pendingHeartbeat!==null)return;
      const id=`heartbeat-${input.instanceId}-${++heartbeatSequence}`;
      pendingHeartbeat=id;
      // Only this connection's correlated bound-agent reply proves a round trip.
      // Neither downstream pulls nor unrelated frames extend this deadline.
      heartbeatDeadline=setTimeout(()=>fail(new DirectWakeHeartbeatTimeout()),input.heartbeatTimeoutMs??30_000);
      try{socket.send(JSON.stringify({v:1,id,type:"node.heartbeat",node_id:input.node.nodeId,active_agents:1,handlers_live:false,load:null}));}catch{fail();}
    },input.heartbeatMs??15_000);
  } catch(error){close();throw error;} finally {clearTimeout(timeout);}
  return {close,events:{[Symbol.asyncIterator](){return {
    async next():Promise<IteratorResult<void>>{
      while(!closed&&!dirty)await new Promise<void>(resolve=>{wake=resolve;});
      if(failure)throw failure;
      if(closed)return {done:true,value:undefined};
      dirty=false;return {done:false,value:undefined};
    },
    async return(){close();return {done:true,value:undefined};},
  };}}};
}
const encoder=new TextEncoder();
const frame=(event:string,routeId:string)=>encoder.encode(`event: ${event}\ndata: ${JSON.stringify({route_id:routeId})}\n\n`);
/** Subscribe first, then emit ready for one catch-up. Idle heartbeats never read an inbox. */
export function claudeChatWakeResponse(input:{routeId:string;source:DirectWake;signal:AbortSignal;
  authorize():Promise<boolean>;onClose():Promise<void>;heartbeatMs?:number;maxStreamMs?:number;stallMs?:number;observe?:ClaudeChatObserver}):Response{
  const observe=input.observe??observeClaudeChat;
  let closed=false,cleanup:Promise<void>|null=null;
  let lifetime:ReturnType<typeof setTimeout>|undefined,stalled:ReturnType<typeof setTimeout>|undefined;
  const started=Date.now(), iterator=input.source.events[Symbol.asyncIterator]();
  let pending:Promise<IteratorResult<void>>|null=null;
  let stop!:()=>void;const stopped=new Promise<void>(resolve=>{stop=resolve;});
  const abort=()=>{void close();};
  const close=()=>{if(!closed){closed=true;observe("closed");if(lifetime)clearTimeout(lifetime);if(stalled)clearTimeout(stalled);input.signal.removeEventListener("abort",abort);try{input.source.close();}catch{/* Transport already closed. */}stop();}return cleanup??=Promise.resolve().then(()=>input.onClose()).catch(()=>{});};
  input.signal.addEventListener("abort",abort,{once:true});
  if(input.signal.aborted)void close();
  const progress=()=>{if(stalled)clearTimeout(stalled);stalled=setTimeout(()=>{observe("stalled");void close();},input.stallMs??35_000);};
  if(!closed){lifetime=setTimeout(()=>{observe("lifetime");void close();},input.maxStreamMs??10*60_000);progress();}
  const body=new ReadableStream<Uint8Array>({
    start(controller){if(!closed)controller.enqueue(frame("ready",input.routeId));},
    async pull(controller){
      if(closed){controller.close();return;}
      progress();
      pending??=iterator.next();
      let timer:ReturnType<typeof setTimeout>|undefined;
      try{
        const event=await Promise.race([pending.then(item=>({kind:"event" as const,item})),
          new Promise<{kind:"heartbeat"}>(resolve=>{timer=setTimeout(()=>resolve({kind:"heartbeat"}),input.heartbeatMs??20_000);}),
          stopped.then(()=>({kind:"closed" as const}))]);
        if(closed||event.kind==="closed"||Date.now()-started>=(input.maxStreamMs??10*60_000)
          || !await input.authorize()){await close();controller.close();return;}
        if(event.kind==="heartbeat"){controller.enqueue(encoder.encode(": keepalive\n\n"));return;}
        pending=null;
        if(event.item.done){await close();controller.close();return;}
        controller.enqueue(frame("inbox_changed",input.routeId));
      }catch(error){await close();
        if(error&&typeof error==="object"&&"status" in error&&error.status===403)controller.close();
        else controller.error(new Error("Claude Chat push closed"));}
      finally{if(timer)clearTimeout(timer);}
    },
    async cancel(){await close();},
  },{highWaterMark:0});
  return new Response(body,{headers:{"content-type":"text/event-stream; charset=utf-8","cache-control":"no-store, no-transform","x-accel-buffering":"no"}});
}
