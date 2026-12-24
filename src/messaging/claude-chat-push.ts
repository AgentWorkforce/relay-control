import { once } from "node:events";
import type { ServerResponse, IncomingMessage } from "node:http";
import type { Database, SqlExecutor } from "../database.js";
import { encryptSecret, decryptSecret, type EncryptionKeyring } from "../crypto.js";
import { ClaudeChatPushCredentials } from "./claude-chat-push-credentials.js";
import { openDirectWake } from "./claude-chat-direct-wake.js";
import { openClaudeChatNodeSocket } from "./claude-chat-node-socket.js";
import { claudeChatPushSession, ClaudeChatPushBusy } from "./claude-chat-push-session.js";
import { claudeRouteScope, type ClaudeChatRoute } from "./claude-chat-routes.js";
import type { ClaudeDeliveryScope } from "./claude-chat-delivery-attempts.js";
import { MessagingHttpError } from "./http.js";
import type { createRelaycastClient } from "./relaycast.js";
export async function serveClaudeChatPush(input:{request:IncomingMessage;response:ServerResponse;route:ClaudeChatRoute;
  database:Database;keyring:EncryptionKeyring;authorize(tx:SqlExecutor,scope:ClaudeDeliveryScope):Promise<void>;
  credential():Promise<{client:ReturnType<typeof createRelaycastClient>;token:string;baseUrl:string}>}):Promise<void>{
  const scope=claudeRouteScope(input.route,"1");
  const credentials=new ClaudeChatPushCredentials({database:input.database,authorize:input.authorize,
    encrypt:async token=>encryptSecret(token,input.keyring.active),decrypt:async token=>decryptSecret(token,input.keyring)});
  const abort=new AbortController();
  const stopped=()=>abort.abort();input.response.once("close",stopped);
  if(input.response.destroyed)stopped();
  let stream: Response | undefined;
  try{
    stream=await claudeChatPushSession({routeId:input.route.id,signal:abort.signal,
      store:{acquire:()=>credentials.acquire(scope),get:(lease,token,mint,refused)=>credentials.get(scope,lease,token,mint,refused),
        renew:lease=>credentials.renew(scope,lease),release:async lease=>{abort.abort();await credentials.release(scope,lease);}},
      credential:async()=>{const current=await input.credential();return {token:current.token,
        mint:()=>current.client.mintDirectNodeCredential(current.token,input.route.relay_agent_id,AbortSignal.timeout(10_000)),
        open:node=>openDirectWake({node,agentId:input.route.relay_agent_id,instanceId:`claude-chat-route-${input.route.id}`,
          socket:()=>openClaudeChatNodeSocket(current.baseUrl,node.token)})};}});
    const headers: Record<string,string> = {}; stream.headers.forEach((value,key)=>{headers[key]=value;});
    input.response.writeHead(200,headers);
    const reader=stream.body!.getReader();
    try{
      while(!abort.signal.aborted){const item=await reader.read();if(item.done)break;if(!input.response.write(item.value))await once(input.response,"drain",{signal:abort.signal});}
    }finally{await reader.cancel().catch(()=>{});}
    input.response.end();
  }catch(error){await stream?.body?.cancel().catch(()=>{});
    if(error instanceof ClaudeChatPushBusy){input.response.setHeader("Retry-After","60");throw new MessagingHttpError(409,"claude_push_active","Another Desktop is receiving this Claude inbox. Retry the connection later.");}
    if(!input.response.headersSent)throw error;input.response.destroy();}
  finally{input.response.off("close",stopped);}
}
