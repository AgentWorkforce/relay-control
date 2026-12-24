import { once } from "node:events";
import type { ServerResponse, IncomingMessage } from "node:http";
import type { Database, SqlExecutor } from "../database.js";
import { encryptSecret, decryptSecret, type EncryptionKeyring } from "../crypto.js";
import { ClaudeChatPushCredentials } from "./claude-chat-push-credentials.js";
import { openDirectWake, claudeChatWakeResponse, DirectWakeCredentialRefused } from "./claude-chat-direct-wake.js";
import { openClaudeChatNodeSocket, RefusedClaudeChatNodeCredential } from "./claude-chat-node-socket.js";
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
  const lease=await credentials.acquire(scope);
  if(!lease){input.response.setHeader("Retry-After","60");throw new MessagingHttpError(409,"claude_push_active","Another Desktop is receiving this Claude inbox. Retry the connection later.");}
  const abort=new AbortController();
  const stopped=()=>abort.abort();input.response.once("close",stopped);
  if(input.response.destroyed)stopped();
  try{
    if(abort.signal.aborted)throw new Error("Claude push closed");
    const current=await input.credential();
    const mint=()=>current.client.mintDirectNodeCredential(current.token,input.route.relay_agent_id,AbortSignal.timeout(10_000));
    let node=await credentials.get(scope,lease,current.token,mint);
    const open=()=>openDirectWake({node,agentId:input.route.relay_agent_id,instanceId:`claude-chat-route-${input.route.id}`,socket:()=>openClaudeChatNodeSocket(current.baseUrl,node.token)});
    let source;
    try{source=await open();}catch(error){if(!(error instanceof RefusedClaudeChatNodeCredential)&&!(error instanceof DirectWakeCredentialRefused))throw error;node=await credentials.get(scope,lease,current.token,mint,node.token);source=await open();}
    if(!await credentials.renew(scope,lease)){source.close();throw new Error("Claude push route changed");}
    const stream=claudeChatWakeResponse({routeId:input.route.id,source,signal:abort.signal,
      authorize:()=>credentials.renew(scope,lease),onClose:async()=>{abort.abort();await credentials.release(scope,lease);}});
    const headers: Record<string,string> = {}; stream.headers.forEach((value,key)=>{headers[key]=value;});
    input.response.writeHead(200,headers);
    const reader=stream.body!.getReader();
    try{
      while(!abort.signal.aborted){const item=await reader.read();if(item.done)break;if(!input.response.write(item.value))await once(input.response,"drain",{signal:abort.signal});}
    }finally{await reader.cancel().catch(()=>{});}
    input.response.end();
  }catch(error){await credentials.release(scope,lease);if(!input.response.headersSent)throw error;input.response.destroy();}
  finally{input.response.off("close",stopped);}
}
