import { CURSOR_LINK_PATH, type CursorCloudLinks } from "../cursor-cloud.js";
import { page as renderPage } from "../../identity/pages.js";
import { randomBytes } from "node:crypto";
import { GROK_SETUP_PATH, type GrokRoutines } from "../grok-routines.js";
import type { IncomingMessage,ServerResponse } from "node:http";
import type { SelfhostConfig } from "../../config.js";
import { RateLimiter } from "../../auth/device-approval.js";
import { APP_BASE_PATH,createMcpOAuthProtocol,mcpOAuthPublicOriginAllowed,type McpOAuthResourcePath } from "./protocol.js";
import type { McpOAuthUnavailableReason } from "./config.js";
import { createMcpOidcIssuer } from "./oidc.js";
import { createMcpOAuthPublicHandlers,type McpOAuthPublicStore } from "./public-handlers.js";
import { browserOriginsFor } from "../../site-origins.js";
import { createMcpOAuthConsentHandlers,grokConsentName,resolveMcpConsentAccount,type McpConsentPrincipal,
  type McpConsentSession,type McpOAuthConsentStore,type AgentNameAvailability } from "./consent.js";

const MAX_BODY=64*1024;
const API=`${APP_BASE_PATH}/api/oauth`;
const AUTHORIZE=`${APP_BASE_PATH}/oauth/authorize`;
const GRANTS=`${APP_BASE_PATH}/api/v1/oauth/grants`;
class BodyLimit extends Error {}
function json(body:unknown,status=200) {
  return Response.json(body,{status,headers:{"cache-control":"no-store",pragma:"no-cache"}});
}
function escaped(value:string):string {
  return value.replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;")
    .replaceAll('"',"&quot;").replaceAll("'","&#39;");
}
async function bounded(request:Request):Promise<Request> {
  if(Number(request.headers.get("content-length"))>MAX_BODY) throw new BodyLimit();
  const reader=request.body?.getReader();
  if(!reader) return request;
  const chunks:Uint8Array[]=[];let size=0;
  try {
    for(;;) {
      const part=await reader.read();if(part.done) break;
      size+=part.value.byteLength;if(size>MAX_BODY) throw new BodyLimit();chunks.push(part.value);
    }
    return new Request(request.url,{method:request.method,headers:request.headers,body:Buffer.concat(chunks).toString("utf8")});
  } finally { await reader.cancel().catch(()=>{}); }
}

/** Start-up notice fields: the public endpoints default-on exposes and the switch that turns them off. */
export function mcpOAuthActiveNotice():{authorize:string;token:string;register:string;disable:string} {
  return {authorize:AUTHORIZE,token:`${API}/token`,register:`${API}/register`,disable:"SELFHOST_MCP_OAUTH=off"};
}

const LOOPBACK_HOSTS=new Set(["localhost","127.0.0.1","[::1]","::1"]);
/** Where the authorization code goes, as the consent page names it. */
function redirectDestination(uri:string):{label:string;loopback:boolean} {
  const url=new URL(uri);
  return LOOPBACK_HOSTS.has(url.hostname)?{label:"this computer",loopback:true}:{label:url.host,loopback:false};
}

type Connections = Array<{id:string;agentName:string}>;
type TenantOwner = Pick<McpConsentPrincipal,"userId"|"organizationId"|"workspaceId">;
type ManagedGrant = {
  id:string;clientId:string;clientName:string|null;organizationId:string;workspaceId:string;
  agentName:string;scopes:string[];resource:string;createdAt:Date;
};
type OAuthHttpStore = McpOAuthPublicStore & McpOAuthConsentStore & {
  listMcpOAuthGrantsForUser?(owner:Pick<McpConsentPrincipal,"userId"|"organizationId"|"workspaceId">,
    connection?:{clientId:string;resource:string}):Promise<ManagedGrant[]>;
  getOAuthGrant?(id:string,owner:TenantOwner):Promise<ManagedGrant|null>;
  revokeMcpOAuthGrant?(id:string,reason:string):Promise<boolean>;
};

/** An HTTP composition. Callers declare only MCP resources they actually mounted. */
export function createMcpOAuthHttpModule<Store extends OAuthHttpStore>(deps:{
  config:SelfhostConfig;
  createStore(context:{
    protocol:ReturnType<typeof createMcpOAuthProtocol>;
    issuer:ReturnType<typeof createMcpOidcIssuer>|null;
  }):Store;
  mountedResources?:readonly McpOAuthResourcePath[];
  resolveSession(request:Request):Promise<McpConsentSession|null>;
  workspaceAccess(principal:TenantOwner):Promise<boolean>;
  launchEnabled?:boolean;
  workspaceLabel?(principal:McpConsentPrincipal):Promise<string>;
  checkAgentNameAvailability(principal:TenantOwner,name:string):Promise<AgentNameAvailability>;
  clientAddress?(request:IncomingMessage):string;
  now?:()=>Date;
  afterMutation?():void;
  grokRoutines?: GrokRoutines;
  cursorCloudLinks?: CursorCloudLinks;
}) {
  const settings=deps.config.mcpOAuth;
  const enabled=settings?.enabled===true;
  if(!enabled) return {enabled:false as const,degraded:null,protocol:null,oidcEnabled:false,issuer:null,store:null,
    handle:async(_request:Request,_clientAddress?:string):Promise<Response|null>=>null,
    handleNode:async(_request:IncomingMessage,_response:ServerResponse)=>false};
  if(settings.unavailable) return unavailableMcpOAuthModule(settings.unavailable.reason);
  const origin=new URL(deps.config.publicBaseUrl).origin;
  // loadConfig already applies this gate; a hand-built config still degrades instead of crashing.
  if(!mcpOAuthPublicOriginAllowed(origin)) return unavailableMcpOAuthModule("public_url");
  const now=()=>deps.now?.()??new Date();
  const issuer=settings.oidc?createMcpOidcIssuer(settings.oidc):null;
  const oidcEnabled=issuer!==null;
  const resources=[...(deps.mountedResources??[])].filter(resource=>
    resource!=="/api/v1/mcp/relay-events" || settings.eventsEnabled);
  const protocol=createMcpOAuthProtocol({publicOrigin:origin,enabledResources:resources,
    mountedEndpoints:["authorization","token","registration","revocation",...(oidcEnabled?["jwks" as const]:[])],oidcEnabled});
  const store=deps.createStore({protocol,issuer});
  const limiter=new RateLimiter(()=>now().getTime());
  const addresses=new WeakMap<Request,string>();
  const publicHandlers=createMcpOAuthPublicHandlers({store,oidcEnabled,allowRegistration:request=>{
    // The adapter supplies a trusted address; forwarded headers alone cannot choose it.
    if(!limiter.consume("registration-global",500,3_600_000).allowed) return false;
    return limiter.consume(`registration:${addresses.get(request)??"unknown"}`,20,3_600_000).allowed;
  }});
  const consent=createMcpOAuthConsentHandlers({protocol,store,resolveSession:deps.resolveSession,
    workspaceAccess:deps.workspaceAccess,checkAgentNameAvailability:deps.checkAgentNameAvailability,
    browserOrigins:browserOriginsFor(deps.config),now:()=>now().getTime()});
  const metadata=new Map(resources.flatMap(resource=>{
    const primary=new URL(protocol.protectedResourceMetadataUrl(resource)).pathname;
    const standard="/.well-known/oauth-protected-resource"+new URL(protocol.mcpResourceUrl(resource)).pathname;
    return [...new Set([primary,standard])].map(path=>[path,resource] as const);
  }));
  const discovery=DISCOVERY;
  const jwks=`${APP_BASE_PATH}/.well-known/jwks.json`;

  function recognizes(path:string):boolean {
    return enabled && (discovery.has(path)||metadata.has(path)||path===AUTHORIZE||path===`${API}/authorize`||
      (Boolean(deps.grokRoutines) && path===GROK_SETUP_PATH)||
      (Boolean(deps.cursorCloudLinks) && path===CURSOR_LINK_PATH)||
      path===`${API}/authorize/agent-name`||path===GRANTS||path.startsWith(GRANTS+"/")||
      [`${API}/register`,`${API}/token`,`${API}/revoke`,jwks].includes(path));
  }
  function cors(response:Response):Response {
    response.headers.set("access-control-allow-origin","*");
    response.headers.set("access-control-allow-methods","GET, POST, OPTIONS");
    response.headers.set("access-control-allow-headers","content-type, authorization");
    return response;
  }
  function publicRoute(path:string) {
    return discovery.has(path)||metadata.has(path)||[`${API}/register`,`${API}/token`,`${API}/revoke`,jwks].includes(path);
  }

  async function page(request:Request,url:URL):Promise<Response> {
    for(const key of new Set(url.searchParams.keys())) {
      if(url.searchParams.getAll(key).length>1) return json({error:"invalid_request",error_description:"Repeated authorization parameter."},400);
    }
    const params=Object.fromEntries(url.searchParams);
    const client=await store.getMcpOAuthClient(params.client_id);
    const validated=protocol!.validateAuthorizationRequest(params,client);
    // Anyone can register a redirect URI, so only a signed-in account is sent
    // back to it with an error; anonymous requests get the error here instead
    // of an open redirect (RFC 9700 section 4.11.2).
    const principal=await resolveMcpConsentAccount(request,deps.resolveSession);
    if(!validated.ok) {
      return validated.redirect && !(principal instanceof Response)?Response.redirect(protocol!.authorizationResponseUrl(validated.redirectUri,
        {...validated.error,state:validated.state}),302):json(validated.error,400);
    }
    if(principal instanceof Response) {
      if(principal.status===401) return new Response(null,{status:302,headers:{location:`/login?${new URLSearchParams({next:url.pathname+url.search})}`,"cache-control":"no-store"}});
      return principal;
    }
    if(!await deps.workspaceAccess(principal)) return json({error:"invalid_workspace"},404);
    const workspace=await deps.workspaceLabel?.(principal)??principal.workspaceId;
    const requestValue=validated.value;
    const existingRows=protocol!.canContinueEventsConsent(requestValue) && store.listMcpOAuthGrantsForUser
      ?await store.listMcpOAuthGrantsForUser(principal,{clientId:requestValue.clientId,resource:requestValue.resource}):[];
    const existing:Connections=existingRows.map(({id,agentName})=>({id,agentName}));
    const nonce=randomBytes(18).toString("base64url");
    const suggestion=grokConsentName(request,requestValue,client!,params.agent_name,now().getTime());
    const payload=JSON.stringify({params,workspaceId:principal.workspaceId,connections:existing,hintId:suggestion?.hintId}).replaceAll("<","\\u003c");
    // No shared default: a typed name that matches an existing agent needs explicit confirmation.
    const suggested=suggestion?.name??requestValue.requestedAgentName??"";
    const launchDisclosure = deps.launchEnabled && (principal.role === "owner" || principal.role === "admin") &&
      (requestValue.resourcePath === "/api/v1/mcp/relay-events" ? protocol!.isEventsLaunchConsent(requestValue) : requestValue.scopes.includes("relay:mcp"))
      ? "<p><strong>This app can start coding agents on connected computers and stop agents it starts.</strong></p>" : "";
    const destination=redirectDestination(requestValue.redirectUri);
    const labels:Record<string,string>={"relay:mcp":"Use available MCP tools in this workspace","relay:agents":"Request supported agent actions",
      "relay:events":"Receive subscribed workspace events",openid:"Share a stable identifier specific to this client",
      // Its own line, shown only when the client asked for it: approving relay:mcp never implies transcript reads.
      "relay:history":"Read this workspace's shared session history on your behalf"};
    const connectionSelect=existing.length?`<label>Existing connection <select id="connection"><option value="">New connection</option>${existing.map(row=>`<option value="${escaped(row.id)}">${escaped(row.agentName)}</option>`).join("")}</select></label>`:"";
    const heading=client!.clientName?`Connect an app calling itself &quot;${escaped(client!.clientName)}&quot;`:"Connect an unnamed app";
    const caution=destination.loopback?"":`<p id="caution"><strong>Caution:</strong> the app chose its own name, and nobody has verified it. Connect only if you trust ${escaped(destination.label)}.</p>`;
    const body=renderPage("Connect Agent Relay",`<h1>${heading}</h1><p id="returns-to" class="muted">Returns to: <strong>${escaped(destination.label)}</strong></p>${caution}<p>Workspace: <strong>${escaped(workspace)}</strong></p>
<p>This connection may:</p><ul class="list">${requestValue.scopes.map(scope=>`<li>${escaped(labels[scope]??scope)}</li>`).join("")}</ul>
<form id="consent">${connectionSelect}<p><label>Approved agent name <input id="agent" maxlength="128" required value="${escaped(suggested)}"${suggestion?.name?" readonly":""}></label></p>
${suggestion?.name?'<label><input type="checkbox" id="change-name"> Use a different name</label><p>The bot may refuse a connection approved under another name.</p>':""}
<p id="attach-row" hidden><label><input type="checkbox" id="attach"> Attach to my existing agent</label></p>
${launchDisclosure}<div class="actions"><button class="btn" type="submit">Connect</button><button class="btn secondary" type="button" id="deny">Cancel</button></div></form><p id="error" class="alert" role="alert"></p>`,`const data=${payload};const form=document.getElementById('consent'),agent=document.getElementById('agent'),connection=document.getElementById('connection'),attachRow=document.getElementById('attach-row'),attach=document.getElementById('attach');
function showAttach(show){attachRow.hidden=!show;if(!show)attach.checked=false;}
const changeName=document.getElementById('change-name'),originalName=agent.value;
if(changeName)changeName.addEventListener('change',()=>{agent.readOnly=!changeName.checked;if(agent.readOnly){agent.value=originalName;if(connection)connection.value='';}check();});
let checking=0;async function check(){const name=agent.value.trim(),ticket=++checking;showAttach(false);if(!name)return;try{const response=await fetch('${API}/authorize/agent-name?'+new URLSearchParams({workspace_id:data.workspaceId,name}));const value=await response.json();if(ticket===checking)showAttach(response.ok&&value.status==='yours');}catch{}}
agent.addEventListener('change',check);if(agent.value)check();
if(connection)connection.addEventListener('change',()=>{const chosen=data.connections.find(row=>row.id===connection.value);if(chosen){if(changeName&&!changeName.checked&&chosen.agentName!==originalName){connection.value='';changeName.focus();return;}agent.value=chosen.agentName;showAttach(false);}});
async function decide(decision){const buttons=form.querySelectorAll('button');buttons.forEach(button=>button.disabled=true);try{const response=await fetch('${API}/authorize',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({params:data.params,workspace_id:data.workspaceId,agent_name:agent.value,name_handoff_id:data.hintId,confirm_name_change:changeName?.checked===true,decision,...(!attachRow.hidden&&attach.checked?{attach_existing:true}:{}),...(connection&&connection.value?{continue_grant_id:connection.value}:{})})});const value=await response.json();if(response.ok&&typeof value.redirect_to==='string'){location.assign(value.redirect_to);return;}if(value.error==='agent_name_in_use')showAttach(true);document.getElementById('error').textContent=value.error_description||'Connection could not be completed.';}catch{document.getElementById('error').textContent='Connection could not be completed. Try again.';}buttons.forEach(button=>button.disabled=false);}
form.addEventListener('submit',event=>{event.preventDefault();decide('approve');});document.getElementById('deny').addEventListener('click',()=>decide('deny'));`,"",nonce);
    return new Response(body,{headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer",
      "content-security-policy":`default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
      "x-content-type-options":"nosniff"}});
  }

  async function handle(request:Request,clientAddress="unknown"):Promise<Response|null> {
    const url=new URL(request.url);
    const path=url.pathname.replace(/\/+$/,"")||"/";
    if(!recognizes(path)) return null;
    const isPublic=publicRoute(path);
    const finish=(response:Response)=>isPublic?cors(response):response;
    if(request.method==="OPTIONS" && isPublic) return finish(new Response(null,{status:204}));
    try {
      if (path===GROK_SETUP_PATH && deps.grokRoutines) {
        const principal=await resolveMcpConsentAccount(request,deps.resolveSession);
        if (principal instanceof Response) {
          if (request.method==='GET' && principal.status===401) return new Response(null,{status:302,headers:{
            location:`${deps.grokRoutines.setupOrigin === origin ? "" : deps.grokRoutines.setupOrigin}/login?${new URLSearchParams({next:url.pathname+url.search})}`,"cache-control":"no-store"}});
          return principal;
        }
        if (!await deps.workspaceAccess(principal)) return json({error:"not_found"},404);
        return await deps.grokRoutines.handle(request.method==='POST'?await bounded(request):request,principal);
      }
      if (path===CURSOR_LINK_PATH && deps.cursorCloudLinks) {
        const principal=await resolveMcpConsentAccount(request,deps.resolveSession);
        if (principal instanceof Response) {
          if (request.method==='GET' && principal.status===401) return new Response(null,{status:302,headers:{
            location:`/login?${new URLSearchParams({next:url.pathname+url.search})}`,"cache-control":"no-store"}});
          return principal;
        }
        if (!await deps.workspaceAccess(principal)) return json({error:"not_found"},404);
        return await deps.cursorCloudLinks.handle(request,principal);
      }
      if(path===GRANTS || path.startsWith(GRANTS+"/")) {
        const principal=await resolveMcpConsentAccount(request,deps.resolveSession);
        if(principal instanceof Response) return principal;
        if(!await deps.workspaceAccess(principal)) return json({error:"not_found"},404);
        if(request.method==="GET" && path===GRANTS && store.listMcpOAuthGrantsForUser) {
          const grants=await store.listMcpOAuthGrantsForUser(principal);
          return json({grants:grants.map(grant=>({
            id:grant.id,client_id:grant.clientId,client_name:grant.clientName,
            organization_id:grant.organizationId,workspace_id:grant.workspaceId,
            agent_name:grant.agentName,scopes:grant.scopes,resource:grant.resource,created_at:grant.createdAt.toISOString(),
          }))});
        }
        if(request.method==="DELETE" && store.getOAuthGrant && store.revokeMcpOAuthGrant) {
          if(request.headers.get("origin")!==origin) return json({error:"forbidden"},403);
          const id=path.slice(GRANTS.length+1);
          if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(id)) return json({error:"not_found"},404);
          const grant=await store.getOAuthGrant(id,principal);
          if(!grant) return json({error:"not_found"},404);
          await store.revokeMcpOAuthGrant(grant.id,"user_revoked");deps.afterMutation?.();
          return new Response(null,{status:204,headers:{"cache-control":"no-store"}});
        }
        const result=json({error:"method_not_allowed"},405);result.headers.set("allow",path===GRANTS?"GET":"DELETE");return result;
      }
      if(request.method==="GET") {
        if(discovery.has(path)) return finish(json(protocol!.authorizationServerMetadata()));
        if(metadata.has(path)) {
          const resource=metadata.get(path)!;
          return finish(json(protocol!.protectedResourceMetadata(resource,protocol!.requestAgentNameHint(request.url,resource))));
        }
        if(path===jwks) return finish(issuer?json(issuer.mcpOidcJwks(now())):json({error:"not_found"},404));
        if(path===AUTHORIZE) return await page(request,url);
        if(path===`${API}/authorize/agent-name`) return await consent!.agentName(request);
      }
      if(request.method==="POST" && [`${API}/register`,`${API}/token`,`${API}/revoke`,`${API}/authorize`].includes(path)) {
        const ready=await bounded(request);addresses.set(ready,clientAddress);
        if(path===`${API}/register`) return finish(await publicHandlers.register(ready));
        if(path===`${API}/token`) {
          const result=await publicHandlers.token(ready);deps.afterMutation?.();return finish(result);
        }
        if(path===`${API}/revoke`) {
          const result=await publicHandlers.revoke(ready);deps.afterMutation?.();return finish(result);
        }
        return await consent!.authorize(ready);
      }
      const response=json({error:"method_not_allowed"},405);
      response.headers.set("allow",path===AUTHORIZE||path===API+"/authorize/agent-name"||discovery.has(path)||metadata.has(path)||path===jwks?"GET":"POST");
      return finish(response);
    } catch(error) {
      return finish(json({error:error instanceof BodyLimit?"payload_too_large":"server_error"},error instanceof BodyLimit?413:500));
    }
  }

  async function handleNode(request:IncomingMessage,response:ServerResponse):Promise<boolean> {
    let url:URL;
    try {
      const parsed=new URL(request.url??"/",origin);
      url=new URL(parsed.pathname+parsed.search,origin);
    } catch { return false; }
    if(!recognizes(url.pathname.replace(/\/+$/,"")||"/")) return false;
    const headers=new Headers();for(const [name,value] of Object.entries(request.headers)) if(value!==undefined) headers.set(name,Array.isArray(value)?value.join(", "):value);
    let text:string|undefined;
    try {
      if(request.method!=="GET" && request.method!=="HEAD") {
        if(Number(request.headers["content-length"])>MAX_BODY) throw new BodyLimit();
        text=await new Promise<string>((resolve,reject)=>{
          const chunks:Buffer[]=[];let size=0;
          const cleanup=()=>{request.off("data",data);request.off("end",end);request.off("error",failed);request.off("aborted",aborted);};
          const failed=(error:Error)=>{cleanup();request.pause();reject(error);};
          const aborted=()=>failed(new Error("Request aborted"));
          const data=(chunk:Buffer|string)=>{
            const part=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);size+=part.length;
            if(size>MAX_BODY) {failed(new BodyLimit());return;} chunks.push(part);
          };
          const end=()=>{cleanup();resolve(Buffer.concat(chunks).toString("utf8"));};
          request.on("data",data);request.on("end",end);request.on("error",failed);request.on("aborted",aborted);
        });
      }
    } catch(error) {
      response.writeHead(error instanceof BodyLimit?413:400,{"content-type":"application/json","cache-control":"no-store",connection:"close"});
      response.end(JSON.stringify({error:error instanceof BodyLimit?"payload_too_large":"invalid_request"}));return true;
    }
    const result=await handle(new Request(url,{method:request.method??"GET",headers,...(text===undefined?{}:{body:text})}),
      deps.clientAddress?.(request)??request.socket.remoteAddress??"unknown");
    if(!result) return false;
    const responseHeaders:Record<string,string>={};result.headers.forEach((value,key)=>{responseHeaders[key]=value;});
    response.writeHead(result.status,responseHeaders);response.end(Buffer.from(await result.arrayBuffer()));return true;
  }
  return {enabled,degraded:null,protocol,oidcEnabled,issuer,store,handle,handleNode};
}

const DISCOVERY=new Set([`${APP_BASE_PATH}/.well-known/oauth-authorization-server`,`${APP_BASE_PATH}/.well-known/openid-configuration`,
  "/.well-known/oauth-authorization-server/cloud","/.well-known/openid-configuration/cloud"]);
const STATIC_PUBLIC=[`${API}/register`,`${API}/token`,`${API}/revoke`,`${APP_BASE_PATH}/.well-known/jwks.json`];
const PROTECTED_RESOURCE="/.well-known/oauth-protected-resource";

/**
 * Enabled but missing an input: every OAuth path answers 501 naming the reason,
 * so clients see a stable refusal and nothing else is touched. Other paths fall through.
 */
function unavailableMcpOAuthModule(reason:McpOAuthUnavailableReason) {
  const isPublic=(path:string)=>DISCOVERY.has(path)||STATIC_PUBLIC.includes(path)||path.startsWith(PROTECTED_RESOURCE);
  const recognizes=(path:string)=>isPublic(path)||path===AUTHORIZE||path===`${API}/authorize`||
    path===`${API}/authorize/agent-name`||path===GRANTS||path.startsWith(GRANTS+"/");
  function answer(path:string):Response {
    const response=json({error:"mcp_oauth_unavailable",reason},501);
    if(isPublic(path)) {
      response.headers.set("access-control-allow-origin","*");
      response.headers.set("access-control-allow-methods","GET, POST, OPTIONS");
      response.headers.set("access-control-allow-headers","content-type, authorization");
    }
    return response;
  }
  const clean=(raw:string)=>{
    try { return new URL(raw,"http://localhost").pathname.replace(/\/+$/,"")||"/"; } catch { return null; }
  };
  return {enabled:false as const,degraded:{reason},protocol:null,oidcEnabled:false,issuer:null,store:null,
    handle:async(request:Request,_clientAddress?:string):Promise<Response|null>=>{
      const path=clean(request.url);
      return path!==null && recognizes(path)?answer(path):null;
    },
    handleNode:async(request:IncomingMessage,response:ServerResponse):Promise<boolean>=>{
      const path=clean(request.url??"/");
      if(path===null || !recognizes(path)) return false;
      const result=answer(path);
      const headers:Record<string,string>={};result.headers.forEach((value,key)=>{headers[key]=value;});
      response.writeHead(result.status,headers);response.end(Buffer.from(await result.arrayBuffer()));return true;
    }};
}
