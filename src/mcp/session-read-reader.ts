import {readResponseJson} from "../sessions/read-json.js";
import { normalizeReadIncomplete, READ_INCOMPLETE_HEADER } from "../sessions/read-incomplete.js";
import { createHash } from "node:crypto";
import { z } from "zod";
import type { SelfhostConfig } from "../config.js";
import { ReadCursorExpiredError, UpstreamError } from "../relayhistory.js";
import { MCP_READER_HEADER } from "../session-read.js";
import { isRecord, unsupportedReason, upstreamReadFailure, WORKSPACE_ATTESTATION_HEADER, type HistoryIdentity, type HistoryRead } from "../sessions/history.js";
import type { AccessReply, AccessRequest } from "../sessions/access.js";

/**
 * Client configuration deliberately excludes the issuer URL and internal secret.
 * The caller passes the precomputed MCP reader marker (derived from the secret,
 * not the secret; see mcpReaderMarker in ../session-read.ts). It tells Control's
 * public session-read route that this hop is the MCP reader, so the mint names
 * reader kind `mcp`. It is never logged.
 */
type ReaderConfig = Pick<SelfhostConfig,"publicBaseUrl"|"sessionReadMcpReads"|"sessionReadPointSummaryWorkspace"> & {
  sessionReadApi?: Pick<NonNullable<SelfhostConfig["sessionReadApi"]>,"publicUrl"> | null;
};

/** Per-user reader client. Only Control sees the reader's internal issuer secret. */
const READ_ROUTES = /^\/v1\/(?:events|sessions(?:\/activity|\/[^/]+\/(?:turns|metadata|events|summary|timing|catalog))?|relayfacts(?:\/[^/]+)?)$/;
/** The point summary route alone; the optional one-workspace override selects nothing else. */
const POINT_SUMMARY_ROUTE = /^\/v1\/sessions\/[^/]+\/summary$/;
const READ_API_CURSOR = /^b96[a-z][0-9]+:/;
/** relayfacts topic pages issue their own opaque cursors (md1: today), never session cursors. */
const RELAYFACTS_ROUTE = /^\/v1\/relayfacts(?:\/|$)/;
const EXPIRY_MARGIN_MS = 30_000;
const CACHE_LIMIT = 1_000;
const HANDOFF_MAX_BYTES = 16_384;
const opaque = (prefix:string) => z.string().max(4096).regex(new RegExp(`^${prefix}[A-Za-z0-9_-]{43,}$`));
const pairSchema = z.object({
  baseUrl:z.string(), sessionId:z.string().min(1).max(256), userId:z.string(), orgId:z.string(), workspaceId:z.string(),
  audience:z.string(), scopes:z.tuple([z.literal("rth:read")]), tokenType:z.literal("Bearer"),
  accessToken:opaque("rth_at_read_"), refreshToken:opaque("rth_rt_read_"),
  accessTokenExpiresAt:z.iso.datetime({offset:true}), refreshTokenExpiresAt:z.iso.datetime({offset:true}),
});
type Held = { sessionId:string; baseUrl:string; accessToken:string; accessExpiresAt:number; refreshToken:string; refreshExpiresAt:number };
const caches = new WeakMap<ReaderConfig,Map<string,Promise<Held>>>();

function cacheFor(config:ReaderConfig) {
  let cache=caches.get(config);
  if(!cache) { cache=new Map(); caches.set(config,cache); }
  return cache;
}
function cacheKey(identity:HistoryIdentity) {
  const hash=createHash("sha256").update(identity.callerToken).digest("hex");
  return JSON.stringify([identity.userId,identity.organizationId,identity.workspaceId,identity.role,hash]);
}
export function forgetSessionReadTokens(config:ReaderConfig):void { caches.delete(config); }
function refused(error:unknown):boolean {
  return error instanceof UpstreamError && [401,403,404].includes(error.status??0);
}

async function handoffJson(response:Response):Promise<unknown> {
  const reader=response.body?.getReader();
  if(!reader) throw new UpstreamError("exchange");
  const chunks:Uint8Array[]=[];let size=0;
  try {
    for(;;) {
      const part=await reader.read();if(part.done) break;
      size+=part.value.byteLength;
      if(size>HANDOFF_MAX_BYTES) throw new UpstreamError("exchange");
      chunks.push(part.value);
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } finally { await reader.cancel().catch(()=>{}); }
}

async function issue(config:ReaderConfig,identity:HistoryIdentity,previous:Held|null,marker:string):Promise<Held> {
  const api=config.sessionReadApi!;
  // Caller authority goes only to the configured Control origin. The read
  // client never sends user/org/scopes overrides or an internal/service secret.
  const path=`/api/v1/workspaces/${encodeURIComponent(identity.workspaceId)}/session-read/${previous?"refresh":"session"}`;
  let response:Response;
  try {
    response=await globalThis.fetch(new URL(path,config.publicBaseUrl),{
      method:"POST",redirect:"error",signal:AbortSignal.timeout(10_000),
      headers:{accept:"application/json","content-type":"application/json",authorization:`Bearer ${identity.callerToken}`,
        [MCP_READER_HEADER]:marker},
      body:JSON.stringify(previous?{refreshToken:previous.refreshToken}:{label:"mcp"}),
    });
  } catch { throw new UpstreamError("exchange"); }
  if(!response.ok) {
    await response.body?.cancel().catch(()=>{});
    throw new UpstreamError("exchange",response.status);
  }
  let value:unknown;
  try { value=await handoffJson(response); } catch { throw new UpstreamError("exchange"); }
  const result=pairSchema.safeParse(value);
  if(!result.success) throw new UpstreamError("exchange");
  const pair=result.data,now=Date.now();
  const accessExpiresAt=Date.parse(pair.accessTokenExpiresAt),refreshExpiresAt=Date.parse(pair.refreshTokenExpiresAt);
  if(pair.userId!==identity.userId || pair.orgId!==identity.organizationId || pair.workspaceId!==identity.workspaceId ||
    pair.baseUrl!==api.publicUrl || pair.audience!==api.publicUrl || accessExpiresAt<=now || accessExpiresAt>now+3_600_000 ||
    refreshExpiresAt<accessExpiresAt || (previous && (pair.refreshToken===previous.refreshToken || pair.sessionId!==previous.sessionId))) {
    throw new UpstreamError("exchange");
  }
  return {sessionId:pair.sessionId,baseUrl:pair.baseUrl,accessToken:pair.accessToken,accessExpiresAt,refreshToken:pair.refreshToken,refreshExpiresAt};
}

async function heldSession(config:ReaderConfig,identity:HistoryIdentity,marker:string,rejectedAccess?:string):Promise<Held> {
  const cache=cacheFor(config),key=cacheKey(identity),existing=cache.get(key);
  const current=existing?await existing.catch(error=>{if(refused(error)) throw error;return null;}):null;
  if(current && current.accessToken!==rejectedAccess && current.accessExpiresAt-EXPIRY_MARGIN_MS>Date.now()) return current;
  const latest=cache.get(key);
  if(latest && latest!==existing) return latest;
  const previous=current && current.refreshExpiresAt-EXPIRY_MARGIN_MS>Date.now()?current:null;
  const pending=issue(config,identity,previous,marker);
  if(!cache.has(key) && cache.size>=CACHE_LIMIT) cache.delete(cache.keys().next().value!);
  cache.set(key,pending);
  // Keep a refused session refused for this caller cache entry; do not turn a
  // failed refresh into fresh issuance on the next tool invocation.
  void pending.catch(error=>{
    if(!refused(error) && cache.get(key)===pending) {
      // An unavailable refresh has not authorized new issuance. Retain the
      // previous pair so the next attempt retries the same refresh lineage.
      if(previous) cache.set(key,Promise.resolve(previous));
      else cache.delete(key);
    }
  });
  return pending;
}

/**
 * SESSION_READ_API_POINT_SUMMARY_WORKSPACE: the admitted workspace (never a
 * tool argument; identity comes from MCP admission) must equal the one
 * configured id exactly, and only the point summary route is selected. Lists
 * and every other route keep the install-wide selection.
 */
function pointSummaryOverride(config:ReaderConfig,identity:HistoryIdentity,path:string):boolean {
  const selectedWorkspace=config.sessionReadPointSummaryWorkspace;
  return Boolean(selectedWorkspace) && identity.workspaceId===selectedWorkspace && POINT_SUMMARY_ROUTE.test(path);
}

export async function readViaSessionRead(config:ReaderConfig,identity:HistoryIdentity,path:string,params:URLSearchParams,marker:string,options:{timeoutMs?:number;maxBytes?:number}={}):Promise<HistoryRead|null> {
  const cursor=params.get("cursor");
  const selected=Boolean(config.sessionReadApi && (
    (config.sessionReadMcpReads && READ_ROUTES.test(path)) || pointSummaryOverride(config,identity,path)));
  // Every History reader is the read API, so its cursors stay valid either way.
  if(!selected) return null;
  // A foreign/legacy cursor cannot silently switch the selected backend.
  if(cursor && !RELAYFACTS_ROUTE.test(path) && !READ_API_CURSOR.test(cursor)) throw new ReadCursorExpiredError();
  const query=new URLSearchParams(params);query.delete("workspace");query.set("workspace",identity.workspaceId);
  let rejectedAccess:string|undefined;
  for(let attempt=0;attempt<2;attempt++) {
    const held=await heldSession(config,identity,marker,rejectedAccess);
    const url=new URL(`${path}?${query}`,held.baseUrl);
    if(url.origin!==new URL(held.baseUrl).origin) throw new UpstreamError("read");
    let response:Response;
    const signal=AbortSignal.timeout(Math.min(options.timeoutMs??15_000,15_000));
    try {
      response=await globalThis.fetch(url,{method:"GET",redirect:"error",signal,
        headers:{accept:"application/json",authorization:`Bearer ${held.accessToken}`}});
    } catch { throw new UpstreamError("read"); }
    if(response.headers.has("x-sessions-read-fenced")) {
      await response.body?.cancel().catch(()=>{});
      throw new UpstreamError("read",response.status,"Session read fenced");
    }
    if(response.status===401 && attempt===0) {
      await response.body?.cancel().catch(()=>{});
      rejectedAccess=held.accessToken; // Refresh through Control once, never remint.
      continue;
    }
    // Selection is final: every 501 stays unsupported on this backend,
    // whatever its reason or whether this is the first page. The reason is
    // reported (relayfacts tells a disabled flag from other refusals).
    if(response.status===501) return {status:"unsupported",reason:await unsupportedReason(response,signal,false,options.maxBytes)};
    if(!response.ok) {
      if(response.status===410 && cursor) {
        await response.body?.cancel().catch(()=>{});
        throw new ReadCursorExpiredError();
      }
      throw await upstreamReadFailure(response,signal,options.maxBytes);
    }
    if(response.headers.get(WORKSPACE_ATTESTATION_HEADER)!==identity.workspaceId) {
      await response.body?.cancel().catch(()=>{});
      throw new UpstreamError("read",response.status,"RelayHistory did not attest the workspace");
    }
    const body:unknown=await readResponseJson(response,options.maxBytes,signal).catch((error:unknown)=>{
      if(error instanceof UpstreamError) throw error;
      return null;
    });
    if(!isRecord(body)) throw new UpstreamError("read",response.status);
    return {status:"ok",body:normalizeReadIncomplete(body,response.headers.get(READ_INCOMPLETE_HEADER))};
  }
  throw new UpstreamError("read",401);
}

/** relaygate's session access routes (src/sessions/access.ts); nothing else is reachable through accessViaSessionRead. */
const ACCESS_ROUTES = /^\/v1\/sessions\/[^/]+\/access(?:\/reset|\/history)?$/;

/**
 * Session access calls with the acting person's own read token, held exactly
 * as for reads (minted through Control's public session-read route with the
 * MCP reader marker, so the token names reader kind `mcp`). Never a workspace
 * or service credential.
 *
 * Differences from readViaSessionRead: PATCH and POST carry a JSON body; a 401
 * is retried once with a refreshed token on GET only (a write is never
 * repeated); no `workspace=` parameter and no workspace attestation, because
 * relaygate's access routes are per session, not per workspace; every status
 * is returned to the caller, which maps it.
 */
export async function accessViaSessionRead(
  config:ReaderConfig,identity:HistoryIdentity,request:AccessRequest,marker:string,
):Promise<AccessReply> {
  if(!config.sessionReadMcpReads || !config.sessionReadApi) return {kind:"not_configured"};
  if(!ACCESS_ROUTES.test(request.path)) throw new UpstreamError("read",undefined,"Not a session access route");
  const write=request.method!=="GET";
  let rejectedAccess:string|undefined;
  for(let attempt=0;attempt<2;attempt++) {
    let held:Held;
    try { held=await heldSession(config,identity,marker,rejectedAccess); } catch { return {kind:"not_sent"}; }
    const query=request.query?.toString();
    const url=new URL(query?`${request.path}?${query}`:request.path,held.baseUrl);
    if(url.origin!==new URL(held.baseUrl).origin) return {kind:"not_sent"};
    let response:Response;
    try {
      response=await globalThis.fetch(url,{method:request.method,redirect:"error",signal:AbortSignal.timeout(15_000),
        headers:{accept:"application/json",authorization:`Bearer ${held.accessToken}`,
          ...(write?{"content-type":"application/json"}:{})},
        ...(write?{body:JSON.stringify(request.body??{})}:{})});
    } catch { return {kind:"lost"}; }
    if(response.status===401 && attempt===0 && !write) {
      await response.body?.cancel().catch(()=>{});
      rejectedAccess=held.accessToken; // Refresh through Control once, never remint.
      continue;
    }
    let body:unknown=null;
    try { body=await response.json(); } catch { body=null; }
    return {kind:"response",status:response.status,body};
  }
  return {kind:"response",status:401,body:null};
}
