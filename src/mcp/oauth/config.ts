import {parseShepherds, type ShepherdBinding} from "../../shepherd/bindings.js";
import { createMcpOidcIssuer, type McpOidcConfiguration } from "./oidc.js";
import { mcpOAuthPublicOriginAllowed } from "./protocol.js";

type Env = Record<string, string | undefined>;
/** Why an enabled connector flow cannot run; names an input, never a value. */
export type McpOAuthUnavailableReason = "public_url" | "oidc_signing_key";
export type McpOAuthConfig = {
  enabled: boolean;
  /** Non-null only when enabled: the OAuth surface answers 501 and no worker starts. */
  unavailable: null | {reason: McpOAuthUnavailableReason; detail: string};
  eventsEnabled: boolean;
  pumpEnabled: boolean;
  /** Dedicated credential for the verified provider-to-Events publisher. */
  providerEventsToken?: string;
  stagingCiIntake?: string;
  shepherds?: readonly ShepherdBinding[];
  /**
   * SELFHOST_GROK_ROUTINES_CLOUD_COPY (default off): Grok Bot routines use
   * Cloud's copied prompt, polling mode, event log and per-message wakes
   * (docs/specs/grok-bot-dynamic-prompt.md, Phase 1). Off keeps docs/grok-bot.md.
   */
  grokCloudCopy?: boolean;
  /**
   * SELFHOST_GROK_DYNAMIC_PROMPT (default off; requires the Cloud copy): the
   * pasted Grok routine prompt is a bootstrap that calls get_agent_rules on
   * every run (docs/agent-rules.md).
   */
  grokDynamicPrompt?: boolean;
  /** Null means OAuth without OpenID Connect; callers derive OIDC availability from this one value. */
  oidc: McpOidcConfiguration | null;
};

const ON=new Set(["on","true","1"]),OFF=new Set(["off","false","0"]);
/** Unset or empty takes the default; any other unrecognized spelling is an operator typo and fails. */
function flag(env: Env, name: string, fallback: boolean): boolean {
  const value=env[name]?.trim().toLowerCase();
  if(!value) return fallback;
  if(!ON.has(value) && !OFF.has(value)) throw new Error(`${name} must be on or off`);
  return ON.has(value);
}

/** True when the connector flow is enabled and has every input it needs. */
export function mcpOAuthActive(config: {mcpOAuth?: McpOAuthConfig}): boolean {
  return config.mcpOAuth?.enabled===true && !config.mcpOAuth.unavailable;
}

class OidcUnavailable extends Error {}

/**
 * Loads operator inputs only; it does not mount routes or start a scheduler.
 * Missing or invalid inputs do not fail start-up: they mark the flow unavailable.
 * Flag typos, the pump-without-events combination and an invalid dedicated
 * publisher credential when MCP Events is enabled still throw.
 */
export function loadMcpOAuthConfig(env: Env, readSecret: (name:string)=>string|undefined, publicBaseUrl?: string): McpOAuthConfig {
  const enabled=flag(env,"SELFHOST_MCP_OAUTH",true);
  const eventsEnabled=flag(env,"SELFHOST_MCP_EVENTS",false);
  const pumpEnabled=flag(env,"SELFHOST_MCP_EVENTS_PUMP",false);
  if(pumpEnabled && !eventsEnabled) throw new Error("SELFHOST_MCP_EVENTS_PUMP requires SELFHOST_MCP_EVENTS=on");
  const providerEventsToken=enabled && eventsEnabled ? readSecret("SELFHOST_MCP_PROVIDER_EVENTS_TOKEN") : undefined;
  if(providerEventsToken && (Buffer.byteLength(providerEventsToken)<32 || [
    "SELFHOST_INTERNAL_TOKEN", "SELFHOST_BOOTSTRAP_TOKEN", "RELAYCONTROL_INTROSPECT_SECRET",
    "RELAYFILE_CONTROL_BROKER_SECRET", "RELAYFILE_CONTROL_WORKSPACE_DELETE_SECRET", "RELAYCHIEF_CONTROL_RELAY_SECRET",
    "SESSION_ERASE_API_SECRET", "SESSION_READ_API_SECRET", "SELFHOST_CUSTOMER_SUPPORT_TOKEN",
  ].some(name=>readSecret(name)===providerEventsToken))) {
    throw new Error("SELFHOST_MCP_PROVIDER_EVENTS_TOKEN must be a dedicated credential of at least 32 bytes");
  }
  const grokCloudCopy=flag(env,"SELFHOST_GROK_ROUTINES_CLOUD_COPY",false);
  const grokDynamicPrompt=flag(env,"SELFHOST_GROK_DYNAMIC_PROMPT",false);
  if(grokDynamicPrompt && !grokCloudCopy) throw new Error("SELFHOST_GROK_DYNAMIC_PROMPT requires SELFHOST_GROK_ROUTINES_CLOUD_COPY=on");
  let oidc:McpOidcConfiguration|null=null;
  let reason:McpOAuthUnavailableReason|null=null,detail="";
  try { oidc=loadOidc(env,readSecret); } catch(error) {
    if(!(error instanceof OidcUnavailable)) throw error;
    reason="oidc_signing_key";detail=error.message;
  }
  if(publicBaseUrl!==undefined && !mcpOAuthPublicOriginAllowed(publicBaseUrl)) reason="public_url",detail="SELFHOST_PUBLIC_URL must be an HTTPS origin (or loopback HTTP) to serve OAuth";
  const workspace = env.SELFHOST_SHEPHERD_CI_INTAKE_WORKSPACE;
  const stagingCiIntake = env.SELFHOST_ENVIRONMENT === "staging" &&
    /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(workspace ?? "") ? workspace : undefined;
  const shepherds = enabled && eventsEnabled && env.SELFHOST_REPO_SHEPHERDS
    ? parseShepherds(env.SELFHOST_REPO_SHEPHERDS) : undefined;
  if (shepherds?.some(b => b.assignmentTrial && (b.workspaceId !== stagingCiIntake ||
      env.SELFHOST_SHEPHERD_WRITER_REPLY_WORKSPACE === stagingCiIntake)))
    throw Error("Assignment trials require staging intake and disabled writer replies");
  if (flag(env, "SELFHOST_SHEPHERD_EVENT_TRIAGE", false) && stagingCiIntake) {
    for (const b of shepherds ?? []) if (b.workspaceId === stagingCiIntake) {
      b.stagingEventTriageWorkspace = stagingCiIntake;
      if (flag(env, "SELFHOST_SHEPHERD_REPLY_REMINDER", false)) b.stagingReplyReminder = true;
      if (flag(env, "SELFHOST_SHEPHERD_WAKE_EVIDENCE", false)) b.stagingWakeEvidence = true;
    }
  }
  if (stagingCiIntake && env.SELFHOST_SHEPHERD_WRITER_REPLY_WORKSPACE === stagingCiIntake) {
    for (const b of shepherds ?? []) {
      const control = b.repoId === "1450141592" && b.repo === "AgentWorkforce/relay-control" &&
        b.agentName === "gpt-repo-relay-control-shepherd" && (b.workflow === "pulls" || b.workflow === "branches");
      const app = b.repoId === "1455893451" && b.repo === "AgentWorkforce/relay-app" &&
        b.agentName === "gpt-repo-relay-app-shepherd" && b.workflow === "branches";
      if (b.workspaceId === stagingCiIntake && b.mode === "lead" && b.writerEpoch && (control || app))
        b.stagingWriterReplies = true;
    }
  }
  return {enabled,unavailable:enabled && reason?{reason,detail}:null,eventsEnabled,pumpEnabled,grokCloudCopy,grokDynamicPrompt,
    ...(stagingCiIntake ? {stagingCiIntake} : {}),
    ...(shepherds ? {shepherds} : {}),
    ...(providerEventsToken ? {providerEventsToken} : {}),oidc:reason?null:oidc};
}

function loadOidc(env: Env, readSecret: (name:string)=>string|undefined): McpOidcConfiguration|null {
  // An unreadable _FILE (missing, unmounted, no permission) marks the flow
  // unavailable instead of stopping start-up. The detail names the variable
  // only, never the path or the loader's message. A value supplied both
  // directly and via _FILE is an operator contradiction and still throws.
  const secret=(name:string)=>{
    try { return readSecret(name); } catch(error) {
      if(env[name]?.trim() && env[`${name}_FILE`]?.trim()) throw error;
      throw new OidcUnavailable(`${name} could not be read; check its _FILE path`);
    }
  };
  const keyId=env.SELFHOST_MCP_OIDC_SIGNING_KEY_ID?.trim();
  const privateKeyPem=secret("SELFHOST_MCP_OIDC_SIGNING_KEY");
  const subjectSalt=secret("SELFHOST_MCP_OIDC_SUBJECT_SALT");
  const previousJson=secret("SELFHOST_MCP_OIDC_PREVIOUS_PUBLIC_KEYS");
  let oidc:McpOidcConfiguration|null=null;
  if(keyId || privateKeyPem || subjectSalt || previousJson) {
    if(!keyId || !privateKeyPem || !subjectSalt) {
      throw new OidcUnavailable("MCP OIDC requires SELFHOST_MCP_OIDC_SIGNING_KEY_ID, SIGNING_KEY and SUBJECT_SALT (secrets may use _FILE)");
    }
    let previousPublicKeys:McpOidcConfiguration["previousPublicKeys"];
    if(previousJson) {
      let value:unknown;
      try { value=JSON.parse(previousJson); } catch { throw new OidcUnavailable("SELFHOST_MCP_OIDC_PREVIOUS_PUBLIC_KEYS must be a JSON array"); }
      if(!Array.isArray(value) || value.length>2 || value.some(entry=>!entry || typeof entry!=="object" ||
        typeof entry.kid!=="string" || typeof entry.expiresAt!=="string" || !entry.publicJwk || typeof entry.publicJwk!=="object")) {
        throw new OidcUnavailable("SELFHOST_MCP_OIDC_PREVIOUS_PUBLIC_KEYS must contain at most two public key entries with kid and expiresAt strings");
      }
      previousPublicKeys=value;
    }
    oidc={keyId,privateKeyPem,subjectSalt,...(previousPublicKeys?{previousPublicKeys}:{})};
    // Validate RSA strength, key IDs/material, public-only rotation keys and
    // expiry now. No signing material is included in configuration errors.
    try { createMcpOidcIssuer(oidc); } catch { throw new OidcUnavailable("MCP OIDC signing configuration is invalid; check the RSA key, key IDs, public rotation keys and expiry"); }
  }
  return oidc;
}
