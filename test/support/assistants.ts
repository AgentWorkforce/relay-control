import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import type { TestContext } from "node:test";
import { createHostedAssistants } from "../../src/assistants/setup.js";
import { createMcpOAuthProtocol } from "../../src/mcp/oauth/protocol.js";
import { McpOAuthSessions } from "../../src/mcp/oauth/sessions.js";
import { ControlPlaneStore } from "../../src/store.js";
import { copilotDesktopSetup, MCP_PATH } from "./copilot-desktop.js";
import { testFeatures } from "./features.js";

export const WEBHOOK_ORIGIN = "https://hooks.partner.test";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
export const deadline = (ms = 60_000) => new Date(Date.now() + ms).toISOString();

/** A partner workspace with opted-in assistants on a simulated Relaycast. */
export async function assistantSetup(t: TestContext) {
  const partnerWorkspaces: string[] = [];
  const env = await copilotDesktopSetup(t, { features: testFeatures("assistants"), assistantEmail: true }, undefined, {
    assistantWebhookOrigins: [WEBHOOK_ORIGIN],
    assistantPartnerWorkspaces: partnerWorkspaces,
    mcpOAuth: { enabled: true, unavailable: null, eventsEnabled: true, pumpEnabled: false, grokCloudCopy: false, oidc: null },
  });
  partnerWorkspaces.push(env.workspaceId);
  const cookie = await env.browserSession();
  const origin = env.origin;
  type Options = { method?: string; body?: unknown; token?: string; cookie?: string; origin?: string };
  const call = async (path: string, options: Options = {}, status = 200) => {
    const answer = await fetch(`${origin}/cloud/api/v1${path}`, { method: options.method ?? (options.body === undefined ? "GET" : "POST"),
      headers: { ...(options.token ? { authorization: `Bearer ${options.token}` } : {}), ...(options.cookie ? { cookie: options.cookie } : {}),
        origin: options.origin ?? origin, ...(options.body === undefined ? {} : { "content-type": "application/json" }) },
      ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }) });
    const text = await answer.text();
    assert.equal(answer.status, status, `${options.method ?? ""} ${path}: ${text}`);
    assert.equal(answer.headers.get("cache-control")?.includes("no-store"), true, path);
    return JSON.parse(text) as Record<string, any>;
  };
  const apps = `/workspaces/${env.workspaceId}/assistant-apps`;
  const newApp = (name: string, extra: object = {}) => call(apps, { cookie, body: { name, environment: "test",
    returnOrigins: ["https://crm.partner.test"], ...extra } }, 201);

  /** An opted-in assistant of the owner, as its real OAuth connection leaves it. */
  async function assistant(provider: "dot" | "grok-bot" | "muse", name: string = provider, userId = env.ownerId) {
    const peer = env.world.addAgent(name), db = env.database, dot = provider === "dot";
    const grantId = randomUUID(), bindingId = dot ? randomUUID() : grantId, family = randomUUID(), clientId = "mcpc_" + randomUUID();
    const path = dot || provider === "muse" ? "/api/v1/mcp/relay-events" : MCP_PATH, scopes = dot || provider === "muse" ? ["relay:events", "relay:mcp"] : ["relay:mcp"];
    const protocol = createMcpOAuthProtocol({ publicOrigin: origin, enabledResources: [path] });
    await db.query("INSERT INTO mcp_oauth_clients(client_id,redirect_uris) VALUES ($1,$2)",
      [clientId, [dot ? "https://chatgpt.com/connector_platform_oauth_redirect" : provider === "muse" ? "https://muse.ai/callback" : "https://x.ai/callback"]]);
    await db.query(`INSERT INTO mcp_oauth_grants(id,client_id,user_id,organization_id,workspace_id,agent_name,scopes,resource,
      token_family_id,chatgpt_events,agent_remote_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
    [grantId, clientId, userId, env.orgId, env.workspaceId, name, scopes, protocol.mcpResourceUrl(path), family, dot, peer.id]);
    await db.transaction(tx => new McpOAuthSessions(db, { protocol, tenancyMode: "multi" }).issue(tx,
      { organizationId: env.orgId, workspaceId: env.workspaceId, userId, grantId, tokenFamilyId: family, scopes }));
    const participant = randomUUID();
    await db.query(`INSERT INTO hosted_relay_participants(id,workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,
      token_ciphertext,chat_grant_id) VALUES ($1,$2,$3,'rw_primary',$4,$5,'unused',$6)`,
    [participant, env.workspaceId, userId, name, peer.id, dot ? grantId : null]);
    if (dot) await db.query(`INSERT INTO mcp_chat_identities(id,grant_id,session_hash,participant_id,created_at,last_seen_at)
      VALUES ($1,$2,$3,$4,now(),now())`, [bindingId, grantId, "chat-" + name, participant]);
    else await db.query("INSERT INTO grok_bot_routines(grant_id,credentials_ciphertext,cloud_copy,reply_mode) VALUES ($1,'unused',true,'answer')", [grantId]);
    if (provider === "muse") {
      await db.query("UPDATE grok_bot_routines SET delivery_mode='polling',credentials_ciphertext=NULL,relay_workspace_id='rw_primary' WHERE grant_id=$1", [grantId]);
      await db.query("INSERT INTO muse_polling(grant_id,feed_id,enabled,hint_enabled) VALUES ($1,$2,true,true)", [grantId, `sub_${randomUUID().replaceAll("-", "")}`]);
    }
    return { provider, bindingId, peer, grantId };
  }
  const hosted = (webhook?: typeof fetch) => createHostedAssistants(new ControlPlaneStore(env.database, KEYRING, 0), env.config,
    { relaycast: env.messagingFetch, ...(webhook ? { webhook } : {}) });
  const start = async (app: Record<string, any>, user = "maya", org = "acme") => {
    const made = await call(`/assistants/organizations/${org}/users/${user}/connect-sessions`, { token: app.apiKey, body: {} }, 201);
    return { ...made, secret: new URL(made.url).hash.slice(1) } as { id: string; url: string; secret: string };
  };
  /** The assistant answers the request privately in the right thread. */
  const draft = (peer: { name: string }, requestId: string, text: string) => {
    const asked = [...env.world.messages.values()].find(message => message.text.includes(requestId))!;
    const reply = env.world.sendAs(peer.name, asked.agent_name, `[draft ${requestId}]\n${text}`);
    env.world.messages.get(reply.message.id)!.thread_id = asked.thread_id ?? asked.id;
    return asked;
  };
  return { env, cookie, call, apps, newApp, assistant, hosted, start, draft };
}
