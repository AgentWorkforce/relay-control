import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import type { Database } from "../database.js";
import { admissionConnectorKind, isGrokRoutineKind, usedRedirectUrisSql } from "../mcp/oauth/connector-kind.js";
import type { Actor, ResolveAssistant } from "./client.js";

type Owner = { organizationId: string; workspaceId: string; userId: string };
type Target = { from_filter: string | null; agent_name: string; agent_remote_id: string; redirect_uris: string[]; used: string[]; client_name: string | null };

/**
 * Resolve an already consented assistant in the owner's workspace. The host
 * maps the authenticated partner user to a Relay owner and supplies a private
 * inbox client plus the current roster address for an immutable remote ID.
 */
export function workspaceAssistants(db: Database, publicOrigin: string, host: {
  museEnabled?: boolean;
  owner(actor: Actor): Promise<Owner>;
  inbox(owner: Owner, remoteId: string): Promise<{ senderName: string; address: string; client: Pick<Client, "callTool"> }>;
}): ResolveAssistant {
  const origin = new URL(publicOrigin).origin;
  return async (actor, binding, purpose = "deliver") => {
    const owner = await host.owner(actor);
    const dot = binding.provider === "dot", muse = binding.provider === "muse";
    const delivering = purpose !== "review";
    if (muse && delivering && !host.museEnabled) throw new Error("Assistant unavailable");
    const resources = dot || muse ? [origin + "/cloud/api/v1/mcp/relay-events"]
      : [origin + "/mcp", origin + "/cloud/api/v1/mcp/shared-sessions"];
    const scopes = dot || muse ? ["relay:events", "relay:mcp"] : ["relay:mcp"];
    const row = (await db.query<Target>(`
      SELECT ${dot ? "NULL::text" : "r.from_filter"} AS from_filter,p.agent_name,p.agent_remote_id,c.client_name,c.redirect_uris,
        ${usedRedirectUrisSql("g.id", "g.client_id")} AS used
      FROM mcp_oauth_grants g JOIN mcp_oauth_clients c ON c.client_id=g.client_id
      JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
      JOIN organization_memberships m ON m.organization_id=g.organization_id AND m.user_id=g.user_id AND m.role <> 'guest'
      JOIN hosted_relay_participants p ON p.workspace_id=w.id AND p.user_id=g.user_id
        AND p.relaycast_workspace_id=w.relaycast_workspace_id
      ${dot ? `JOIN mcp_chat_identities i ON i.participant_id=p.id AND i.grant_id=g.id
          WHERE i.id=$1 AND i.session_hash NOT LIKE 'restore:%' AND p.chat_grant_id=g.id AND g.chatgpt_events`
        : `JOIN grok_bot_routines r ON r.grant_id=g.id
          ${muse ? `JOIN muse_polling mp ON mp.grant_id=g.id ${delivering ? "AND mp.enabled AND NOT mp.delivery_paused" : ""}` : ""}
          WHERE g.id=$1 AND ${muse ? "r.delivery_mode='polling' AND r.relay_workspace_id=w.relaycast_workspace_id AND r.relay_left_at IS NULL" : "r.reply_mode='answer'"} AND r.cloud_copy
            AND (r.delivery_mode='polling' OR r.credentials_ciphertext IS NOT NULL)
            AND p.agent_remote_id=g.agent_remote_id AND p.agent_name=g.agent_name AND p.chat_grant_id IS NULL`}
        AND g.user_id=$2 AND g.organization_id=$3 AND g.workspace_id=$4
        AND g.resource=ANY($5::text[]) AND g.revoked_at IS NULL AND g.scopes @> $6::text[]
        AND EXISTS (SELECT 1 FROM mcp_oauth_sessions s WHERE s.grant_id=g.id AND s.token_family_id=g.token_family_id
          AND s.revoked_at IS NULL AND s.refresh_token_expires_at>now() AND s.scopes @> $6::text[])`,
      [binding.bindingId,owner.userId,owner.organizationId,owner.workspaceId,resources,scopes])).rows[0];
    if (!row) throw new Error("Assistant unavailable");
    const kind = admissionConnectorKind({ clientName: row.client_name, redirectUris: row.redirect_uris }, row.used);
    if (dot ? kind !== "chatgpt" : muse ? kind !== "muse" : !isGrokRoutineKind(kind)) throw new Error("Assistant unavailable");
    const inbox = await host.inbox(owner, row.agent_remote_id);
    if ((!muse || delivering) && row.from_filter && (muse ? row.from_filter.toLowerCase() !== inbox.senderName.toLowerCase() : row.from_filter !== inbox.senderName)) throw new Error("Assistant sender excluded");
    if (inbox.address !== binding.address || !binding.address.startsWith(row.agent_name + "@")) {
      throw new Error("Assistant address changed");
    }
    return inbox.client;
  };
}
