import { randomUUID } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import { lockUser } from "../tenancy.js";
import { admissionConnectorKind } from "../mcp/oauth/connector-kind.js";
import type { ClaudeDeliveryScope } from "./claude-chat-delivery-attempts.js";
import { MessagingHttpError } from "./http.js";

export type ClaudeDeliveryOwner = { userId: string; workspaceId: string };
type Target = Record<string, unknown> & {
  identity_id: string; participant_id: string; grant_id: string; agent_name: string;
  relay_agent_id: string; relay_workspace_id: string;
  client_name: string | null; redirect_uris: string[]; used_redirect_uris: string[];
};
export type ClaudeChatRoute = Record<string, unknown> & {
  id: string; user_id: string; workspace_id: string; identity_id: string;
  participant_id: string; grant_id: string; relay_agent_id: string; relay_workspace_id: string;
  native_organization_id: string; native_session_id: string;
};
const forbidden = () => new MessagingHttpError(403, "claude_route_unavailable", "This Claude Chat delivery route is unavailable. Select the chat again in Desktop.");
// Read one overflow sentinel so a truncated callback set never gains admission.
export const MAX_CLAUDE_CALLBACK_URIS = 32;
const targetSql = `SELECT i.id AS identity_id, p.id AS participant_id, g.id AS grant_id,
  p.agent_name, p.agent_remote_id AS relay_agent_id, p.relaycast_workspace_id AS relay_workspace_id,
  c.client_name, c.redirect_uris,
  ARRAY(SELECT DISTINCT code.redirect_uri FROM mcp_oauth_authorization_codes code
    WHERE code.grant_id=g.id AND code.client_id=g.client_id AND code.consumed_at IS NOT NULL
    LIMIT ${MAX_CLAUDE_CALLBACK_URIS + 1}) AS used_redirect_uris
  FROM mcp_oauth_grants g JOIN mcp_oauth_clients c ON c.client_id=g.client_id
  JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
  JOIN organization_memberships m ON m.organization_id=w.organization_id AND m.user_id=g.user_id AND m.role<>'guest'
  JOIN hosted_relay_participants p ON p.chat_grant_id=g.id AND p.user_id=g.user_id AND p.workspace_id=w.id
    AND p.relaycast_workspace_id=w.relaycast_workspace_id
  JOIN mcp_chat_identities i ON i.grant_id=g.id AND i.participant_id=p.id
  WHERE g.user_id=$1 AND g.workspace_id=$2 AND g.revoked_at IS NULL AND 'relay:mcp'=ANY(g.scopes)`;
const isClaude = (target: Target) => Array.isArray(target.used_redirect_uris)
  && target.used_redirect_uris.length <= MAX_CLAUDE_CALLBACK_URIS
  && target.used_redirect_uris.every(uri => typeof uri === "string")
  && admissionConnectorKind({ clientName: target.client_name, redirectUris: target.redirect_uris }, target.used_redirect_uris) === "claude-chat";

/** Person-selected delivery destinations only. These rows confer no sender authority. */
export class ClaudeChatRoutes {
  constructor(readonly options: {
    database: Database;
    /** Fresh personal authentication inside each transaction; never an MCP grant. */
    authorizePerson(tx: SqlExecutor, owner: ClaudeDeliveryOwner): Promise<void>;
  }) {}

  async targets(owner: ClaudeDeliveryOwner) {
    return this.options.database.transaction(async tx => {
      await this.options.authorizePerson(tx, owner);
      return (await tx.query<Target>(targetSql + " ORDER BY p.agent_name,i.id", [owner.userId, owner.workspaceId])).rows
        .filter(isClaude).map(({ identity_id, participant_id, grant_id, agent_name }) => ({ identity_id, participant_id, grant_id, agent_name }));
    });
  }

  async list(owner: ClaudeDeliveryOwner) {
    return this.options.database.transaction(async tx => {
      await this.options.authorizePerson(tx, owner);
      // Stale destinations are never returned as active. Validation is repeated
      // under locks before every receipt transition, not trusted from this list.
      const targets = (await tx.query<Target>(targetSql, [owner.userId, owner.workspaceId])).rows.filter(isClaude);
      const rows = (await tx.query<ClaudeChatRoute>("SELECT * FROM claude_chat_routes WHERE user_id=$1 AND workspace_id=$2 ORDER BY created_at,id", [owner.userId, owner.workspaceId])).rows;
      return rows.filter(row => targets.some(t => t.identity_id === row.identity_id && t.participant_id === row.participant_id
        && t.grant_id === row.grant_id && t.relay_agent_id === row.relay_agent_id && t.relay_workspace_id === row.relay_workspace_id));
    });
  }

  async read(owner: ClaudeDeliveryOwner, routeId: string): Promise<ClaudeChatRoute> {
    return this.options.database.transaction(async tx => {
      const row = (await tx.query<ClaudeChatRoute>("SELECT * FROM claude_chat_routes WHERE id::text=$1 AND user_id=$2 AND workspace_id=$3",
        [routeId, owner.userId, owner.workspaceId])).rows[0];
      if (!row) throw forbidden();
      await this.authorize(tx, claudeRouteScope(row, "1"));
      return row;
    });
  }

  async bind(owner: ClaudeDeliveryOwner, input: { identityId: string; nativeOrganizationId: string; nativeSessionId: string }) {
    if (!/^cse_[A-Za-z0-9]{10,128}$/.test(input.nativeSessionId)
      || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(input.nativeOrganizationId)) {
      throw new MessagingHttpError(400, "invalid_request", "Select a native Claude organization and cloud chat.");
    }
    return this.options.database.transaction(async tx => {
      // Session and membership revokers take the user lock before token rows.
      await lockUser(tx, owner.userId);
      await this.options.authorizePerson(tx, owner);
      const target = (await tx.query<Target>(targetSql + " AND i.id::text=$3 FOR SHARE OF g,p,w,i,m", [owner.userId, owner.workspaceId, input.identityId])).rows[0];
      if (!target || !isClaude(target)) throw forbidden();
      // Never silently replace a destination. The person must unbind explicitly;
      // a new bind then gets a new generation, even for the same native CSE.
      const conflicts = await tx.query("SELECT 1 FROM claude_chat_routes WHERE participant_id=$1 OR (user_id=$2 AND workspace_id=$3 AND native_organization_id=$4 AND native_session_id=$5)",
        [target.participant_id, owner.userId, owner.workspaceId, input.nativeOrganizationId, input.nativeSessionId]);
      if (conflicts.rows.length) throw new MessagingHttpError(409, "claude_route_conflict", "This Relay identity or Claude chat is already linked. Unlink it explicitly before choosing another destination.");
      return (await tx.query<ClaudeChatRoute>(`INSERT INTO claude_chat_routes
        (id,user_id,workspace_id,grant_id,identity_id,participant_id,relay_workspace_id,relay_agent_id,native_organization_id,native_session_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`, [randomUUID(), owner.userId, owner.workspaceId,
        target.grant_id, target.identity_id, target.participant_id, target.relay_workspace_id, target.relay_agent_id,
        input.nativeOrganizationId, input.nativeSessionId])).rows[0]!;
    });
  }

  async unbind(owner: ClaudeDeliveryOwner, routeId: string) {
    return this.options.database.transaction(async tx => {
      await lockUser(tx, owner.userId);
      await this.options.authorizePerson(tx, owner);
      // Receipts deliberately survive unbinding. An uncertain send must not
      // become retryable merely because the same chat was linked again.
      await tx.query("DELETE FROM claude_chat_routes WHERE id::text=$1 AND user_id=$2 AND workspace_id=$3", [routeId, owner.userId, owner.workspaceId]);
    });
  }

  async authorize(tx: SqlExecutor, scope: ClaudeDeliveryScope) {
    // Invalidation triggers delete this exact association on authority changes.
    // Lock it before reading authority, so committed invalidation cannot leave
    // a stale transition. Bind still locks authority rows until insertion.
    const route = (await tx.query<ClaudeChatRoute>(`SELECT * FROM claude_chat_routes
      WHERE id=$1 AND participant_id=$2 AND grant_id=$3 AND user_id=$4 AND workspace_id=$5
        AND relay_workspace_id=$6 AND relay_agent_id=$7
        AND native_organization_id=$8 AND native_session_id=$9 FOR SHARE`,
      [scope.associationId,scope.participantId,scope.grantId,scope.userId,scope.workspaceId,
       scope.relayWorkspaceId,scope.relayAgentId,scope.nativeOrganizationId,scope.nativeSessionId])).rows[0];
    if (!route) throw forbidden();
    await this.options.authorizePerson(tx, scope);
    const target = (await tx.query<Target>(targetSql + " AND p.id=$3 AND i.id=$4",
      [scope.userId,scope.workspaceId,scope.participantId,route.identity_id])).rows
      .find(t => t.grant_id === scope.grantId && t.relay_workspace_id === scope.relayWorkspaceId
        && t.relay_agent_id === scope.relayAgentId && isClaude(t));
    if (!target) throw forbidden();
  }
}

export function claudeRouteScope(route: ClaudeChatRoute, messageId: string): ClaudeDeliveryScope {
  return { associationId: route.id, userId: route.user_id, workspaceId: route.workspace_id, grantId: route.grant_id,
    participantId: route.participant_id, relayWorkspaceId: route.relay_workspace_id, relayAgentId: route.relay_agent_id,
    nativeOrganizationId: route.native_organization_id, nativeSessionId: route.native_session_id, messageId };
}
