import { randomUUID } from "node:crypto";
import type { SqlExecutor } from "../../database.js";
import { revokeMcpOAuthSessionFamily } from "./sessions.js";

type Grant = { id:string; token_family_id:string; user_id:string; organization_id:string; workspace_id:string;
  client_id:string; agent_name:string; agent_remote_id:string|null; revoked_at:Date|string|null; revoked_reason:string|null };

/** Caller holds user->organization locks. Authority and teardown intent commit together. */
export async function revokeMcpOAuthGrantRows(tx:SqlExecutor,id:string,reason:string,now:Date):Promise<boolean> {
  const grant=(await tx.query<Grant>("SELECT * FROM mcp_oauth_grants WHERE id=$1 FOR UPDATE",[id])).rows[0];
  if(!grant) return false;
  await tx.query("DELETE FROM grok_bot_routines WHERE grant_id=$1", [id]);
  await tx.query(`UPDATE mcp_oauth_grants SET revoked_at=$2,revoked_reason=$3 WHERE id=$1 AND revoked_at IS NULL`,[id,now,reason]);
  await tx.query(`UPDATE capy_grant_permits SET revoked_at=$2,revoke_reason='grant_revoked'
    WHERE grant_id=$1 AND revoked_at IS NULL`,[id,now]);
  await revokeMcpOAuthSessionFamily(tx,{
    grantId:id,tokenFamilyId:grant.token_family_id,userId:grant.user_id,
    organizationId:grant.organization_id,workspaceId:grant.workspace_id,
  },`oauth_grant_${grant.revoked_reason??reason}`,now);
  // A device this connector approved (approve_relay_device) holds its own
  // session. Disconnecting the connector ends that session's whole token
  // family too, and voids an approval the device has not collected yet.
  await tx.query(`UPDATE token_sessions SET revoked_at=$2,revoked_reason='oauth_grant_revoked',updated_at=$2
    WHERE revoked_at IS NULL AND token_family_id IN (
      SELECT s.token_family_id FROM device_authorizations d JOIN token_sessions s ON s.id=d.api_token_session_id
       WHERE d.approved_by_oauth_grant_id=$1)`,[id,now]);
  await tx.query(`UPDATE device_authorizations SET status='denied',updated_at=$2
    WHERE approved_by_oauth_grant_id=$1 AND status='approved'`,[id,now]);
  await tx.query(`INSERT INTO mcp_oauth_revocations
    (id,grant_id,token_family_id,user_id,organization_id,workspace_id,client_id,agent_name,agent_remote_id,reason,created_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT (grant_id) DO NOTHING`,
  [randomUUID(),id,grant.token_family_id,grant.user_id,grant.organization_id,grant.workspace_id,grant.client_id,
    grant.agent_name,grant.agent_remote_id,grant.revoked_reason??reason,now]);
  return grant.revoked_at===null;
}

/** Explicit organization departure, all workspaces; caller already holds user->org locks. */
export async function revokeOrganizationMcpOAuthGrants(tx:SqlExecutor,owner:{userId:string;organizationId:string},now=new Date()):Promise<void> {
  await tx.query(`UPDATE mcp_oauth_authorization_codes SET expires_at=$3
    WHERE user_id=$1 AND organization_id=$2 AND expires_at>$3`,[owner.userId,owner.organizationId,now]);
  const grants=await tx.query<{id:string}>(`SELECT id FROM mcp_oauth_grants
    WHERE user_id=$1 AND organization_id=$2 ORDER BY id`,[owner.userId,owner.organizationId]);
  for(const {id} of grants.rows) await revokeMcpOAuthGrantRows(tx,id,"organization_left",now);
}
