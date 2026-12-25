import type { SqlExecutor } from "../database.js";

/** Audit effective privileges, including inherited and column-only grants, for
 * every non-system role able to fire the installed Claude invalidation triggers.
 * This grants nothing. Run after runtime grants, before the migration commits.
 * PostgreSQL's pg_* group roles are not application execution roles; their
 * effective privileges are checked through each inheriting application role. */
export const CLAUDE_TRIGGER_PRIVILEGE_QUERY = `WITH targets AS (
  SELECT c.oid,c.relname,c.relnamespace,t.tgtype,t.tgattr
  FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_proc p ON p.oid=t.tgfoid
  WHERE NOT t.tgisinternal AND p.proname IN ('invalidate_claude_chat_route','clear_claude_chat_push_secret')
    AND c.relnamespace=(SELECT relnamespace FROM pg_class WHERE oid=to_regclass('claude_chat_routes'))
), writers AS (
  SELECT DISTINCT r.oid AS role_oid,r.rolname AS role_name,t.relname
  FROM pg_roles r CROSS JOIN targets t
  WHERE r.rolname !~ '^pg_' AND has_schema_privilege(r.oid,t.relnamespace,'USAGE') AND (
    ((t.tgtype::int & 16)<>0 AND (
      (cardinality(t.tgattr::smallint[])=0 AND has_any_column_privilege(r.oid,t.oid,'UPDATE')) OR
      EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=t.oid AND a.attnum=ANY(t.tgattr::smallint[])
        AND has_column_privilege(r.oid,t.oid,a.attname,'UPDATE')))) OR
    ((t.tgtype::int & 8)<>0 AND has_table_privilege(r.oid,t.oid,'DELETE')) OR
    ((t.tgtype::int & 4)<>0 AND has_any_column_privilege(r.oid,t.oid,'INSERT')))
), route_reads AS (
  SELECT w.*,unnest(CASE w.relname
    WHEN 'mcp_chat_identities' THEN ARRAY['identity_id']
    WHEN 'mcp_oauth_grants' THEN ARRAY['grant_id']
    WHEN 'hosted_relay_participants' THEN ARRAY['participant_id']
    WHEN 'workspaces' THEN ARRAY['workspace_id']
    WHEN 'workspace_departures' THEN ARRAY['user_id','workspace_id']
    WHEN 'mcp_oauth_clients' THEN ARRAY['grant_id']
    WHEN 'organization_memberships' THEN ARRAY['user_id','workspace_id']
    ELSE ARRAY[]::text[] END) AS column_name FROM writers w
), required AS (
  SELECT role_oid,role_name,'claude_chat_routes'::text AS table_name,NULL::text AS column_name,'DELETE'::text AS privilege
    FROM writers WHERE relname<>'claude_chat_routes'
  UNION ALL SELECT role_oid,role_name,'claude_chat_routes',column_name,'SELECT' FROM route_reads
  UNION ALL SELECT role_oid,role_name,'claude_chat_push_credentials','participant_id','SELECT' FROM writers
  UNION ALL SELECT role_oid,role_name,'claude_chat_push_credentials',unnest(ARRAY['credential_ciphertext','agent_credential_hash','updated_at']),'UPDATE' FROM writers
  UNION ALL SELECT role_oid,role_name,'workspaces',unnest(ARRAY['id','organization_id']),'SELECT'
    FROM writers WHERE relname='organization_memberships'
  UNION ALL SELECT role_oid,role_name,'mcp_oauth_grants',unnest(ARRAY['id','client_id']),'SELECT'
    FROM writers WHERE relname='mcp_oauth_clients'
)
SELECT DISTINCT role_name,table_name,column_name,privilege FROM required
WHERE NOT CASE WHEN column_name IS NULL THEN has_table_privilege(role_oid,to_regclass(table_name),privilege)
  ELSE has_column_privilege(role_oid,to_regclass(table_name),column_name,privilege) END
ORDER BY role_name,table_name,column_name,privilege`;

export async function assertClaudeChatTriggerPrivileges(transaction: SqlExecutor): Promise<void> {
  const missing=await transaction.query<{role_name:string;table_name:string;column_name:string|null;privilege:string}>(CLAUDE_TRIGGER_PRIVILEGE_QUERY);
  if(missing.rows.length){
    const roles=[...new Set(missing.rows.map(row=>row.role_name))].join(", ");
    throw new Error(`Claude Chat invalidation privileges missing for role(s): ${roles}; migration rolled back before activation`);
  }
}
