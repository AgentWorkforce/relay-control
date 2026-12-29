import type { SqlExecutor } from "../database.js";
import { currentTeamsOf } from "../teams/directory-sync.js";

/** Active, explicit memberships only. Never include the internal-members group.
 * Recheck the source team to exclude stale synced assignments. */
export async function memberGroups(db: SqlExecutor, workspace: string, user: string, sync: boolean, at?: string) {
  const teams = sync ? await currentTeamsOf(db, workspace, user) : [];
  const { rows } = await db.query<{ group_id: string; name: string | null; team_id: string | null; team_name: string | null }>(
    `SELECT a.group_id, g.display_name AS name, m.team_id, t.name AS team_name
       FROM workspace_directory_assignments a
       JOIN workspace_directory_groups g USING (workspace_id,group_id)
       JOIN workspaces w ON w.id = a.workspace_id
       JOIN organization_memberships o ON o.organization_id=w.organization_id AND o.user_id=a.user_id
       LEFT JOIN workspace_team_directory_groups m ON m.workspace_id=a.workspace_id AND m.group_id=a.group_id
       LEFT JOIN organization_teams t ON t.id=m.team_id AND t.organization_id=w.organization_id AND t.archived_at IS NULL
      WHERE a.workspace_id=$1 AND a.user_id=$2 AND g.active AND o.role <> 'guest'
        AND NOT EXISTS (SELECT 1 FROM workspace_member_directory_groups x
                        WHERE x.workspace_id=a.workspace_id AND x.group_id=a.group_id)
        ${at ? "AND a.assigned_at <= $3::timestamptz" : ""}
      ORDER BY a.group_id`, at ? [workspace, user, at] : [workspace, user]);
  return rows.filter(r => !r.team_id || (r.team_name && teams.includes(r.team_id)));
}
