import type { Database, SqlExecutor } from "../database.js";
import { removeGuestsFromDirectoryInTx } from "../group-directory/store.js";

/**
 * Team → workspace directory synchronization (docs/team-scoped-sessions.md).
 *
 * Organization teams are not directory groups. For a workspace whose
 * `workspace_session_audience.team_sync` is on, this keeps one directory group
 * per live team of the workspace's organization, and one internal-members
 * group, in step with:
 *
 * - each team's members: the people whose primary team it is (the open window
 *   in organization_team_assignments) plus its extra access members;
 * - the internal-members group: every non-guest member of the organization.
 *
 * Guests are never enrolled, and a guest found in the directory is removed from
 * it (every group, manual ones too). A team's group is created once and never reused:
 * archiving the team retires its group (Relaygate keeps the gid tombstoned) and
 * the mapping row stays, so a later team never inherits it. Groups that no team
 * maps to (named groups an administrator made) are left alone.
 *
 * It runs under the directory head lock, so it serializes with every other
 * directory write. The directory triggers advance the version only when a row
 * actually changes, so a sync with nothing to do publishes nothing new.
 */

export type DefaultAudience = "all_teams" | "single_team" | "private" | "workspace";

export type WorkspaceAudienceSettings = {
  teamSync: boolean;
  defaultAudience: DefaultAudience;
};

export type TeamSyncResult = {
  /** False when team sync is off for the workspace; any groups an earlier sync made are retired. */
  synced: boolean;
  teamGroups: number;
  retiredGroups: number;
  memberGroupId: string | null;
};

const NAME_MAX = 80;

/**
 * What a workspace created from now on gets, written as an explicit row at
 * creation (src/workspace-create.ts): "things should just work without making
 * a team".
 */
export const NEW_WORKSPACE_AUDIENCE: WorkspaceAudienceSettings = { teamSync: true, defaultAudience: "single_team" };

/**
 * A workspace without a row was made before team sync was on by default. It
 * reads as off, and the as-of decision gives its sessions private
 * (`no_setting_history`), so nothing accepted before an operator turns it on
 * is ever widened. Turning it on is an explicit PATCH that writes the row, or
 * the opt-in backfill (SELFHOST_TEAM_SYNC_BACKFILL), which writes only a
 * workspace with no row.
 */
const NO_ROW: WorkspaceAudienceSettings = { teamSync: false, defaultAudience: "single_team" };

export async function workspaceAudienceSettings(db: SqlExecutor, workspaceId: string): Promise<WorkspaceAudienceSettings> {
  const { rows } = await db.query<{ team_sync: boolean; default_audience: DefaultAudience }>(
    "SELECT team_sync, default_audience FROM workspace_session_audience WHERE workspace_id = $1",
    [workspaceId],
  );
  return rows[0]
    ? { teamSync: rows[0].team_sync, defaultAudience: rows[0].default_audience }
    : { ...NO_ROW };
}

/**
 * Write a workspace's settings; its history trigger records the change at this
 * instant. With `onlyIfUnset` it writes only a workspace that has no row (it
 * never chose either way) and answers null, writing nothing, when a row is
 * there: the team-sync backfill (src/teams/team-sync-backfill.ts). That is one
 * `ON CONFLICT DO NOTHING` insert, so a choice committed or in flight from
 * another writer always wins over it, and two concurrent callers write once.
 */
export async function setWorkspaceAudienceSettings(
  db: SqlExecutor,
  workspaceId: string,
  settings: Partial<WorkspaceAudienceSettings>,
): Promise<WorkspaceAudienceSettings>;
export async function setWorkspaceAudienceSettings(
  db: SqlExecutor,
  workspaceId: string,
  settings: Partial<WorkspaceAudienceSettings>,
  options: { onlyIfUnset: true },
): Promise<WorkspaceAudienceSettings | null>;
export async function setWorkspaceAudienceSettings(
  db: SqlExecutor,
  workspaceId: string,
  settings: Partial<WorkspaceAudienceSettings>,
  options: { onlyIfUnset?: boolean } = {},
): Promise<WorkspaceAudienceSettings | null> {
  // The first row for a workspace that had none starts from what no row reads
  // as (off), so changing only the default audience never turns sync on.
  const conflict = options.onlyIfUnset
    ? "DO NOTHING"
    : `DO UPDATE SET
       team_sync = coalesce($2::boolean, workspace_session_audience.team_sync),
       default_audience = coalesce($3::text, workspace_session_audience.default_audience),
       updated_at = now()`;
  const { rows } = await db.query(
    `INSERT INTO workspace_session_audience (workspace_id, team_sync, default_audience)
     VALUES ($1, coalesce($2::boolean, $4::boolean), coalesce($3::text, $5::text))
     ON CONFLICT (workspace_id) ${conflict}
     RETURNING workspace_id`,
    [workspaceId, settings.teamSync ?? null, settings.defaultAudience ?? null, NO_ROW.teamSync, NO_ROW.defaultAudience],
  );
  if (options.onlyIfUnset && rows.length === 0) return null;
  return workspaceAudienceSettings(db, workspaceId);
}

/**
 * The workspaces each directory renewal visits: every enabled directory, and
 * every workspace with team sync on. A new workspace has sync on but no
 * directory until its first sync, which creates the directory head and the
 * internal-members group; without the second half it would never be synced.
 */
export async function directoryRenewalWorkspaceIds(db: SqlExecutor): Promise<string[]> {
  const { rows } = await db.query<{ workspace_id: string }>(
    `SELECT workspace_id FROM workspace_directory_heads
     UNION
     SELECT workspace_id FROM workspace_session_audience WHERE team_sync
     ORDER BY workspace_id`,
  );
  return rows.map((row) => row.workspace_id);
}

/** A display name that fits the directory's 80-character, unique-among-active rule. */
function groupName(base: string, attempt: number): string {
  const suffix = attempt === 0 ? " (team)" : ` (team ${attempt + 1})`;
  const room = NAME_MAX - [...suffix].length;
  return [...base].slice(0, room).join("").trim() + suffix;
}

async function createGroup(tx: SqlExecutor, workspaceId: string, base: string): Promise<string> {
  for (let attempt = 0; attempt < 20; attempt++) {
    const name = groupName(base, attempt);
    const { rows: taken } = await tx.query(
      `SELECT 1 FROM workspace_directory_groups WHERE workspace_id = $1 AND active
         AND lower(coalesce(display_name, group_id::text)) = lower($2)`,
      [workspaceId, name],
    );
    if (taken.length) continue;
    const { rows } = await tx.query<{ group_id: string }>(
      "INSERT INTO workspace_directory_groups (workspace_id, display_name) VALUES ($1, $2) RETURNING group_id",
      [workspaceId, name],
    );
    return rows[0]!.group_id;
  }
  throw new Error("team_directory_name_unavailable");
}

/**
 * Bring the workspace's synced groups to the desired membership. Off: retire
 * the groups an earlier sync made, otherwise a no-op.
 * `queryTimeoutMs` bounds the transaction's statements and lock waits, like the
 * renewal snapshot.
 */
export async function syncTeamDirectory(
  db: Database,
  workspaceId: string,
  options: { queryTimeoutMs?: number; signal?: AbortSignal } = {},
): Promise<TeamSyncResult> {
  return db.transaction(async (tx) => {
    if (options.queryTimeoutMs !== undefined) {
      const deadline = `${options.queryTimeoutMs}ms`;
      await tx.query("SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)", [deadline]);
    }
    const settings = await workspaceAudienceSettings(tx, workspaceId);
    if (!settings.teamSync) {
      // Off: groups a past sync made would otherwise keep their members for good
      // and stay closed to hand edits. Retire them, so sessions shared with a team
      // lose that read (fail closed) and turning sync back on starts afresh.
      const { rows: synced } = await tx.query<{ group_id: string }>(
        `SELECT group_id FROM workspace_team_directory_groups WHERE workspace_id = $1
         UNION SELECT group_id FROM workspace_member_directory_groups WHERE workspace_id = $1`,
        [workspaceId],
      );
      if (synced.length === 0) return { synced: false, teamGroups: 0, retiredGroups: 0, memberGroupId: null };
      await tx.query("SELECT version FROM workspace_directory_heads WHERE workspace_id = $1 FOR UPDATE", [workspaceId]);
      const ids = synced.map((row) => row.group_id);
      await tx.query("DELETE FROM workspace_directory_assignments WHERE workspace_id = $1 AND group_id = ANY($2::uuid[])", [workspaceId, ids]);
      const { rows: retired } = await tx.query<{ group_id: string }>(
        "UPDATE workspace_directory_groups SET active = false WHERE workspace_id = $1 AND group_id = ANY($2::uuid[]) AND active RETURNING group_id",
        [workspaceId, ids],
      );
      await tx.query("DELETE FROM workspace_team_directory_groups WHERE workspace_id = $1", [workspaceId]);
      await tx.query("DELETE FROM workspace_member_directory_groups WHERE workspace_id = $1", [workspaceId]);
      return { synced: false, teamGroups: 0, retiredGroups: retired.length, memberGroupId: null };
    }

    const { rows: [workspace] } = await tx.query<{ organization_id: string }>(
      "SELECT organization_id FROM workspaces WHERE id = $1",
      [workspaceId],
    );
    if (!workspace) return { synced: false, teamGroups: 0, retiredGroups: 0, memberGroupId: null };
    const organizationId = workspace.organization_id;

    await tx.query("INSERT INTO workspace_directory_heads (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING", [workspaceId]);
    await tx.query("SELECT version FROM workspace_directory_heads WHERE workspace_id = $1 FOR UPDATE", [workspaceId]);
    // Guests leave the directory entirely, manual groups included, not only the
    // synced groups below (a demotion already does this; this repairs a stray row).
    await removeGuestsFromDirectoryInTx(tx, workspaceId);

    // The internal-members group, created once, and again if it was retired.
    const member = (await tx.query<{ group_id: string; active: boolean | null }>(
      `SELECT m.group_id, g.active FROM workspace_member_directory_groups m
         LEFT JOIN workspace_directory_groups g ON g.workspace_id = m.workspace_id AND g.group_id = m.group_id
        WHERE m.workspace_id = $1`,
      [workspaceId],
    )).rows[0];
    let memberGroupId = member?.active ? member.group_id : null;
    if (member && !member.active) {
      await tx.query("DELETE FROM workspace_member_directory_groups WHERE workspace_id = $1", [workspaceId]);
    }
    if (!memberGroupId) {
      memberGroupId = await createGroup(tx, workspaceId, "Workspace members");
      await tx.query(
        "INSERT INTO workspace_member_directory_groups (workspace_id, group_id) VALUES ($1, $2)",
        [workspaceId, memberGroupId],
      );
    }

    // One group per live team; archived teams retire theirs. A live team whose
    // group was retired (archived and restored) gets a new one, never the old gid.
    const { rows: teams } = await tx.query<{ id: string; name: string; archived: boolean; group_id: string | null; active: boolean | null }>(
      `SELECT t.id, t.name, t.archived_at IS NOT NULL AS archived, m.group_id, g.active
         FROM organization_teams t
         LEFT JOIN workspace_team_directory_groups m ON m.team_id = t.id AND m.workspace_id = $2
         LEFT JOIN workspace_directory_groups g ON g.workspace_id = m.workspace_id AND g.group_id = m.group_id
        WHERE t.organization_id = $1
        ORDER BY t.id`,
      [organizationId, workspaceId],
    );
    let teamGroups = 0;
    let retiredGroups = 0;
    for (const team of teams) {
      if (team.archived) {
        if (team.group_id && team.active) {
          await tx.query("DELETE FROM workspace_directory_assignments WHERE workspace_id = $1 AND group_id = $2", [workspaceId, team.group_id]);
          await tx.query("UPDATE workspace_directory_groups SET active = false WHERE workspace_id = $1 AND group_id = $2 AND active", [workspaceId, team.group_id]);
          retiredGroups += 1;
        }
        continue;
      }
      if (!team.group_id || !team.active) {
        if (team.group_id) {
          await tx.query("DELETE FROM workspace_team_directory_groups WHERE workspace_id = $1 AND team_id = $2", [workspaceId, team.id]);
        }
        const groupId = await createGroup(tx, workspaceId, team.name);
        await tx.query(
          "INSERT INTO workspace_team_directory_groups (workspace_id, team_id, group_id) VALUES ($1, $2, $3)",
          [workspaceId, team.id, groupId],
        );
      }
      teamGroups += 1;
    }

    // Desired assignments for every synced, active group. Only non-guest
    // members of the organization appear, whatever the team tables say.
    const desired = `
      WITH internal AS (
        SELECT user_id FROM organization_memberships WHERE organization_id = $1 AND role <> 'guest'
      ), team_people AS (
        SELECT a.team_id, a.user_id FROM organization_team_assignments a
         WHERE a.organization_id = $1 AND a.ends_at IS NULL
        UNION
        SELECT x.team_id, x.user_id FROM organization_team_access_members x
         WHERE x.organization_id = $1
      )
      SELECT m.group_id, p.user_id
        FROM team_people p
        JOIN internal i ON i.user_id = p.user_id
        JOIN workspace_team_directory_groups m ON m.team_id = p.team_id AND m.workspace_id = $2
        JOIN workspace_directory_groups g ON g.workspace_id = m.workspace_id AND g.group_id = m.group_id AND g.active
      UNION
      SELECT $3::uuid AS group_id, i.user_id FROM internal i`;

    await tx.query(
      `INSERT INTO workspace_directory_members (workspace_id, organization_id, user_id)
       SELECT $2, $1, d.user_id FROM (${desired}) d GROUP BY d.user_id
       ON CONFLICT DO NOTHING`,
      [organizationId, workspaceId, memberGroupId],
    );
    await tx.query(
      `INSERT INTO workspace_directory_assignments (workspace_id, user_id, group_id)
       SELECT $2, d.user_id, d.group_id FROM (${desired}) d
       ON CONFLICT DO NOTHING`,
      [organizationId, workspaceId, memberGroupId],
    );
    // Remove what is no longer desired, from synced groups only.
    await tx.query(
      `DELETE FROM workspace_directory_assignments a
        WHERE a.workspace_id = $2
          AND (a.group_id = $3::uuid OR a.group_id IN (SELECT group_id FROM workspace_team_directory_groups WHERE workspace_id = $2))
          AND NOT EXISTS (SELECT 1 FROM (${desired}) d WHERE d.group_id = a.group_id AND d.user_id = a.user_id)`,
      [organizationId, workspaceId, memberGroupId],
    );
    // Keep synced group names in step with team renames (names are Control metadata; no version change).
    await tx.query(
      `UPDATE workspace_directory_groups g SET display_name = sub.name, updated_at = now()
         FROM (
           SELECT m.group_id, t.name || ' (team)' AS name
             FROM workspace_team_directory_groups m JOIN organization_teams t ON t.id = m.team_id
            WHERE m.workspace_id = $1 AND t.archived_at IS NULL AND char_length(t.name) <= ${NAME_MAX - 7}
         ) sub
        WHERE g.workspace_id = $1 AND g.group_id = sub.group_id AND g.active
          AND g.display_name IS DISTINCT FROM sub.name
          AND NOT EXISTS (
            SELECT 1 FROM workspace_directory_groups o
             WHERE o.workspace_id = $1 AND o.active AND o.group_id <> g.group_id
               AND lower(coalesce(o.display_name, o.group_id::text)) = lower(sub.name)
          )`,
      [workspaceId],
    );
    return { synced: true, teamGroups, retiredGroups, memberGroupId };
  }, options.signal);
}

/** Directory groups this sync manages in the workspace; administrators may not edit them by hand. */
export async function syncedGroupIds(db: SqlExecutor, workspaceId: string): Promise<Set<string>> {
  const { rows } = await db.query<{ group_id: string }>(
    `SELECT group_id FROM workspace_team_directory_groups WHERE workspace_id = $1
     UNION SELECT group_id FROM workspace_member_directory_groups WHERE workspace_id = $1`,
    [workspaceId],
  );
  return new Set(rows.map((row) => row.group_id));
}

/** The workspace's synced team groups, by team id, active ones only. */
export async function teamGroupsFor(db: SqlExecutor, workspaceId: string): Promise<Map<string, string>> {
  const { rows } = await db.query<{ team_id: string; group_id: string }>(
    `SELECT m.team_id, m.group_id FROM workspace_team_directory_groups m
       JOIN workspace_directory_groups g ON g.workspace_id = m.workspace_id AND g.group_id = m.group_id AND g.active
      WHERE m.workspace_id = $1`,
    [workspaceId],
  );
  return new Map(rows.map((row) => [row.team_id, row.group_id]));
}

/** The teams a person is in now (primary or extra), in this workspace's organization. */
export async function currentTeamsOf(db: SqlExecutor, workspaceId: string, userId: string): Promise<string[]> {
  const { rows } = await db.query<{ team_id: string }>(
    `SELECT DISTINCT p.team_id FROM workspaces w
       JOIN organization_memberships om ON om.organization_id = w.organization_id AND om.user_id = $2 AND om.role <> 'guest'
       JOIN (
         SELECT organization_id, team_id, user_id FROM organization_team_assignments WHERE ends_at IS NULL
         UNION SELECT organization_id, team_id, user_id FROM organization_team_access_members
       ) p ON p.organization_id = w.organization_id AND p.user_id = $2
       JOIN organization_teams t ON t.id = p.team_id AND t.archived_at IS NULL
      WHERE w.id = $1
      ORDER BY p.team_id`,
    [workspaceId, userId],
  );
  return rows.map((row) => row.team_id);
}
