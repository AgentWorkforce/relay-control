import type { Database, SqlExecutor } from "../database.js";

const TTL_MS = 60_000;
const RENEW_AFTER_MS = TTL_MS / 2;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class DirectoryError extends Error {
  constructor(readonly code: "invalid_request" | "name_in_use" | "group_not_found" | "member_not_found", message: string) {
    super(message);
  }
}

/**
 * Guests are never directory members: a guest sees only their own sessions and
 * ones shared with them explicitly, never a session shared with a group.
 *
 * Removes the person from the directory of every workspace of the organization,
 * in the caller's membership transaction. Run it whenever someone's role becomes
 * or stops being `guest`: becoming one ends their group reads, and a guest made a
 * member again starts with no groups (an administrator or team sync re-adds them).
 * It locks every directory head of the organization first, in workspace order, so
 * a directory write already past its own guest check (it holds its head) finishes
 * before this runs and is removed with the rest, and one that starts later sees
 * the new role. Deleting member rows cascades to assignments, and the directory
 * triggers advance each changed workspace's version.
 */
export async function removeFromOrganizationDirectoriesInTx(
  tx: SqlExecutor,
  member: { organizationId: string; userId: string },
): Promise<void> {
  await tx.query(
    `SELECT h.workspace_id FROM workspace_directory_heads h JOIN workspaces w ON w.id = h.workspace_id
      WHERE w.organization_id = $1 ORDER BY h.workspace_id FOR UPDATE OF h`,
    [member.organizationId],
  );
  await tx.query(
    "DELETE FROM workspace_directory_members WHERE organization_id = $1 AND user_id = $2",
    [member.organizationId, member.userId],
  );
}

/**
 * Removes guests from one workspace's directory, under its head lock. Their rows
 * should not exist (see removeFromOrganizationDirectoriesInTx); this repairs any
 * that do through the ordinary delete, so the version advances and the published
 * bytes always match the stored rows.
 */
export async function removeGuestsFromDirectoryInTx(tx: SqlExecutor, workspaceId: string): Promise<number> {
  const { rows } = await tx.query(
    `DELETE FROM workspace_directory_members d USING organization_memberships m
      WHERE d.workspace_id = $1 AND m.organization_id = d.organization_id AND m.user_id = d.user_id
        AND m.role = 'guest'
      RETURNING d.user_id`,
    [workspaceId],
  );
  return rows.length;
}

export function displayName(value: unknown): string {
  if (typeof value !== "string" || value !== value.trim() || [...value].length < 1 || [...value].length > 80 || /[\u0000-\u001f\u007f]/u.test(value)) {
    throw new DirectoryError("invalid_request", "display_name must be trimmed, 1 to 80 characters, without control characters");
  }
  return value;
}

export type DirectoryGroupRecord = {
  id: string;
  display_name: string;
  state: "active" | "tombstoned";
  member_count: number;
  created_at: string;
  updated_at: string;
};

export type WorkspaceDirectory = {
  workspaceId: string;
  directoryVersion: number;
  issuedAt: string;
  validUntil: string;
  groups: { groupId: string; state: "active" | "tombstoned" }[];
  members: { userId: string; state: "active"; groupRefs: string[] }[];
};

/**
 * Internal source for one independently authorized Control workspace. Keep this
 * capability inside Control. A transport must authenticate and bind its reader
 * or administrator before constructing it. Admin routes bind the workspace
 * through workspaceAccess before constructing this store.
 */
export class WorkspaceGroupDirectory {
  constructor(private readonly db: Database, private readonly workspaceId: string) {}

  async enable(): Promise<void> {
    await this.db.query(
      "INSERT INTO workspace_directory_heads(workspace_id) VALUES ($1) ON CONFLICT DO NOTHING",
      [this.workspaceId],
    );
  }

  private async lockIfExists(tx: SqlExecutor): Promise<boolean> {
    const { rows } = await tx.query(
      "SELECT version FROM workspace_directory_heads WHERE workspace_id = $1 FOR UPDATE",
      [this.workspaceId],
    );
    return rows.length > 0;
  }

  private async lock(tx: SqlExecutor): Promise<void> {
    if (!await this.lockIfExists(tx)) throw new Error("workspace_directory_unavailable");
  }

  private async nameAvailable(tx: SqlExecutor, name: string, except?: string): Promise<void> {
    const { rows } = await tx.query(
      `SELECT 1 FROM workspace_directory_groups WHERE workspace_id = $1 AND active
         AND lower(coalesce(display_name, group_id::text)) = lower($2)
         AND ($3::uuid IS NULL OR group_id <> $3::uuid)`,
      [this.workspaceId, name, except ?? null],
    );
    if (rows.length) throw new DirectoryError("name_in_use", "A directory group with that display_name already exists");
  }

  private async record(tx: SqlExecutor, groupId: string, includeRetired = false): Promise<DirectoryGroupRecord | null> {
    const { rows } = await tx.query<{ group_id: string; display_name: string | null; active: boolean; member_count: string; created_at: Date | string; updated_at: Date | string }>(
      `SELECT g.group_id, g.display_name, g.active, count(a.user_id)::text AS member_count, g.created_at, g.updated_at
         FROM workspace_directory_groups g LEFT JOIN workspace_directory_assignments a
           ON a.workspace_id = g.workspace_id AND a.group_id = g.group_id
        WHERE g.workspace_id = $1 AND g.group_id = $2 AND (g.active OR $3::boolean)
        GROUP BY g.workspace_id, g.group_id`, [this.workspaceId, groupId, includeRetired],
    );
    const row = rows[0];
    return row ? { id: row.group_id, display_name: row.display_name ?? row.group_id,
      state: row.active ? "active" : "tombstoned",
      member_count: Number(row.member_count), created_at: new Date(row.created_at).toISOString(),
      updated_at: new Date(row.updated_at).toISOString() } : null;
  }

  async listGroups(): Promise<DirectoryGroupRecord[]> {
    const { rows } = await this.db.query<{ group_id: string }>(
      `SELECT group_id FROM workspace_directory_groups WHERE workspace_id = $1 AND active
         ORDER BY lower(coalesce(display_name, group_id::text)), group_id`, [this.workspaceId],
    );
    const groups = await Promise.all(rows.map(row => this.record(this.db, row.group_id)));
    return groups.filter((group): group is DirectoryGroupRecord => group !== null);
  }

  async getGroup(groupId: string): Promise<DirectoryGroupRecord | null> {
    if (!UUID.test(groupId)) return null;
    return this.record(this.db, groupId, true);
  }

  async groupNames(): Promise<Record<string, string>> {
    const { rows } = await this.db.query<{ group_id: string; display_name: string | null }>(
      "SELECT group_id, display_name FROM workspace_directory_groups WHERE workspace_id = $1",
      [this.workspaceId],
    );
    return Object.fromEntries(rows.map(row => [row.group_id, row.display_name ?? row.group_id]));
  }

  async createNamedGroup(name: unknown, userIds: readonly string[] = []): Promise<DirectoryGroupRecord> {
    const value = displayName(name);
    if (new Set(userIds).size !== userIds.length || userIds.length > 500 || userIds.some(id => !UUID.test(id))) {
      throw new DirectoryError("invalid_request", "user_ids must be distinct user UUIDs (at most 500)");
    }
    return this.db.transaction(async tx => {
      await tx.query("INSERT INTO workspace_directory_heads(workspace_id) VALUES ($1) ON CONFLICT DO NOTHING", [this.workspaceId]);
      await this.lock(tx);
      await this.nameAvailable(tx, value);
      const { rows } = await tx.query<{ group_id: string }>(
        "INSERT INTO workspace_directory_groups(workspace_id, display_name) VALUES ($1, $2) RETURNING group_id",
        [this.workspaceId, value],
      );
      const id = rows[0]!.group_id;
      await this.addMembersInTransaction(tx, id, userIds);
      return (await this.record(tx, id))!;
    });
  }

  async renameGroup(groupId: string, name: unknown): Promise<DirectoryGroupRecord | null> {
    const value = displayName(name);
    if (!UUID.test(groupId)) return null;
    return this.db.transaction(async tx => {
      if (!await this.lockIfExists(tx)) return null;
      const current = await this.record(tx, groupId);
      if (!current) return null;
      await this.nameAvailable(tx, value, groupId);
      if (current.display_name !== value) await tx.query(
        "UPDATE workspace_directory_groups SET display_name = $3, updated_at = now() WHERE workspace_id = $1 AND group_id = $2 AND active",
        [this.workspaceId, groupId, value],
      );
      return this.record(tx, groupId);
    });
  }

  private async addMembersInTransaction(tx: SqlExecutor, groupId: string, userIds: readonly string[]): Promise<void> {
    if (!userIds.length) return;
    const { rows } = await tx.query<{ user_id: string }>(
      `SELECT m.user_id FROM organization_memberships m JOIN workspaces w ON w.organization_id = m.organization_id
        WHERE w.id = $1 AND m.user_id = ANY($2::uuid[]) AND m.role <> 'guest'`, [this.workspaceId, userIds],
    );
    if (rows.length !== userIds.length) throw new DirectoryError("member_not_found", "Every user_id must be a member of this workspace organization");
    await tx.query(
      `INSERT INTO workspace_directory_members(workspace_id, organization_id, user_id)
       SELECT w.id, w.organization_id, ids.user_id FROM workspaces w CROSS JOIN unnest($2::uuid[]) AS ids(user_id)
        WHERE w.id = $1 ON CONFLICT DO NOTHING`, [this.workspaceId, userIds],
    );
    await tx.query(
      `INSERT INTO workspace_directory_assignments(workspace_id, user_id, group_id)
       SELECT $1, ids.user_id, $3 FROM unnest($2::uuid[]) AS ids(user_id) ON CONFLICT DO NOTHING`,
      [this.workspaceId, userIds, groupId],
    );
  }

  async addMembers(groupId: string, userIds: readonly string[]): Promise<DirectoryGroupRecord | null> {
    if (!UUID.test(groupId)) return null;
    if (new Set(userIds).size !== userIds.length || !userIds.length || userIds.length > 500 || userIds.some(id => !UUID.test(id))) {
      throw new DirectoryError("invalid_request", "user_ids must be a nonempty list of distinct user UUIDs (at most 500)");
    }
    return this.db.transaction(async tx => {
      if (!await this.lockIfExists(tx)) return null;
      if (!await this.record(tx, groupId)) return null;
      await this.addMembersInTransaction(tx, groupId, userIds);
      return this.record(tx, groupId);
    });
  }

  async listMembers(groupId: string): Promise<string[] | null> {
    if (!await this.getGroup(groupId)) return null;
    const { rows } = await this.db.query<{ user_id: string }>(
      "SELECT user_id FROM workspace_directory_assignments WHERE workspace_id = $1 AND group_id = $2 ORDER BY user_id",
      [this.workspaceId, groupId],
    );
    return rows.map(row => row.user_id);
  }

  async removeGroupMember(groupId: string, userId: string): Promise<boolean> {
    if (!UUID.test(groupId) || !UUID.test(userId)) return false;
    return this.db.transaction(async tx => {
      if (!await this.lockIfExists(tx)) return false;
      if (!await this.record(tx, groupId)) return false;
      const { rows } = await tx.query(
        "DELETE FROM workspace_directory_assignments WHERE workspace_id = $1 AND group_id = $2 AND user_id = $3 RETURNING user_id",
        [this.workspaceId, groupId, userId],
      );
      if (!rows.length) throw new DirectoryError("member_not_found", "User is not in this group");
      return true;
    });
  }

  async createGroup(): Promise<string> {
    return this.db.transaction(async tx => {
      await this.lock(tx);
      const { rows } = await tx.query<{ group_id: string }>(
        "INSERT INTO workspace_directory_groups(workspace_id) VALUES ($1) RETURNING group_id",
        [this.workspaceId],
      );
      return rows[0]!.group_id;
    });
  }

  async removeGroup(groupId: string): Promise<boolean> {
    if (!UUID.test(groupId)) return false;
    return this.db.transaction(async tx => {
      if (!await this.lockIfExists(tx)) return false;
      if (!await this.record(tx, groupId)) return false;
      await tx.query("DELETE FROM workspace_directory_assignments WHERE workspace_id = $1 AND group_id = $2",
        [this.workspaceId, groupId]);
      await tx.query("UPDATE workspace_directory_groups SET active = false WHERE workspace_id = $1 AND group_id = $2 AND active",
        [this.workspaceId, groupId]);
      return true;
    });
  }

  /** Empty groupRefs enrolls an active person without group privileges. */
  async setMemberGroups(userId: string, groupRefs: readonly string[]): Promise<void> {
    if (new Set(groupRefs).size !== groupRefs.length) throw new Error("duplicate_group_ref");
    await this.db.transaction(async tx => {
      await this.lock(tx);
      const { rows: guest } = await tx.query(
        `SELECT 1 FROM organization_memberships m JOIN workspaces w ON w.organization_id = m.organization_id
          WHERE w.id = $1 AND m.user_id = $2 AND m.role = 'guest'`, [this.workspaceId, userId],
      );
      if (guest.length) throw new DirectoryError("member_not_found", "A guest cannot be a directory member");
      const args = [this.workspaceId, userId, groupRefs];
      await tx.query(
        `INSERT INTO workspace_directory_members(workspace_id, organization_id, user_id)
         SELECT id, organization_id, $2 FROM workspaces WHERE id = $1 ON CONFLICT DO NOTHING`,
        [this.workspaceId, userId],
      );
      await tx.query(
        `DELETE FROM workspace_directory_assignments
          WHERE workspace_id = $1 AND user_id = $2 AND NOT (group_id = ANY($3::uuid[]))`, args,
      );
      await tx.query(
        `INSERT INTO workspace_directory_assignments(workspace_id, user_id, group_id)
         SELECT $1, $2, id FROM unnest($3::uuid[]) AS refs(id) ON CONFLICT DO NOTHING`, args,
      );
    });
  }

  async removeMember(userId: string): Promise<void> {
    await this.db.transaction(async tx => {
      await this.lock(tx);
      await tx.query("DELETE FROM workspace_directory_members WHERE workspace_id = $1 AND user_id = $2",
        [this.workspaceId, userId]);
    });
  }

  /**
   * A refresh advances version so the same version always has identical bytes.
   * Members whose organization role is `guest` are removed first (advancing the
   * version) and excluded from the published list.
   */
  async snapshot(options: { queryTimeoutMs?: number; signal?: AbortSignal } = {}): Promise<WorkspaceDirectory> {
    return this.db.transaction(async tx => {
      if (options.queryTimeoutMs !== undefined) {
        const deadline = `${options.queryTimeoutMs}ms`;
        await tx.query("SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)",
          [deadline]);
      }
      await this.lock(tx);
      // A guest is never published. Removing a stray row (rather than only
      // filtering it out) advances the version, so one version keeps one content.
      await removeGuestsFromDirectoryInTx(tx, this.workspaceId);
      await tx.query(
        `UPDATE workspace_directory_heads SET version = version + 1, issued_at = clock_timestamp()
          WHERE workspace_id = $1 AND
            (issued_at IS NULL OR issued_at + ($2 * interval '1 millisecond') <= clock_timestamp())`,
        [this.workspaceId, RENEW_AFTER_MS],
      );
      const { rows: [head] } = await tx.query<{ version: string; issued_at: Date | string }>(
        "SELECT version, issued_at FROM workspace_directory_heads WHERE workspace_id = $1", [this.workspaceId],
      );
      const groups = await tx.query<{ group_id: string; active: boolean }>(
        "SELECT group_id, active FROM workspace_directory_groups WHERE workspace_id = $1 ORDER BY group_id", [this.workspaceId],
      );
      const members = await tx.query<{ user_id: string; refs: string[] }>(
        `SELECT m.user_id, ARRAY(SELECT a.group_id FROM workspace_directory_assignments a
            WHERE a.workspace_id = m.workspace_id AND a.user_id = m.user_id ORDER BY a.group_id) AS refs
           FROM workspace_directory_members m
           JOIN organization_memberships om ON om.organization_id = m.organization_id AND om.user_id = m.user_id
          WHERE m.workspace_id = $1 AND om.role <> 'guest' ORDER BY m.user_id`, [this.workspaceId],
      );
      const issued = new Date(head!.issued_at);
      return {
        workspaceId: this.workspaceId,
        directoryVersion: Number(head!.version),
        issuedAt: issued.toISOString(),
        validUntil: new Date(issued.getTime() + TTL_MS).toISOString(),
        groups: groups.rows.map(row => ({ groupId: row.group_id, state: row.active ? "active" : "tombstoned" })),
        members: members.rows.map(row => ({ userId: row.user_id, state: "active", groupRefs: row.refs })),
      };
    }, options.signal);
  }
}

/** Supply only workspace capabilities selected by the authenticated policy reader. */
export async function groupDirectorySource(workspaces: readonly WorkspaceGroupDirectory[]) {
  const entries: WorkspaceDirectory[] = [];
  for (const workspace of workspaces) entries.push(await workspace.snapshot());
  entries.sort((a, b) => a.workspaceId.localeCompare(b.workspaceId));
  if (new Set(entries.map(entry => entry.workspaceId)).size !== entries.length) {
    throw new Error("duplicate_directory_workspace");
  }
  return { schema: "v1" as const, workspaces: entries };
}
