import type { Database, SqlExecutor } from "../database.js";

const TTL_MS = 60_000;
const RENEW_AFTER_MS = TTL_MS / 2;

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
 * or administrator before constructing it. No public routes use this store.
 */
export class WorkspaceGroupDirectory {
  constructor(private readonly db: Database, private readonly workspaceId: string) {}

  async enable(): Promise<void> {
    await this.db.query(
      "INSERT INTO workspace_directory_heads(workspace_id) VALUES ($1) ON CONFLICT DO NOTHING",
      [this.workspaceId],
    );
  }

  private async lock(tx: SqlExecutor): Promise<void> {
    const { rows } = await tx.query(
      "SELECT version FROM workspace_directory_heads WHERE workspace_id = $1 FOR UPDATE",
      [this.workspaceId],
    );
    if (!rows.length) throw new Error("workspace_directory_unavailable");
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

  async removeGroup(groupId: string): Promise<void> {
    await this.db.transaction(async tx => {
      await this.lock(tx);
      await tx.query("DELETE FROM workspace_directory_assignments WHERE workspace_id = $1 AND group_id = $2",
        [this.workspaceId, groupId]);
      await tx.query("UPDATE workspace_directory_groups SET active = false WHERE workspace_id = $1 AND group_id = $2 AND active",
        [this.workspaceId, groupId]);
    });
  }

  /** Empty groupRefs enrolls an active person without group privileges. */
  async setMemberGroups(userId: string, groupRefs: readonly string[]): Promise<void> {
    if (new Set(groupRefs).size !== groupRefs.length) throw new Error("duplicate_group_ref");
    await this.db.transaction(async tx => {
      await this.lock(tx);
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

  /** A refresh advances version so the same version always has identical bytes. */
  async snapshot(): Promise<WorkspaceDirectory> {
    return this.db.transaction(async tx => {
      await this.lock(tx);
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
           FROM workspace_directory_members m WHERE m.workspace_id = $1 ORDER BY m.user_id`, [this.workspaceId],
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
    });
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
