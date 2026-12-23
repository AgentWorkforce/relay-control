import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { Database } from "../database.js";

export type ShareRow = {
  id: string;
  owner_user_id: string;
  owner_organization_id: string;
  owner_workspace_id: string;
  session_id: string;
  source: string;
  title: string | null;
  created_at: Date;
  expires_at: Date;
  revoked_at: Date | null;
  /** People without an account may read a short preview (migration 0129). */
  preview: boolean;
};

export type ReceiptRow = ShareRow & {
  recipient_user_id: string;
  recipient_organization_id: string;
  recipient_workspace_id: string;
  saved_at: Date;
};
export type ShareListRow = ShareRow & { cursor_at: string };
export type ReceiptListRow = ReceiptRow & { cursor_at: string };

export const shareTokenHash = (token: string): string => createHash("sha256").update(token).digest("hex");
export class ShareOwnerGone extends Error {}
export class ShareSessionErased extends Error {}

export function shareStatus(row: ShareRow, now = new Date()): "active" | "expired" | "revoked" {
  if (row.revoked_at) return "revoked";
  return row.expires_at <= now ? "expired" : "active";
}

export class SessionShareStore {
  constructor(private readonly db: Database) {}

  /** Bound the share-row lookups used before and after content reads. */
  private async boundedLookup<T extends Record<string, unknown>>(sql: string, params: unknown[]): Promise<T[]> {
    const result = await this.db.transaction(async tx => {
      await tx.query("SELECT set_config('lock_timeout', '2s', true), set_config('statement_timeout', '2s', true)");
      return tx.query<T>(sql, params);
    }, AbortSignal.timeout(10_000));
    return result.rows;
  }

  async create(input: {
    ownerUserId: string; ownerOrganizationId: string; ownerWorkspaceId: string;
    sessionId: string; source: string; expiresInDays: number; preview: boolean;
  }): Promise<{ share: ShareRow; token: string }> {
    const token = randomBytes(32).toString("base64url");
    const id = randomUUID();
    const rows = await this.db.query<ShareRow>(
      `INSERT INTO session_shares
        (id, owner_user_id, owner_organization_id, owner_workspace_id, session_id, source, token_hash, expires_at, preview)
       SELECT $1,$2,$3,$4,$5,$6,$7, now() + ($8::int * interval '1 day'), $9::boolean
         FROM organization_memberships m
        WHERE m.organization_id=$3 AND m.user_id=$2 AND m.role<>'guest'
          AND NOT EXISTS (SELECT 1 FROM session_erasures e
            WHERE e.organization_id=$3 AND e.workspace_id=$4 AND e.source=$6
              AND e.session_id=$5 AND e.completed_at IS NOT NULL)
        FOR SHARE OF m
       RETURNING id, owner_user_id, owner_organization_id, owner_workspace_id, session_id, source, title, created_at, expires_at, revoked_at, preview`,
      [id, input.ownerUserId, input.ownerOrganizationId, input.ownerWorkspaceId,
        input.sessionId, input.source, shareTokenHash(token), input.expiresInDays, input.preview],
    );
    if (!rows.rows[0]) {
      const erased = await this.db.query(
        `SELECT 1 FROM session_erasures
          WHERE organization_id=$1 AND workspace_id=$2 AND source=$3 AND session_id=$4
            AND completed_at IS NOT NULL`,
        [input.ownerOrganizationId, input.ownerWorkspaceId, input.source, input.sessionId],
      );
      if (erased.rows.length) throw new ShareSessionErased();
      throw new ShareOwnerGone();
    }
    return { share: rows.rows[0], token };
  }

  async findByToken(token: string): Promise<ShareRow | null> {
    const rows = await this.boundedLookup<ShareRow>(
      `SELECT id, owner_user_id, owner_organization_id, owner_workspace_id,
              session_id, source, title, created_at, expires_at, revoked_at, preview
         FROM session_shares WHERE token_hash=$1`, [shareTokenHash(token)],
    );
    return rows[0] ?? null;
  }

  async findReceived(shareId: string, userId: string, workspaceId: string): Promise<ReceiptRow | null> {
    const rows = await this.boundedLookup<ReceiptRow>(
      `SELECT s.id, s.owner_user_id, s.owner_organization_id, s.owner_workspace_id,
              s.session_id, s.source, s.title, s.created_at, s.expires_at, s.revoked_at, s.preview,
              r.recipient_user_id, r.recipient_organization_id, r.recipient_workspace_id,
              r.saved_at
         FROM session_share_receipts r JOIN session_shares s ON s.id=r.share_id
        WHERE r.share_id=$1 AND r.recipient_user_id=$2 AND r.recipient_workspace_id=$3`,
      [shareId, userId, workspaceId],
    );
    return rows[0] ?? null;
  }

  async claim(share: ShareRow, recipient: { userId: string; organizationId: string; workspaceId: string }): Promise<ReceiptRow | null> {
    const permitted = await this.db.query<{ share_id: string }>(
      `INSERT INTO session_share_receipts
         (share_id, recipient_user_id, recipient_organization_id, recipient_workspace_id)
       SELECT s.id, $2, $3, $4 FROM session_shares s
       JOIN organization_memberships m ON m.organization_id=$3 AND m.user_id=$2
        WHERE s.id=$1 AND s.revoked_at IS NULL AND s.expires_at>now()
       FOR SHARE OF m
       ON CONFLICT (share_id, recipient_user_id, recipient_workspace_id)
         DO UPDATE SET saved_at=session_share_receipts.saved_at
       RETURNING share_id`,
      [share.id, recipient.userId, recipient.organizationId, recipient.workspaceId],
    );
    if (!permitted.rows.length) return null;
    return this.findReceived(share.id, recipient.userId, recipient.workspaceId);
  }

  async markOpened(shareId: string, userId: string, workspaceId: string): Promise<void> {
    await this.db.query(
      `INSERT INTO session_share_opens (share_id, recipient_user_id)
       SELECT s.id, $2 FROM session_shares s
       JOIN session_share_receipts r ON r.share_id=s.id
        WHERE s.id=$1 AND r.recipient_user_id=$2 AND r.recipient_workspace_id=$3
          AND s.revoked_at IS NULL AND s.expires_at>now()
       ON CONFLICT (share_id, recipient_user_id) DO NOTHING`,
      [shareId, userId, workspaceId],
    );
  }

  async listCreated(userId: string, workspaceId: string, sessionId: string | undefined,
    limit: number, before?: { at: string; id: string }): Promise<ShareListRow[]> {
    const rows = await this.db.query<ShareListRow>(
      `SELECT id, owner_user_id, owner_organization_id, owner_workspace_id,
              session_id, source, title, created_at, created_at::text AS cursor_at, expires_at, revoked_at, preview
         FROM session_shares
        WHERE owner_user_id=$1 AND owner_workspace_id=$2 AND ($3::text IS NULL OR session_id=$3)
          AND ($4::timestamptz IS NULL OR (created_at,id)<($4::timestamptz,$5::uuid))
        ORDER BY created_at DESC,id DESC LIMIT $6`,
      [userId, workspaceId, sessionId ?? null, before?.at ?? null, before?.id ?? null, limit],
    );
    return rows.rows;
  }

  async listReceived(userId: string, workspaceId: string,
    limit: number, before?: { at: string; id: string }): Promise<ReceiptListRow[]> {
    const rows = await this.db.query<ReceiptListRow>(
      `SELECT s.id, s.owner_user_id, s.owner_organization_id, s.owner_workspace_id,
              s.session_id, s.source, s.title, s.created_at, s.expires_at, s.revoked_at, s.preview,
              r.recipient_user_id, r.recipient_organization_id, r.recipient_workspace_id,
              r.saved_at, r.saved_at::text AS cursor_at
         FROM session_share_receipts r JOIN session_shares s ON s.id=r.share_id
        WHERE r.recipient_user_id=$1 AND r.recipient_workspace_id=$2
          AND ($3::timestamptz IS NULL OR (r.saved_at,r.share_id)<($3::timestamptz,$4::uuid))
        ORDER BY r.saved_at DESC,r.share_id DESC LIMIT $5`,
      [userId, workspaceId, before?.at ?? null, before?.id ?? null, limit],
    );
    return rows.rows;
  }

  async revoke(shareId: string, ownerUserId: string, ownerWorkspaceId: string): Promise<void> {
    await this.db.query(
      `UPDATE session_shares SET revoked_at=coalesce(revoked_at,now())
        WHERE id=$1 AND owner_user_id=$2 AND owner_workspace_id=$3`,
      [shareId, ownerUserId, ownerWorkspaceId],
    );
  }

  async removeReceived(shareId: string, userId: string, workspaceId: string): Promise<void> {
    await this.db.query(
      `DELETE FROM session_share_receipts
        WHERE share_id=$1 AND recipient_user_id=$2 AND recipient_workspace_id=$3`,
      [shareId, userId, workspaceId],
    );
  }

  async savedBy(shareId: string): Promise<Array<{ userId: string; name: string; savedAt: string }>> {
    const rows = await this.db.query<{ recipient_user_id: string; name: string; saved_at: Date }>(
      `SELECT r.recipient_user_id, u.name, r.saved_at
         FROM session_share_receipts r JOIN users u ON u.id=r.recipient_user_id
        WHERE r.share_id=$1 ORDER BY r.saved_at,r.recipient_user_id LIMIT 100`, [shareId],
    );
    return rows.rows.map(row => ({ userId: row.recipient_user_id, name: row.name, savedAt: row.saved_at.toISOString() }));
  }

  async opens(shareId: string): Promise<{ openCount: number; lastOpenedAt: string | null }> {
    const rows = await this.db.query<{ open_count: string; last_opened_at: Date | null }>(
      `SELECT count(DISTINCT recipient_user_id)::text AS open_count,
              max(first_opened_at) AS last_opened_at
         FROM session_share_opens WHERE share_id=$1`, [shareId],
    );
    const row = rows.rows[0]!;
    return { openCount: Number(row.open_count), lastOpenedAt: row.last_opened_at?.toISOString() ?? null };
  }

  async ownerName(userId: string): Promise<string | null> {
    const rows = await this.db.query<{ name: string }>(`SELECT name FROM users WHERE id=$1`, [userId]);
    return rows.rows[0]?.name ?? null;
  }

  async ownerPublicIdentity(userId: string): Promise<{ name: string; email: string } | null> {
    const rows = await this.db.query<{ name: string; email: string }>(`SELECT name,email FROM users WHERE id=$1`, [userId]);
    return rows.rows[0] ?? null;
  }

  async createdListExtras(ids: string[]): Promise<{
    opens: Map<string, { openCount: number; lastOpenedAt: string | null }>;
    savedBy: Map<string, Array<{ userId: string; name: string; savedAt: string }>>;
  }> {
    const openRows = await this.db.query<{ share_id: string; open_count: string; last_opened_at: Date | null }>(
      `SELECT share_id, count(DISTINCT recipient_user_id)::text AS open_count,
              max(first_opened_at) AS last_opened_at
         FROM session_share_opens WHERE share_id=ANY($1::uuid[]) GROUP BY share_id`, [ids]);
    const savedRows = await this.db.query<{ share_id: string; recipient_user_id: string; name: string; saved_at: Date }>(
      `SELECT r.share_id,r.recipient_user_id,u.name,r.saved_at
         FROM (SELECT share_id,recipient_user_id,saved_at,
                      row_number() OVER (PARTITION BY share_id ORDER BY saved_at,recipient_user_id) AS rn
                 FROM session_share_receipts WHERE share_id=ANY($1::uuid[])) r
         JOIN users u ON u.id=r.recipient_user_id WHERE r.rn<=100
        ORDER BY r.share_id,r.saved_at,r.recipient_user_id`, [ids]);
    const opens = new Map(openRows.rows.map(row => [row.share_id,
      { openCount: Number(row.open_count), lastOpenedAt: row.last_opened_at?.toISOString() ?? null }]));
    const savedBy = new Map<string, Array<{ userId: string; name: string; savedAt: string }>>();
    for (const row of savedRows.rows) {
      const people = savedBy.get(row.share_id) ?? [];
      people.push({ userId: row.recipient_user_id, name: row.name, savedAt: row.saved_at.toISOString() });
      savedBy.set(row.share_id, people);
    }
    return { opens, savedBy };
  }

  async receivedListPeople(ids: string[]): Promise<Map<string, { name: string; ownerActive: boolean }>> {
    const rows = await this.db.query<{ share_id: string; name: string; owner_active: boolean }>(
      `SELECT s.id AS share_id,u.name,(m.user_id IS NOT NULL) AS owner_active
         FROM session_shares s JOIN users u ON u.id=s.owner_user_id
         LEFT JOIN organization_memberships m ON m.organization_id=s.owner_organization_id AND m.user_id=s.owner_user_id AND m.role<>'guest'
        WHERE s.id=ANY($1::uuid[])`, [ids]);
    return new Map(rows.rows.map(row => [row.share_id, { name: row.name, ownerActive: row.owner_active }]));
  }
}
