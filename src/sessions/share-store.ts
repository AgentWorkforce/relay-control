import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { Database } from "../database.js";

export type ShareRow = {
  id: string;
  owner_user_id: string;
  owner_organization_id: string;
  owner_workspace_id: string;
  session_id: string;
  source: string;
  title: string;
  created_at: Date;
  expires_at: Date;
  revoked_at: Date | null;
};

export type ReceiptRow = ShareRow & {
  recipient_user_id: string;
  recipient_organization_id: string;
  recipient_workspace_id: string;
  saved_at: Date;
  first_opened_at: Date | null;
};

export const shareTokenHash = (token: string): string => createHash("sha256").update(token).digest("hex");

export function shareStatus(row: ShareRow, now = new Date()): "active" | "expired" | "revoked" {
  if (row.revoked_at) return "revoked";
  return row.expires_at <= now ? "expired" : "active";
}

export class SessionShareStore {
  constructor(private readonly db: Database) {}

  async create(input: {
    ownerUserId: string; ownerOrganizationId: string; ownerWorkspaceId: string;
    sessionId: string; source: string; title: string; expiresInDays: number;
  }): Promise<{ share: ShareRow; token: string }> {
    const token = randomBytes(32).toString("base64url");
    const id = randomUUID();
    const rows = await this.db.query<ShareRow>(
      `INSERT INTO session_shares
        (id, owner_user_id, owner_organization_id, owner_workspace_id, session_id, source, title, token_hash, expires_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now() + ($9::int * interval '1 day'))
       RETURNING id, owner_user_id, owner_organization_id, owner_workspace_id, session_id, source, title, created_at, expires_at, revoked_at`,
      [id, input.ownerUserId, input.ownerOrganizationId, input.ownerWorkspaceId,
        input.sessionId, input.source, input.title, shareTokenHash(token), input.expiresInDays],
    );
    return { share: rows.rows[0]!, token };
  }

  async findByToken(token: string): Promise<ShareRow | null> {
    const rows = await this.db.query<ShareRow>(
      `SELECT id, owner_user_id, owner_organization_id, owner_workspace_id,
              session_id, source, title, created_at, expires_at, revoked_at
         FROM session_shares WHERE token_hash=$1`, [shareTokenHash(token)],
    );
    return rows.rows[0] ?? null;
  }

  async findReceived(shareId: string, userId: string, workspaceId: string): Promise<ReceiptRow | null> {
    const rows = await this.db.query<ReceiptRow>(
      `SELECT s.id, s.owner_user_id, s.owner_organization_id, s.owner_workspace_id,
              s.session_id, s.source, s.title, s.created_at, s.expires_at, s.revoked_at,
              r.recipient_user_id, r.recipient_organization_id, r.recipient_workspace_id,
              r.saved_at, r.first_opened_at
         FROM session_share_receipts r JOIN session_shares s ON s.id=r.share_id
        WHERE r.share_id=$1 AND r.recipient_user_id=$2 AND r.recipient_workspace_id=$3`,
      [shareId, userId, workspaceId],
    );
    return rows.rows[0] ?? null;
  }

  async claim(share: ShareRow, recipient: { userId: string; organizationId: string; workspaceId: string }): Promise<ReceiptRow | null> {
    await this.db.query(
      `INSERT INTO session_share_receipts
         (share_id, recipient_user_id, recipient_organization_id, recipient_workspace_id)
       SELECT id, $2, $3, $4 FROM session_shares
        WHERE id=$1 AND revoked_at IS NULL AND expires_at>now()
       ON CONFLICT (share_id, recipient_user_id, recipient_workspace_id) DO NOTHING`,
      [share.id, recipient.userId, recipient.organizationId, recipient.workspaceId],
    );
    return this.findReceived(share.id, recipient.userId, recipient.workspaceId);
  }

  async markOpened(shareId: string, userId: string, workspaceId: string): Promise<void> {
    await this.db.query(
      `UPDATE session_share_receipts SET first_opened_at=now()
        WHERE share_id=$1 AND recipient_user_id=$2 AND recipient_workspace_id=$3
          AND first_opened_at IS NULL
          AND EXISTS (SELECT 1 FROM session_shares s WHERE s.id=$1 AND s.revoked_at IS NULL AND s.expires_at>now())`,
      [shareId, userId, workspaceId],
    );
  }

  async listCreated(userId: string, workspaceId: string, sessionId?: string): Promise<ShareRow[]> {
    const rows = await this.db.query<ShareRow>(
      `SELECT id, owner_user_id, owner_organization_id, owner_workspace_id,
              session_id, source, title, created_at, expires_at, revoked_at
         FROM session_shares
        WHERE owner_user_id=$1 AND owner_workspace_id=$2 AND ($3::text IS NULL OR session_id=$3)
        ORDER BY created_at DESC`, [userId, workspaceId, sessionId ?? null],
    );
    return rows.rows;
  }

  async listReceived(userId: string, workspaceId: string): Promise<ReceiptRow[]> {
    const rows = await this.db.query<ReceiptRow>(
      `SELECT s.id, s.owner_user_id, s.owner_organization_id, s.owner_workspace_id,
              s.session_id, s.source, s.title, s.created_at, s.expires_at, s.revoked_at,
              r.recipient_user_id, r.recipient_organization_id, r.recipient_workspace_id,
              r.saved_at, r.first_opened_at
         FROM session_share_receipts r JOIN session_shares s ON s.id=r.share_id
        WHERE r.recipient_user_id=$1 AND r.recipient_workspace_id=$2
        ORDER BY r.saved_at DESC`, [userId, workspaceId],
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
        WHERE r.share_id=$1 ORDER BY r.saved_at`, [shareId],
    );
    return rows.rows.map(row => ({ userId: row.recipient_user_id, name: row.name, savedAt: row.saved_at.toISOString() }));
  }

  async opens(shareId: string): Promise<{ openCount: number; lastOpenedAt: string | null }> {
    const rows = await this.db.query<{ open_count: string; last_opened_at: Date | null }>(
      `SELECT count(DISTINCT recipient_user_id)::text AS open_count,
              max(first_opened_at) AS last_opened_at
         FROM session_share_receipts WHERE share_id=$1 AND first_opened_at IS NOT NULL`, [shareId],
    );
    const row = rows.rows[0]!;
    return { openCount: Number(row.open_count), lastOpenedAt: row.last_opened_at?.toISOString() ?? null };
  }

  async ownerName(userId: string): Promise<string | null> {
    const rows = await this.db.query<{ name: string }>(`SELECT name FROM users WHERE id=$1`, [userId]);
    return rows.rows[0]?.name ?? null;
  }
}
