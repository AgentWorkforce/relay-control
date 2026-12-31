import type { Database, SqlExecutor } from "../database.js";
import { assistantQuestionEmail, type Mailer } from "../identity/mailer.js";
import type { Owner } from "./inbox.js";
import { retainedRequest } from "./retention.js";

/** The assistant gets this long to draft first, and a question answered by then sends nothing. */
export const NOTICE_DELAY_SECONDS = 60;
/** At most one email in this time, however many questions the person's apps ask. */
export const NOTICE_GAP_SECONDS = 15 * 60;
const MAX_ATTEMPTS = 5;

/** Runs in the question's own transaction. It returns nothing, so a partner cannot learn the person's setting. */
export async function queueNotice(tx: SqlExecutor, scope: string): Promise<void> {
  await tx.query(`INSERT INTO assistant_notices(workspace_id,user_id,due_at)
    SELECT workspace_id,user_id,now()+make_interval(secs => $2) FROM assistant_links WHERE scope=$1
    ON CONFLICT (workspace_id,user_id) DO UPDATE SET attempts=0,
      due_at=GREATEST(now()+make_interval(secs => $2),assistant_notices.sent_at+make_interval(secs => $3))
    WHERE assistant_notices.due_at IS NULL AND NOT assistant_notices.email_off`, [scope, NOTICE_DELAY_SECONDS, NOTICE_GAP_SECONDS]);
}

export async function noticeSetting(db: SqlExecutor, owner: Owner): Promise<boolean> {
  return !(await db.query("SELECT 1 FROM assistant_notices WHERE workspace_id=$1 AND user_id=$2 AND email_off",
    [owner.workspaceId, owner.userId])).rows.length;
}

export async function setNotice(db: SqlExecutor, owner: Owner, email: boolean): Promise<void> {
  await db.query(`INSERT INTO assistant_notices(workspace_id,user_id,email_off) VALUES ($1,$2,$3)
    ON CONFLICT (workspace_id,user_id) DO UPDATE SET email_off=EXCLUDED.email_off,
      due_at=CASE WHEN EXCLUDED.email_off THEN NULL ELSE assistant_notices.due_at END`, [owner.workspaceId, owner.userId, !email]);
}

/** A claim is a lease, so a crashed replica's notice is retried by another. Returns how many were sent. */
export async function sendNotices(deps: { database: Database; mailer: Mailer; pageOrigin: string }): Promise<number> {
  const due = (await deps.database.query<{ workspace_id: string; user_id: string; attempts: number }>(`
    WITH claimed AS (SELECT workspace_id,user_id FROM assistant_notices WHERE due_at<=now() ORDER BY due_at LIMIT 10 FOR UPDATE SKIP LOCKED)
    UPDATE assistant_notices n SET attempts=n.attempts+1,due_at=now()+make_interval(secs => 60*power(4,least(n.attempts,4)))
      FROM claimed c WHERE n.workspace_id=c.workspace_id AND n.user_id=c.user_id
    RETURNING n.workspace_id,n.user_id,n.attempts`)).rows;
  let sent = 0;
  await Promise.all(due.map(async row => {
    // Decided now, not when the question was asked: still a member, still connected, still waiting.
    const email = (await deps.database.query<{ email: string }>(`SELECT u.email FROM users u
      JOIN workspaces w ON w.id=$1
      JOIN organization_memberships m ON m.organization_id=w.organization_id AND m.user_id=u.id AND m.role <> 'guest'
      WHERE u.id=$2 AND EXISTS (SELECT 1 FROM assistant_links l JOIN assistant_apps a ON a.id=l.app_id AND a.disabled_at IS NULL
        JOIN assistant_connections c ON c.scope=l.scope AND c.revoked_at IS NULL
        JOIN assistant_requests r ON r.scope=c.scope AND r.connection_id=c.id
        WHERE l.workspace_id=$1 AND l.user_id=$2 AND r.approved_at IS NULL AND r.cancelled_at IS NULL AND r.expires_at>now()
          AND ${retainedRequest("r")})`,
    [row.workspace_id, row.user_id])).rows[0]?.email;
    let ok = false;
    if (email) {
      try { await deps.mailer.send(assistantQuestionEmail({ to: email, url: `${deps.pageOrigin}/cloud/assistants` })); ok = true; }
      catch { /* Retried below. The address stays out of logs. */ }
    }
    if (ok) sent++;
    // Only the attempt that holds the lease may settle it. After the last failure the next question starts again.
    if (ok || !email || row.attempts >= MAX_ATTEMPTS) await deps.database.query(`UPDATE assistant_notices
      SET due_at=NULL,sent_at=CASE WHEN $4 THEN now() ELSE sent_at END WHERE workspace_id=$1 AND user_id=$2 AND attempts=$3`,
    [row.workspace_id, row.user_id, row.attempts, ok]);
  }));
  return sent;
}
