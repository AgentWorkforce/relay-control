import type { Database } from "../database.js";

/** A response shares its question's deadline; answering never extends retention. */
export const ASSISTANT_RETENTION_DAYS = 30;
export const ASSISTANT_RETENTION_MS = ASSISTANT_RETENTION_DAYS * 86_400_000;
/** Internal SQL only. Callers supply a literal table alias, never user input. */
// Hours are elapsed time in PostgreSQL; calendar days can cross a DST change.
export const retainedRequest = (alias = "") => `${alias ? alias + "." : ""}created_at > now() - interval '${ASSISTANT_RETENTION_MS / 3_600_000} hours'`;

/** Bounded, replica-safe purge. Runs even when serving the feature is disabled. */
export async function purgeAssistantRequests(database: Database): Promise<number> {
  return database.transaction(async tx => {
    const result = await tx.query<{ count: number }>(`WITH stale AS (
      SELECT scope,id FROM assistant_requests WHERE NOT (${retainedRequest()})
        AND (question<>'' OR expires_at<=now())
      ORDER BY created_at,scope,id LIMIT 500 FOR UPDATE SKIP LOCKED
    ), events AS (
      DELETE FROM assistant_events e USING stale s
      WHERE starts_with(s.scope,'["' || e.app_id::text || '",') AND e.subject_id=s.id
        AND e.type IN ('request.expired','request.answered')
    ), redacted AS (
      UPDATE assistant_requests r SET question='',answer=NULL,approved_at=NULL,cancelled_at=now(),
        fingerprint='',conversation_id=NULL,root_message_id=NULL,sent_message_id=NULL,peer=NULL,sender=NULL,sending_until=NULL
      FROM stale s WHERE r.scope=s.scope AND r.id=s.id AND r.expires_at>now() RETURNING r.id
    ), removed AS (
      DELETE FROM assistant_requests r USING stale s WHERE r.scope=s.scope AND r.id=s.id AND r.expires_at<=now() RETURNING r.id
    ) SELECT ((SELECT count(*) FROM removed)+(SELECT count(*) FROM redacted))::int AS count`);
    return result.rows[0]!.count;
  });
}
