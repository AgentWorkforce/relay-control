import type { Database } from "../database.js";

/** A response shares its question's deadline; answering never extends retention. */
export const ASSISTANT_RETENTION_DAYS = 30;
export const ASSISTANT_RETENTION_MS = ASSISTANT_RETENTION_DAYS * 86_400_000;
/** Internal SQL only. Callers supply a literal table alias, never user input. */
export const retainedRequest = (alias = "") => `${alias ? alias + "." : ""}created_at > now() - interval '30 days'`;

/** Bounded, replica-safe purge. Runs even when serving the feature is disabled. */
export async function purgeAssistantRequests(database: Database): Promise<number> {
  return database.transaction(async tx => {
    const result = await tx.query<{ count: number }>(`WITH stale AS (
      SELECT scope,id FROM assistant_requests WHERE NOT (${retainedRequest()})
      ORDER BY created_at,scope,id LIMIT 500 FOR UPDATE SKIP LOCKED
    ), events AS (
      DELETE FROM assistant_events e USING stale s,assistant_links l
      WHERE l.scope=s.scope AND e.app_id=l.app_id AND e.subject_id=s.id
        AND e.type IN ('request.expired','request.answered')
    ), removed AS (
      DELETE FROM assistant_requests r USING stale s WHERE r.scope=s.scope AND r.id=s.id RETURNING r.id
    ) SELECT count(*)::int AS count FROM removed`);
    return result.rows[0]!.count;
  });
}
