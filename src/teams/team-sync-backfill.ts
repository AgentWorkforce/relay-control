import type { Database } from "../database.js";
import { setWorkspaceAudienceSettings, syncTeamDirectory, type DefaultAudience } from "./directory-sync.js";

/**
 * Team-sync backfill (docs/team-scoped-sessions.md, "Backfilling existing
 * workspaces"): turn team sync on for every workspace that never chose a
 * setting, exactly as an owner's `PATCH .../session-audience {"teamSync": true}`
 * would, but only where a deployment opts in (SELFHOST_TEAM_SYNC_BACKFILL).
 * Gated organizations get the default audience `private` with it (docs/gated-organizations.md).
 *
 * - Only a workspace with no `workspace_session_audience` row is written. A row,
 *   including an explicit `team_sync = false`, is never changed: the write is
 *   `setWorkspaceAudienceSettings(..., { onlyIfUnset: true })`, one
 *   `ON CONFLICT DO NOTHING` insert, so an owner's choice committed or in
 *   flight always wins.
 * - The history trigger records the switch at that instant, so a session
 *   accepted earlier keeps its as-of decision (private, `no_setting_history`).
 * - Batches of `batchSize` workspaces, each in its own short transaction under
 *   a non-blocking advisory lock: one replica writes a batch at a time and a
 *   replica that finds it held ends its pass (`busy`). Lock order: the try
 *   lock (never waits), the workspace rows (`FOR KEY SHARE SKIP LOCKED`, so a
 *   workspace being deleted, which holds its row `FOR UPDATE`, is skipped and
 *   the deletion never waits long on us), then the settings row. No
 *   membership row is touched, so it cannot deadlock against the messaging
 *   scope / session audience order (docs/messaging-scope.md).
 * - After each batch commits, each switched workspace's directory is synced,
 *   as the PATCH does. A failed sync is logged; the directory renewal syncs
 *   every team-synced workspace anyway.
 *
 * The PATCH writes no audit row (the history row is its record), so neither
 * does this; its log line names the actor `system:team-sync-backfill`.
 */

export const TEAM_SYNC_BACKFILL_ACTOR = "system:team-sync-backfill";
export const TEAM_SYNC_BACKFILL_BATCH = 50;
/** Batches per pass; anything left is picked up by the next pass. */
export const TEAM_SYNC_BACKFILL_MAX_BATCHES = 20;
export const TEAM_SYNC_BACKFILL_INTERVAL_MS = 10 * 60_000;
/** Statement and lock bound inside each batch transaction. */
const BATCH_TIMEOUT_MS = 5_000;
/** Bound on each directory sync's statements and lock waits. */
const SYNC_TIMEOUT_MS = 10_000;
const LOCK_KEY = "session-audience:team-sync-backfill";
const FIRST_ID = "00000000-0000-0000-0000-000000000000";

export type TeamSyncBackfillResult = {
  /** Another replica held the batch lock; this pass stopped there. */
  busy: boolean;
  /** Workspaces this pass switched on, in id order. */
  switched: string[];
  /** Switched workspaces whose directory sync failed (the renewal retries them). */
  syncFailed: string[];
  /** The pass stopped at its batch limit with workspaces left to look at. */
  more: boolean;
};

export async function backfillTeamSync(
  database: Database,
  options: { batchSize?: number; maxBatches?: number; signal?: AbortSignal; organizationIds?: string[]; exceptOrganizationIds?: string[]; defaultAudience?: DefaultAudience } = {},
): Promise<TeamSyncBackfillResult> {
  const batchSize = options.batchSize ?? TEAM_SYNC_BACKFILL_BATCH;
  const maxBatches = options.maxBatches ?? TEAM_SYNC_BACKFILL_MAX_BATCHES;
  const result: TeamSyncBackfillResult = { busy: false, switched: [], syncFailed: [], more: false };
  let after = FIRST_ID;
  for (let batch = 0; ; batch += 1) {
    if (options.signal?.aborted) break;
    if (batch >= maxBatches) {
      result.more = true;
      break;
    }
    const written = await database.transaction(async (tx) => {
      const bound = `${BATCH_TIMEOUT_MS}ms`;
      await tx.query("SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)", [bound]);
      const { rows: [lock] } = await tx.query<{ held: boolean }>(
        "SELECT pg_try_advisory_xact_lock(hashtext($1)) AS held",
        [LOCK_KEY],
      );
      if (!lock?.held) return null;
      const { rows } = await tx.query<{ id: string }>(
        `SELECT w.id FROM workspaces w
          WHERE w.id > $1::uuid
            AND ($3::uuid[] IS NULL OR w.organization_id = ANY($3::uuid[]))
            AND ($4::uuid[] IS NULL OR w.organization_id <> ALL($4::uuid[]))
            AND NOT EXISTS (SELECT 1 FROM workspace_session_audience a WHERE a.workspace_id = w.id)
          ORDER BY w.id
          LIMIT $2
          FOR KEY SHARE OF w SKIP LOCKED`,
        [after, batchSize, options.organizationIds ?? null, options.exceptOrganizationIds ?? null],
      );
      const switched: string[] = [];
      for (const { id } of rows) {
        if (await setWorkspaceAudienceSettings(tx, id, { teamSync: true, defaultAudience: options.defaultAudience }, { onlyIfUnset: true })) switched.push(id);
      }
      return { seen: rows.map((row) => row.id), switched };
    });
    if (!written) {
      result.busy = true;
      break;
    }
    for (const id of written.switched) {
      result.switched.push(id);
      // Stopping skips the rest of the syncs; the renewal syncs them.
      if (options.signal?.aborted) continue;
      try {
        await syncTeamDirectory(database, id, { queryTimeoutMs: SYNC_TIMEOUT_MS });
      } catch {
        result.syncFailed.push(id);
      }
    }
    if (written.seen.length < batchSize) break;
    after = written.seen[written.seen.length - 1]!;
  }
  return result;
}

export type TeamSyncBackfillLog = (event: string, fields: Record<string, unknown>) => void;

/**
 * The startup and periodic pass. Disabled (the flag off) it never touches the
 * database. Enabled without per-session access it refuses to run: there nothing
 * reads team groups, and a direct Reader refuses a team-scoped workspace
 * (501 `team_scoped_sessions`), so turning sync on would only break reads.
 */
export function teamSyncBackfill(deps: {
  database: Database;
  enabled: boolean;
  sessionAccess: boolean;
  /** Only these organizations have per-session access (docs/gated-organizations.md). Absent: all of them. */
  organizationIds?: string[];
  /** These have none, when every other organization has. */
  exceptOrganizationIds?: string[];
  /** The default audience written with the switch. Absent: `single_team`. */
  defaultAudience?: DefaultAudience;
  log: TeamSyncBackfillLog;
  intervalMs?: number;
  batchSize?: number;
  maxBatches?: number;
}): { start(): void; stop(): Promise<void>; run(): Promise<TeamSyncBackfillResult | null> } {
  let timer: ReturnType<typeof setInterval> | null = null;
  let running: Promise<TeamSyncBackfillResult | null> | null = null;
  let passes = 0;
  const stopping = new AbortController();
  const active = deps.enabled && deps.sessionAccess;

  const run = (): Promise<TeamSyncBackfillResult | null> => {
    if (!active || stopping.signal.aborted) return Promise.resolve(null);
    if (running) return running;
    running = (async () => {
      try {
        const result = await backfillTeamSync(deps.database, {
          ...(deps.batchSize === undefined ? {} : { batchSize: deps.batchSize }),
          ...(deps.maxBatches === undefined ? {} : { maxBatches: deps.maxBatches }),
          ...(deps.organizationIds === undefined ? {} : { organizationIds: deps.organizationIds }),
          ...(deps.exceptOrganizationIds === undefined ? {} : { exceptOrganizationIds: deps.exceptOrganizationIds }),
          ...(deps.defaultAudience === undefined ? {} : { defaultAudience: deps.defaultAudience }),
          signal: stopping.signal,
        });
        // The first pass always reports, later ones only when they did something.
        if (passes === 0 || result.switched.length > 0 || result.syncFailed.length > 0) {
          deps.log("team-sync backfill", {
            actor: TEAM_SYNC_BACKFILL_ACTOR,
            switched: result.switched.length,
            syncFailed: result.syncFailed.length,
            busy: result.busy,
            more: result.more,
          });
        }
        return result;
      } catch (error) {
        deps.log("team-sync backfill failed", {
          actor: TEAM_SYNC_BACKFILL_ACTOR,
          error: error instanceof Error ? error.message : String(error),
        });
        return null;
      } finally {
        passes += 1;
        running = null;
      }
    })();
    return running;
  };

  return {
    run,
    start() {
      if (!deps.enabled || timer) return;
      if (!deps.sessionAccess) {
        deps.log("team-sync backfill not started", {
          reason: "per-session access is not configured (sessionAccessConfigured)",
        });
        return;
      }
      void run();
      timer = setInterval(() => void run(), deps.intervalMs ?? TEAM_SYNC_BACKFILL_INTERVAL_MS);
      timer.unref();
    },
    async stop() {
      if (timer) clearInterval(timer);
      timer = null;
      // The batch in flight finishes (it is short and bounded); no new one starts.
      stopping.abort();
      await running;
    },
  };
}
