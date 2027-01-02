import { createHash } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import { memberRole } from "../delegation/service.js";
import { InboxError, type InboxActor, type InboxOwner } from "../human-inbox/engine.js";
import { openQuestion } from "../human-inbox/questions.js";
import type { TaskLineage } from "../human-inbox/task-ledger.js";
import { RelaycastCallError } from "../messaging/relaycast.js";
import { readTaskPullRequest, TASK_PULL_REQUEST_TIMEOUT_MS, type TaskGithub } from "./relay-task-github.js";
import { reserveTaskPullRequestRead } from "./relay-tasks.js";

/**
 * Relay task loop closure (docs/relay-tasks.md, "Loop closure"), the
 * self-hosted twin of Cloud's relay task loop. One background worker:
 *
 * 1. consumes the task-event outbox (human_inbox_events) gap-free, turning
 *    task-linked owner inbox outcomes into activity and resume notices;
 * 2. syncs linked pull request and CI state in the background;
 * 3. marks quiet tasks stalled and plans bounded, backed-off agent nudges,
 *    then one escalation per stall epoch (the orchestrator by DM and the
 *    task creator's Owner Inbox as a stalled_task card);
 * 4. dispatches the planned actions, each idempotent by its own id.
 *
 * Every planned DM or card is a durable relay_task_loop_actions row whose id
 * is the idempotency key, so a retry, a second replica or a lost response is
 * one DM or one card. Nothing here grants authority: a nudge or notice is
 * information, and the escalation card is filed by the loop as requester.
 */

export type TaskLoopConfig = {
  /** No activity for this long marks an active task stalled. */
  quietMs: number;
  /** Most nudges per stall epoch before escalation. */
  nudgeMax: number;
  /** Wait after the first nudge; each later wait doubles. */
  nudgeBackoffMs: number;
  intervalMs: number;
  /** Most stall candidates and pull request reads considered per sweep. */
  sweepLimit: number;
  /** Storm guard: most actions planned per workspace per sweep. */
  workspaceActionLimit: number;
  /** Wall-clock budget for one sweep's network work. */
  budgetMs: number;
  /** A linked pull request is re-read at most this often in the background. */
  prSyncStaleMs: number;
  /** Most background pull request reads per workspace per sweep (inside the shared 30 a minute). */
  prSyncPerWorkspace: number;
  /** Lifetime of a filed escalation card. */
  escalationExpiresMinutes: number;
  /** Attempts before an action is given up. */
  actionMaxAttempts: number;
  /** Sent or settled actions are pruned after this long. */
  actionRetentionMs: number;
  /** Retention runs at most this often per process, each pass bounded by row count and timeouts. */
  pruneIntervalMs: number;
  /** Owner Inbox card filings per stall: one whose attempts are spent files again, up to this many times. */
  escalationFilings: number;
};

const MINUTE = 60_000;
export const TASK_LOOP_DEFAULTS: TaskLoopConfig = {
  quietMs: 60 * MINUTE,
  nudgeMax: 3,
  nudgeBackoffMs: 15 * MINUTE,
  intervalMs: MINUTE,
  sweepLimit: 100,
  workspaceActionLimit: 10,
  budgetMs: 8_000,
  prSyncStaleMs: 5 * MINUTE,
  prSyncPerWorkspace: 10,
  escalationExpiresMinutes: 1_440,
  actionMaxAttempts: 5,
  actionRetentionMs: 30 * 24 * 60 * MINUTE,
  pruneIntervalMs: 60 * MINUTE,
  escalationFilings: 3,
};
/** Inbox outcomes older than this only count as activity; they send no notice (for example a first run over old events). */
const NOTICE_HORIZON_MS = 24 * 60 * MINUTE;
const OUTBOX_CONSUMER = "relay-task-loop";
/**
 * One sweep at a time across replicas: a lease row in relay_task_outbox_cursors (its updated_at is the
 * lease expiry), so two replicas never select, attempt and settle the same owed action together.
 */
const SWEEP_LEASE = "relay-task-loop:sweep-lease";
const OUTBOX_BATCH = 200;
export const TASK_LOOP_FILER = { agentId: "agent-relay-tasks", name: "Agent Relay Tasks" } as const;

/** Reads RELAY_TASK_LOOP_* overrides; anything missing, non-numeric or non-positive keeps its default. */
export function taskLoopConfig(env: Record<string, string | undefined>): { enabled: boolean; config: TaskLoopConfig } {
  const minutes = (name: string, fallback: number) => {
    const value = Number(env[name]);
    return Number.isFinite(value) && value > 0 ? value * MINUTE : fallback;
  };
  const count = (name: string, fallback: number) => {
    const value = Number(env[name]);
    return Number.isInteger(value) && value > 0 ? value : fallback;
  };
  return {
    enabled: env.RELAY_TASK_LOOP_ENABLED === "true",
    config: {
      ...TASK_LOOP_DEFAULTS,
      quietMs: minutes("RELAY_TASK_LOOP_QUIET_MINUTES", TASK_LOOP_DEFAULTS.quietMs),
      nudgeMax: count("RELAY_TASK_LOOP_NUDGE_MAX", TASK_LOOP_DEFAULTS.nudgeMax),
      nudgeBackoffMs: minutes("RELAY_TASK_LOOP_NUDGE_BACKOFF_MINUTES", TASK_LOOP_DEFAULTS.nudgeBackoffMs),
      prSyncStaleMs: minutes("RELAY_TASK_LOOP_PR_SYNC_MINUTES", TASK_LOOP_DEFAULTS.prSyncStaleMs),
    },
  };
}

export type TaskLoopSendInput = { to: string; address?: string; text: string; idempotencyKey: string };
export type TaskLoopDeps = {
  database: Database;
  /** The workspace's Relaycast binding, or null when it has none. */
  binding: (workspaceId: string) => Promise<{ relaycastApiKey: string } | null>;
  /**
   * Sends one DM as the workspace's Relay tasks system sender. `authorized`
   * runs inside the sender's lock right before the send; null when it refused.
   */
  send: (workspace: { id: string; relaycastApiKey: string }, input: TaskLoopSendInput,
    authorized: (tx: SqlExecutor) => Promise<boolean>) => Promise<{ from: string } | null>;
  /** The owner inbox, to retire the loop's own stale card when its task recovers. Without it stale cards expire on their own. */
  inbox?: { cancel(owner: InboxOwner, id: string, actor: InboxActor): Promise<unknown> };
  /** The workspace GitHub reader. Without it there is no background pull request sync. */
  github?: TaskGithub;
  now?: () => Date;
  config?: Partial<TaskLoopConfig>;
  log?: (event: string, fields?: Record<string, unknown>) => void;
};

export type TaskLoopSweep = {
  events: number; pr_synced: number; pr_changed: number; resumed: number; stalled: number;
  nudges: number; escalations: number; sent: number; failed: number; pruned: number;
};

type ActionKind = "nudge" | "escalation" | "resume_notice" | "retire_card";
type ActionDetail = {
  epoch_at?: string;
  /** DM recipient address, when known; `recipient` is then its name. */
  address?: string | null;
  text?: string;
  /** owner_inbox escalation cards, and the card a retire_card action cancels. */
  owner_user_id?: string;
  request_id?: string;
  question?: string;
  lineage?: TaskLineage;
  /** Display-only: the task's originating session, shown on the card. Grants nothing. */
  source?: { harness: string; session_id?: string };
};
type ActionRow = { id: string; task_id: string; workspace_id: string; kind: ActionKind; recipient: string | null;
  attempts: number; detail: ActionDetail };
type Candidate = {
  id: string; workspace_id: string; title: string; status: string; reconcile_state: string | null;
  owner_kind: string | null; owner_agent_id: string | null; owner_agent_name: string | null; owner_address: string | null;
  orchestrator_agent_id: string | null; orchestrator_agent_name: string | null; orchestrator_address: string | null;
  task_group_id: string | null; created_by_user_id: string; last_activity: Date | string;
  session_id: string | null; session_source: string | null;
  has_state: boolean; epoch_at: Date | string | null; stalled_at: Date | string | null; nudge_count: number | null;
  next_action_at: Date | string | null; escalated_at: Date | string | null; escalation_request_id?: string | null;
  marked_stalled?: boolean; prior_reconcile_state?: string | null;
};

const hash = (...parts: string[]) => createHash("sha256").update(parts.join(":")).digest("hex");
export const taskLoopActionId = (...parts: string[]) => `rtl_${hash(...parts).slice(0, 48)}`;
const iso = (value: Date | string) => new Date(value).toISOString();
const ms = (value: Date | string | null | undefined) => (value == null ? null : new Date(value).getTime());
/** Reconcile states the loop may replace with `stalled`; a reconciler's blocked_on_decision or dropped stands. */
const STALLABLE = "(t.reconcile_state IS NULL OR t.reconcile_state IN ('on_track','due_soon','overdue','unknown','stalled'))";
/**
 * Last activity: the task's own writes, activity the loop observed, and the
 * reservation of its current launch (launch sync deliberately leaves
 * last_update_at alone, but a newly launched worker is fresh work). Millisecond
 * precision, as JavaScript stores epochs back, so an unchanged task never
 * reads as newer than its epoch. Needs `t`, `st` and `s` (TASK_FROM).
 */
const LAST_ACTIVITY = "date_trunc('milliseconds', GREATEST(t.last_update_at, t.created_at, st.activity_at, s.created_at))";
const TASK_FROM = `relay_tasks t LEFT JOIN relay_task_loop_state st ON st.task_id=t.id
  LEFT JOIN relay_spawns s ON s.id=t.spawn_id AND s.workspace_id=t.workspace_id`;
/** Shepherd keeps its own watch, and binds a PR's head, CI and check time together: the loop never touches its tasks. */
const NOT_SHEPHERD = "NOT EXISTS (SELECT 1 FROM shepherd_tasks sh WHERE sh.task_id=t.id)";
/**
 * Work the loop watches: agent-owned todo or in-progress tasks, and unowned
 * in-progress tasks (nobody to nudge, so they escalate). Unowned todos are
 * backlog, and a person-owned task is that person's own to pace.
 */
const WATCHED = `t.archived_at IS NULL AND ((t.owner_kind = 'agent' AND t.status IN ('todo','in_progress'))
  OR (t.owner_kind IS NULL AND t.status = 'in_progress')) AND ${STALLABLE} AND ${NOT_SHEPHERD}`;

/** Nudge n (1-based) is followed by a wait of base * 2^(n-1). */
export function nudgeDelayMs(config: TaskLoopConfig, nudge: number): number {
  return config.nudgeBackoffMs * 2 ** Math.max(0, nudge - 1);
}

function nudgeText(task: Candidate, nudge: number, config: TaskLoopConfig, quietMinutes: number): string {
  return `Relay task check-in ${nudge}/${config.nudgeMax}: "${task.title}" (task ${task.id}) has had no recorded activity for ` +
    `${quietMinutes} minutes. If you are still working on it, post progress with update_relay_task (task_id "${task.id}"); ` +
    `if it is finished, set status "done"; if you are blocked, say so in next_step. After ${config.nudgeMax} unanswered ` +
    "check-ins the task is escalated to its orchestrator and to the owner's inbox.";
}

function escalationReason(task: Candidate, nudges: number): string {
  if (task.owner_kind === "agent") return `its agent ${task.owner_agent_name ?? "owner"} did not respond to ${nudges} check-in${nudges === 1 ? "" : "s"}`;
  return "it has no owner to nudge";
}

/** The loop's escalation card is one yes/no question, so the owner swipes instead of typing. */
export const ESCALATION_CHOICES = [{ id: "yes", label: "Yes" }, { id: "no", label: "No" }] as const;
const shortTitle = (title: string) => (title.length > 80 ? `${title.slice(0, 79)}…` : title);

/** One plain question answerable in a word, then a concise Why. */
export function escalationQuestion(title: string, since: string, reason: string): string {
  return `Reassign the stalled task "${shortTitle(title)}"?\nWhy: no activity since ${since.slice(0, 16).replace("T", " ")} UTC; ${reason}.`;
}

/**
 * The resume notice for an answered or resolved escalation. For the loop's
 * own yes/no card it carries the chosen answer (a fixed choice id); it never
 * carries free text the owner typed.
 */
async function resumeText(tx: SqlExecutor, requestId: string, outcome: string, task: { id: string; title: string }): Promise<string> {
  const base = `Relay task update on "${shortTitle(task.title)}" (task ${task.id}): `;
  const tail = " Continue, hand it off, or update it with update_relay_task.";
  if (outcome !== "answered") return `${base}the owner resolved the stalled-task escalation.${tail}`;
  const [card] = (await tx.query<{ requester_agent_id: string; choice_ids: unknown }>(
    "SELECT requester_agent_id, choice_ids FROM human_inbox_questions WHERE id=$1", [requestId])).rows;
  const choice = card?.requester_agent_id === TASK_LOOP_FILER.agentId && Array.isArray(card.choice_ids) ? card.choice_ids[0] : null;
  if (choice === "yes") return `${base}the owner answered Yes: reassign it.${tail}`;
  if (choice === "no") return `${base}the owner answered No: keep the current owner on it.${tail}`;
  return `${base}the owner answered the stalled-task escalation.${tail}`;
}

/** One sweep's working set: a per-workspace planning budget shared by every phase. */
class Budget {
  private readonly used = new Map<string, number>();
  constructor(private readonly limit: number) {}
  take(workspaceId: string, n = 1): boolean {
    const count = this.used.get(workspaceId) ?? 0;
    if (count + n > this.limit) return false;
    this.used.set(workspaceId, count + n);
    return true;
  }
}

export function createTaskLoop(deps: TaskLoopDeps) {
  const config: TaskLoopConfig = { ...TASK_LOOP_DEFAULTS, ...deps.config };
  const now = deps.now ?? (() => new Date());
  const log = deps.log ?? ((event: string, fields?: Record<string, unknown>) => console.info(`[relay-task-loop] ${event}`, fields ?? {}));
  let timer: NodeJS.Timeout | null = null;
  let running: Promise<unknown> | null = null;

  async function plan(tx: SqlExecutor, action: { id: string; task_id: string; workspace_id: string; kind: ActionKind;
    recipient: string | null; detail: ActionDetail }, at: Date): Promise<boolean> {
    const { rows } = await tx.query<{ id: string }>(`INSERT INTO relay_task_loop_actions
        (id, task_id, workspace_id, kind, recipient, detail, created_at) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7)
      ON CONFLICT (id) DO NOTHING RETURNING id`,
    [action.id, action.task_id, action.workspace_id, action.kind, action.recipient, JSON.stringify(action.detail), at]);
    return rows.length > 0;
  }

  /** The state row a task's loop works on, created at its current last activity when missing. */
  async function ensureState(tx: SqlExecutor, taskId: string, workspaceId: string, epochAt: Date | string, at: Date) {
    await tx.query(`INSERT INTO relay_task_loop_state (task_id, workspace_id, epoch_at, updated_at) VALUES ($1,$2,$3,$4)
      ON CONFLICT (task_id) DO NOTHING`, [taskId, workspaceId, epochAt, at]);
  }

  // --- 1. Task-event outbox consumer ---------------------------------------------------------------

  /**
   * Reads human_inbox_events after the cursor, gap-free behind still-open
   * writers, and applies each task-linked event in the same transaction that
   * advances the cursor, so every event is applied exactly once.
   *
   * - escalation.answered | escalation.resolved: the owner engaged. Activity
   *   (a new stall epoch) and a resume notice to the owner agent and the
   *   orchestrator.
   * - escalation.dismissed | escalation.expired: no activity, so the loop does
   *   not file the same stall again until the task itself moves.
   * - question.* / approval.* outcomes: activity only. Their requester is
   *   already told by the inbox's own notices.
   */
  async function consumeOutbox(): Promise<number> {
    const at = now();
    return deps.database.transaction(async tx => {
      await tx.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [`relay-task-loop:${OUTBOX_CONSUMER}`]);
      await tx.query(`INSERT INTO relay_task_outbox_cursors (consumer, updated_at) VALUES ($1,$2) ON CONFLICT (consumer) DO NOTHING`,
        [OUTBOX_CONSUMER, at]);
      const cursor = (await tx.query<{ xact_id: string; seq: string }>(
        `SELECT xact_id::text AS xact_id, seq::text AS seq FROM relay_task_outbox_cursors WHERE consumer=$1`, [OUTBOX_CONSUMER])).rows[0]!;
      const events = (await tx.query<{ xact_id: string; seq: string; workspace_id: string; task_id: string | null; type: string;
        request_id: string; occurred_at: Date | string }>(`SELECT e.xact_id::text AS xact_id, e.seq::text AS seq,
          e.workspace_id::text AS workspace_id, e.task_id::text AS task_id, e.type, e.request_id, e.occurred_at
        FROM human_inbox_events e
        WHERE (e.xact_id, e.seq) > ($1::text::xid8, $2::bigint) AND e.xact_id < pg_snapshot_xmin(pg_current_snapshot())
        ORDER BY e.xact_id, e.seq LIMIT $3`, [cursor.xact_id, cursor.seq, OUTBOX_BATCH])).rows;
      for (const event of events) {
        if (!event.task_id) continue;
        const [task] = (await tx.query<{ id: string; title: string; created_at: Date | string; last_update_at: Date | string | null;
          owner_kind: string | null; owner_agent_name: string | null; owner_address: string | null;
          orchestrator_agent_name: string | null; orchestrator_address: string | null }>(
          `SELECT t.id::text AS id, t.title, t.created_at, t.last_update_at, t.owner_kind, t.owner_agent_name,
              COALESCE(t.owner_relay_address, s.worker_address) AS owner_address,
              t.orchestrator_agent_name, t.orchestrator_relay_address AS orchestrator_address
            FROM relay_tasks t LEFT JOIN relay_spawns s ON s.id=t.spawn_id AND s.workspace_id=t.workspace_id
              AND t.owner_spawn_id=t.spawn_id
            WHERE t.id=$1 AND t.workspace_id=$2`, [event.task_id, event.workspace_id])).rows;
        if (!task) continue;
        const [kind, outcome] = event.type.split(".");
        const engaged = kind === "escalation" ? outcome === "answered" || outcome === "resolved" : true;
        if (!engaged) continue;
        await ensureState(tx, task.id, event.workspace_id, task.last_update_at ?? task.created_at, at);
        await tx.query(`UPDATE relay_task_loop_state SET activity_at=GREATEST(activity_at, $2::timestamptz), updated_at=$3
          WHERE task_id=$1`, [task.id, event.occurred_at, at]);
        if (kind !== "escalation" || at.getTime() - new Date(event.occurred_at).getTime() > NOTICE_HORIZON_MS) continue;
        const text = await resumeText(tx, event.request_id, outcome!, task);
        const recipients = new Map<string, string | null>();
        if (task.owner_kind === "agent" && task.owner_agent_name) recipients.set(task.owner_agent_name, task.owner_address);
        if (task.orchestrator_agent_name && !recipients.has(task.orchestrator_agent_name)) {
          recipients.set(task.orchestrator_agent_name, task.orchestrator_address);
        }
        for (const [name, address] of recipients) {
          await plan(tx, { id: taskLoopActionId(task.id, "resume", event.request_id, event.type, name), task_id: task.id,
            workspace_id: event.workspace_id, kind: "resume_notice", recipient: name, detail: { address, text } }, at);
        }
      }
      const last = events.at(-1);
      if (last) {
        await tx.query(`UPDATE relay_task_outbox_cursors SET xact_id=$2::text::xid8, seq=$3::bigint, updated_at=$4 WHERE consumer=$1`,
          [OUTBOX_CONSUMER, last.xact_id, last.seq, at]);
      }
      return events.length;
    });
  }

  // --- 2. Background pull request and CI sync --------------------------------------------------------

  /**
   * Re-reads open (or not yet known) linked pull requests at most every
   * prSyncStaleMs, spending the workspace's shared read budget. An unreadable
   * read never overwrites known state. A real change is written with a new
   * revision, as an explicit refresh would, and counts as task activity.
   */
  async function syncPullRequests(deadlineAt: number): Promise<{ synced: number; changed: number }> {
    if (!deps.github) return { synced: 0, changed: 0 };
    const at = now();
    const stale = new Date(at.getTime() - config.prSyncStaleMs);
    const candidates = (await deps.database.query<{ id: string; workspace_id: string; pr_url: string; pr_state: string | null;
      ci_state: string | null; revision: number; epoch_at: Date | string }>(`SELECT t.id::text AS id, t.workspace_id::text AS workspace_id,
        t.pr_url, t.pr_state, t.ci_state, t.revision, GREATEST(t.last_update_at, t.created_at) AS epoch_at
      FROM relay_tasks t LEFT JOIN relay_task_loop_state st ON st.task_id=t.id
      WHERE t.pr_url IS NOT NULL AND t.archived_at IS NULL AND (t.pr_state IS NULL OR t.pr_state IN ('open','draft')) AND ${NOT_SHEPHERD}
        AND (t.pr_checked_at IS NULL OR t.pr_checked_at < $1) AND (st.pr_synced_at IS NULL OR st.pr_synced_at < $1)
      ORDER BY COALESCE(st.pr_synced_at, t.pr_checked_at, t.created_at), t.id LIMIT $2`, [stale, config.sweepLimit])).rows;
    const perWorkspace = new Budget(config.prSyncPerWorkspace);
    const exhausted = new Set<string>();
    let synced = 0, changed = 0;
    for (const task of candidates) {
      // A read can take its whole timeout: never start one that would overrun the phase's budget.
      if (Date.now() + TASK_PULL_REQUEST_TIMEOUT_MS > deadlineAt) break;
      if (exhausted.has(task.workspace_id) || !perWorkspace.take(task.workspace_id)) continue;
      if (!(await reserveTaskPullRequestRead(deps.database, task.workspace_id))) { exhausted.add(task.workspace_id); continue; }
      const facts = await readTaskPullRequest(deps.github, task.workspace_id, task.pr_url);
      const readAt = now();
      synced += 1;
      const readable = facts.prState !== null;
      const differs = readable && (facts.prState !== task.pr_state || facts.ciState !== task.ci_state);
      await deps.database.transaction(async tx => {
        await ensureState(tx, task.id, task.workspace_id, task.epoch_at, readAt);
        let moved = false;
        if (differs) {
          // Only while the task is unchanged since it was read (its revision), so a concurrent update_relay_task that
          // set pr_state or ci_state itself is never overwritten by what GitHub said before it.
          const { rows } = await tx.query(`UPDATE relay_tasks SET pr_state=$3, ci_state=$4, pr_checked_at=$5,
              revision=revision+1, updated_at=$5
            WHERE id=$1 AND pr_url=$2 AND revision=$6 RETURNING id`,
          [task.id, task.pr_url, facts.prState, facts.ciState, readAt, task.revision]);
          moved = rows.length > 0;
        } else if (readable) {
          await tx.query(`UPDATE relay_tasks SET pr_checked_at=$3 WHERE id=$1 AND pr_url=$2 AND revision=$4`,
            [task.id, task.pr_url, readAt, task.revision]);
        }
        await tx.query(`UPDATE relay_task_loop_state SET pr_synced_at=$2, updated_at=$2
            ${moved ? ", activity_at=GREATEST(activity_at, $2::timestamptz)" : ""} WHERE task_id=$1`, [task.id, readAt]);
        if (moved) changed += 1;
      });
    }
    return { synced, changed };
  }

  // --- 3. Stall detection, nudges and escalation -----------------------------------------------------

  async function sweepStalls(budget: Budget): Promise<{ resumed: number; stalled: number; nudges: number; escalations: number }> {
    const at = now();
    const quietBefore = new Date(at.getTime() - config.quietMs);
    const candidates = (await deps.database.query<Candidate>(`SELECT t.id::text AS id, t.workspace_id::text AS workspace_id, t.title,
        t.status, t.reconcile_state, t.owner_kind, t.owner_agent_id, t.owner_agent_name,
        COALESCE(t.owner_relay_address, CASE WHEN t.owner_spawn_id=t.spawn_id THEN s.worker_address END) AS owner_address,
        COALESCE(t.orchestrator_agent_id, s.orchestrator->>'agent_id') AS orchestrator_agent_id,
        COALESCE(t.orchestrator_agent_name, s.orchestrator->>'name') AS orchestrator_agent_name,
        COALESCE(t.orchestrator_relay_address, s.orchestrator->'agent_ref'->>'relayAddress') AS orchestrator_address,
        t.task_group_id::text AS task_group_id, t.created_by_user_id::text AS created_by_user_id, t.session_id, t.session_source,
        ${LAST_ACTIVITY} AS last_activity, st.task_id IS NOT NULL AS has_state, st.epoch_at, st.stalled_at, st.nudge_count,
        st.next_action_at, st.escalated_at
      FROM ${TASK_FROM}
      WHERE (st.stalled_at IS NOT NULL AND ${LAST_ACTIVITY} > st.epoch_at)
        OR (${WATCHED} AND ((st.stalled_at IS NULL AND ${LAST_ACTIVITY} <= $1) OR st.next_action_at <= $2))
      ORDER BY COALESCE(st.next_action_at, ${LAST_ACTIVITY}), t.id LIMIT $3`, [quietBefore, at, config.sweepLimit])).rows;
    const result = { resumed: 0, stalled: 0, nudges: 0, escalations: 0 };
    for (const task of candidates) {
      const outcome = await deps.database.transaction(tx => step(tx, task, at, budget));
      if (outcome) result[outcome] += 1;
    }
    return result;
  }

  /** One task's next loop step, under its state row lock. Rechecks everything the candidate query saw. */
  async function step(tx: SqlExecutor, candidate: Candidate, at: Date, budget: Budget):
    Promise<"resumed" | "stalled" | "nudges" | "escalations" | null> {
    await ensureState(tx, candidate.id, candidate.workspace_id, candidate.last_activity, at);
    const [task] = (await tx.query<Candidate & { watched: boolean }>(`SELECT t.id::text AS id, ${LAST_ACTIVITY} AS last_activity,
        ${WATCHED} AS watched, t.reconcile_state, st.epoch_at, st.stalled_at, st.nudge_count, st.next_action_at, st.escalated_at
        , st.escalation_request_id, st.marked_stalled, st.prior_reconcile_state
      FROM relay_tasks t JOIN relay_task_loop_state st ON st.task_id=t.id
        LEFT JOIN relay_spawns s ON s.id=t.spawn_id AND s.workspace_id=t.workspace_id
      WHERE t.id=$1 FOR UPDATE OF st`, [candidate.id])).rows;
    if (!task) return null;
    const lastActivity = ms(task.last_activity)!;
    const stalled = task.stalled_at !== null;
    if (stalled && lastActivity > ms(task.epoch_at)!) {
      // Activity resumed: a new epoch. Restore the reconcile state the loop's own mark replaced, and only while
      // the task still reads 'stalled': an editor who set reconcile_state since then owns it.
      await tx.query(`UPDATE relay_task_loop_state SET epoch_at=$2, stalled_at=NULL, marked_stalled=false, prior_reconcile_state=NULL,
          nudge_count=0, last_nudged_at=NULL, next_action_at=NULL, escalated_at=NULL, escalation_request_id=NULL, updated_at=$3
        WHERE task_id=$1`, [task.id, task.last_activity, at]);
      if (task.marked_stalled) {
        await tx.query(`UPDATE relay_tasks SET reconcile_state=$3, revision=revision+1, updated_at=$2
          WHERE id=$1 AND reconcile_state='stalled'`, [task.id, at, task.prior_reconcile_state ?? null]);
      }
      // The ended stall's card is stale: retire it, so the next stall's card is never deduplicated onto it.
      if (task.escalation_request_id) {
        await plan(tx, { id: taskLoopActionId(task.id, "retire", task.escalation_request_id), task_id: task.id,
          workspace_id: candidate.workspace_id, kind: "retire_card", recipient: null,
          detail: { owner_user_id: candidate.created_by_user_id, request_id: task.escalation_request_id } }, at);
      }
      return "resumed";
    }
    if (!task.watched) {
      if (task.next_action_at !== null) {
        await tx.query("UPDATE relay_task_loop_state SET next_action_at=NULL, updated_at=$2 WHERE task_id=$1", [task.id, at]);
      }
      return null;
    }
    const task0 = { ...candidate, ...task };
    if (!stalled) {
      if (lastActivity > at.getTime() - config.quietMs) return null;
      // Mark only over the value just read (compare-and-set), and remember it so recovery can put it back.
      const before = task.reconcile_state ?? null;
      const marked = before !== "stalled" && (await tx.query(`UPDATE relay_tasks SET reconcile_state='stalled', revision=revision+1,
          updated_at=$2 WHERE id=$1 AND reconcile_state IS NOT DISTINCT FROM $3 RETURNING id`, [task.id, at, before])).rows.length > 0;
      await tx.query(`UPDATE relay_task_loop_state SET epoch_at=$2, stalled_at=$3, marked_stalled=$4, prior_reconcile_state=$5,
          nudge_count=0, next_action_at=$3, updated_at=$3 WHERE task_id=$1`, [task.id, task.last_activity, at, marked, marked ? before : null]);
      // The mark never waits on the storm guard, so a quiet task never reads on track. Only its first action does:
      // next_action_at is now, so a later sweep with budget acts on it.
      if (!budget.take(candidate.workspace_id)) return "stalled";
      const next = await act(tx, { ...task0, epoch_at: task.last_activity, nudge_count: 0, escalated_at: null }, at);
      return next === "escalations" ? "escalations" : next === "nudges" ? "nudges" : "stalled";
    }
    if (task.next_action_at === null || ms(task.next_action_at)! > at.getTime()) return null;
    if (!budget.take(candidate.workspace_id)) return null;
    return act(tx, task0, at);
  }

  /** The next nudge, else the epoch's one escalation, else nothing more until activity. */
  async function act(tx: SqlExecutor, task: Candidate, at: Date): Promise<"nudges" | "escalations" | null> {
    const epoch = iso(task.epoch_at!);
    const nudges = task.nudge_count ?? 0;
    if (task.owner_kind === "agent" && task.owner_agent_name && nudges < config.nudgeMax) {
      const nudge = nudges + 1;
      const quietMinutes = Math.max(1, Math.round((at.getTime() - ms(task.last_activity)!) / MINUTE));
      await tx.query(`UPDATE relay_task_loop_state SET nudge_count=$2, last_nudged_at=$3, next_action_at=$4, updated_at=$3
        WHERE task_id=$1`, [task.id, nudge, at, new Date(at.getTime() + nudgeDelayMs(config, nudge))]);
      await plan(tx, { id: taskLoopActionId(task.id, epoch, "nudge", String(nudge)), task_id: task.id, workspace_id: task.workspace_id,
        kind: "nudge", recipient: task.owner_agent_name,
        detail: { epoch_at: epoch, address: task.owner_address, text: nudgeText(task, nudge, config, quietMinutes) } }, at);
      return "nudges";
    }
    if (task.escalated_at !== null) {
      await tx.query("UPDATE relay_task_loop_state SET next_action_at=NULL, updated_at=$2 WHERE task_id=$1", [task.id, at]);
      return null;
    }
    // A card filing whose attempts were spent files again (a new action id), at most escalationFilings per stall.
    const filings = Number((await tx.query<{ n: string }>(`SELECT count(*)::text AS n FROM relay_task_loop_actions
      WHERE task_id=$1 AND kind='escalation' AND recipient IS NULL AND detail->>'epoch_at'=$2 AND outcome='failed'`,
    [task.id, epoch])).rows[0]!.n);
    if (filings >= config.escalationFilings) {
      await tx.query("UPDATE relay_task_loop_state SET escalated_at=$2, next_action_at=NULL, updated_at=$2 WHERE task_id=$1", [task.id, at]);
      log("escalation_abandoned", { filings });
      return null;
    }
    await tx.query("UPDATE relay_task_loop_state SET escalated_at=$2, next_action_at=NULL, updated_at=$2 WHERE task_id=$1", [task.id, at]);
    const reason = escalationReason(task, nudges);
    const since = iso(task.last_activity);
    const question = escalationQuestion(task.title, since, reason);
    const lineage: TaskLineage = {
      task_id: task.id,
      ...(task.task_group_id ? { task_group_id: task.task_group_id } : {}),
      ...(task.orchestrator_agent_id ? { orchestrator_id: task.orchestrator_agent_id.slice(0, 128) } : {}),
      ...(task.owner_kind === "agent" && task.owner_agent_id ? { origin_agent_id: task.owner_agent_id.slice(0, 128) } : {}),
      dedupe_key: `stalled_task:${task.id}`,
    };
    await plan(tx, { id: filings === 0 ? taskLoopActionId(task.id, epoch, "escalation", "owner_inbox")
      : taskLoopActionId(task.id, epoch, "escalation", "owner_inbox", String(filings)), task_id: task.id, workspace_id: task.workspace_id,
      kind: "escalation", recipient: null, detail: { epoch_at: epoch, owner_user_id: task.created_by_user_id, question, lineage,
        ...(task.session_source ? { source: { harness: task.session_source.slice(0, 32),
          ...(task.session_id ? { session_id: task.session_id.slice(0, 128) } : {}) } } : {}) } }, at);
    if (task.orchestrator_agent_name && task.orchestrator_agent_name !== task.owner_agent_name) {
      await plan(tx, { id: taskLoopActionId(task.id, epoch, "escalation", task.orchestrator_agent_name), task_id: task.id,
        workspace_id: task.workspace_id, kind: "escalation", recipient: task.orchestrator_agent_name,
        detail: { epoch_at: epoch, address: task.orchestrator_address, text: `Relay task escalation: "${task.title}" (task ${task.id}) ` +
          `has had no recorded activity since ${since}, and ${reason}. It was also filed to the owner's inbox. Check on it, ` +
          "reassign it, or update it with update_relay_task." } }, at);
    }
    return "escalations";
  }

  // --- 4. Dispatch -----------------------------------------------------------------------------------

  /**
   * Still worth sending, rechecked right before the send (inside the sender's
   * lock for a DM): the task is open and, for a nudge or escalation, still
   * watched, still in the stall it was planned for, with no activity since, and
   * a nudge's recipient still owns it.
   */
  async function stillDue(tx: SqlExecutor, action: ActionRow): Promise<boolean> {
    if (action.kind === "retire_card") return true;
    const { rows } = await tx.query<{ epoch_at: Date | string | null; stalled_at: Date | string | null; last_activity: Date | string;
      watched: boolean; owner_agent_name: string | null }>(`SELECT st.epoch_at, st.stalled_at, ${LAST_ACTIVITY} AS last_activity,
        ${WATCHED} AS watched, t.owner_agent_name FROM ${TASK_FROM}
      WHERE t.id=$1 AND t.workspace_id=$2 AND t.archived_at IS NULL AND t.status <> 'done'`, [action.task_id, action.workspace_id]);
    const row = rows[0];
    if (!row) return false;
    if (action.kind === "resume_notice" || !action.detail.epoch_at) return true;
    if (!row.watched || row.stalled_at === null || row.epoch_at === null || iso(row.epoch_at) !== action.detail.epoch_at) return false;
    if (ms(row.last_activity)! > ms(row.epoch_at)!) return false;
    return action.kind !== "nudge" || row.owner_agent_name === action.recipient;
  }

  /** Settles an owed action once: an action already sent or settled (by an overlapping sweep) is never overwritten. */
  async function settle(id: string, outcome: string, sent: boolean, at: Date) {
    await deps.database.query(`UPDATE relay_task_loop_actions SET outcome=$2, sent_at=CASE WHEN $3 THEN $4::timestamptz ELSE sent_at END
      WHERE id=$1 AND sent_at IS NULL AND outcome IS NULL`, [id, outcome, sent, at]);
  }

  async function retry(action: ActionRow, reason: string, consume = true) {
    // A full inbox (429) is waiting for capacity, not failing: it retries every sweep without spending attempts.
    if (!consume) { log("action_deferred", { kind: action.kind, reason, attempts: action.attempts }); return; }
    const attempts = action.attempts + 1;
    const spent = attempts >= config.actionMaxAttempts;
    const { rows } = await deps.database.query(`UPDATE relay_task_loop_actions SET attempts=$2, outcome=$3
      WHERE id=$1 AND sent_at IS NULL AND outcome IS NULL AND attempts=$4 RETURNING id`,
    [action.id, attempts, spent ? "failed" : null, action.attempts]);
    log("action_deferred", { kind: action.kind, reason, attempts });
    // A spent card filing must not leave its stall escalated with no card: reopen the stall's escalation, after
    // a backoff, so act() files again under a new action id (bounded by escalationFilings).
    if (rows.length && spent && action.kind === "escalation" && action.recipient === null && action.detail.epoch_at) {
      const at = now();
      await deps.database.query(`UPDATE relay_task_loop_state SET escalated_at=NULL, next_action_at=$3, updated_at=$4
        WHERE task_id=$1 AND epoch_at=$2::timestamptz AND stalled_at IS NOT NULL AND escalation_request_id IS NULL`,
      [action.task_id, action.detail.epoch_at, new Date(at.getTime() + config.nudgeBackoffMs), at]);
    }
  }

  /** A nudge nobody can receive: skip the remaining nudges so the epoch escalates on the next sweep. */
  async function escalateNow(action: ActionRow, at: Date) {
    if (action.kind !== "nudge" || !action.detail.epoch_at) return;
    await deps.database.query(`UPDATE relay_task_loop_state SET nudge_count=GREATEST(nudge_count, $3), next_action_at=$4, updated_at=$4
      WHERE task_id=$1 AND epoch_at=$2::timestamptz AND escalated_at IS NULL`, [action.task_id, action.detail.epoch_at, config.nudgeMax, at]);
  }

  async function dispatchOne(action: ActionRow): Promise<"sent" | "failed" | null> {
    const at = now();
    if (action.kind === "retire_card") {
      if (!deps.inbox) { await settle(action.id, "no_inbox", false, at); return null; }
      try {
        await deps.inbox.cancel({ workspaceId: action.workspace_id, ownerUserId: action.detail.owner_user_id! }, action.detail.request_id!,
          { kind: "requester", agentId: TASK_LOOP_FILER.agentId, authMethod: "system", client: "relay-task-loop", authorize: async () => true });
        await settle(action.id, "retired", true, at);
        return "sent";
      } catch (error) {
        // Already answered, expired or gone: nothing is left to retire.
        if (error instanceof InboxError && error.status < 500 && error.status !== 429) { await settle(action.id, error.code, false, at); return null; }
        await retry(action, error instanceof Error ? error.name : "unknown");
        return "failed";
      }
    }
    if (!(await stillDue(deps.database, action))) { await settle(action.id, "superseded", false, at); return null; }
    if (action.recipient === null) {
      // The owner inbox card, filed by the loop as requester with the task's lineage.
      const ownerUserId = action.detail.owner_user_id!;
      if (!(await memberRole(deps.database, action.workspace_id, ownerUserId))) {
        await settle(action.id, "owner_unavailable", false, at);
        return "failed";
      }
      try {
        const card = await openQuestion(deps.database, { workspaceId: action.workspace_id, ownerUserId }, TASK_LOOP_FILER,
          { question: action.detail.question!, severity: "urgent", idempotency_key: action.id, inbox_version: 1,
            choices: [...ESCALATION_CHOICES], ...(action.detail.source ? { source: action.detail.source } : {}),
            expires_in_minutes: config.escalationExpiresMinutes }, now,
          { task: action.detail.lineage!, escalation: { kind: "stalled_task", filedByAgentId: TASK_LOOP_FILER.agentId,
            filedByName: TASK_LOOP_FILER.name } });
        // A dedupe hit can return another filer's open stalled_task card for this task (an orchestrator's own
        // escalation). The owner already has that card: never adopt it as the loop's own, retire it, or read its answer.
        const [holder] = (await deps.database.query<{ requester_agent_id: string }>(
          "SELECT requester_agent_id FROM human_inbox_questions WHERE id=$1", [card.request_id])).rows;
        if (holder?.requester_agent_id !== TASK_LOOP_FILER.agentId) { await settle(action.id, "held_by_other", false, at); return null; }
        // Recorded only while the stall it was filed for is still open. If the task recovered while the card was
        // being filed, nothing tracks it: retire it at once instead of leaving a stale card in the owner's inbox.
        const { rows: tracked } = await deps.database.query(`UPDATE relay_task_loop_state SET escalation_request_id=$2, updated_at=$3
          WHERE task_id=$1 AND epoch_at=$4::timestamptz AND stalled_at IS NOT NULL RETURNING task_id`,
        [action.task_id, card.request_id, at, action.detail.epoch_at]);
        await settle(action.id, tracked.length ? "filed" : "filed_after_recovery", true, at);
        if (!tracked.length) {
          await plan(deps.database, { id: taskLoopActionId(action.task_id, "retire", card.request_id), task_id: action.task_id,
            workspace_id: action.workspace_id, kind: "retire_card", recipient: null,
            detail: { owner_user_id: ownerUserId, request_id: card.request_id } }, at);
        }
        return "sent";
      } catch (error) {
        const full = error instanceof InboxError && error.status === 429;
        await retry(action, full ? error.code : error instanceof Error ? error.name : "unknown", !full);
        return "failed";
      }
    }
    const binding = await deps.binding(action.workspace_id);
    if (!binding) { await settle(action.id, "no_binding", false, at); return "failed"; }
    try {
      const sent = await deps.send({ id: action.workspace_id, relaycastApiKey: binding.relaycastApiKey },
        { to: action.recipient, ...(action.detail.address ? { address: action.detail.address } : {}), text: action.detail.text!,
          idempotencyKey: action.id },
        tx => stillDue(tx, action));
      if (!sent) { await settle(action.id, "superseded", false, at); return null; }
      await settle(action.id, "sent", true, at);
      return "sent";
    } catch (error) {
      // A recipient Relaycast does not know (or refuses for good) will not appear on retry.
      if (error instanceof RelaycastCallError && error.status >= 400 && error.status < 500 && ![408, 409, 429].includes(error.status)
        && error.status !== 401 && error.status !== 403) {
        await settle(action.id, "undeliverable", false, at);
        await escalateNow(action, at);
        return "failed";
      }
      await retry(action, error instanceof Error ? error.name : "unknown");
      return "failed";
    }
  }

  async function dispatch(deadlineAt: number): Promise<{ sent: number; failed: number }> {
    const owed = (await deps.database.query<ActionRow>(`SELECT id, task_id::text AS task_id, workspace_id::text AS workspace_id, kind,
        recipient, attempts, detail FROM relay_task_loop_actions WHERE sent_at IS NULL AND outcome IS NULL
      ORDER BY attempts, created_at, id LIMIT $1`, [config.sweepLimit])).rows;
    let sent = 0, failed = 0;
    for (const action of owed) {
      if (Date.now() >= deadlineAt) break;
      const result = await dispatchOne(action);
      if (result === "sent") sent += 1;
      else if (result === "failed") failed += 1;
    }
    return { sent, failed };
  }

  let prunedAt = Number.NEGATIVE_INFINITY;
  /**
   * Retention, bounded: at most once per pruneIntervalMs per process, 500 rows a pass, under short lock and
   * statement timeouts, so the scan never grows with the table or holds up a sweep.
   */
  async function prune(): Promise<number> {
    const at = now();
    if (at.getTime() - prunedAt < config.pruneIntervalMs) return 0;
    prunedAt = at.getTime();
    const before = new Date(at.getTime() - config.actionRetentionMs);
    return deps.database.transaction(async tx => {
      await tx.query("SELECT set_config('lock_timeout', '250ms', true), set_config('statement_timeout', '2s', true)");
      return (await tx.query(`DELETE FROM relay_task_loop_actions WHERE id IN (
          SELECT id FROM relay_task_loop_actions WHERE outcome IS NOT NULL AND created_at < $1 ORDER BY created_at LIMIT 500)
        RETURNING id`, [before])).rows.length;
    });
  }

  /** Takes the sweep lease, or false while another replica holds an unexpired one. */
  async function lease(at: Date): Promise<boolean> {
    const until = new Date(at.getTime() + 2 * config.budgetMs + config.intervalMs);
    const { rows } = await deps.database.query(`INSERT INTO relay_task_outbox_cursors (consumer, updated_at) VALUES ($1, $2)
      ON CONFLICT (consumer) DO UPDATE SET updated_at=$2 WHERE relay_task_outbox_cursors.updated_at <= $3 RETURNING consumer`,
    [SWEEP_LEASE, until, at]);
    return rows.length > 0;
  }
  async function unlease(): Promise<void> {
    await deps.database.query("UPDATE relay_task_outbox_cursors SET updated_at='-infinity' WHERE consumer=$1", [SWEEP_LEASE]);
  }

  /** One full pass. Each phase fails alone: an outage in one never stops the others. */
  /**
   * One full pass. Each phase fails alone, and the two network phases have
   * their own budgets: dispatch runs before the optional pull request sync, so
   * a slow or failing GitHub never holds back nudges, cards or notices.
   */
  async function sweep(): Promise<TaskLoopSweep> {
    const result: TaskLoopSweep = { events: 0, pr_synced: 0, pr_changed: 0, resumed: 0, stalled: 0, nudges: 0, escalations: 0,
      sent: 0, failed: 0, pruned: 0 };
    if (!(await lease(now()))) return result;
    try { return await sweepLeased(result); } finally { await unlease().catch(() => undefined); }
  }

  async function sweepLeased(result: TaskLoopSweep): Promise<TaskLoopSweep> {
    const phase = async (name: string, run: () => Promise<void>) => {
      try { await run(); } catch (error) { log("phase_failed", { phase: name, type: error instanceof Error ? error.name : "unknown" }); }
    };
    await phase("outbox", async () => { result.events = await consumeOutbox(); });
    await phase("stalls", async () => { Object.assign(result, await sweepStalls(new Budget(config.workspaceActionLimit))); });
    await phase("dispatch", async () => { Object.assign(result, await dispatch(Date.now() + config.budgetMs)); });
    await phase("pr_sync", async () => {
      const synced = await syncPullRequests(Date.now() + config.budgetMs);
      result.pr_synced = synced.synced; result.pr_changed = synced.changed;
    });
    await phase("prune", async () => { result.pruned = await prune(); });
    return result;
  }

  function run(): void {
    if (running) return;
    running = sweep().then(result => {
      if (result.stalled || result.nudges || result.escalations || result.failed) log("sweep", result);
    }).finally(() => { running = null; });
  }

  return {
    config,
    sweep,
    consumeOutbox,
    syncPullRequests,
    dispatch,
    start() {
      if (timer) return;
      run();
      timer = setInterval(run, config.intervalMs);
      timer.unref();
    },
    async stop() {
      if (timer) clearInterval(timer);
      timer = null;
      await running;
    },
  };
}
