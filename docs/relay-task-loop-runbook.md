# Relay task loop runbook

Operating the Relay task loop (`src/mcp/relay-task-loop.ts`; behaviour in
[relay-tasks.md](relay-tasks.md#loop-closure)). The Cloud twin is
AgentWorkforce/cloud `packages/web/lib/relay-tasks/loop.ts`; both use the same
mode names and log events.

Every step below that changes a deployment (applying a migration, setting an
environment variable, restarting) is a production change and needs the
owner's own approval first. This runbook grants none.

## Modes

`RELAY_TASK_LOOP_MODE` selects the mode; the launch feature must also be on.

| Mode | What runs |
| --- | --- |
| `off` (default) | Nothing. No worker is started. |
| `observe` | The task-event consumer and the stall pass, recording stall state in `relay_task_loop_state` only. It never writes `relay_tasks`, sends a DM, files a card or reads GitHub. |
| `on` | Everything: stall marks, nudges, escalation cards, resume notices, background PR/CI sync. |

`RELAY_TASK_LOOP_ENABLED=true` is the earlier switch and means `on` when no
mode is set. An unknown mode is `off`. The server logs
`[relay-task-loop] started {mode}` once at boot.

Tuning: `RELAY_TASK_LOOP_QUIET_MINUTES` (default 60),
`RELAY_TASK_LOOP_NUDGE_MAX` (3), `RELAY_TASK_LOOP_NUDGE_BACKOFF_MINUTES` (15,
doubling), `RELAY_TASK_LOOP_PR_SYNC_MINUTES` (5). Non-positive or non-numeric
values keep the default.

## Turning it on

1. Migrations 0177 (loop tables) and 0178 (dedupe replay index) are applied
   by the normal migrate step at startup. Both are additive.
2. Start in `observe` for at least one quiet period plus a day. Check:
   - `SELECT count(*) FROM relay_task_loop_state WHERE stalled_at IS NOT NULL`:
     the tasks the loop would act on. If this is far more than expected, look
     at the quiet period before going further.
   - no `task_failed` or `phase_failed` lines (below).
3. Switch to `on`. Stalls recorded while observing are marked `stalled` and
   get their first nudge or card on the first sweep (at most 10 actions per
   workspace per sweep).
4. Watch the alerts below for the first day.

## Turning it off

Set `RELAY_TASK_LOOP_MODE=off` (and unset `RELAY_TASK_LOOP_ENABLED`) and
restart. Nothing is deleted. Tasks already marked `stalled` keep that value
until their next activity; cards already filed stay in the owner's inbox and
expire after 24 hours. Turning it back on resumes from the stored state.

## Alerts

All are `console` lines prefixed `[relay-task-loop]`, with counts and error
classes only (never task titles, messages or ids).

| Event | Meaning | Response |
| --- | --- | --- |
| `phase_failed {phase}` | One phase of a sweep threw (outbox, stalls, dispatch, pr_sync, prune). The other phases still ran. | Repeated for the same phase: check the database and Relaycast; `outbox` failing means no resume notices. |
| `task_failed {type}` | One task's stall step failed (lock timeout, bad row). The rest of the pass ran. | Occasional is fine. Persistent: find the task with a stuck `relay_task_loop_state` row. |
| `action_failed {kind, attempts}` | A DM or card used all its attempts. | Check Relaycast reachability and the workspace's Relaycast binding, then the action's `outcome` in `relay_task_loop_actions`. |
| `action_deferred {kind, reason, attempts}` | One attempt failed and will retry. A `reason` of `pending_question_limit` means the owner's inbox is full. | Only act if it persists. |
| `sweep {...}` | Summary of a sweep that stalled, nudged, escalated or failed something. | Use for volume: a jump in `stalled` or `escalations` after a deploy is worth a look. |

## Inspecting

```sql
-- Stalls by state
SELECT count(*) FILTER (WHERE stalled_at IS NOT NULL) AS stalled,
       count(*) FILTER (WHERE escalated_at IS NOT NULL) AS escalated
  FROM relay_task_loop_state;
-- Actions still owed, oldest first
SELECT kind, attempts, created_at FROM relay_task_loop_actions
 WHERE sent_at IS NULL AND outcome IS NULL ORDER BY created_at LIMIT 50;
-- Outcomes in the last day
SELECT kind, outcome, count(*) FROM relay_task_loop_actions
 WHERE created_at > now() - interval '1 day' GROUP BY 1, 2 ORDER BY 3 DESC;
```

An owed action can be dropped by setting its `outcome` to `'operator_skipped'`;
it is then never sent and is pruned after 30 days. Do not delete rows from
`relay_task_outbox_cursors`: that replays the task-event log.
