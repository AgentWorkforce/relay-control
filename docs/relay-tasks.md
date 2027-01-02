# Relay task API

Control exposes both /api/v1 and /cloud/api/v1 under SELFHOST_FEATURES launch. Migration 0141 reuses the 0041 journal. Contract mirrors AgentWorkforce/cloud#7091 (tree and visibility at be9f30820c65e5456e5659778b4ada816a7fdfcc), including the work-groups/2 M3-M5 task-tree fields and `GET /tasks/tree`.

Workspace paths accept the same Cloud workspace ID or Desktop Relay workspace
alias as the shared-session APIs. Login and current membership are required;
spawn and target discovery additionally require the existing owner/admin role.
All responses have `Cache-Control: no-store`.

## Task response

Create (201), get (200), and patch (200) return exactly `{"task": Task}`.
The Task object has the following JSON fields; nullable values below show
their unassigned/default value:

```json
{
  "id": "00000000-0000-4000-8000-000000000001",
  "workspace_id": "00000000-0000-4000-8000-000000000002",
  "created_by_user_id": "00000000-0000-4000-8000-000000000003",
  "created_by_actor": null,
  "title": "Review the change",
  "notes": "",
  "due_at": null,
  "status": "todo",
  "completed_at": null,
  "owner_kind": null,
  "owner_agent_id": null,
  "owner_agent_name": null,
  "owner_user_id": null,
  "owned": false,
  "owner": null,
  "orchestrator": null,
  "spawn_orchestrator": null,
  "spawn_id": null,
  "session_id": null,
  "session_source": null,
  "spawn_state": null,
  "parent_task_id": null,
  "task_group_id": null,
  "pr_url": null,
  "pr_state": null,
  "ci_state": null,
  "pr_checked_at": null,
  "reconcile_state": "unknown",
  "next_step": null,
  "expected_state": null,
  "last_update_at": "2026-12-16T00:00:00.000Z",
  "archived": false,
  "archived_at": null,
  "result_summary": null,
  "result_url": null,
  "label": null,
  "revision": 0,
  "created_at": "2026-12-16T00:00:00.000Z",
  "updated_at": "2026-12-16T00:00:00.000Z",
  "overdue": false,
  "due_today": false
}
```

`status` is `todo | in_progress | done`. `owner_kind` is
`agent | person | null`. Agent ownership has an agent name and optionally its
immutable Relaycast ID; person ownership has a Cloud user UUID. `owned` is
derived. `spawn_state` is the last observed hosted launch state:
`reserved | accepted | unknown | ready | failed | releasing | released | null`.
A synced Desktop native session ID is derived into `session_id` (and its kind into `session_source`) once discoverable; reads never update task revisions or provision Relay participants.

### Owner, orchestrator and agentRef

`owner` and `orchestrator` carry the work-groups/2 `agentRef`
(`{"session": {"source", "sessionId"} | null, "registrationRef", "relayAddress"}`,
null when none is known). `principal_id` is nullable until T2273 principals exist.

```json
"owner": { "kind": "agent", "agent_id": "id", "agent_name": "helper", "principal_id": null,
  "agentRef": { "session": { "source": "claude", "sessionId": "s-1" }, "registrationRef": "id", "relayAddress": "helper@desktop" } },
"orchestrator": { "agent_id": "lead-id", "agent_name": "lead", "principal_id": null, "source": "spawn", "verified": true,
  "agentRef": { "session": null, "registrationRef": "lead-id", "relayAddress": "lead@desktop" } }
```

A person owner is `{"kind":"person","user_id","principal_id","agentRef":null}`.
The owner's session is the task's `session_id`/`session_source`; its
`relayAddress` falls back to the launched worker's address while that launch
still owns the task. `orchestrator.source` is `task` when the task names one
(claimed provenance, always `verified: false`; any member can set it) and
`spawn` when it comes from the launch's relay#2499 spawn answer
(`output.owner`, `verified` as the node checked it). `spawn_orchestrator`
always carries the spawn answer's value, so a claimed orchestrator never hides
a verified one. A spawn answer whose `output.task_id` names another task is
ignored. Neither is authority: they grant no owner input, approval or
release, and consumers must not treat them as such.

Changing `owner` clears `session_id`/`session_source` unless the same request
sets them, so a new owner never inherits the previous owner's chat. A
launched worker's Desktop session and address stand in only while that launch
still owns the task.

### Pull request, CI and reconcile state

`pr_url` accepts only `https://github.com/{owner}/{repo}/pull/{number}`.
Setting or changing it, or PATCH `refresh_pr: true`, reads the pull request
through the workspace's GitHub connection (App installation or OAuth) when it
has one, else the public API, before the write, after the
task's existence and `revision` are checked (a stale request makes no GitHub
call and makes no roster lookup). The whole read (connection token, pull
request, check runs, statuses) has one 4 second deadline. A workspace makes at
most 30 reads a minute, reserved atomically on its `relay_task_policies` row
(`pr_read_window_start`, `pr_read_count`, a fixed one-minute window) before
each GitHub call, so concurrent requests, repeated refreshes of one task and
reads whose write later conflicts all count. Past that an explicit
`refresh_pr` returns 429 `pr_refresh_throttled`, and a new `pr_url` is still
recorded with `ci_state: "unknown"`. One task refreshes at most every 30
seconds, including a `refresh_pr` that resends the same `pr_url` (429
`pr_refresh_throttled`). Only repositories the workspace's GitHub connection (or the public API) can
read are known; others read as unknown. Any workspace member can therefore
learn the PR and CI state of a repository that connection covers, including
private ones: this is deliberate, since the connection is the workspace's own. The resulting values are:
`pr_state` is `open | draft | merged | closed`; `ci_state` is
`pending | passing | failing | unknown` from the head commit's GitHub Check
Runs, falling back to commit statuses (latest per context) when the head has
no check runs. A failing or pending commit status still holds back passing
check runs. An unreadable pull request records `pr_state: null` and
`ci_state: "unknown"`; it never fails the write. Explicit `pr_state` or
`ci_state` values in the same request win. `pr_url: null` clears all three.

`reconcile_state` is `on_track | due_soon | overdue | stalled | dropped |
blocked_on_decision | completed | unknown`. A completed task is always
`completed`. Once a task is overdue, an optimistic stored value (`on_track`,
`due_soon`, `unknown`) reads `overdue`. Otherwise a stored value (set by a
reconciler) wins, else it is derived from the due date: `overdue`, `due_soon`
(within 24 hours, `TASK_DUE_SOON_MS`; provisional), `on_track`, or `unknown` without a due date. `last_update_at` is the last
create/patch time; launch-state syncs change only `updated_at`.

`due_at` accepts and returns either `YYYY-MM-DD` (a calendar date, preserved
across caller timezones), a UTC ISO timestamp, or null. Timestamp input may
include an explicit offset and is normalized to UTC. Flags compare calendar
days in the requested IANA timezone; completed tasks have both flags false.
Create and patch responses compute flags in UTC. List/get accept `timezone`,
defaulting to UTC.

## Loop closure

A background worker (`src/mcp/relay-task-loop.ts`, migration 0177; the twin of
Cloud's relay task loop) closes the loop on quiet tasks. It runs only with the
launch feature and `RELAY_TASK_LOOP_ENABLED=true`, once a minute, and every
phase fails alone. Defaults, with their environment overrides:

| Setting | Default | Override |
| --- | --- | --- |
| Quiet period before a task is stalled | 60 min | `RELAY_TASK_LOOP_QUIET_MINUTES` |
| Nudges per stall | 3 | `RELAY_TASK_LOOP_NUDGE_MAX` |
| Wait after the first nudge (doubles each time: 15, 30, 60 min) | 15 min | `RELAY_TASK_LOOP_NUDGE_BACKOFF_MINUTES` |
| Background pull request re-read | every 5 min | `RELAY_TASK_LOOP_PR_SYNC_MINUTES` |

- **Watched tasks.** Agent-owned `todo` or `in_progress` tasks, and unowned
  `in_progress` tasks, that are not archived and whose `reconcile_state` is not
  `blocked_on_decision` or `dropped`. Unowned `todo` tasks are backlog and a
  person-owned task is that person's to pace; neither is watched. Shepherd
  tasks are never touched (no stall marking, nudges or PR sync): Shepherd
  keeps its own watch and binds a PR's head, CI and check time together.
- **Stall.** Last activity is the latest of `last_update_at`, `created_at`,
  the reservation of the task's current launch (a newly launched worker gets a
  full quiet period) and activity the loop itself observed (a background pull
  request or CI change, or a task-linked owner inbox outcome). After the quiet period the task is
  marked `reconcile_state: "stalled"` (a new `revision`; `last_update_at` is
  unchanged), over the value it read and only if that value is unchanged, and
  a stall epoch starts. Any later activity ends the epoch: the loop restores
  the reconcile state its mark replaced (`on_track`, `due_soon`, ... or null),
  only while the task still reads `stalled`, so a value an editor set since is
  kept; and it resets its nudges and escalation.
- **Nudges.** An agent-owned task's agent gets a DM from the workspace's
  `agent-relay-tasks` system sender (registered and owned by Control, like the
  support sender) at the stall and after each backoff, at most the cap per
  epoch. At most 10 actions are planned per workspace per sweep and 100 tasks
  per sweep, so a backlog never becomes a storm. The guard defers only the
  actions: every quiet task is marked `stalled` in the sweep that finds it,
  and its first nudge or card follows on a later sweep with budget.
- **Escalation.** Once the nudges are spent (or at once when the task has no
  agent owner, or its agent is unknown to Relaycast), the loop files one
  `stalled_task` escalation per epoch into the task creator's Owner Inbox
  ("Needs your input"; urgent, 24 hour expiry, dedupe key
  `stalled_task:{task_id}`, filed by the loop as `agent-relay-tasks`) and DMs
  the task's orchestrator, if any. The card is one plain question answered with
  a swipe, `Reassign the stalled task "…"?`, with Yes/No choices and a one-line
  `Why:` (last activity and the reason); the task's originating session is its
  display-only `source`. Escalations never go to `#owner-decisions`. When the
  task recovers, the loop cancels its still-pending card as its filer, so the
  next stall files a fresh card instead of deduplicating onto a stale one.
  If another filer (an orchestrator's own `stalled_task` escalation) already
  holds the task's open card, the owner has it: the loop never adopts, retires
  or reads that card as its own. All
  loop cards share one requester, so the inbox's 20 pending cards per requester
  caps them per owner; a card refused for a full inbox waits, without spending
  attempts, until there is room.
- **Outbox consumer.** The loop reads `human_inbox_events` gap-free (the task
  event feed's `(xact_id, seq)` horizon) from its own cursor in
  `relay_task_outbox_cursors`, applying each event in the transaction that
  advances the cursor. An answered or resolved escalation is activity and sends
  a resume notice to the task's agent and orchestrator, carrying the owner's
  Yes or No for the loop's own card and never free text; a dismissed or expired one is not activity, so the same stall is not
  refiled. Question and approval outcomes are activity only (their requesters
  are already told).
- **Background PR/CI sync.** Tasks with an open, draft or unknown `pr_url`
  are re-read at most every sync period, spending the same 30 reads a minute
  workspace budget as explicit refreshes (at most 10 per workspace per sweep).
  A change is written with a new `revision` and counts as activity; an
  unreadable read changes nothing.
- **Idempotency.** Every DM or card is first a `relay_task_loop_actions` row
  whose id is its Relaycast or Owner Inbox idempotency key, so retries, lost
  responses and replicas send one. An action is rechecked right before it is
  sent and dropped when its task finished, moved, changed owner or its epoch
  ended. A card whose task recovers while it is being filed is retired at
  once. One sweep runs at a time across replicas (a lease row in
  `relay_task_outbox_cursors`), and an action already sent or settled is never
  overwritten. A card filing whose attempts are spent reopens its stall's
  escalation after a backoff and files again under a new id, at most three
  filings per stall; then the loop gives up on that stall and logs
  `escalation_abandoned`. Background PR sync writes only while the task's
  `revision` is the one it read. Retention runs at most hourly, 500 rows a
  pass, under short lock and statement timeouts. Dispatch runs before the optional pull request sync and each has its
  own budget, so a slow GitHub never holds back nudges, cards or notices. Transient
  failures retry up to five times; settled actions are pruned after 30 days.
  A nudge, notice or card grants nothing.

## Routes and input

Under `/api/v1/workspaces/{ws}`:

- `GET /tasks?owned=true&status=todo&due_before=2026-12-18&overdue=false&timezone=Europe/Oslo`
  returns exactly `{"owned": [Task], "unassigned": [Task], "next_cursor": null}` on the last page; `next_cursor` is an opaque string when more rows remain. All filters are
  optional; boolean values must be `true` or `false`. Each group sorts by
  due date ascending, nulls last, with task ID as a stable tie breaker. `limit` defaults to 100 (maximum 200); pass the returned `next_cursor` as `cursor` until null. Pagination orders all matching tasks by due date/ID before splitting each page into the two sections. Filters execute in SQL, and each list page uses one joined query. `due_before` is an exclusive UTC-instant comparison, including UTC midnight for date-only values; timezone affects calendar-day flags only.
- `POST /tasks` requires `title` (up to 512 UTF-8 bytes); `notes` is limited to 6000 UTF-8 bytes so the generated launch brief fits the existing launcher. Optional fields are `notes`, `due_at`,
  `status`, `owner`, `result_summary`, `result_url`, `label`, `parent_task_id`,
  `task_group_id`, `session_id`, `session_source`, `orchestrator`
  (`{"agent_name", "agent_id"?, "registration_ref"?, "relay_address"?, "session_source"?, "session_id"?, "principal_id"?}`),
  `pr_url`, `pr_state`, `ci_state`, `reconcile_state`, `next_step`,
  `expected_state` and `archived` (boolean; sets or clears `archived_at`).
  `parent_task_id` must name a task in the same workspace that is not the
  task itself or one of its descendants (400 `parent_not_found`, 409
  `parent_cycle`, 409 `parent_too_deep` past 64 levels). Deleting a parent
  leaves its children as roots.
- `GET /tasks` excludes archived tasks; pass `archived=true` to list only
  archived ones.
- `GET /tasks/tree?include=active,settled,archived&timezone=UTC&task_group_id=UUID&limit=100&cursor=...`
  answers `relay-tasks-tree/1` (the work-groups/2 contract, with Skip's T2447
  mapping of 2026-12-20, as cloud#7091 053db81; shared design pending client
  validation):

  ```json
  { "contract": "relay-tasks-tree/1", "workspace_id": "…", "as_of": "…", "include": ["active", "settled"],
    "visibility": "checked", "counts": { "managers": 1, "active": 4, "settled": 1, "archived": 1 },
    "next_cursor": null, "truncated": false,
    "managers": [{ "agent_id": "…", "agent_name": "layered-cloud", "kind": "agent", "online": true, "tasks": [TaskNode] }],
    "unmanaged": [TaskNode], "settled": [TaskNode], "archived": [TaskNode] }
  ```

  TaskNode is exactly `{id, title, owner_agent_id, owner_agent_name,
  reports_to: {agent_id, agent_name} | null, parent_task_id, status, spawn_state,
  session_id, session_source, agentRef, pr_url, pr_state, ci_state,
  reconcile_state, started_at, updated_at, elapsed_ms, children: [TaskNode]}`.
  `status` is `todo | in_progress | settled` (completed reads `settled`).
  `reports_to` is the task's orchestrator (its own claim, else the spawn's
  relay#2499 report). `agentRef` is the owner's. `started_at` is the launch's
  reservation time, else the task's creation; `elapsed_ms` is computed by the
  server to `completed_at` or the answer's `as_of`.

  Order of work: every task of the workspace (or `task_group_id`), every
  lifecycle, is loaded, at most 5,000 (more is 413 `tree_too_large`, never a
  silent cut); visibility redaction (below) runs over all of them first;
  nesting, grouping, counting and paging then use the redacted set. A root is
  an included task whose parent is not included; every included descendant
  stays under its root whatever its own lifecycle. Active roots with a
  visible `reports_to` `agent_id` form one `managers` entry per agent. An
  active root whose manager is hidden, absent or known by name alone goes to
  the top-level `unmanaged` array, identically: no synthetic manager row and
  no reason. `settled` and `archived` are root-tree arrays. `include`
  (default `active,settled`) picks which buckets are paged (`active` pages
  `managers` and `unmanaged`); arrays left out are empty. `kind` is the
  caller-visible Relaycast roster kind of the agent and `online` its live
  presence, each null when the agent is not in the roster or the read is
  unavailable. `counts` covers every bucket whatever `include` says: the
  number of visible manager groups, and task nodes by their root's lifecycle
  (`active` includes unmanaged trees).

  Pages hold whole units in a deterministic order: manager groups, then
  unmanaged, settled and archived root trees, by bucket and then stable key
  (the manager's `agent_id`, else the root's ID). `limit` (default 100,
  maximum 200) counts units, and a unit is never split. `next_cursor` (null
  on the last page; `truncated` is `next_cursor != null`) is passed back as
  `cursor`; a malformed cursor is 400 `invalid_cursor`. Repeating
  `POST /tasks/{id}/spawn` for a task that already has a launch answers only
  launch state (`spawn_id`, `status`, `ready`) and no agent identities, since
  any workspace admin can make that request.
  **Visibility** (approved 2026-12-20): an agent reference is hidden when its
  session is not visible to the caller through the sessions Reader, the same
  person-bound boundary `GET /session-intel/work-groups` uses. Control makes one
  batched Reader check per answer: 3,000 sessions per request under one read
  token, up to 15,000 sessions (more is refused, fail closed, never cut), and
  any failed batch fails the whole answer closed (`POST /v1/sessions/visibility`
  `{"workspace","sessions":[{"source","sessionId"}]}` answering
  `{"visible":[{"source","sessionId"}]}`) with a person-bound read-only
  assertion (Control: the person-bound read token minted for this user,
  organization and workspace, which needs `rth:read`), never the caller's bearer. A hidden owner, orchestrator or
  spawn-reported orchestrator is nulled (`owner`, `owner_agent_id`,
  `owner_agent_name`, `session_id`/`session_source`, `orchestrator`,
  `spawn_orchestrator`; in the tree `reports_to` and `agentRef`); the task,
  its `owner_kind`/`owned` and its nesting stay; grouping, `counts` and pages
  are computed after redaction, so nothing reveals a hidden
  agent through a node, a group, a page or a count. No placeholder nodes. A reference
  that names no session is not session-scoped and is kept; one whose session
  has no source cannot be checked and is hidden. Fail closed: if the Reader is
  not configured, the caller has no `rth:read`, the read token mint fails,
  the call times out (4 s) or answers anything but a valid 200, every
  session-bearing reference on the page is nulled and the answer says
  `"visibility":"unavailable"` (otherwise `"checked"`). Reads are side-effect
  free. A hidden `reports_to` is nulled before grouping, so its trees join the
  top-level `unmanaged` array and no manager entry, count or page unit is ever
  made for a hidden agent. The same redaction (one batched check per answer, fail closed)
  applies to every other task answer: `GET /tasks` (with a top-level
  `visibility`), `GET /tasks/{id}`, create, patch, spawn, status and release
  receipts, and the MCP task tools. Stored rows are never changed: a caller who
  can see the session gets the reference back.
- `GET /tasks/{id}?timezone=Europe/Oslo` returns the last durable task and spawn state without network refresh or writes. Every authorized workspace client can read it.
- `GET /tasks/{id}/spawn` explicitly refreshes the launch through the existing hosted status service. It returns `{"task": Task, "spawn": SpawnReceipt}`.
- `POST /tasks/{id}/release` explicitly stops the verified launched agent through the existing hosted release service, with the same envelope. No body is required. Both lifecycle operations require current owner/admin role and the original requester's user and connection authority; other users or connections receive 403 `spawn_not_owned` before actor resolution. A task without a launch returns 409 `spawn_not_started`. REST launches use stable task authority across that requester's app sessions with the same authentication source. MCP launches retain their original MCP session or OAuth grant and use the existing MCP status/release tools.
- `PATCH /tasks/{id}` accepts those same fields with mandatory integer
  `revision`, plus optional `refresh_pr`. Stale revisions return 409. Ownership is set with
  `{"owner":{"kind":"person","user_id":"UUID","principal_id":"optional"}}`,
  `{"owner":{"kind":"agent","agent_name":"helper","agent_id":"optional-id","registration_ref":"optional","relay_address":"optional"}}`,
  or `{"owner":null}`.
- `POST /tasks/{id}/spawn` accepts
  `{"target_node":"node-id","cli":"codex","worker_cwd":"/absolute/repo","approval_profile":"requester"}`.
  The last two fields are optional. Only unassigned, unfinished tasks can
  start a new launch. Existing receipts are returned on subsequent calls,
  including calls from other clients, without starting another agent.

## Spawn response

Spawn returns `{"task": Task, "spawn": SpawnReceipt}`. The receipt uses the
existing hosted launch response shape:

```json
{
  "approval_profile": "node_default",
  "spawn_id": "00000000-0000-4000-8000-000000000004",
  "name": "task-00000000-0000-4000-8000-000000000001",
  "cli": "codex",
  "target_node": "node-id",
  "status": "accepted",
  "ready": false,
  "address": null
}
```

Optional receipt fields: `owner` and `task_id` from a relay#2499 node's spawn
answer, recorded at readiness (`owner` is `{"name","agent_id","agent_ref","verified"}`
with `agent_ref` in the work-groups shape; older nodes send neither);
`warning: "spawn_task_unconfirmed"`; `note` for
reserved/unknown outcomes; `error` for a terminal structured spawn failure;
`alternatives` on an initial terminal rejection. An accepted receipt assigns
the agent and marks the task in progress, including tasks that were already unassigned and `in_progress`. Reservation records permission for the first automatic assignment; a later manual owner edit clears it, preventing readiness from undoing a manual unassignment. A failed launch leaves initial
ownership/status unchanged. Later failure or release clears only ownership
assigned by that spawn and restores the unfinished status the task had when
the launch was reserved (`todo` or `in_progress`); a manual reassignment
clears the spawn provenance. Completed status is preserved. Task references
to a launch are cleared (`ON DELETE SET NULL`) if launches are ever pruned; a
task whose recorded launch is missing or belongs to another workspace returns
409 `spawn_not_found` from spawn. Spawn, status and release receipts carry
the relay#2499 `owner` only when the caller can see its session (it is
redacted together with the task under one visibility check).

The brief contains title, notes, due date, task ID, and instructions to report
completion via `update_relay_task`. Idempotency key is exactly `task:{id}`.
The task-to-spawn binding commits before remote dispatch and survives a lost
receipt. For REST launches use the task status/release routes above; for MCP launches retain the original connection and use the existing hosted spawn tools. Ordinary task reads return last observed state. Lifecycle failures are logged with operation/type only. If the originating MCP session or grant is lost, recovery requires that connection's restoration or verified native machine-owner cleanup; no other caller silently borrows its credentials. Terminal failed/released receipts remain final: duplicate the task explicitly if another launch is wanted; no replacement or automatic retry is launched.

## Spawn targets

`GET /spawn-targets?harness=codex` returns the existing ranked discovery
envelope:

```json
{
  "targets": [{
    "target_node": "node-id",
    "name": "desktop",
    "harnesses": ["codex"],
    "available_slots": 1,
    "kind": "desktop",
    "machine": "desktop",
    "owner": {"user_id": "00000000-0000-4000-8000-000000000003", "name": "Owner", "is_you": true},
    "allowed": true,
    "repositories": [],
    "harness_versions": {},
    "load": null,
    "why": "Available"
  }],
  "memory_policy": "observe",
  "note": "Ranked best first."
}
```

The `note`/`why` strings are explanatory, not enums. `kind` is
`desktop | broker | hosted`; `owner`, `available_slots`, `load` may be null.
With memory policy enabled targets additionally include `admissible` and
`memory` using the existing hosted placement contract; `memory_policy` is
omitted when off. Only `allowed:true` targets are listed.
`relay_task_policies.denied_node_patterns` holds workspace glob patterns for task launches and this task picker (it does not change the generic `spawn_relay_agent` policy),
defaulting to `["ip-10-*"]`. Patterns match node ID, name or machine and are
rechecked on launch. No automatic target selection or rerouting is added.

## Errors and MCP

REST errors are `{"error":{"code":"..."}}`, with optional `message` for
hosted launch refusals. Codes include `unauthorized` (401), `forbidden` (403),
`invalid_input`/`invalid_json`/`owner_not_in_workspace` (400), `task_not_found` (404),
`revision_conflict`/`task_changed`/`task_not_unassigned`/
`spawn_target_denied`/`spawn_not_started` (409), `spawn_not_owned` (403), `spawn_conflict` (409), and `invalid_cursor`/`invalid_spawn_context` (400). Hosted admission refusals use the existing
structured `{"error": HostedSpawnRefusal}` (409).

MCP tools expose the same data as `structuredContent` plus JSON text:
`create_relay_task`, `list_relay_tasks`, `update_relay_task`,
`spawn_relay_task_agent`. Update/spawn take `task_id`; all other field names
match REST. They appear in `describe_capabilities` with the hosted launch
tool group. A tool failure sets `isError:true` with structured error details.


## Worker credentials and acceptance configuration

The completion brief assumes the worker has the host's configured personal
MCP connection (for Desktop, the retained CLI provider credential with
`mcp:desktop`), or a personal MCP OAuth connection. A workspace agent-identity
credential is deliberately insufficient for task mutations; this feature does
not widen that authority. Control refuses pending or unexchanged handoffs. Local tests use disposable workspaces and a simulated fleet.
