# Relay task API

Control exposes both /api/v1 and /cloud/api/v1 under SELFHOST_FEATURES launch. Migration 0139 reuses the 0041 journal. Base contract pinned to AgentWorkforce/cloud#7091 at 41ac0f34116a260d1e0510f544b35ac2112d75a6; the work-groups/2 M3-M5 fields and `GET /tasks/tree` below follow the same contract for cloud#7091.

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
  "spawn_id": null,
  "session_id": null,
  "spawn_state": null,
  "result_summary": null,
  "result_url": null,
  "label": null,
  "revision": 0,
  "created_at": "2026-12-16T00:00:00.000Z",
  "updated_at": "2026-12-16T00:00:00.000Z",
  "overdue": false,
  "due_today": false,
  "parent_task_id": null,
  "task_group_id": null,
  "session_source": null,
  "owner_registration_ref": null,
  "owner_relay_address": null,
  "owner_principal_id": null,
  "owner_agent_ref": null,
  "orchestrator_agent_id": null,
  "orchestrator_agent_name": null,
  "orchestrator_session_id": null,
  "orchestrator_session_source": null,
  "orchestrator_registration_ref": null,
  "orchestrator_relay_address": null,
  "orchestrator_principal_id": null,
  "orchestrator_agent_ref": null,
  "pr_url": null,
  "pr_state": null,
  "ci_state": null,
  "reconcile_state": "unknown",
  "next_step": null,
  "expected_state": null,
  "last_update_at": "2026-12-16T00:00:00.000Z",
  "archived_at": null,
  "archived": false
}
```

`status` is `todo | in_progress | done`. `owner_kind` is
`agent | person | null`. Agent ownership has an agent name and optionally its
immutable Relaycast ID; person ownership has a Cloud user UUID. `owned` is
derived. `spawn_state` is the last observed hosted launch state:
`reserved | accepted | unknown | ready | failed | releasing | released | null`.
A synced Desktop native session ID is derived into `session_id` once discoverable; reads never update task revisions or provision Relay participants.

`due_at` accepts and returns either `YYYY-MM-DD` (a calendar date, preserved
across caller timezones), a UTC ISO timestamp, or null. Timestamp input may
include an explicit offset and is normalized to UTC. Flags compare calendar
days in the requested IANA timezone; completed tasks have both flags false.
Create and patch responses compute flags in UTC. List/get accept `timezone`,
defaulting to UTC.

## Routes and input

Under `/api/v1/workspaces/{ws}`:

- `GET /tasks?owned=true&status=todo&due_before=2026-12-18&overdue=false&timezone=Europe/Oslo`
  returns exactly `{"owned": [Task], "unassigned": [Task], "next_cursor": null}` on the last page; `next_cursor` is an opaque string when more rows remain. All filters are
  optional; boolean values must be `true` or `false`. Each group sorts by
  due date ascending, nulls last, with task ID as a stable tie breaker. `limit` defaults to 100 (maximum 200); pass the returned `next_cursor` as `cursor` until null. Pagination orders all matching tasks by due date/ID before splitting each page into the two sections. Filters execute in SQL, and each list page uses one joined query. `due_before` is an exclusive UTC-instant comparison, including UTC midnight for date-only values; timezone affects calendar-day flags only.
- `POST /tasks` requires `title` (up to 512 UTF-8 bytes); `notes` is limited to 6000 UTF-8 bytes so the generated launch brief fits the existing launcher. Optional fields are `notes`, `due_at`,
  `status`, `owner`, `result_summary`, `result_url`, `label`.
- `GET /tasks/{id}?timezone=Europe/Oslo` returns the last durable task and spawn state without network refresh or writes. Every authorized workspace client can read it.
- `GET /tasks/{id}/spawn` explicitly refreshes the launch through the existing hosted status service. It returns `{"task": Task, "spawn": SpawnReceipt}`.
- `POST /tasks/{id}/release` explicitly stops the verified launched agent through the existing hosted release service, with the same envelope. No body is required. Both lifecycle operations require current owner/admin role and the original requester's user and connection authority; other users or connections receive 403 `spawn_not_owned` before actor resolution. A task without a launch returns 409 `spawn_not_started`. REST launches use stable task authority across that requester's app sessions with the same authentication source. MCP launches retain their original MCP session or OAuth grant and use the existing MCP status/release tools.
- `PATCH /tasks/{id}` accepts those same fields with mandatory integer
  `revision`. Stale revisions return 409. Ownership is set with
  `{"owner":{"kind":"person","user_id":"UUID"}}`,
  `{"owner":{"kind":"agent","agent_name":"helper","agent_id":"optional-id"}}`,
  or `{"owner":null}`.
- `POST /tasks/{id}/spawn` accepts
  `{"target_node":"node-id","cli":"codex","worker_cwd":"/absolute/repo","approval_profile":"requester"}`.
  The last two fields are optional. Only unassigned, unfinished tasks can
  start a new launch. Existing receipts are returned on subsequent calls,
  including calls from other clients, without starting another agent.

## Work-groups task tree (work-groups/2 M3-M5)

These fields are on every Task (create, get, patch, list and tree):

- `parent_task_id` (task UUID or null) and `task_group_id` (string up to 200
  characters or null) are writable. A parent must be a task in the same
  workspace (400 `parent_not_found`); a change that would make a task its own
  ancestor is 409 `task_parent_cycle`; chains are limited to 64 levels (400
  `task_tree_too_deep`).
- `session_id` and `session_source` name the owner's session; both are
  writable. When none is written, a synced Desktop identity's native session
  is derived (`session_source` is its harness, for example `codex`).
- Agent references use the work-groups shape
  `{"session": {"source": "claude", "sessionId": "..."} | null, "registrationRef": "...", "relayAddress": "..."}`.
  `owner_agent_ref` is set only for agent owners; `orchestrator_agent_ref`
  for the orchestrating agent. Each is null when it has no parts. The flat
  `owner_registration_ref`/`owner_relay_address` and `orchestrator_*` columns
  carry the same values. `owner_principal_id` and `orchestrator_principal_id`
  are reserved and null until principals land (T2273).
- An agent `owner` may carry `agent_ref`; `orchestrator` is
  `{"agent_name": "...", "agent_id": "optional", "agent_ref": {...}}` or null.
  Both are checked against the workspace roster, not trusted: a
  `registrationRef` other than the agent's ID, or a `relayAddress` other than
  its address, is refused (400 `owner_not_in_workspace` or
  `orchestrator_not_in_workspace`). A launched agent's reference comes from
  its verified registration. A spawn answer's `output.owner` and
  `output.task_id` (relay#2499) are recorded on the launch journal
  (`relay_spawns.orchestrator`, `relay_spawns.task_id`) at readiness and
  fill the task's orchestrator fields. They are provenance only and never
  grant authority. Control does not send `owner` or `task_id` with a launch.
- `pr_url` (http(s) URL or null) is writable. `pr_state` is
  `open | draft | merged | closed | null` and `ci_state` is
  `pending | passing | failing | unknown | null`. Both are read from GitHub
  each time the task is written (create or patch) while it has a GitHub pull
  request URL, through the workspace's GitHub connection when it has one,
  else the public API. CI uses the head commit's Check Runs (any failed
  conclusion is `failing`, then anything unfinished is `pending`, else
  `passing`); a commit with no check runs uses its combined commit status. A
  URL that is not a GitHub pull request, or a GitHub failure, gives
  `pr_state: null, ci_state: "unknown"`. Reads never call GitHub.
- `next_step` and `expected_state` (up to 2000 characters or null) are
  writable. `last_update_at` is set on every write and launch transition.
- `archived` (boolean) is writable; `archived_at` records when. `archived`
  is derived from `archived_at != null`.
- `reconcile_state` is one of `on_track | due_soon | overdue | stalled |
  dropped | blocked_on_decision | completed | unknown`. A writer may report
  one (or null); the response derives it in this order: `completed` when
  done; `dropped` when reported or the pull request closed unmerged;
  `blocked_on_decision` when reported; `overdue` past due; `stalled` in
  progress with no update for 24 hours; `due_soon` due within 24 hours (a
  date-only task on its day); otherwise the reported state (a reported
  `completed` counts only once the task is done); `on_track` when
  owned or in progress; else `unknown`.

`GET /tasks/tree?include=active,settled,archived&task_group_id=wg-1&limit=500&timezone=UTC`
returns `{"tasks": [TreeNode], "include": ["active", ...], "truncated": false}`.
`include` is a comma list (default `active`): `active` is unarchived and not
done, `settled` is unarchived and done, `archived` has `archived_at`. A
TreeNode is the Task with `status` replaced by `active | settled | archived`
(a completed task is `settled`), the stored status in `task_status`, and
`children: [TreeNode]`. Nodes are ordered by due date (nulls last), creation
time and ID. A task whose parent is not in the result is a root, keeping its
`parent_task_id`. `limit` defaults to 500 (maximum 1000); `truncated` is true
when more tasks matched. Reads are SQL only: no GitHub, Relaycast or
revision change.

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

Optional receipt fields: `warning: "spawn_task_unconfirmed"`; `note` for
reserved/unknown outcomes; `error` for a terminal structured spawn failure;
`alternatives` on an initial terminal rejection. An accepted receipt assigns
the agent and marks the task in progress, including tasks that were already unassigned and `in_progress`. Reservation records permission for the first automatic assignment; a later manual owner edit clears it, preventing readiness from undoing a manual unassignment. A failed launch leaves initial
ownership/status unchanged. Later failure or release clears only ownership
assigned by that spawn; a manual reassignment clears the spawn provenance.
Completed status is preserved.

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
`spawn_target_denied`/`spawn_not_started`/`task_parent_cycle` (409), `spawn_not_owned` (403), `spawn_conflict` (409), and `invalid_cursor`/`invalid_spawn_context`/`parent_not_found`/`task_tree_too_deep`/`orchestrator_not_in_workspace` (400). Hosted admission refusals use the existing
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
