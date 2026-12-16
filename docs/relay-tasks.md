# Relay task API

Control exposes these routes under both /api/v1 and /cloud/api/v1 when SELFHOST_FEATURES includes launch. Migration 0124 uses the existing 0041 launch journal. The wire contract tracks Cloud #7091 at f52bbdacc80f798f1e042af5c40914a5d9f87a48.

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
  "due_today": false
}
```

`status` is `todo | in_progress | done`. `owner_kind` is
`agent | person | null`. Agent ownership has an agent name and optionally its
immutable Relaycast ID; person ownership has a Cloud user UUID. `owned` is
derived. `spawn_state` is the last observed hosted launch state:
`reserved | accepted | unknown | ready | failed | releasing | released | null`.
A synced Desktop native session ID fills `session_id` once discoverable.

`due_at` accepts and returns either `YYYY-MM-DD` (a calendar date, preserved
across caller timezones), a UTC ISO timestamp, or null. Timestamp input may
include an explicit offset and is normalized to UTC. Flags compare calendar
days in the requested IANA timezone; completed tasks have both flags false.
Create and patch responses compute flags in UTC. List/get accept `timezone`,
defaulting to UTC.

## Routes and input

Under `/api/v1/workspaces/{ws}`:

- `GET /tasks?owned=true&status=todo&due_before=2026-12-18&overdue=false&timezone=Europe/Oslo`
  returns exactly `{"owned": [Task], "unassigned": [Task]}`. All filters are
  optional; boolean values must be `true` or `false`. Each group sorts by
  due date ascending, nulls last, with task ID as a stable tie breaker.
- `POST /tasks` requires `title` (up to 512 UTF-8 bytes); `notes` is limited to 6000 UTF-8 bytes so the generated launch brief fits the existing launcher. Optional fields are `notes`, `due_at`,
  `status`, `owner`, `result_summary`, `result_url`, `label`.
- `GET /tasks/{id}?timezone=Europe/Oslo` returns the task. For the original
  launch connection it also attempts hosted spawn status refresh. Other
  workspace clients see the last durable receipt.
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
the agent and marks the task in progress. A failed launch leaves initial
ownership/status unchanged. Later failure or release clears only ownership
assigned by that spawn; a manual reassignment clears the spawn provenance.
Completed status is preserved.

The brief contains title, notes, due date, task ID, and instructions to report
completion via `update_relay_task`. Idempotency key is exactly `task:{id}`.
The task-to-spawn binding commits before remote dispatch and survives a lost
receipt. A reserved/unknown receipt must be investigated through the existing
hosted spawn tools; this endpoint never launches a replacement.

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
`relay_task_policies.denied_node_patterns` holds workspace glob patterns,
defaulting to `["ip-10-*"]`. Patterns match node ID, name or machine and are
rechecked on launch. No automatic target selection or rerouting is added.

## Errors and MCP

REST errors are `{"error":{"code":"..."}}`, with optional `message` for
hosted launch refusals. Codes include `unauthorized` (401), `forbidden` (403),
`invalid_input`/`invalid_json`/`owner_not_in_workspace` (400), `task_not_found` (404),
`revision_conflict`/`task_changed`/`task_not_unassigned`/
`spawn_target_denied` (409). Hosted admission refusals use the existing
structured `{"error": HostedSpawnRefusal}` (409).

MCP tools expose the same data as `structuredContent` plus JSON text:
`create_relay_task`, `list_relay_tasks`, `update_relay_task`,
`spawn_relay_task_agent`. Update/spawn take `task_id`; all other field names
match REST. They appear in `describe_capabilities` with the hosted launch
tool group. A tool failure sets `isError:true` with structured error details.
