# Owner Inbox hooks for the Task Ledger

Status: implementation spec for the stacked PRs that add Task Ledger hooks to the Owner Inbox ("Needs your input"). relay-control is canonical. Cloud carries a paired copy of the portable module, the SQL and the contract suite.

The Task Ledger gives every task group one owner and one accountable orchestrator that pushes work to verified delivery. The Owner Inbox is where that orchestrator, or the task's own agent, asks the owner for an approval or an answer. These four hooks connect the two:

1. **Lineage and dedupe**: inbox items carry the task they belong to, and an open item can be deduplicated by key.
2. **Auto-resolve and dismiss**: the reconciler or orchestrator can clear a stale card with a required reason and evidence. It never decides the card and never mints an approval.
3. **Outbound events**: terminal transitions go to the ledger through a transactional outbox with at-least-once, leased, replayable delivery.
4. **Orchestrator-filed escalations**: an orchestrator can file a stalled-task or unconfirmed-delivery card for a wedged or unlinked agent. The task agent's lineage is kept, and the filer is recorded separately.

Everything is additive. Existing items, routes, MCP tools, clients and the `owner-inbox/v1` contract keep their behaviour. All new response fields are optional or nullable. No existing column, constraint or status value changes.

## 1. Shared design decisions

| Decision | Choice | Why |
|---|---|---|
| Where lineage lives | New side table `human_inbox_task_links`, keyed by `request_id`, for both `apq_` and `huq_` items | Open PRs #473, #476, #481, #485, #490, #514 and #466 all edit the two request tables and `engine.ts`. A side table avoids column-name and migration collisions with them, keeps legacy rows untouched (no link means no lineage), and gives a single cross-kind dedupe index. |
| Escalation item kind | Escalations are stored as `huq_` **questions** with `task.escalation` set. There is no new `kind` value or id prefix. | Every shipped client (Desktop, iOS, relay-web, MCP review) already renders, answers, expires, alerts and cancels questions. A new `kind` would make strict clients (the iOS enum decoder) drop the card, and would mean editing the shared engine's id dispatch in both services. Clients that know about escalations read `task.escalation`. |
| How events are written | A PostgreSQL trigger on the two request tables writes the event and its delivery rows in the **same transaction** as the state change | Terminal transitions happen on eight code paths in each service: engine confirm, engine cancel, engine expiry and sweep, legacy `decideApprovalRequest`, legacy `answerQuestion`, read-path `expireRequestRow`, the new resolve, and paths in open PRs. A trigger makes the outbox atomic for all of them, present and future, and is byte-identical SQL in both services. |
| Portable logic | `src/human-inbox/task-ledger.ts` uses only the `InboxSql`/`InboxDatabase` seam (like `engine.ts`) and is copied byte-identical to Cloud `packages/web/lib/human-inbox/task-ledger.ts`. It binds no array parameters, because Cloud's SQL adapter expands arrays; id lists travel as one JSON array (`jsonb_array_elements_text($n::jsonb)`). | One implementation, one contract, two thin service adapters. |
| `task_id` type | `uuid`, nullable in no case, **no FK** | Ledger task ids are UUIDs (`relay_tasks.id` in #497 and cloud#7091), but the ledger may live outside these databases (sessions-pipeline). When `relay_tasks` lands, a service adapter may additionally verify the id. |
| Origin session | Stored as the pair `ledger_origin_source` + `ledger_origin_session_id` (text, ≤128 and ≤255), the work-groups/1 session `{source, sessionId}`: a sessionId is not unique without its source. This is **not** #481/cloud#7067's `origin_session_id`. | #481 adds `origin_session_id text` at the item's top level, populated only from a route-verified signed attestation. The ledger's value is a *claim* in a different shape, so it gets a different name under `task`. A verified top-level `origin_session_id` and a claimed `task.ledger_origin_session_id` can both be present. Consumers must treat only the former as proof. |
| Who is "the orchestrator" | An owner-managed registry, `human_inbox_task_controllers`, says which Relay agent identities may act as `orchestrator` or `reconciler` for that owner, optionally scoped to one `task_group_id`. A lineage claim alone grants nothing. | The ledger is not in these databases, so Control and Cloud cannot verify a self-asserted orchestrator. The owner's grant is the authority, and when `relay_tasks` lands an adapter can add a per-task check. |

### 1.1 Principals (T2273, answered by skip)

Every role on a record or an event has its **own** principal field. Each field is nullable **only** while that role is unresolved. A role-specific field is used instead of one shared `principalId` so that a record can never be read as granting one role's authority to another.

| Role | Principal field | Lineage it sits beside |
|---|---|---|
| Accountable orchestrator | `orchestrator_principal_id` | `orchestrator_id` (claimed) |
| The task's own agent | `origin_principal_id` | `origin_agent_id`, `origin_registration_ref`, `ledger_origin_session_id` (claimed) |
| An escalation's filer (hook 4) | `filer_principal_id` | `filed_by_agent_id` (authenticated caller) |

- **Source.** A principal field is written only from a server-verified binding resolver, never from request input. Claimed ids (`orchestrator_id`, `origin_agent_id`, `origin_registration_ref`, `ledger_origin_session_id`) are **never** copied into a principal field. The request schema has no principal keys, so a caller cannot even attempt it (strict schema: an unknown key is a 400).
- **No new namespace, but not yet.** No new id namespace is needed if Control and Cloud prove that the Relay agent id is server-bound to the route's workspace, stays stable across session and registration rotation, and is never reassigned. That equivalence **has not been verified**. Until it is, this stack ships no resolver, so every principal field is `null` (unresolved). That includes `filer_principal_id`, even though the filer's agent id is authenticated.
  - Once the equivalence is proven, a resolver can fill a field. It receives only the authenticated caller, or a registered controller's agent id, plus the route's workspace.
- **Fail-closed.** No handoff and no delegated authority when a binding is missing, ambiguous, revoked or mismatched.
  - In this stack, a claim never confers authority. A card's `orchestrator_id` is a claim, so being named there grants nothing: an orchestrator acts on cards it created itself, as their requester. A reconciler acts through the owner's own grant.
  - When a principal field is resolved, authority that depends on that role also requires the caller's resolved principal to equal it.
  - Current authorization (live credential, membership, a controller grant that has not been revoked) is always checked separately, inside the acting transaction.

## 2. Migrations (reserved numbers)

| Hook | relay-control | Cloud drizzle | Contents |
|---|---|---|---|
| 1 | `0142_human_inbox_task_links.sql` | `0528_human_inbox_task_links.sql` | `human_inbox_task_links` |
| 2 | `0143_human_inbox_task_controllers.sql` | `0529_human_inbox_task_controllers.sql` | `human_inbox_task_controllers`, `human_inbox_resolutions` |
| 3 | `0144_human_inbox_events.sql` | `0530_human_inbox_events.sql` | `human_inbox_events`, `human_inbox_event_deliveries`, trigger functions |
| 4 | none | none | Uses the hook 1 columns |

Renumbered on 2026-12-20 after relay-control#497 landed `0141_relay_tasks` (main now ends at `0141`) and Cloud landed `0526_relay_tasks` (`migration-assignment:check` recommended `0528`). The original 2026-12-18 reservations below were `0135`–`0137` and `0518`–`0520`.

Collision check on 2026-12-18:
- **relay-control:** main ends at `0134`. Open PRs #476, #481 and #486 claim `0121`, #485 and #490 claim `0122`, #497 claims `0124`, and #466 claims `0112` and `0116`. None claims `0135`–`0137`. Those open PRs already collide with main and must renumber above whatever lands first. If one lands first in `0135`–`0137`, this stack renumbers.
- **Cloud:** the landed maximum is `0514`. #7111 claims `0513`, #7028 `0515`, #7054 `0516`, #7055 `0517`, #7067 `0501`, #7079 `0504`, #7091 `0506`. None claims `0518`–`0520`. Run `npm run migration-assignment:check` before opening.
- All three migrations are expand-only: new tables, new indexes, new trigger functions and triggers. Nothing is dropped, renamed, retyped or tightened. They are tested only on PGlite and disposable local PostgreSQL.

### 2.1 `human_inbox_task_links` (hook 1)

```sql
CREATE TABLE human_inbox_task_links (
  request_id text PRIMARY KEY,                -- apq_/huq_ id; no FK (two source tables)
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  item_kind text NOT NULL CHECK (item_kind IN ('approval','question')),
  task_id uuid NOT NULL,
  task_group_id uuid,
  work_group_id text,                          -- work-groups/1 group id (wg_explicit_…); ≤512
  orchestrator_id text,                        -- Relay agent id; grants nothing unless a controller
  ledger_origin_source text,                   -- work-groups session source; claimed; required with the id
  ledger_origin_session_id text,               -- work-groups sessionId (≤255); claimed; NOT #481 origin_session_id
  origin_agent_id text,                        -- the task's agent (Relay agent id), claimed
  origin_registration_ref text,                -- session_directory_agents.registration_ref, claimed
  orchestrator_principal_id text,              -- §1.1: verified resolver only; NULL = unresolved
  origin_principal_id text,                    -- §1.1: verified resolver only; NULL = unresolved
  filer_principal_id text,                     -- §1.1: verified resolver only; NULL = unresolved
  dedupe_key text,
  dedupe_released_at timestamptz,
  prs jsonb NOT NULL DEFAULT '[]',             -- claimed PR hints [{repository, number, relation}]
  escalation_kind text CHECK (escalation_kind IN ('stalled_task','unconfirmed_delivery')),
  filed_by_agent_id text,                      -- hook 4: authenticated filer
  filed_by_name text,
  created_by_agent_id text NOT NULL,           -- = request requester_agent_id
  created_at timestamptz NOT NULL,
  CHECK ((escalation_kind IS NULL) = (filed_by_agent_id IS NULL)),
  CHECK (escalation_kind IS NULL OR item_kind = 'question'),
  CHECK (dedupe_key IS NOT NULL OR dedupe_released_at IS NULL)
);
CREATE UNIQUE INDEX human_inbox_task_links_open_dedupe
  ON human_inbox_task_links (workspace_id, owner_user_id, dedupe_key)
  WHERE dedupe_key IS NOT NULL AND dedupe_released_at IS NULL;
CREATE INDEX human_inbox_task_links_task ON human_inbox_task_links (workspace_id, task_id, created_at);
CREATE INDEX human_inbox_task_links_group ON human_inbox_task_links (workspace_id, task_group_id, created_at) WHERE task_group_id IS NOT NULL;
```

### 2.2 `human_inbox_task_controllers`, `human_inbox_resolutions` (hook 2)

```sql
CREATE TABLE human_inbox_task_controllers (
  id text PRIMARY KEY,                         -- itc_…
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  agent_id text NOT NULL,                      -- Relay agent id
  role text NOT NULL CHECK (role IN ('orchestrator','reconciler')),
  task_group_id uuid,                          -- NULL: every group of this owner
  receive_events boolean NOT NULL DEFAULT true,
  granted_by_user_id uuid NOT NULL,
  created_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoked_by_user_id uuid
);
CREATE UNIQUE INDEX human_inbox_task_controllers_active ON human_inbox_task_controllers
  (workspace_id, owner_user_id, agent_id, role, COALESCE(task_group_id, '00000000-0000-0000-0000-000000000000'::uuid))
  WHERE revoked_at IS NULL;

CREATE TABLE human_inbox_resolutions (
  request_id text PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  resolution text NOT NULL CHECK (resolution IN ('auto_resolved','dismissed')),
  reason text NOT NULL CHECK (reason IN ('agent_recovered','pr_unblocked','delivery_acked','task_completed',
    'task_cancelled','superseded','duplicate','owner_dismissed','other')),
  reason_detail text,                          -- ≤500 chars
  evidence_ref text,                           -- ≤512 chars; URL or opaque ledger ref; NULL only for an owner dismissal
  idempotency_key text NOT NULL,
  actor_kind text NOT NULL CHECK (actor_kind IN ('requester','orchestrator','reconciler','owner')),
  actor_agent_id text,
  actor_user_id uuid,
  auth_method text NOT NULL,
  before_status text NOT NULL,                 -- always 'pending'
  after_status text NOT NULL,                  -- always 'cancelled'
  created_at timestamptz NOT NULL
  -- plus named checks: the owner (and only the owner) dismisses with reason owner_dismissed; every other actor
  -- records evidence; actor_user_id is set exactly for the owner
);
```

### 2.3 `human_inbox_events`, `human_inbox_event_deliveries` (hook 3)

```sql
CREATE TABLE human_inbox_events (
  seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
  id text PRIMARY KEY,                         -- hie_ + sha256(workspace, request, type)[0:48]
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  request_id text NOT NULL,
  task_id uuid,                                -- NULL reserved for PER-49 non-task events
  task_group_id uuid,
  type text NOT NULL,
  payload jsonb NOT NULL,
  occurred_at timestamptz NOT NULL,
  xact_id xid8 NOT NULL DEFAULT pg_current_xact_id()
);
-- plus human_inbox_task_event(): AFTER UPDATE triggers on delegation_approval_requests and human_inbox_questions
CREATE TABLE human_inbox_event_deliveries (
  id text PRIMARY KEY,                         -- hid_ + sha256(event, subscriber)
  event_id text NOT NULL REFERENCES human_inbox_events(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  subscriber_kind text NOT NULL CHECK (subscriber_kind IN ('controller','subscription')),
  subscriber_id text NOT NULL,                 -- controller agent_id | PER-49 subscription id
  attempts integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL,
  lease_id text, lease_expires_at timestamptz,
  delivered_at timestamptz, dead_lettered_at timestamptz,
  created_at timestamptz NOT NULL,
  UNIQUE (event_id, subscriber_kind, subscriber_id)
);
```

## 3. Hook 1: lineage and dedupe

**Input.** `request_owner_approval`, `ask_owner_question`, and the escalation filing in hook 4 accept an optional `task` object. Agent HTTP creation is unchanged because there is none today; creation stays MCP-only.

```jsonc
"task": {
  "task_id": "uuid",                         // required inside task
  "task_group_id": "uuid",                   // optional; the ledger's own UUID, not a work-groups key
  "work_group_id": "string ≤512",            // optional; work-groups/1 group id (wg_explicit_spawn_… / wg_explicit_task_…)
  "orchestrator_id": "string ≤128",          // optional Relay agent id
  "ledger_origin_source": "string ≤128",     // optional, claimed; required with ledger_origin_session_id
  "ledger_origin_session_id": "string ≤255", // optional, claimed; work-groups sessionId
  "origin_agent_id": "string ≤128",          // optional, claimed
  "origin_registration_ref": "string ≤256",  // optional, claimed
  "dedupe_key": "string 1..128",             // optional
  "prs": [{ "repository": "owner/name", "number": 1, "relation": "owner" | "mention" }]  // ≤20; claimed PR hints
}
```

**View.** Every item view (`GET …/inbox?inbox_version=1`, `GET …/inbox/requests/{id}`, the legacy list, and the requester reads) gains an optional `task` block. Items without a link omit it. Reviewer projections get it too, since lineage is not private.

```jsonc
"task": {
  "task_id", "task_group_id", "work_group_id", "orchestrator_id",
  "ledger_origin_source", "ledger_origin_session_id", "origin_agent_id", "origin_registration_ref", "dedupe_key", "prs",
  "principals": { "orchestrator_principal_id": null, "origin_principal_id": null, "filer_principal_id": null },  // §1.1; null = unresolved
  "escalation": null | { "kind": "stalled_task" | "unconfirmed_delivery", "filed_by": { "agent_id", "name" } },
  "resolution": null | { "resolution", "reason", "reason_detail", "evidence_ref", "actor_kind", "resolved_at" },
  "decisions": [{ "id": "<request_id>", "owner": "<owner_user_id>", "action": "approval" | "question" | "escalation",
                  "status": "pending" | "resolved", "resolution": null | "approved" | "denied" | "answered"
                  | "expired" | "cancelled" | "auto_resolved" | "dismissed",
                  "evidence": [{ "kind": "owner_inbox_request", "request_id": "<request_id>" }] }]
}
```

`decisions` is an **inbox decision summary** in the session-intel-work-groups/1 `Decision` shape, derived by the server from the item's state. Its `id` is the request id, and its `evidence` (at least one entry) resolves to this inbox item. Its `owner` is the inbox owner's Control/Cloud **user id**, not a `/2` (T2270) workspace-scoped `principalId`; a consumer that needs the principal maps it. The inbox never emits `reopened`. That status belongs to the ledger, which opens a new card under the same `dedupe_key` after release.

**Dedupe.** At most one *open* item per `(workspace_id, owner_user_id, dedupe_key)`, across both kinds. The quota lock serializes creation, and inside it the order is:

1. Idempotency replay, unchanged: the same requester and `idempotency_key` return the original or `idempotency_conflict`.
2. Look up the link holding the key. If its request is no longer pending (decided, answered, cancelled, expired by time or by sweep), release it lazily by setting `dedupe_released_at`.
3. If a pending holder exists:
   - same kind → return the holder with `deduplicated: true`. Nothing is inserted and no quota is charged. The caller's own holder comes back in full. Another identity's holder comes back as routing facts and lineage only (`kind`, `request_id`, `status`, `severity`, `created_at`, `expires_at`, `task`), never its text, actions or requester, so dedupe is not a cross-agent read path.
   - different kind → `409 dedupe_kind_conflict`. Kind is the pair `(item_kind, escalation_kind)`: an approval, a plain question, a `stalled_task` escalation and an `unconfirmed_delivery` escalation are four kinds, so a plain question never answers an escalation filing or the reverse.
   - A dedupe hit records the caller's own idempotency key against the holder, bound to the submission's terms (`human_inbox_dedupe_replays`, relay-control `0172`, Cloud `0532`). A retry with that key returns the same request, in whatever state it is now, even after the holder settles and the slot is free again; a retry with other terms gets `409 idempotency_conflict`. Another identity's holder stays redacted on replay. The inbox sweep prunes a replay 30 days after it was recorded once its request is no longer pending (`DEDUPE_REPLAY_RETENTION_MS`); a retry with that key after that files a new request. On Cloud, a renamed Desktop chat's earlier identities (`replayAs`) are probed for such a replay in the caller's order, as for its own idempotent rows.
   - Keys starting `stalled_task:` or `unconfirmed_delivery:` (the default escalation keys) are reserved for escalations of that kind; any other filing with one gets `409 reserved_dedupe_key` before anything is written, so no agent can squat a task's default escalation key.
4. Insert the request, then the link. The partial unique index backs up the lock.

The hook 3 trigger also releases the key eagerly on every terminal transition.

**Work-groups mapping** (from pipeline-2's review against work-groups `/1`, `/2` and T2270). A work group is joined **only** through `work_group_id`.

| Inbox field | session-intel-work-groups | Notes |
|---|---|---|
| `work_group_id` | the group's `id` (`wg_explicit_spawn_<32hex>` / `wg_explicit_task_<32hex>`) | The only join key. Opaque, ≤512 (the work-groups DB allows 512). |
| `task_group_id` | none | The ledger's own UUID. A `wg_explicit_task_` id hashes a task title and is not a stable task identity, so the two are never mapped. |
| `ledger_origin_source` + `ledger_origin_session_id` | session `{ source, sessionId }` | A sessionId (1–255 chars) is unique only with its source. Claimed. |
| `origin_registration_ref` | `session_directory_agents.registration_ref` | Claimed. Under T2270 it is not an identity on its own: see the principals in §1.1. |
| `prs[]` | not `pullRequests` | **Claimed PR hints** `{repository, number, relation}`. The pipeline attaches its own verified `pullRequests` evidence (M4). |
| `decisions[]` | `Decision {id, owner, action, status, resolution, evidence}` | Inbox decision summary. `owner` is the user id, not a T2270 `principalId`. |

## 4. Hook 2: auto-resolve and dismiss

**Routes.**

| Route | Caller |
|---|---|
| `POST /api/v1/workspaces/{ws}/delegates/inbox/requests/{id}/resolve` | Relay agent bearer |
| MCP `resolve_owner_request` | Same operation, as the session's own Relay identity |
| `POST …/inbox/requests/{id}/dismiss` | Human owner session (browser with CSRF, verified Desktop, or iOS native), dismiss only |
| `GET`/`POST …/delegates/inbox/task-controllers`, `DELETE …/task-controllers/{controllerId}` | Human owner: list (`?include_revoked=1`), grant (repeat-safe, 201 or 200) and revoke the registry |

```jsonc
// resolve body
{ "resolution": "auto_resolved" | "dismissed",
  "reason": "agent_recovered" | "pr_unblocked" | "delivery_acked" | "task_completed" | "task_cancelled" | "superseded" | "duplicate" | "other",
  "reason_detail": "≤500, optional (required when reason=other)",
  "evidence_ref": "1..512, required",
  "idempotency_key": "1..128, required" }
// dismiss body (owner): { "reason_detail"?: "≤500", "idempotency_key": "…" }, which records reason=owner_dismissed
```

**State machine.** It only acts on `pending` items.

```
pending ──resolve/dismiss──▶ cancelled (+ human_inbox_resolutions row)
pending ──confirm──────────▶ approved | denied | answered     (unchanged, human only)
pending ──cancel───────────▶ cancelled (no resolution row)    (unchanged, origin only)
pending ──deadline/sweep───▶ expired                          (unchanged)
```

The view keeps `status: "cancelled"` and adds `task.resolution`. No new `status` value is introduced, because existing clients enumerate it.

**Concurrency and idempotency.** Everything below runs in one transaction under the request row's `FOR UPDATE` lock, the same lock order as the engine's confirm and cancel.

1. Authorize. A caller that is not authorized gets `404 not_found`, so there is no existence oracle.
2. If a resolution row exists:
   - same `idempotency_key`, `resolution`, `reason`, `reason_detail` and `evidence_ref` → `200` with the recorded outcome and `replayed: true`.
   - otherwise → `409 resolution_conflict`.
3. If the item is not pending, nothing is written:
   - approved, denied, answered or cancelled → `409 already_decided`.
   - expired → `409 expired`, and the expiry is marked.

   A human decision is never overwritten.
4. Insert the resolution row (this is the CAS key). Then set `cancelled_at`, consume outstanding confirmation cards (a later human confirm gets `409 already_decided`), settle alert outbox rows, release dedupe, and audit `human_inbox.auto_resolved` or `human_inbox.dismissed` with `{request_id, resolution, reason, evidence_ref, actor_kind, before_status, after_status}`. The hook 3 trigger writes the event.

It never calls the approval mint, never sets `status='approved'`, and never writes `answer`. The contract asserts the approval count is unchanged.

**Origin cancel is unchanged.** `POST …/cancel` and `cancel_owner_request` stay requester-only, write no resolution row, and emit `<kind>.cancelled`.

**Authorization matrix.** A controller is an active row in `human_inbox_task_controllers` for the item's `(workspace, owner)` whose `task_group_id` is NULL or equals the link's.

| Actor | resolve own card | resolve linked card | dismiss | file escalation (hook 4) | claim/ack events (hook 3) | manage controllers |
|---|---|---|---|---|---|---|
| Requester (`requester_agent_id` = caller) | ✅ any item | — | — | — | — | — |
| Orchestrator controller | ✅ | only when the card's resolved `orchestrator_principal_id` equals the caller's own verified principal. No resolver ships yet, so today this is never; cards it created itself it resolves as their requester. | — | ✅ | ✅ own deliveries | — |
| Reconciler controller | ✅ | ✅ any linked card in scope | — | ✅ | ✅ own deliveries | — |
| Other agent (incl. one named only by a claimed `orchestrator_id`, registered or not) | ❌ 404 | ❌ 404 | — | ❌ 403 `not_a_task_controller` | ❌ 403 | — |
| Owner (human) | — | — | ✅ any of own items | — | read feed | ✅ |
| Org admin, reviewer grants | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

Org admins are excluded on purpose. Owner Inbox items and answers are owner-private (`owner-inbox-v1-rollout.md`), and an admin acting on someone else's inbox would cross that line. If an admin path is wanted later, it should be a separate audited route. Granting and revoking controllers are audited as `human_inbox.task_controller_granted` and `human_inbox.task_controller_revoked`.

## 5. Hook 3: outbound event bus

**Event types,** written as `<item_kind>.<outcome>` with exact strings:

| item_kind | outcomes |
|---|---|
| `approval` | `approval.decided` (`outcome.status` `approved`\|`denied`), `approval.expired`, `approval.cancelled`, `approval.resolved`, `approval.dismissed` |
| `question` | `question.answered`, `question.expired`, `question.cancelled`, `question.resolved`, `question.dismissed` |
| `escalation` | `escalation.answered`, `escalation.expired`, `escalation.cancelled`, `escalation.resolved`, `escalation.dismissed` |

`*.resolved` means `resolution=auto_resolved`. `*.dismissed` covers both a dismiss by an agent and an owner dismissal. Only linked items emit events. `approval_request.created` (PER-49) is reserved: it can use the same log with `task_id` NULL.

**Payload (version 1).** The same JSON comes from both services, and the trigger builds it.

```jsonc
{ "event_id": "hie_…", "type": "approval.decided", "version": 1, "occurred_at": "ISO-8601",
  "workspace_id": "uuid", "owner_user_id": "uuid", "request_id": "apq_…", "item_kind": "approval",
  "task": { "task_id", "task_group_id", "work_group_id", "orchestrator_id", "ledger_origin_source", "ledger_origin_session_id",
            "origin_agent_id", "origin_registration_ref", "dedupe_key", "escalation_kind",
            "orchestrator_principal_id", "origin_principal_id", "filer_principal_id" },   // principals: §1.1, null = unresolved
  "outcome": { "status": "approved", "resolution": null | { "resolution", "reason", "evidence_ref", "actor_kind" } },
  "decision": { "id": "apq_…", "owner": "uuid", "action": "approval", "status": "resolved", "resolution": "approved",
                "evidence": [{ "kind": "owner_inbox_request", "request_id": "apq_…" }] } }
```

The payload never carries the answer text, the question, the actions, `approval_id`, notes, confirmation data, or any secret. A consumer that needs the answer reads it through the requester read path (`get_owner_question`), which preserves the owner-private answer boundary. For an escalation, the filer is the requester and can read it.

**Guarantees.**

- **Transactional outbox.** `AFTER UPDATE` triggers on `delegation_approval_requests` and `human_inbox_questions` detect pending→terminal transitions: `status`, `answer`, `cancelled_at`, `inbox_expired_at`. When a link exists, they insert the event and one delivery per subscribed controller in the same transaction. If the state change rolls back, the event rolls back with it.
- **Idempotency keys.** `event_id` is a deterministic function of `(workspace, request, type)`, inserted with `ON CONFLICT DO NOTHING`. A legacy `status='expired'` and a v1 `inbox_expired_at` mark therefore emit `*.expired` once. Consumers dedupe on `event_id`.
- **Routes.** For a controller agent (Relay agent bearer): `POST …/delegates/inbox/events/claim`, `POST …/events/ack`, `POST …/events/replay` and `GET …/events/feed`. For the owner (human session): `GET …/delegates/inbox/owner-events` and `POST …/owner-events/replay`.
- **At-least-once with leases.**
  - `POST …/delegates/inbox/events/claim {limit≤100, lease_seconds 30..600}` returns `{lease_id, lease_expires_at, deliveries:[{delivery_id, attempt, seq, event}], dead_lettered:[delivery_id]}`. It takes due rows for the caller only (`FOR UPDATE SKIP LOCKED`), sets `attempts+1`, sets a fresh `lease_id`, and sets `next_attempt_at = now + lease + min(900, 2^attempts) s`.
  - An unacknowledged lease therefore becomes due again with backoff.
  - `POST …/events/ack {lease_id, delivery_ids[], outcome:"delivered"|"retry"}` is fenced on `lease_id`:
    - `delivered` is final. It is accepted from the lease that holds the row, or after that lease has lapsed, but never over a newer live lease.
    - `retry` is accepted only from the live lease that still holds the row.
    - Rows that do not qualify come back in `ignored`.
- **Dead letter.** A row that reaches 10 attempts gets `dead_lettered_at` at claim time and is reported in `dead_lettered`, not delivered.
- **Replay.**
  - `POST …/events/replay {delivery_ids?|from_seq?, include_delivered?}` resets matching rows (by default the dead-lettered ones) to due, with attempts reset. The owner can replay all; a controller can replay its own.
  - `GET …/events?after=&limit=` is a read-only feed. It is gap-free because it returns only rows whose `xact_id` is below `pg_snapshot_xmin(pg_current_snapshot())`, ordered and paged by `(xact_id, seq)` through the opaque `next_cursor`. A transaction's id is fixed at its first write, so `seq` alone is not commit order; paging by seq could skip an open writer's lower seq. Every id below the horizon has finished, so nothing can later land behind the cursor.
- **Auth.** A controller agent gets its own deliveries and the feed for its scope. The owner gets everything for the owner.

**Alignment with cloud#7111 and PER-49.**

- **cloud#7111.** `notifyApprovalDecision` (Relaycast `owner-approval-decisions`, `delegation_approval_decision_notices`, `notify_agents`) stays the way the *requester and subscribed agents are woken*. This bus does not send Relay DMs, so a decision never produces a duplicate DM. Once #7111 lands, Cloud's create path adds a linked approval's registered `orchestrator_id` to `notify_agents` to wake it, and the ledger still gets the durable event here. relay-control's twin is `src/delegation/approval-decision-notice.ts` (migration 0174): the same Relaycast route and per-recipient keys, sent by a notifier that also expires due requests. It is not part of this stack.
- **PER-49.** The `approval_request.created` webhook design composes in three ways:
  - `human_inbox_event_subscriptions` (PER-49) rows deliver through these same `human_inbox_event_deliveries` rows with `subscriber_kind='subscription'`.
  - A push dispatcher reuses the lease and fence columns.
  - New event types go into `human_inbox_events` with a nullable `task_id`.

  This stack creates neither the subscriptions table nor a webhook sink. Their names stay free for PER-49.

## 6. Hook 4: orchestrator-filed escalations

**Routes.** `POST /api/v1/workspaces/{ws}/delegates/inbox/escalations` (Relay agent bearer) and MCP `file_task_escalation`.

```jsonc
{ "escalation_kind": "stalled_task" | "unconfirmed_delivery",
  "question": "1..4000 (what the owner should decide/know)",
  "severity": "blocking" | "urgent" | "normal",
  "idempotency_key": "1..128",
  "expires_in_minutes": 1..1440,            // v1 lifetime, default 60
  "task": { …hook 1 task; task_id required; dedupe_key defaults to "<escalation_kind>:<task_id>" } }
```

- **Authorization.** The caller must hold an active controller grant (orchestrator or reconciler) from the inbox owner for the task's group, or it gets `403 not_a_task_controller`. The grant is checked inside the creating transaction, under the owner's quota lock, before any replay or dedupe answer.
  - **MCP:** the owner is always the caller's own user, exactly as with `ask_owner_question`.
  - **HTTP:** the agent bearer names no person, so the owner is the one who granted this agent. When more than one owner in the workspace has granted it, the body must name `owner_user_id`; otherwise the route returns `400 owner_required`.
- **Identity.** `requester_agent_id` and `requester_agent_name` are the **authenticated filer**, so origin-only cancel and quotas apply to the filer. The task's agent is kept as claimed lineage in `task.origin_agent_id`, `task.origin_registration_ref` and `task.ledger_origin_session_id`. Its own identity is never put into `requester_*`, so a card cannot impersonate an agent.
- **Filer recording.** The filer is recorded in `filed_by_agent_id` and `filed_by_name`. `orchestrator_id` defaults to the filer when the body names none.
- **Reachability.** The origin agent does not need to be reachable, registered, or in the filer's Relaycast workspace. This covers Skip and the layered agents, where the workspace identity and Desktop identity differ.
- **Behaviour.** It is an inbox-v1 question. Existing quotas, rates, alerts (urgent and blocking alert immediately), confirmation flow and expiry apply. Dedupe returns the open card of the same escalation kind for the same `dedupe_key`, which is one stalled card per task by default; a holder of any other kind conflicts, and the default keys are reserved (hook 1 dedupe). Hook 2 clears it with `escalation.resolved` once the agent recovers or delivery is acknowledged.
- **Audit.** Each filing records `human_inbox.requested` with `kind: "question"`, `escalation_kind`, `task_id`, `filed_by` and `origin_agent_id`.

## 7. Contract and parity plan

- `contracts/owner-inbox/v1/suite.mjs` gains `runOwnerInboxTaskLedgerContract(f)`, declared in `suite.d.mts`. The existing three exports are unchanged. The cases are cumulative per PR:
  - **Lineage and dedupe** (hook 1): round-trip of every key; legacy items have no `task`; dedupe returns the holder; dedupe across kinds conflicts; release after a terminal transition; idempotency still wins over dedupe; claimed ids never reach a principal field, and principal keys in input are refused.
  - **Resolve** (hook 2):
    - authorization: unauthorized callers get 404; an orchestrator named only by a claim is refused even when registered; the scope is enforced.
    - a replay returns the recorded outcome; a conflicting replay gets 409.
    - a human decision is never overwritten, and a racing confirm/resolve yields exactly one winner.
    - no approval is minted; an outstanding card is consumed; origin cancel is unchanged; both events are audited.
  - **Events** (hook 3):
    - the transition and the event commit or roll back together.
    - each event type and payload has the right shape; there is no answer, approval_id or question text in the payload.
    - expiry produces exactly one event; claim, lease, ack and retry backoff work; a stale lease is fenced.
    - dead-lettering happens after 10 attempts; replay works.
    - the feed is gap-free across a held transaction.
  - **Escalations** (hook 4): only controllers can file; the filer is the requester; origin lineage is preserved for an unreachable or foreign agent; dedupe holds; auto-resolve clears the card; origin cancel works for the filer.
- Adapters:
  - relay-control: `test/owner-inbox-task-ledger.test.ts` (PGlite, real migrations, fixture in `test/support/task-ledger-fixture.ts`) and HTTP tests in `test/owner-inbox-task-ledger-http.test.ts`. `test/owner-inbox-task-ledger-postgres.test.ts` runs on disposable PostgreSQL (`npm run test:postgres`) and covers what one PGlite connection cannot: a confirm racing a resolve on two connections, two consumers claiming at once, and the feed horizon behind a held transaction.
  - Cloud: `packages/web/lib/human-inbox/task-ledger.pglite.test.ts`, added to the parity workflow's vitest list.
- Rollout of the pin, following `owner-inbox-v1-rollout.md`:
  1. The last relay-control PR in the stack commits the suite.
  2. A follow-up commit sets `source.json` to that commit's SHA and suite SHA-256.
  3. The Cloud PR copies `suite.mjs` and `source.json` byte-identical and pins relay-control's parity peer.
  4. relay-control then pins the Cloud head in `owner-inbox-parity.yml`.

  Until the pins move, the parity job is expected to fail on these drafts. This stays compatible with #474 (the severity matrix) and #466 (choices), which also extend `suite.mjs`: each adds its own export, and whichever lands second rebases and re-pins.

## 8. Parity plan (identical across repos)

| Item | relay-control | Cloud |
|---|---|---|
| Portable module | `src/human-inbox/task-ledger.ts` | `packages/web/lib/human-inbox/task-ledger.ts` (byte-identical; CI `cmp` added to parity) |
| SQL | `migrations/0142`–`0144` | `packages/web/drizzle/0528`–`0530` (same statements, `--> statement-breakpoint` separators, journal entries, drizzle schema and snapshot) |
| Routes | `src/delegation/routes.ts` | `app/api/v1/workspaces/[workspaceId]/delegates/inbox/{requests/[requestId]/resolve,requests/[requestId]/dismiss,escalations,events/{claim,ack,replay},events,task-controllers/…}/route.ts` (thin wrappers) |
| MCP | `src/mcp/relay-messaging.ts`, `relay-participants.ts`, `catalog.ts` | `packages/web/lib/mcp/{owner-inbox,relay-tools,tool-catalog}.ts` |
| OpenAPI | `openapi.yaml` | `packages/web/lib/human-inbox/openapi.ts` |
| Contract | `contracts/owner-inbox/v1/*` (canonical) | `contracts/owner-inbox/v1/*` (copy) |
| Error codes | `dedupe_kind_conflict`, `resolution_conflict`, `already_decided`, `expired`, `not_a_task_controller`, `invalid_lease`, `not_found` | same |

The Cloud stack bases on `feat/owner-confirmations-cloud` (#7028), because Cloud's engine, outbox and contract exist only there. It retargets to `trunk` when #7028 lands.

## 9. Open alignment questions

1. **Resolved (pipeline-2):** pull/lease/ack is the right consumer API for now. The pipeline has no Relay credentials path, so M5 consumes through a controller identity. A push sink can still be added later as `subscriber_kind='subscription'` without a schema change. `approval.decided`, `approval.expired` and `question.answered`, carrying `task.work_group_id` (without `prs`) and deduplicated on `event_id`, are confirmed as the shape the pipeline needs.
2. **Resolved (skip, T2273):** principals are role-specific fields, nullable only while unresolved, never filled from claimed ids, and fail-closed (§1.1). **Still open:** proving that the Relay agent id is server-bound to the route's workspace, stable across session and registration rotation, and never reassigned. Until then no resolver ships and every principal field stays `null`.
3. **#481 and cloud#7067 owners:** confirm the split between the verified top-level `origin_session_id` and the claimed `task.ledger_origin_session_id`.
4. **PER-49 owner:** confirm `human_inbox_event_deliveries` (`subscriber_kind='subscription'`) and the `human_inbox_events` log as the composition point, with this stack leaving `human_inbox_event_subscriptions` to PER-49.
5. **Product:** should owner dismissal also be offered to org admins? This spec says no (privacy).
