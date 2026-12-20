# Applying a workspace's default audience at session creation: Control side (proposal)

**Status:** design only. Nothing here is implemented, mounted or enabled.
Until both halves and all six race tests below pass, `defaultAudienceFor` is
not called by any upload path, and relaygate's `sessionDefaults` keep every
new session private (see [team-scoped-sessions.md](../team-scoped-sessions.md#defaults-for-new-sessions)).

**Companion:** the pipeline RFC, relayhistory-pipeline
`docs/design/session-created-v1.md`, owned by `layered-sessions-pipeline`. That
RFC is the single source of the `session.created.v1` schema. This document
lists only the fields Control relies on and must not redefine them.

## What Control needs from the event

A session gets the workspace default **once**, at the pipeline's first
trusted acceptance of that session. Uploads, directory rows and ownership
claims are not creation: a directory row can be rebuilt or deleted, and
`ingest_session_ownership` gains rows for existing sessions on replay or a
new origin.

Fields Control reads (names and types are defined by the pipeline RFC):

| Field | Control's use |
| --- | --- |
| `event_id` | Idempotency key; unique in Control |
| org, workspace, harness, canonical session id | The creation key; unique in Control; aliases resolved before the pipeline claims it |
| generation | Distinguishes a key reused after erasure |
| `accepted_at` | The authoritative commit time; Control evaluates policy as of this instant |
| `creator_user_id` | Verified uploader of that admission, or null |
| `attribution` | Only `verified` is eligible |
| `source` | Only `live` is eligible; unknown is ineligible |

## Where the audience lives

Control does not store a session's audience. Relaygate does: the session's
mode, ACL and per-person grants, versioned, with history. Every relaygate
session already has a policy (`sessionDefaults`), so "no audience yet" cannot
be read from relaygate. Control therefore keeps its own initialization ledger,
and makes the relaygate write conditional on the session still being at its
first version.

```
session_audience_init
  workspace_id, harness, canonical_session_id, generation   -- unique
  event_id                                                  -- unique, nullable
  outcome  'pending' | 'applied' | 'private' | 'manual' | 'suppressed'
  reason   text      -- why private or suppressed, no content
  default_setting, policy_snapshot_at, decided_at
```

## Consuming the event

One transaction per event, keyed by `event_id`.

1. **Duplicate check.** If `event_id` or the creation key and generation already have a
   row, stop. A re-delivered or retried event does nothing, whatever its outcome
   was.
2. **Insert `pending`.** This claims the key before any relaygate call.
3. **Check eligibility.** Anything below means outcome `private`, with no relaygate
   write and never a retry:
   - attribution not `verified`;
   - source not `live`;
   - `creator_user_id` null;
   - conflicting owners;
   - no workspace setting or membership history covering `accepted_at`.
4. **Resolve the default as of `accepted_at`.** Use the workspace's
   `default_audience` and `team_sync` history and the creator's team
   memberships at that instant. `single_team` applies only with exactly one
   team, and teams are never unioned. A guest never gets `workspace`. If the
   result is private, the outcome is `private`.
5. **Write to relaygate conditionally.** Read the session's access history.
   If any change has been made since its `sessionDefaults` policy, the
   outcome is `manual`. Otherwise PATCH with `expectedVersion` set to the
   version just read, plus the workspace and directory version. A 409 version conflict means someone already changed
   it: the outcome is `manual`. A 409 `directory_stale` re-reads the
   directory once and retries. Anything else leaves the row `pending` for the
   recovery sweep.
6. **Mark `applied`** only after relaygate answers 200.

A `pending` row older than a bound is retried from step 5 using the
decision stored in step 4, never re-resolved against current policy. After a
bounded number of attempts it becomes `private` with a reason.

## Manual choices win

Every audience write through Control (the PATCH route, MCP, narrowing by an
admin) upserts `session_audience_init` to `manual` in the same transaction
that issues the relaygate write. Private counts as a manual choice. A
creation event that arrives later finds the row and stops at step 1. One
that is in flight loses at step 5 on the version check. Reset stays refused
in team-scoped workspaces.

## Erasure

When Control's session erase completes, the ledger row becomes `suppressed`,
or is inserted as `suppressed` if no row existed. This blocks an event for
that key and generation whether it arrives before or after the erase. The
row keeps ids and the outcome only, as session-erasure.md allows. A reused key
needs a new generation from the pipeline; without one it stays private.

## History Control has to add

- **Workspace default:** an append-only history of `workspace_session_audience`
  changes (`team_sync`, `default_audience`, effective from).
- **Team membership:** an append-only history of `organization_team_assignments`
  and `organization_team_access_members` joins and leaves, or a versioned snapshot keyed to the directory version
  published to relaygate.

Missing history for an instant means private. Nothing is backfilled, and
sessions accepted before the history exists are private.

## Race tests (must pass before wiring)

| Race | Expected |
| --- | --- |
| Crash between pipeline commit and Control consume; crash between steps 2 and 6 | One event, recovered; at most one relaygate write; same decision |
| Manual Private while the event is in flight | Manual wins; outcome `manual` |
| Replay or reconstruction of an existing session | Not `live`, so it is never applied |
| Late alias merge | No new event, no widening, no reapplied default |
| Erasure before and after the event | `suppressed`; no relaygate write |
| Default setting or team membership changes between `accepted_at` and consume | The decision uses the `accepted_at` snapshot |

## Out of scope

Reclassifying historical sessions, any deploy, and changes to relaygate's
contract. The conditional PATCH uses existing `expectedVersion` semantics.
