# Applying a workspace's default audience at session creation: Control side (proposal)

**Status:** design only. Nothing here is implemented, mounted or enabled.
Until both halves and every race test below pass, `defaultAudienceFor` is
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

The pipeline RFC owns how the event is produced. Control relies on these
properties and treats an event without them as ineligible:

- It is derived from a final accepted per-session record with immutable
  provenance and commit time. It is never derived from an admitted marker that
  log mode can later retract, or from a `legacy_replay` admission.
- Redelivery preserves `event_id`, `source` and `accepted_at`. Reconstruction
  and replay never mint `live` provenance.
- Sessions from before the cutover are fenced by the pipeline, or arrive
  without `live` provenance.

Fields Control reads (names and types are defined by the pipeline RFC):

| Field | Control's use |
| --- | --- |
| `event_id` | Idempotency key; unique in Control |
| org, workspace, harness, canonical session id | The creation key; unique in Control; aliases resolved before the pipeline claims it |
| `accepted_at` | The authoritative commit time; Control evaluates policy as of this instant |
| `creator_user_id` | Verified uploader of that admission, or null |
| `attribution` | Only `verified` is eligible; a verified batch uploader alone does not establish sole ownership |
| `source` | Only `live` is eligible; unknown is ineligible |

There is no generation in v1. The pipeline cannot currently prove one from a
directory insert, upload nonce or origin. Any key that has ever had a fence is
permanently ineligible for a default (see Fences).

## Where the audience lives

Control does not store a session's audience. Relaygate does: the session's
mode, ACL and per-person grants as a runtime policy with a monotonically
increasing version. Version 0 means no runtime policy has ever been written.
Every change appends an immutable history row with its actor, version and an
optional content-free `reason`. Because relaygate's `sessionDefaults` are
already private (600), a manual "Private" on an untouched session can be a
no-op at relaygate and leave the version at 0. Relaygate alone therefore
cannot show that someone chose Private. Control keeps a durable per-key
ledger, and every writer checks it before calling relaygate.

```
session_audience_init
  org_id, workspace_id, harness, canonical_session_id   -- unique: the creation key
  event_id                                              -- unique, nullable
  state   'pending' | 'applying' | 'applied' | 'private'
        | 'manual' | 'suppressed' | 'unresolved'
  decision          -- the resolved audience, immutable once written
  decision_inputs   -- default setting and team snapshot as of accepted_at
  reason            -- why private, manual, suppressed or unresolved; no content
  fence_at, decided_at, attempts
```

`org_id` is part of the key. Control does not rely on workspace ids being
unique across orgs.

## Fences

A **fence** is a ledger row in `manual` or `suppressed`. It is committed in
its own transaction **before** any relaygate call. It is keyed by the
creation key, so it exists even when no event has arrived and the event id
is unknown. Aliases resolve to the canonical key before the fence is written.
A late alias merge propagates the fence to the merged key before access is
granted. A fence is terminal: no state leaves `manual` or `suppressed` for a
default.

All writers for one key are serialized on the ledger row: a row lock taken
for the state transition, never held across external I/O.

## Consuming the event

1. **Claim (transaction 1).** Look up the row by `event_id` or creation key,
   whichever exists.
   - A row with the same `event_id`: stop. Redelivery is a no-op.
   - A different `event_id` for the same key, or a fence: stop, and record
     the reason.
   - Otherwise insert `pending`.
2. **Decide (transaction 1, continued).** Check eligibility as above. Then
   resolve the default as of `accepted_at` from the history of the workspace
   setting and team membership:
   - `single_team` applies only with exactly one team; teams are never
     unioned;
   - a guest never gets `workspace`;
   - missing history means private.

   Store `decision` and `decision_inputs`, then commit. If the decision is
   private, the state is `private` and relaygate is not called. Private needs
   no remote write because `sessionDefaults` are private.
3. **Arm (transaction 2).** Re-check the fence under the row lock, set
   `applying` and commit. From here a manual writer that commits a fence
   knows a default PATCH may be in flight (see Reconciliation).
4. **Write.** PATCH relaygate with:
   - `expectedVersion: 0`, so it applies only if no runtime policy was ever
     written;
   - the workspace and the directory version;
   - `reason: "session.created.v1:<event_id>"`, which makes the write
     attributable in relaygate's history.

   The outcomes:

   | Relaygate answer | Next |
   | --- | --- |
   | 200 | Step 5 |
   | 409 version conflict | `manual`: someone else wrote first |
   | 409 `directory_stale` | Re-read the directory, re-check the fence, retry once |
   | Timeout, 5xx or lost response | Leave `applying` for recovery |

5. **Confirm (transaction 3).** Under the row lock: if the row is still
   `applying`, set it `applied`. If a fence was committed meanwhile, run
   Reconciliation.

## Recovery and lost responses

A row in `pending` or `applying` past a bound is recovered. Recovery reuses
the stored `decision` and never re-resolves it against current policy.

- **`pending`:** the decision is committed with the claim, so recovery
  continues at step 3. A crash before transaction 1 commits leaves no row; the
  pipeline's redelivery of the same event starts again at step 1.
- **`applying`:** read relaygate's access history for the session (Control's
  service principal must be in `sessionAccessAdmins`):
  - A row whose `reason` is `session.created.v1:<event_id>`: our write
    landed. Go to step 5.
  - Version still 0 and no such row: our write did not land. Re-check the
    fence and retry step 4.
  - Any other combination, or history that cannot be read: `unresolved`.

`unresolved` is a fail-closed state, never relabelled `private` on retry
exhaustion. The default is never attempted again. The row is reported to
operators until history proves which write landed. If that write was ours
and a fence exists, Reconciliation narrows it.

## Reconciliation (a fence that loses a race)

Every audience write through Control (the PATCH route, MCP, an admin
narrowing) commits a `manual` fence before its own relaygate call. If the
row was `applying`, a default PATCH may already be in flight, and
`expectedVersion` cannot stop one that relaygate has already accepted. After
the manual write, and again in step 5 or recovery, Control checks history.
If the default write landed after the manual one, Control re-issues the
manual choice with `expectedVersion` set to the default's version. A manual
Private therefore always ends private, whichever PATCH relaygate took first.

**Relaygate dependency, to verify before wiring:** that `expectedVersion: 0`
is checked in the same transaction as the write; that history rows carry
`reason` exactly; and that Control's principal can read history. If any of
these fails, wiring waits for a relaygate change. Control does not rely on
`expectedVersion` alone.

## Erasure

The two orders behave differently.

- **Erase before the event, or before `applying`:** Control commits a
  `suppressed` fence on the key, and on every alias, before erasure starts.
  Step 1 or step 3 then stops, so no grant is ever written. An event that
  arrives later for the same key stays suppressed.
- **Erase after `applying` or `applied`:** Control cannot promise that no
  write happened. It commits `suppressed`, then removes access: it PATCHes
  the session to private with no ACL or per-person grants, as part of the
  erase, and confirms the result through relaygate's history. Only then is
  the erase reported complete. A delayed default PATCH carries
  `expectedVersion: 0`, so it fails against the erase write's version and
  cannot bring access back. That holds only if relaygate keeps the session's
  version through erasure.

**Relaygate dependency:** after an erase, relaygate must not accept a PATCH
that recreates a runtime policy for that session at version 0. If relaygate
cannot fence an older in-flight write, reusing a key stays disabled, as it
is in v1. The ledger keeps ids and state only, as session-erasure.md allows.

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
| Redelivery of the original creation event | Same `event_id`, so it is a no-op; at most one relaygate write |
| Replay or reconstruction of an existing session | Never `live`, so never applied; a different `event_id` for a claimed key stops |
| Crash before the claim and decision commit | No row; redelivery of the same event decides it once, as of `accepted_at` |
| Crash, or a lost response, after relaygate accepted the PATCH | History shows the `reason`, so the row becomes `applied`; it is never written twice or marked private |
| Manual Private before the event | Fence, so no write |
| Manual Private while a default PATCH is in flight | Reconciliation leaves the session private |
| Manual Private that relaygate treats as a no-op (version stays 0) | The fence alone stops the default |
| Late alias merge | The fence propagates; no new event, no widening, no reapplied default |
| Erase before the event | `suppressed`; no write, including a delayed PATCH |
| Erase after apply | Access removed and confirmed; a delayed PATCH fails on version |
| A delayed old event for a session recreated under the same key at version 0 | The key is fenced; no default |
| Default setting or team membership changes between `accepted_at` and consume | The decision uses the `accepted_at` snapshot |
| Default setting or team history missing for `accepted_at` | Private |

## Out of scope

Reclassifying historical sessions, reusing a key after erasure, and any
deploy. Changes to relaygate's contract are out of scope unless the
relaygate dependencies above fail.
