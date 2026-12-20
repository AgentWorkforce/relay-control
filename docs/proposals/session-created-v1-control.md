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
permanently ineligible for a default (see "Ledger, fences and obligations").

## Where the audience lives

Control does not store a session's audience. Relaygate does. These facts about
relaygate main (3e5037f) shape the design:

- `putSessionAccess` runs in one `BEGIN IMMEDIATE` transaction. It compares
  `expectedVersion` with the stored version (0 when no runtime policy
  exists), writes version + 1, and appends a history row with `actor_id`,
  `version`, before/after and `reason`. A successful write at
  `expectedVersion: 0` therefore closes the window for good: no later
  version-0 write can succeed.
- Control forwards manual changes with the acting person's own read token.
  That reaches relaygate's owner or narrower path, which **refuses a write
  that changes nothing** (403). On an untouched session, whose
  `sessionDefaults` are already private (600), a manual "Private" is exactly
  such a write. Today it leaves the version at 0, and a delayed default could
  still land.
- An empty history at version 0 proves only that no write has committed
  *yet*. A request can still be in flight, and relaygate offers no
  cancellation.

So the design has to (a) advance the remote version for every manual or
erase intent, even when the policy does not change, and (b) never treat
local state or an empty history as proof that remote access matches.

## Relaygate changes this needs

These are prerequisites. Wiring waits for them.

1. **Remote deny fence.** An owner or narrower PATCH that changes nothing
   is accepted when it names `expectedVersion` and `fence: true`. It writes a
   new version with the same effective policy and a history row attributed
   to that person. This is the only new capability, and it grants nothing.
2. **Defaults writer.** A dedicated relaygate principal for Control's
   default writes. It may PATCH only at `expectedVersion: 0`, only to the
   audiences `defaultAudienceFor` can return, on sessions bound to the event's
   workspace. It may read access history. Attribution then rests on a trusted
   actor, not on a caller-supplied `reason`.
3. **Erase keeps the version.** After an erase, relaygate must keep the
   session's access row, or a tombstone with its version, so that a delayed
   version-0 write fails.

## Ledger, fences and obligations

Two tables with separate jobs: terminal *intent*, and outstanding remote
*work*.

```
session_audience_init            -- intent; one row per creation key
  org_id, workspace_id, harness, canonical_session_id   -- unique
  event_id                                              -- unique, nullable
  state     'pending' | 'applying' | 'applied' | 'private'
          | 'manual' | 'suppressed' | 'unresolved'
  decision, decision_inputs, reason, decided_at

session_audience_obligations     -- remote work not yet proven done
  key (as above), kind  'default_write' | 'fence' | 'revoke'
  target_policy           -- for fence/revoke: the latest terminal intent
  last_seen_version, attempts, created_at, proven_at
```

- **Key:** `org_id` is part of it. There is no generation in v1. Once a key
  has had any fence, it never gets a default.
- **Fence:** a `manual` or `suppressed` intent. It is committed, together with
  a `fence` (or `revoke`) obligation, in its own transaction **before** any
  relaygate call. It exists even when no event has arrived. Aliases resolve
  to the canonical key, and a late merge copies the fence and obligation
  before access is granted. A fence is terminal.
- **Obligation:** recovery scans obligations, not intent states. An
  obligation is cleared (`proven_at`) only when relaygate's history proves the
  remote state. A later manual change updates `target_policy` on the open
  obligation; it never opens a second one.
- **Serialization:** all writers for one key take the intent row's lock for
  each state transition. The lock is never held across external I/O.

## Consuming the event

1. **Claim and decide (transaction 1).**
   - A row with the same `event_id`: stop, since redelivery is a no-op.
   - A different `event_id` for the key, or a fence: stop and record why.
   - Otherwise check eligibility, then resolve the default as of
     `accepted_at` from the history of the workspace setting and team
     membership. `single_team` applies only with exactly one team, teams are
     never unioned, a guest never gets `workspace`, and missing history means
     private.
   - Store `decision` and `decision_inputs`. A private decision ends here
     with state `private` and no remote write, because `sessionDefaults` are
     already private and nothing was armed.
2. **Arm (transaction 2).** Under the row lock, re-check the fence. Set
   `applying` and open a `default_write` obligation, then commit.
3. **Write, once.** The defaults writer PATCHes with `expectedVersion: 0`,
   the workspace and directory version, and
   `reason: "session.created.v1:<event_id>"`. This PATCH is **never
   retried**.
   - 200: go to step 4.
   - 409 version conflict: someone wrote first. The intent becomes
     `manual`, and the obligation is proven by the conflicting version.
   - 409 `directory_stale`, before relaygate wrote anything: re-check the
     fence, re-read the directory, and make one new attempt with the same
     body. Relaygate refuses this case without writing, so the first attempt
     cannot land later.
   - Anything else (timeout, 5xx, lost response): leave the obligation open
     and go to recovery.
4. **Confirm (transaction 3).** Under the row lock, if there is no fence,
   set `applied` and prove the obligation from the returned version. If a
   fence exists, the fence's own obligation now has work to do (see below).

## Recovery

Recovery reads relaygate's access history for each open obligation.
Attribution requires all three: the defaults writer as `actor_id`, the exact
`reason`, and the session id of the key.

- **`default_write` open, history has our write:** prove it. If there is no
  fence, set `applied`.
- **`default_write` open, version still 0:** the PATCH may still be in
  flight, and it is not retried. If there is no fence, the intent is
  `unresolved`, which only means the intended default may or may not apply
  later. If there is a fence, its `fence` obligation closes the window (below).
- **`fence` or `revoke` open:** write `target_policy` through the person's
  fence (relaygate change 1) at `expectedVersion` = the version last seen.
  - Success at version ≥ 1 proves the obligation, and no version-0 default
    can land after it.
  - A 409 means something landed in between, possibly the delayed default.
    Re-read history and repeat at the new version.
  - Only a confirmed write of the terminal intent proves a fence or revoke
    obligation.

An `unresolved` label never stands in for remote denial. Where denial
matters (a fence), the open obligation keeps writing until history proves
it. Where there is no fence, the worst case is that the intended default
applies late.

## Manual choices win

Every audience write through Control (the PATCH route, MCP, an admin
narrowing):

1. commits `manual` and a `fence` obligation whose target is the requested
   policy;
2. PATCHes with `expectedVersion` = the version it read. If that version is
   0 and the policy is unchanged, it uses `fence: true`;
3. proves the obligation from a 200. On a 409 or an uncertain answer,
   recovery carries it on.

A manual Private on an untouched session therefore always advances the
remote version. Whichever of it and a delayed default commits first, the
other conflicts. If the default committed first, the obligation overwrites
it.

## Erasure

- **Erase before the event, or before `applying`:** commit `suppressed` and
  a `revoke` obligation on the key and every alias before erasure starts.
  The revoke writes a private policy through the fence, at
  `expectedVersion: 0`. From then on no default can land.
- **Erase after `applying` or `applied`:** the same `revoke` obligation,
  written at the current version. The erase is reported complete only after
  history proves the private policy, which needs relaygate change 3. A delayed
  version-0 default then fails.

The ledger keeps ids and state only, as session-erasure.md allows.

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
| Crash, or a lost response, after relaygate accepted the PATCH | History shows the defaults writer, `reason` and key, so the obligation is proven; never written twice or marked private |
| Manual Private before the event | Fence, so no write |
| Manual Private while a default PATCH is in flight | The fence obligation leaves the session private |
| Manual Private on an untouched session, which relaygate would treat as a no-op | The fence write advances the version, so no later default lands |
| Default PATCH paused after arm; manual Private commits its fence; the default then lands and its response is lost | The fence obligation sees a 409 or our write in history, overwrites it to private and is proven only then |
| Uncertain default PATCH with empty history | Not retried; with a fence the obligation closes the window, without one the intent stays `unresolved` |
| Late alias merge | The fence propagates; no new event, no widening, no reapplied default |
| Erase before the event | `suppressed`; no write, including a delayed PATCH |
| Erase after apply, or an erase whose revoke response is lost | Revoke obligation proven from history before the erase reports complete; a delayed PATCH fails on version |
| A delayed old event for a session recreated under the same key at version 0 | The key is fenced; no default |
| Default setting or team membership changes between `accepted_at` and consume | The decision uses the `accepted_at` snapshot |
| Default setting or team history missing for `accepted_at` | Private |

## Out of scope

Reclassifying historical sessions, reusing a key after erasure, and any
deploy. The three relaygate changes above are prerequisites with their own
review in relaygate.
