# Applying a workspace's default audience at session creation: Control side (proposal)

**Status:** Control's half is built and **off by default**, behind
`SESSION_AUDIENCE_FENCES_ENABLED` and `SESSION_CREATED_INTAKE_ENABLED` (see
[team-scoped-sessions.md](../team-scoped-sessions.md#defaults-for-new-sessions)).
The race tests below are in `test/session-audience.test.ts` (PGlite, one
connection) and, for the row-lock races, in
`test/session-audience-postgres.test.ts` on real PostgreSQL with concurrent
connections (`npm run test:postgres`). Both use a model of relaygate,
compared rule by rule in
[session-audience-fakegate.md](../session-audience-fakegate.md). Until the
pipeline publishes the event and both flags are on, relaygate's
`sessionDefaults` keep every new session private.

Choices the implementation made within this design:

- **The label isn't compared in proofs.** It grants nothing, and a PATCH
  that leaves it out may clear it. A label-only change is still written,
  not fenced.
- **A refused person write is never enforced.** Its fence obligation
  closes. The one exception is a session at version 0 with a default
  already sent. There the obligation stays open with the policy read
  before the write as its target, so recovery removes only the late
  default.
- **A member's erase suppresses after ownership is proven.** The pipeline's
  owner route proves it. An operator's erase suppresses before the erase.
  `GET .../erasure` commits a missing suppression and drives an open
  revoke again.
- **Aliases.** The pipeline resolves them to the canonical id before it
  claims. Control keys only on the relaygate session id, so a fence or
  suppression covers that id. There is no alias table in v1.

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
| org, workspace, harness, canonical session id | The pipeline's creation key, aliases resolved before it claims it. Control keys on org, workspace and session id, and keeps the harness as data |
| `accepted_at` | The authoritative commit time; Control evaluates policy as of this instant |
| `creator_user_id` | Verified uploader of that admission, or null |
| `attribution` | Only `verified` is eligible; a verified batch uploader alone does not establish sole ownership |
| `source` | Only `live` is eligible; unknown is ineligible |

There is no generation in v1. The pipeline cannot currently prove one from a
directory insert, upload nonce or origin. Any key that has ever had a fence is
permanently ineligible for a default (see "Ledger, fences and obligations").

### The intake, as Control serves it

The pipeline RFC (relayhistory-pipeline `docs/design/session-created-v1.md`,
7eb0f3e) defines the wire contract. Control serves it like this:

- `POST /internal/v1/events/session-created`, one JSON object per request.
- `Idempotency-Key` must equal `event_id`.
- **Authentication.** On staging, a dedicated shared bearer secret,
  `SESSION_CREATED_INTAKE_SECRET`, compared in constant time. It's separate
  from every other Control secret. The RFC's mutual TLS with an allowlisted
  Pipeline publisher identity belongs at ingress. Once ingress enforces it,
  the bearer stays as a second check.
- **Body.**
  - `type` is the literal `session.created.v1`.
  - `event_id` is a UUID.
  - `org_id`, `workspace_id`, `harness` and `canonical_session_id` are
    nonempty strings.
  - `creator_user_id` is a string or null.
  - `attribution` is `verified` or `unknown`.
  - `source` is `live`, `replay`, `reconstruction`, `legacy_replay` or
    `unknown`.
  - `accepted_at` is an RFC 3339 UTC string. Retain the original instant in
    the decision inputs. Compare at PostgreSQL microsecond precision, dropping
    excess fractional digits so a later transition never applies early.
  - An unknown field, or a malformed one, gets a **422**. That's a
    permanent rejection, and the pipeline quarantines the event. A missing
    or mismatched `Idempotency-Key` also gets a 422, and so does
    `attribution: verified` with a null creator.
  - `attribution: unknown` with a creator is accepted but ineligible.
- **Id spaces.** `creator_user_id` is the Control user id,
  `workspace_id` is the Control workspace id, and `canonical_session_id`
  is the relaygate session id. Control checks `creator_user_id` against
  the org's members, both now and as of `accepted_at` from the role
  history, and records both results in `decision_inputs`. A creator who
  isn't a member at either instant makes the session ineligible, so it
  stays private.
- **Answers.**
  - **2xx:** once the decision is durable. For a default, that's after
    transactions 1 and 2 (claim and decide, then arm). For a private or
    ineligible decision, it's after transaction 1. A key that already has
    a fence and no event records this `event_id` with no default, and also
    gets a 2xx. An identical duplicate (same `event_id`, same body) gets
    the same 2xx. The relaygate write follows from the durable armed
    state, and a redelivery never causes a second write.
  - **401:** a missing or wrong bearer. Control expects the pipeline to
    treat it as a configuration fault, not as a rejection of the event.
    The pipeline side has to confirm this.
  - **409 `key_claimed`:** a different `event_id` for a key that already
    has one. The pipeline quarantines the event.
  - **409 `event_mismatch`:** the same `event_id` with a different body.
    The pipeline quarantines the event.
  - **503:** the intake is off (`SESSION_CREATED_INTAKE_ENABLED` isn't
    true), or the database is unavailable. The pipeline retries.

## Where the audience lives

Control does not store a session's audience. Relaygate does. These facts about
relaygate main (c8f1dfb) shape the design:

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

These are prerequisites. Wiring waits for them. All four are designed in
relaygate. Change 1 is merged, and changes 2 to 4 are in review:

- 1: `docs/design/session-access-fence.md`, merged in relaygate #74;
- 2 and 3: `session-access-defaults-writer.md` and
  `session-access-deny-only-writer.md`, relaygate #75;
- 4: `session-access-erase.md`, relaygate #75.

The routes and answers Control depends on are listed after the list.

1. **Person fence.** An owner or narrower PATCH that changes nothing is
   accepted when it names `expectedVersion` and `fence: true`. It writes a
   new version with the same effective policy and a history row attributed
   to that person. It grants nothing.
2. **Defaults writer.** A dedicated relaygate principal for Control's
   default writes. It may write only at `expectedVersion: 0`, and only one
   directory-group `r` grant at mode `<owner>00`. The session must be bound
   to the event's workspace, or unbound and claimed in exactly that
   workspace. It may read access history. A `teams` default names the
   team's synced directory group. A `workspace` default names the
   workspace's members directory group.
3. **Deny-only recovery writer.** A second dedicated principal that recovery
   uses when the person's credential is no longer available. Recovery never
   persists or replays a user token. At any `expectedVersion`, it may write
   only a policy that is a subset of the current one:
   - mode bits cleared and never set;
   - ACL entries and per-person grants removed or reduced from `rw` to `w`
     or `r`, never added or raised;
   - owner digit, gid and label unchanged.

   A same-policy write is allowed as a fence. It may read access history. It
   cannot widen anything, so a recovery replay can never grant access.
4. **Erase keeps the version.** After an erase, relaygate keeps the
   session's access row, or a tombstone with its version, so a delayed
   version-0 write fails.

Attribution in history always needs all three: the actor (the person or one
of the two Control principals), the exact `reason`, and the session id of the
key.

### The relaygate interface as built

**The person fence.** Send `PATCH /sessions/v1/sessions/<id>/access` with
`{"fence": true, "expectedVersion": n, "workspaceId": w, "reason": r}`, using
the person's own browser or device read token. It is allowed at any version,
not only 0. Control sends a fence only when `GET .../access` lists
`"features": ["fence"]`. On a gate without that, wiring stays off.

- The fence writes version + 1. A live row is copied. A session that is
  already private gets a **private marker**: `reset` and `private` are true,
  and it reads as the policy in force with group and other cleared and no
  grants. Anything else gets a reset marker.
- A private marker reads back as private even if a later operator lock
  narrows the owner digit. That includes the 400 case: a session at mode
  400 with no grants stays private after the defaults widen.

**The recovery principal** (`svc:session-recovery`). It runs on relaygate's
internal listener (`SESSIONS_PORT`), with Bearer
`RELAYGATE_SESSION_RECOVERY_SECRET`. The paths below are relative to that
listener, which serves them under `/sessions` internally. The person fence
above goes through Control's read-token transport, like every other person
call.

- `GET /internal/v1/session-access/<id>?workspace=w`, and `.../history`.
- `POST /internal/v1/session-access/<id>/narrow` with
  `{workspaceId, expectedVersion, reason, mode?, acl?, users?}`, or with
  `fence: true` and no access fields. It writes a subset of the current
  effective policy, or a same-policy fence.
- `POST /internal/v1/session-access/<id>/tombstone` with
  `{workspaceId, expectedVersion, reason}`, for an id relaygate hasn't seen.

**The defaults principal** (`svc:session-defaults`). Same listener, Bearer
`RELAYGATE_SESSION_DEFAULTS_SECRET`.

- `POST /internal/v1/session-defaults/<id>` with
  `{workspaceId, userId, expectedVersion: 0, expectedDirectoryVersion, directoryGid, reason}`.
- The `GET` and `/history` routes under `/internal/v1/session-defaults/` work
  as above. `/history` takes `?workspace=w&after=<seq>&limit=<n>`, with a
  limit of at most 1000.

**Refusals Control maps.** A refusal is
`{ok: false, error: {code, message}, detail?, currentVersion?, scope?}`.
Control keys on `error.code` together with `detail`, never on the status
alone. Two answers are configuration faults, not refusals:

- 404 `relaygate_route_not_proxied`: the writer's secret is unset, or the
  request reached the wrong listener;
- 401 `relaygate_unauthenticated`: a wrong bearer.

Control treats both as `lost`. The obligation stays open, and nothing is
read as `missing`. A 400 `relaygate_bad_request` with any detail other
than `not_a_directory_group` is a Control bug. The
obligation stays open and is reported.

From the defaults writer:

| `error.code` and `detail` | Control's reading |
| --- | --- |
| 404 `relaygate_not_found`, `missing` | Terminal: `private`, reason `not_in_gate`. Nothing is retried |
| 409 `relaygate_conflict`, `tombstoned` | Terminal: `suppressed` |
| 409 `relaygate_conflict`, `override`, `not_uploader`, `not_member`, `unscoped`, `not_untouched`; 404 `relaygate_not_found`, `other_workspace`; 400 `relaygate_bad_request`, `not_a_directory_group` | Terminal: `private`, with the detail as reason |
| 409 `relaygate_conflict`, `directory_stale` or `directory_expired` | Refused before writing. One new attempt, as in step 3 |
| 409 `relaygate_conflict` with `currentVersion` | Someone wrote first: `manual` |

From `narrow` (a fence or revoke obligation):

| `error.code` and `detail` | Control's reading |
| --- | --- |
| 409 `relaygate_conflict` with `currentVersion` | Re-read and write again at the new version |
| 403 `relaygate_denied`, `not_a_subset` | The operator policy changed between read and write. Re-read and recompute the target |
| 404 `relaygate_not_found`, `missing` | Switch to `tombstone` |
| 404 `relaygate_not_found`, `other_workspace`; 409 `relaygate_conflict`, `unscoped`, for a `revoke` | Proven, like `tombstone`'s `exists` below: no default can land for this workspace |
| 404 `relaygate_not_found`, `other_workspace`; 409 `relaygate_conflict`, `unscoped`, for a `fence` | Not retried. The obligation is marked for an administrator, as relaygate's deny-only design says |

From `tombstone`:

| `error.code` and `detail` | Control's reading |
| --- | --- |
| 409 `relaygate_conflict`, `exists`, `scope: in_workspace` | Switch to `narrow` |
| 409 `relaygate_conflict`, `exists`, `scope: other_workspace` or `unscoped` | Proven, as below: no default can land for this workspace |
| 409 `relaygate_conflict` with `currentVersion` | Re-read the tombstone version with `GET` (`{tombstone: true, version}`) and write again |

**Reasons.** Relaygate allows at most 200 characters. Each write is tagged
`"<kind>:<digest>:<revision>"`, where `<digest>` is the first 32 hex
characters of SHA-256 over the key `org|workspace|session`. The history row
names the session, so the digest is enough. A person's own reason follows
the tag after one space, cut to fit.

**Actors.** `ctl:<userId>` on a **fence** row proves the person acted,
because a fence needs their own sign-in. On any other row it proves only
"this user or one of their agents".

## Ledger, fences and obligations

Two tables with separate jobs: terminal *intent*, and outstanding remote
*work*.

```
session_audience_init            -- intent; one row per creation key
  org_id, workspace_id, canonical_session_id   -- unique
  harness                                      -- from the event, as data
  event_id                                              -- unique, nullable
  state     'pending' | 'applying' | 'applied' | 'private'
          | 'manual' | 'suppressed' | 'unresolved'
  revision  bigint   -- monotonic; +1 on every manual change and on suppression
  decision, decision_inputs, target_policy, reason, decided_at

session_audience_obligations     -- remote work not yet proven done
  key (as above), kind  'default_write' | 'fence' | 'revoke'
  revision          -- the intent revision this work is for
  target_policy     -- the policy the person asked for at that revision
  proof_policy      -- what must be read back to prove it; normally target_policy
  share_outcome     -- 'applied' | 'failed' | null; never remote proof
  last_seen_version, attempts, created_at, proven_at, superseded_at
```

- **Key:** `org_id`, `workspace_id` and `canonical_session_id`. A relaygate
  session id is unique per gate, and a manual change or an erase doesn't
  know the harness, so the harness is kept as data and isn't part of the
  key. `org_id` is part of it. There is no generation in v1. Once a key
  has had any fence, it never gets a default.
- **Fence:** a `manual` or `suppressed` intent. It is committed, together with
  a `fence` (or `revoke`) obligation, in its own transaction **before** any
  relaygate call. It exists even when no event has arrived. Aliases resolve
  to the canonical key, and a late merge copies the fence and obligation
  before access is granted. A fence is terminal.
- **Revision:** every manual change or suppression increments the intent's
  `revision`. It opens a new obligation for that revision and marks older
  open ones `superseded_at`. Every write is tagged
  `reason: "<kind>:<digest>:<revision>"`, as above. A response or a history
  row proves only the revision it carries.
- **Suppression precedence:** once the intent is `suppressed`, no manual
  change is accepted for the key. A later manual request is refused, and
  older manual obligations are superseded by the revoke.
- **Serialization:** all writers for one key take the intent row's lock
  for each state transition and re-check the revision before any I/O. The
  lock is never held across external I/O.

## Proving an obligation

Each obligation has two separate outcomes:

- **Remote proof** (`proven_at`): what relaygate holds now.
- **Share outcome** (`share_outcome`: `applied`, `failed` or null): what the
  person is told about their request.

A failed share never counts as remote proof.

An obligation is proven only when, under the row lock:

1. its `revision` still equals the intent's current `revision`;
2. a write by the actor this obligation kind allows carries this
   obligation's `reason` for the current revision, and its version is at
   least 1. The allowed actors are:

   | Obligation | Allowed actor |
   | --- | --- |
   | `default_write` | The dedicated defaults writer only |
   | `fence` | The person who made the manual change, or the deny-only writer |
   | `revoke` | The deny-only writer only |

3. relaygate's current policy, read back after that write, equals the
   obligation's `proof_policy` exactly (mode, ACL, per-person grants, gid and
   label), and its version is the one that write produced or later, with no
   later write by anyone else.

`proof_policy` is normally `target_policy`. When recovery cannot apply a
widening target (see Recovery), `proof_policy` becomes the intersection that
recovery writes, and `share_outcome` becomes `failed`. The fence stays open
until that intersection, or a same-policy version bump, is proven by the
three conditions. Until then, a lost response, a 409, or a delayed default
landing at version 0 all send recovery back to read the current policy,
recompute the intersection against it, and write again.

Two `revoke` proofs don't read back a policy:

- **Tombstone.** History is served for a tombstoned id, so the proof is the
  same as rule 2: a tombstone row by the deny-only writer carrying this
  revision's reason. The `GET` must also answer `{tombstone: true, version}`
  at that row's version or later. A tombstone can't be removed, and a
  session created later under that id refuses a default with `tombstoned`.
- **`exists` with `scope: other_workspace` or `unscoped`** (and `narrow`'s
  matching answers). No write happens. It's proven by relaygate's own rule.
  The defaults writer needs the session bound to this workspace, or unbound
  and claimed in exactly this workspace. Claims only grow, so an unscoped
  session never comes to be claimed in exactly this one. Binding needs a
  write, which moves the version past 0, so the version-0 default can't
  land afterwards either.

A superseded obligation is never proven and never retried. A late 200 for
an older revision A proves nothing about a newer revision B. B's obligation
reads the current policy and writes over A's result if they differ.

## Consuming the event

1. **Claim and decide (transaction 1).**
   - A row with the same `event_id`: stop, since redelivery is a no-op.
   - A different `event_id` for the key: stop and record why (`key_claimed`).
   - A fence with no event yet: record this `event_id` on it, with no
     default.
   - Otherwise check eligibility, then resolve the default as of
     `accepted_at` from the history of the workspace setting and team
     membership. The decision holds the creator's membership row `FOR SHARE`.
     Assignment, access-member and role changes lock this row. Intake also
     holds the workspace audience setting `FOR SHARE` before reading its history.
     Both history reads use fresh snapshots after waiting for writers. An
     invisible first setting or missing primary assignment history means private.
     During a move the assignment windows touch but the history triggers can
     record different instants. An assignment covering `accepted_at` without a
     corresponding primary history row vetoes sharing (`primary_history_gap`).
     This check can only narrow the audience. Team archival uses a separate
     lock and is outside this ordering guarantee.
     `single_team` gives the team when the uploader was in
     exactly one, private when in several (teams are never unioned), and
     `workspace` when in none, recorded with reason `no_team` (private, with the
     same reason, in a [gated organization](../gated-organizations.md)). A guest never
     gets `workspace`, and missing history means private.
   - Store `decision` and `decision_inputs`. A private decision ends here
     with state `private` and no remote write, because `sessionDefaults` are
     already private and nothing was armed.
2. **Arm (transaction 2).** Under the row lock, re-check the fence. Set
   `applying` and open a `default_write` obligation at the current
   revision, then commit.
3. **Write, once.** The defaults writer POSTs with `expectedVersion: 0`,
   the workspace, the uploader, the directory gid and version, and the
   obligation's `reason`. This write is **never retried**, except as the
   next table says.

   | Answer | Next |
   | --- | --- |
   | 200 | Step 4 |
   | 409 version conflict | Someone wrote first. The intent becomes `manual` and the obligation is superseded |
   | 409 `directory_stale` or `directory_expired` | Relaygate refused before writing, so the first attempt cannot land later. Re-check the fence and revision, publish and re-read the directory, and make one new attempt with the new `expectedDirectoryVersion` and gid. A second refusal ends `private` |
   | Timeout, 5xx or lost response | Leave the obligation open for recovery |

4. **Confirm (transaction 3).** Prove the obligation as above. If a fence
   was committed meanwhile, the obligation is already superseded, and the
   fence's obligation does the work.

## Manual choices win

Every audience write through Control (the PATCH route, MCP, an admin
narrowing):

1. **Commit first.** Under the row lock, refuse if the intent is
   `suppressed`. Otherwise increment `revision`, set `manual` and
   `target_policy`, open a `fence` obligation for that revision, supersede
   older ones, and commit.
2. **Write as the person.** PATCH with the person's own credential, at
   `expectedVersion` = the version it read. If the policy is unchanged,
   at any version, use `fence: true`.
3. **Prove or hand over.** Prove the obligation on a 200. On a 409, re-read
   once. If the revision is still current, retry as the person while their
   credential is valid in this request. Otherwise leave the obligation to
   recovery and tell the person the change is pending.

A manual Private on an untouched session therefore always advances the
remote version. Whichever of it and a delayed default commits first, the
other conflicts.

## Recovery

Recovery runs after a crash, a lost response or an expired credential. It
never acts as the person.

- **`default_write` open.**
  - History has our write: prove it.
  - Version still 0: the PATCH may still be in flight, and it is not
    retried. With no fence, the intent is `unresolved`, which means only that
    the intended default may apply late.
- **`fence` open, revision current.** Read the current policy.
  - It already equals `target_policy`: write a fence at the current version
    through the deny-only writer, so a pending version-0 default cannot
    land, then prove it.
  - `target_policy` is a subset of the current policy, for example a late
    default added a team: the deny-only writer narrows to it.
  - `target_policy` would widen the current policy, for example the
    person's share never landed: recovery cannot apply it.
    - Set `share_outcome = failed` right away, and tell the person their
      share was not applied and must be made again.
    - Separately, set `proof_policy` to the intersection of the target and
      the current policy, and write it through the deny-only writer. If the
      intersection equals the current policy, this is a same-policy fence.
    - The obligation stays open until the intersection is proven. On a 409
      or a lost response, recompute the intersection against the newly read
      policy before writing again. This covers a delayed default that lands
      at version 0 in between.

    Recovery never grants.
- **`revoke` open.** The deny-only writer clears the group and other digits
  and removes every ACL entry and per-person grant, keeping the owner digit.
  That's 600 when the owner digit is 6. On an untouched session it leaves a
  private marker. It writes at the current version, re-reading on every
  409, until the obligation is proven. If relaygate answers `missing`, it
  writes a tombstone instead.
- **Superseded obligations** are dropped without any I/O.

An `unresolved` label never stands in for remote denial. Where denial
matters, a fence or revoke obligation keeps writing through the deny-only
writer until it is proven.

## Erasure

Suppression takes precedence over every manual intent, in either order.

- **Erase before the event, or before `applying`:** commit `suppressed`, a
  new revision and a `revoke` obligation on the key and every alias before
  erasure starts. The revoke clears the group and other digits at the
  current version through the deny-only writer. If relaygate hasn't seen
  the session, it writes a tombstone. From then on no default can land.
- **Erase after `applying`, `applied` or a manual share:** the same, written
  at the current version. A manual write still in flight either lands first
  and is overwritten (the revoke's 409 forces a re-read), or lands after and
  gets a 409 against the revoke's version. The erase is reported complete
  only after the revoke obligation is proven, which needs relaygate change 4.

The ledger keeps ids and state only, as session-erasure.md allows.

## History Control has to add

- **Workspace default:** an append-only history of `workspace_session_audience`
  changes (`team_sync`, `default_audience`, effective from).
- **Organization role:** an append-only history of each person's
  `organization_memberships` role, with joins, role changes and removals,
  so that a guest or a non-member is known as of an instant.
- **Team archival:** an append-only history of each team's `archived_at`.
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
| Manual A in flight, manual B committed, then A's late 200 | A's obligation is superseded; A proves nothing; B reads the current policy and writes over A's result |
| Manual B committed, then A's late 409 or retry | A is superseded and never retries at a newer version |
| Manual share in flight, then erase (and the reverse) | Revoke takes precedence: the session ends private in both orders, and manual requests after the erase are refused |
| Crash with a fence obligation open and the person's credential expired | The deny-only writer narrows or fences; a widening target gets `share_outcome = failed` and is never granted |
| Widening target with an expired credential, the intersection write's response lost, and a delayed default landing at version 0 | The fence stays open, the intersection is recomputed against the new policy and rewritten, and it is proven only from current-revision history plus read-back |
| Late default landed, then recovery for a manual Private with an expired credential | The deny-only writer narrows to private and the obligation is proven |
| Late alias merge | The fence propagates; no new event, no widening, no reapplied default |
| Erase before the event | `suppressed`; no write, including a delayed PATCH |
| Erase after apply, or an erase whose revoke response is lost | Revoke obligation proven from history before the erase reports complete; a delayed PATCH fails on version |
| A delayed old event for a session recreated under the same key at version 0 | The key is fenced; no default |
| Default setting or team membership changes between `accepted_at` and consume | The decision uses the `accepted_at` snapshot |
| Default setting or team history missing for `accepted_at` | Private |

## Out of scope

Reclassifying historical sessions, reusing a key after erasure, and any
deploy. The four relaygate changes above are prerequisites with their own
review in relaygate.
