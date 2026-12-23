# Messaging scope: who can message my agents

Each person can narrow who may message their agents, a workspace owner or admin can set a workspace default that
narrows everyone, and an owner or admin can let a guest message one person's agents. Control stores these settings
and builds the policy snapshot the Relaycast engine will enforce.

**Off by default.** Control pushes the snapshot to the engine only with `SELFHOST_MESSAGING_POLICY_SYNC=true` (see
[Sync to the engine](#sync-to-the-engine)), and the engine checks it only in a workspace whose rollout mode is `audit`
or `enforce`. Every mode is `off` until the installation operator changes it, so a workspace behaves exactly as before
whatever its people set here.

## Rules

- By default anyone in the workspace may message anyone's agents. A workspace that sets nothing keeps today's
  behaviour. Teams are never required.
- A person's own setting, "who can message my agents":
  - `everyone`: the default;
  - `teams`: people who share at least one of my organization teams;
  - `only`: only me, plus the people I name. Named people are user ids of internal (non-guest) members of the same
    organization, at most 50.
- The workspace default is `everyone` (the default) or `teams`. It can only narrow. A person's **effective scope** is
  the narrower of their own setting and the workspace default, ordered `everyone` > `teams` > `only`:

  | own setting       | default `everyone` | default `teams` |
  |-------------------|--------------------|-----------------|
  | none / `everyone` | `everyone`         | `teams`         |
  | `teams`           | `teams`            | `teams`         |
  | `only`            | `only`             | `only`          |

  `effectiveScope(own, workspaceDefault)` in `src/messaging/messaging-scope.ts` computes this.
- Always allowed, whatever the scope. The engine will enforce these; they are listed here so that the snapshot's
  consumers apply them:
  - your own agents;
  - admin to admin: people whose organization role is owner or admin (`admin: true` in the snapshot);
  - replies in a conversation that the other side started.
- Guests may message others' agents only with an explicit grant. An owner or admin grants guest G permission to message
  person P's agents. The grant is revocable and audited.
- `teams` means the person's current organization teams: their primary team (the open assignment in
  `organization_team_assignments`) plus the teams where they are an extra access member
  (`organization_team_access_members`), live teams only. See [teams.md](teams.md) and
  [team-scoped-sessions.md](team-scoped-sessions.md). A person in no team who chooses `teams` admits only the
  always-allowed senders. The settings do not require the `teams` feature to be selected.

## Precedence (for the engine)

The engine decides whether sender S, through S's agent or as S, may message an agent that belongs to person P. It
applies these rules in order:

1. **Always allowed.** These hold for guests too:
   - S is P: a person's own agents are theirs, a guest's included;
   - S and P are both `admin: true`;
   - the message is a reply inside a conversation that P's side started. This lets a guest without a grant answer
     someone who wrote to them first.
2. **A guest sender** (S has `guest: true`) is allowed only by a grant `{ guestId: S, personId: P }`. A grant applies
   whatever P's scope is, even `only` with S not named. Without a grant a guest is refused. Guests never count as
   senders for `everyone` or `teams`: "everyone" means every internal member, and guests have no teams.
3. **An internal sender** is checked against P's effective `scope`:
   - `everyone`: allowed;
   - `teams`: allowed when S's `teams` and P's `teams` share at least one id;
   - `only`: allowed when S is in P's `allow`.

**A guest's own scope**, for messages to a guest's agents: guests cannot set one, because the routes are closed to
them, and their setting is removed when they become a guest. A guest's effective scope is therefore always the
workspace default. Under `everyone`, any internal member may message a guest's agents. Under `teams`, a guest has no
teams, so only the always-allowed senders can. Other guests are refused in both cases unless rule 1 applies, since a
grant names a person who is an internal member, never a guest.

## Rollout mode

Per workspace, `mode` is `off` (the default), `audit` (the engine records what it would refuse and delivers anyway)
or `enforce` (the engine refuses). Only the installation operator, holding the bootstrap bearer, may change it.
Workspace owners and admins cannot.

## Routes

All routes are under `/api/v1/workspaces/{workspaceId}`, and also under `/cloud` with the session cookie. Errors are
`{ "error": code, "message": text }`. Shared rules:

- A person's token acts only in its own workspace. A token for another workspace or organization gets 404
  `workspace_not_found`.
- Guests get 403 `guest_forbidden` on every route.
- An unexchanged Desktop sign-in handoff gets 403 `handoff_not_exchanged`.
- A cookie write needs an allowed Origin: JSON bodies through the usual same-origin check, and the bodiless `PUT` and
  `DELETE` an allowed Origin or same-origin fetch metadata. Otherwise it gets 403 `csrf_rejected`.
- A write that changes nothing writes no row, writes no audit row and leaves the generation alone.

### `GET` / `PUT /messaging-scope/me`

Any member, owner or admin reads and sets their own setting. The bootstrap bearer gets 401.

```json
{ "scope": "only", "allow": ["<userId>"], "effectiveScope": "only", "defaultScope": "teams",
  "updatedAt": "2026-12-22T10:00:00.000Z" }
```

`PUT` takes `{ "scope": "everyone" | "teams" | "only", "allow"?: [userId] }` and answers the same document. The answer
is 400 `invalid_request` for:

- an unknown field or an unknown scope;
- `allow` that is not an array of user ids;
- a non-empty `allow` with a scope other than `only`;
- more than 50 distinct people.

`allow` is matched case-insensitively and deduplicated, and the caller's own id is dropped, because you are always on
your own list. `{ "scope": "only" }` with no one named means only me. A named id that is not a member of this
organization, or is a guest, gets 400 `invalid_allow`. Guests are given grants instead. Leaving `only` clears the list.

### `GET` / `PATCH /messaging-policy`

Any member reads it, and so does the bootstrap bearer, which is bound to no workspace. An unknown workspace is 404.

```json
{ "mode": "off", "defaultScope": "everyone", "generation": 0, "updatedAt": null }
```

`PATCH` takes `{ "defaultScope"?: "everyone" | "teams", "mode"?: "off" | "audit" | "enforce" }`, with at least one of
the two:

- `defaultScope`: a workspace owner or admin, or the bootstrap bearer. A member gets 403 `forbidden`.
- `mode`: the bootstrap bearer only. An owner or admin gets 403 `operator_only`, and a body that also sets
  `defaultScope` is refused whole.
- Anything else gets 400 `invalid_request`. That includes `defaultScope: "only"`, because the default never names
  people.

In multi tenancy, the bootstrap bearer's calls also write a `bootstrap.access` row in the workspace's organization, as
the organization routes do.

### Guest grants: `/messaging-policy/guest-grants`

Owner or admin only. A member gets 403 `forbidden` and the bootstrap bearer gets 401.

| Route | Answer |
|---|---|
| `GET /messaging-policy/guest-grants` | 200 `{ grants: [{ guestId, personId, grantedBy, createdAt }] }` |
| `PUT /messaging-policy/guest-grants/{guestId}/{personId}` | 200 `{ grant, created }`. Idempotent: an existing grant is returned with `created: false`. 400 `invalid_grant` unless `guestId` is a guest and `personId` an internal member of this organization |
| `DELETE /messaging-policy/guest-grants/{guestId}/{personId}` | 200 `{ revoked }`: true when a grant was removed |

A grant counts only while the guest is still a guest and the person is still internal. Removing either person, or
making the person a guest, deletes it. A guest made a member keeps the row, which then means nothing. It is not
listed or sent, and making them a guest again removes it.

## Audit

One `admin_audit_events` row per effective write, with the workspace and its organization. No-ops and refusals write
none.

| Action | Actor | Target |
|---|---|---|
| `messaging_scope.set` | the person | `<userId> scope=<scope> allow=<n> [<ids>]` (ids only when n > 0) |
| `messaging_policy.default_scope.set` | owner/admin or bootstrap | `<workspaceId> defaultScope=<new> was=<old>` |
| `messaging_policy.mode.set` | bootstrap | `<workspaceId> mode=<new> was=<old>` |
| `messaging_guest_grant.add`, `messaging_guest_grant.revoke` | owner/admin | `guest=<guestId> person=<personId>` |
| `messaging_policy.sync.adopt` | bootstrap | `<workspaceId>` (`POST /messaging-policy/sync/adopt`, "Sync to the engine") |

A `PATCH` that changes both fields writes both rows.

## Generation

`workspace_messaging_policy.generation` orders snapshots. It goes up in the same transaction as every change that can
alter the effective policy, and it never goes down. A workspace without a row is generation 0, and the first bump
creates the row with mode `off` and default `everyone`.

- **Settings writes** bump the workspace by exactly one, in the API's transaction. That covers a person's scope, the
  default scope and mode (one bump for a `PATCH` that changes both), and granting or revoking a guest grant.
- **Team, membership and role changes** bump every workspace of the organization, through AFTER row triggers added
  in migration 0165. The triggers fire on:
  - `organization_team_assignments`: insert, delete, and an update of `ends_at`, `team_id`, `user_id` or
    `organization_id`;
  - `organization_team_access_members`: insert and delete;
  - `organization_memberships`: insert, delete, and an update of `role` or the ids;
  - `organization_teams`: `archived_at` turning set or unset.
  - `workspaces`: `relaycast_workspace_id` changing (that workspace only).

  So the rows removed by cascade (a person's own setting and their grants) are covered too. One API action can bump
  more than once. For example, removing a member closes their team assignment and deletes the membership. Renaming a
  team, creating one or moving `starts_at` does not bump.
- On a membership delete, or a role update to guest, the person is also taken off every `allow` list in the
  organization. Someone removed and added back therefore does not regain their old places. A role update to guest
  also deletes their own setting and the grants to them, as the delete-and-insert path does through the foreign keys.
- The SQL function `bump_workspace_messaging_generations(org)` (workspaces in id order) is used by the triggers.
  `bumpMessagingGeneration(db, workspaceId)` and `bumpOrganizationMessagingGenerations(db, organizationId)` are the
  TypeScript entry points.
- Locks are taken in one order:
  1. the organization and workspace rows;
  2. membership (or team) rows;
  3. policy rows, by workspace id;
  4. scope and grant rows.

  Membership removal and demotion take the organization row `FOR UPDATE` first. Each settings write takes the
  organization and workspace rows `FOR KEY SHARE` first, the same lock its audit row's foreign key needs later, then
  holds the policy row `FOR UPDATE` before touching scope or grant rows. The membership trigger bumps before it strips
  allow lists or deletes settings and grants. Concurrent writers are therefore serialized, and a settings write never
  deadlocks with a membership change; `test/messaging-scope-postgres.test.ts` proves this on PostgreSQL.
- Binding the workspace's Relaycast id, from null to an id on first provisioning, or changing it, bumps that
  workspace too, since the snapshot carries `relaycastWorkspaceId`.
- The sync worker bumps a workspace by one when the attested agent owners (below) differ from those the engine last
  acknowledged at the current generation, and moves it past the engine's generation after a `409 stale_generation`.

## Snapshot

`messagingPolicySnapshot(db, workspaceId)` builds what Control will push to the Relaycast engine. It reads in one
repeatable-read transaction and answers null for an unknown workspace. Its shape is fixed:

```
{ workspaceId, relaycastWorkspaceId, generation, mode, defaultScope,
  people: [{ personId, scope /* effective */, allow: [personId], teams: [teamId], admin: bool, guest: bool }],
  guestGrants: [{ guestId, personId }] }
```

- `people`: every current member of the workspace's organization, guests included, sorted by id. A removed member is
  absent.
- `scope`: the effective scope (see above).
- `allow`: only for `only`. It lists the named people who are still internal members, other than the person, sorted.
  Otherwise it is `[]`.
- `teams`: the person's live team ids, primary plus extra access, sorted. It is always `[]` for guests. Ended
  assignments (`ends_at` set) and archived teams do not count.
- `admin`: the organization role is owner or admin.
- `guest`: the organization role is guest.
- `guestGrants`: live grants only, sorted by guest then person.
- `relaycastWorkspaceId`: the workspace's Relaycast id, or null when it is not bound yet.

The snapshot names people, not agents. The sync worker adds the agent owners when it pushes (below).

## Sync to the engine

`src/messaging/messaging-policy-sync.ts` pushes each workspace's policy to the Relaycast engine with
`PUT /internal/workspaces/{relaycastWorkspaceId}/messaging-policy` and the `RELAYCAST_INTERNAL_SECRET` bearer
(relaycast `docs/messaging-policy.md`, "Control contract"). The body is the snapshot without `workspaceId`, plus
`agents: [{ agentId, personId }]`. It carries `relaycastWorkspaceId`, which the engine checks against the path and
refuses with `400 workspace_mismatch` when they differ.

- **Flag.** `SELFHOST_MESSAGING_POLICY_SYNC=true` turns it on. It is off by default, and then nothing is pushed, no
  worker runs and no bookkeeping row is written. `true` without `RELAYCAST_INTERNAL_SECRET`, or any value other than
  `true` or `false`, refuses startup.
- **The push target is verified.** The internal secret reaches every workspace on the engine, and an organization
  admin chooses a workspace's Relaycast id. So before the first push to a (workspace, Relaycast id) pair, the worker
  checks the workspace's own stored Relaycast key with two calls. It pushes only if both pass, and then records the
  pair (`verified_relaycast_workspace_id`):
  - `GET /v1/workspace` must name that same id, and must not describe an observer token. Relaycast lets an
    observer token read this route and marks its answer with `observer_token_id`;
  - `GET /v1/observer-tokens/{unknown id}`, which only a full workspace key passes, must answer
    `404 observer_token_not_found`. It reads nothing.

  A key of another workspace fails with `key_mismatch`. A key the engine refuses fails with `key_rejected`, and an
  observer token with `key_rejected:observer_token` or `key_rejected:not_workspace_key`. Nothing is sent to that id.
- **One Control workspace per Relaycast workspace.** While more than one Control workspace is bound to the same
  Relaycast id (the store allows it when they share the key), none of them is synced. Each fails with
  `shared_binding`, the sync block shows `sharedBinding: true`, and nothing is pushed. Otherwise they would overwrite
  each other's policy on every pass. While the binding is shared, the engine keeps the last snapshot pushed there,
  frozen. Settings changes do not reach it, narrowings included, until only one workspace is left on that id. Then
  syncing resumes.
- **Cadence.** Every 10 seconds, and right after each settings write (a person's scope, the default scope or mode, a
  guest grant), the worker looks at every workspace with a Relaycast binding that is not backing off and not held by
  another replica. That look only reads. It takes the workspace's lease and pushes only when something is needed:
  - the generation is past the acknowledged one;
  - the attested agent owners changed;
  - the engine lost or changed what it was told (see the reconcile below).

  A team, membership or role change bumps the generation through the triggers, so it goes out on the next pass. A
  route only enqueues the workspace and never waits for the push. At most two workspaces are worked on at once.
  Every engine call has a 10-second timeout and never follows a redirect. Every read and bookkeeping write has a
  5-second statement and lock timeout.
- **Agent owners: a cheap change marker.** The agent-owner query reads seven tables. For a workspace that is
  otherwise current, each replica rebuilds it at most once a minute (`MESSAGING_POLICY_OWNERS_RECHECK_MS`). It
  compares the result's digest with the one acknowledged, and pushes only if they differ. So a new attested agent
  reaches the engine within about a minute. A settings change is pushed at once, and its push rebuilds the owners.
- **Reconcile.** Every 5 minutes (`MESSAGING_POLICY_RECONCILE_MS`) per acknowledged workspace, each replica reads
  back the engine's `GET .../messaging-policy`. A difference is logged as `messaging_policy.sync.drift`:
  - **Below the acknowledged generation** (an engine reset or restore). The worker pushes again on its own.
  - **Above it, or the same generation with another mode.** Someone else wrote that policy. The worker does not
    overwrite it. It fails with `foreign_policy` and reads the engine back on every later attempt. When the engine
    is back in step, the error clears. Otherwise the operator decides with `.../sync/adopt` (below).
- **Mode off stays off.** A workspace whose mode is `off` and that this Control never pushed to its current Relaycast
  workspace is not pushed. The engine already treats a workspace without a policy as `off`. Once per binding, the
  worker reads the engine's policy there. If the engine holds a policy that is not `off`, this Control did not write
  it, so the worker logs `messaging_policy.sync.engine_not_off` and fails with `foreign_policy` without pushing.
  After the operator adopts, the next push turns it `off` past the engine's generation. Once a workspace has been
  pushed, every later change is pushed too, `off` included, so that turning it back to `off` reaches the engine.
- **Rebind and delete.** When the last acknowledged push of a workspace was not `off`, two changes leave the former
  engine workspace a retirement (`messaging_policy_retirements`, written by migration 0166's triggers):
  - binding the workspace to another Relaycast id;
  - deleting the workspace.

  The worker pushes `{ mode: "off" }`, with no people, to that engine workspace at the acknowledged generation plus
  one, expecting the acknowledged generation (`expectedGeneration`). Then it forgets the retirement
  (`messaging_policy.sync.retired`). The change itself never waits on the engine: the route only asks the worker to
  push the retirement soon.
  Before sending, the worker marks the exact retirement as `retirement_uncertain`. A crash, lost
  response, invalid success response or server error leaves this hold in place because the engine
  may have applied the change or refused a conflicting generation. Inspect the engine and matching
  retirement after its lease expires. If the change was applied, reconcile the row without a resend.
  A lower or unknown generation on conflict can mean a restore or a different writer. The worker keeps
  the retirement with `last_error = 'generation_mismatch'` and `next_attempt_at = 'infinity'`, and logs
  `messaging_policy.sync.retirement_held`. Inspect ownership, the live generation and any new binding.
  A rebind or deletion can clear the retry time and change the queued generation, but the
  `generation_mismatch` and `retirement_uncertain` errors continue to block retirement. Only after verifying the current row,
  confirming the original policy has been restored at the expected generation and checking that the
  workspace remains unbound, clear both `last_error` and `next_attempt_at` on that exact row to retry.
  An unheld retirement stays dormant while a workspace is bound there. If the workspace leaves again
  before acknowledging a replacement policy, the worker resumes cleanup. An acknowledged replacement
  at least as new as the retired policy can drop the unheld retirement, as can an empty engine
  (generation zero, mode off), a newer generation or a missing engine workspace
  (`messaging_policy.sync.retirement_dropped`, cause `bound`, `empty`, `newer_generation` or `not_found`).
  Other failures back off as below, and a retirement is given up after 50 attempts
  (`messaging_policy.sync.retirement_given_up`). A rebound workspace starts again from "never pushed" on its new
  Relaycast id, and is verified there first.
- **Engine caps.** Before every PUT, the body is checked against the engine's caps. They are relaycast#787's
  `MESSAGING_POLICY_LIMITS` (`@relaycast/engine/gateway`, as of e2d1abec), copied here as `ENGINE_POLICY_LIMITS`
  because Control does not depend on the engine package:
  - 10,000 people;
  - 50 `allow` per person and 25,000 in all;
  - 100 `teams` per person and 25,000 in all;
  - 10,000 guest grants;
  - 50,000 agents;
  - every id, `relaycastWorkspaceId` included, 1 to 64 printable ASCII characters from `!` to `~`, without `"`
    or `\`;
  - a generation from 1 to 2^53 - 1;
  - the actors gateway's 16 MiB body.

  A snapshot over any count, size or range is not sent. The attempt fails with `over_limit:<what>` (`people`,
  `allow`, `allow_total`, `teams`, `teams_total`, `guest_grants`, `agents`, `generation`,
  `relaycast_workspace_id`, `id`, `body_bytes`) and waits the longest backoff. Nothing is ever truncated.

  Ids that break the id rule are handled by what they name:
  - **An agent id.** The agent is left unowned and the push goes on. It is counted in
    `messaging_policy.sync.pushed` as `invalid_agent_ids`.
  - **A person, team, allow or guest id.** These are Control's own uuids, so this cannot happen with valid data.
    If one ever did, the push fails with `over_limit:id`. It does not skip the person. A skipped person's agents
    would become unowned, and an unowned recipient is open to anyone. The engine keeps its last policy instead.
- **Whose policy the engine holds.** The engine accepts any higher generation, so a `409 stale_generation` alone
  cannot reveal another writer: a PUT above a foreign policy would overwrite it silently. Every push is therefore a
  compare-and-set (relaycast#802, relaycast `docs/messaging-policy.md`, "Compare-and-set (`expectedGeneration`)"):
  it carries `expectedGeneration`, and the engine applies it only if it holds exactly that generation (`0`: nothing
  stored). Otherwise it answers `409 generation_mismatch` with what it holds, and writes nothing. The worker tracks
  what it may have stored there itself:
  - **Acknowledged** (`acked_generation`, "confirmed"): the generation the engine answered `200` for on this
    Relaycast id, or `0`.
  - **Sent** (`sent_generation`, with the Relaycast id in `sent_relaycast_workspace_id`): written under the lease
    before each PUT, and never lowered while an earlier push may still be in flight. If the lease is gone the
    worker sends nothing. A definite refusal (`409`, another `3xx` or `4xx`) puts the record back; no answer (a
    timeout, a dropped connection, a `5xx`) leaves it, because the engine may hold that push.
  - **"Ours"** is the higher of the two.
  - **Right before each PUT**, the worker reads the engine's `GET .../messaging-policy`, with no caching window. A
    generation above "ours" was written by someone else: a policy on a Relaycast id never pushed from here, a write
    after this Control's last push, or a restore of Control's database. The worker does not push. It logs
    `messaging_policy.sync.foreign`, fails with `foreign_policy` and waits the longest backoff.

  **What the push expects.** `expectedGeneration` is the generation this Control knows the engine holds as its own
  write, never one it only recorded as sent:
  - **The engine holds the acknowledged generation, or less** (a reset or restore): expect exactly what it holds. A
    write that lands between the read and the PUT makes the PUT a mismatch, however its generation compares with the
    push's. If a newer send is still unacknowledged and the engine is below the acknowledged generation,
    Control cannot distinguish a reset from a lost conflict response. It records `foreign_policy:cas_race`
    and requires a fresh operator adoption before replacing the lower generation.
  - **The engine holds more than acknowledged, up to "sent"**: perhaps this Control's push whose answer was lost,
    perhaps another writer that happened to land there. Only the engine can tell. The push expects the acknowledged
    generation, which the engine no longer holds. The engine answers an identical replay (same generation, same
    body) with `200 replayed: true` before it checks `expectedGeneration`, so a retry of the lost push converges,
    and a different body fails with `foreign_policy` if the engine still holds the generation read.
    Every retry rebuilds the current policy and owners. A restore to the acknowledged generation between
    the read and the PUT can turn the retry into a new write, so replaying a cached body could reinstate
    obsolete grants. The same rule applies across restarts. A local edit after a lost answer, including
    a revocation, can therefore remain unapplied even with a single writer. Do not rely on automatic
    retries for that case. Verify the live binding, policy and outstanding change, adopt only if replacement
    is authorized, and confirm the new generation and mode before treating the change as effective.
  - **Adopted** (below): expect exactly what was read, a deliberate overwrite of that write and of nothing written
    since.

  A push is always newer than what it expects: if the workspace's generation is not, it is moved past first.

  A different mode at the acknowledged generation counts as foreign even if Control has local edits.
  An adoption is spent when the worker records its one PUT under the lease. During adoption or recovery
  from an engine reset, a conflict, uncertain response or crash after that record leaves
  `foreign_policy:cas_race` in the sync status. The winner may still be below the last acknowledgement.
  A generation mismatch reporting a lower or missing generation after an ordinary read also pauses retries.
  Inspect the live policy and binding, then adopt again only if that policy may be replaced. Automatic
  retries for that Relaycast ID stay paused across restarts until a fresh adoption. A different
  binding must pass key verification and its own policy checks before a push. Adoption requires a
  verified current binding (otherwise HTTP 409 `binding_unverified`). An active sync lease blocks
  adoption with HTTP 409 `sync_busy`. Wait for sync to finish and inspect the live policy again
  before adopting. Recording a CAS hold clears any pending adoption. Verifying a different binding
  clears the prior adoption and write evidence. Returning to the old binding then requires fresh
  verification and explicit adoption of any foreign policy.

  **On other `409 generation_mismatch` responses** the engine wrote nothing, and the sent record is put back. The worker logs
  `messaging_policy.sync.generation_mismatch` with the engine's generation and mode. If the push expected what the
  read found, someone wrote in between: the worker reads the engine again, once, and decides as above (a
  generation above "ours" is `foreign_policy`; an unchanged lost push can be replayed). A second mismatch,
  or a mismatch of a push that expected less than the read found, fails with `foreign_policy:generation_mismatch`
  and waits the longest backoff. Nothing is overwritten: that is the operator's call.

  This closes the two overwrite races of relay-control#663 on engines with relaycast#802: a writer landing between
  the read and the PUT, at a generation between "ours" and the push's own, and a sent record left too high by a
  crash or a lost answer, which used to make a foreign write at or below it count as this Control's.

  The operator decides: if the policy may be replaced, `POST /api/v1/workspaces/{id}/messaging-policy/sync/adopt`
  with the bootstrap bearer (audited as `messaging_policy.sync.adopt`) lets the next push move past it, once.
- **Answers.** `200` (applied, or `replayed: true` for an identical replay) records the acknowledged generation, mode
  and agent-owner digest. It is recorded only while the workspace is still bound to that Relaycast id. If it was
  rebound or deleted during the PUT, nothing is acknowledged. Instead, that engine workspace gets a retirement one
  above the generation just pushed (`messaging_policy.sync.rebound_during_push`). `acked_generation` only ever grows.
  `409 generation_mismatch` is handled as above. On `409 stale_generation` (an engine without compare-and-set, or a
  push not newer than the engine's) it depends on what the engine holds:
  - **At or below "ours".** This is this Control's own earlier push, for example one whose acknowledgement was lost,
    held at the same generation with another body. The worker moves the workspace's generation past it and pushes
    once more. A second `409` fails with `stale_generation` and waits for the backoff.
  - **Above "ours".** Someone wrote between the read and the PUT: `foreign_policy`, as above.

  Any other failure backs off: 10 seconds, doubling per consecutive failure up to 5 minutes.
- **Engines without compare-and-set.** An engine older than relaycast#802 validates the body strictly and refuses
  the field with `400 invalid_request`, `Unrecognized key: "expectedGeneration"`, writing nothing. The engine client
  then sends the same push once more without it, logs `messaging_policy.sync.engine_without_compare_and_set` once,
  and sends later pushes without the field, so no extra round trip is paid. It tries the field again once an hour
  (`MESSAGING_POLICY_CAS_REPROBE_MS`) and after every restart, and logs
  `messaging_policy.sync.engine_compare_and_set_available` when an upgraded engine takes it. Any other `400`,
  including one that refuses an `expectedGeneration` value, is a refusal (`rejected`), never a reason to drop the
  field. On such an engine the pre-PUT read is the only guard, so both races of #663 remain there: upgrade the
  engine before relying on the sync where anything else writes the policy. `messaging_policy.sync.pushed` says which
  kind of push it was (`compare_and_set`).
- **Older engines.** An engine older than relaycast#787 answers `404` on the route. So does a workspace whose stored
  Relaycast id is not on the engine. A failure that needs an upgrade or an operator waits the full 5 minutes at once:
  `engine_not_found`, `foreign_policy`, `key_mismatch`, `key_rejected`, `shared_binding` and `over_limit`. Each failure is logged once
  per workspace (`messaging_policy.sync.failed`) until a push succeeds (`messaging_policy.sync.recovered`). A kick does
  not bypass the backoff.
- **Replicas.** A replica holds a workspace's bookkeeping row (`lease_id`, `lease_until`, at most 60 seconds) while it
  pushes, so two Control replicas never push the same workspace at once. Every write the holder makes is guarded by
  its `lease_id`, so a replica whose lease ran out and was taken over cannot overwrite the new holder's row. The
  backoff is stored on the row, so every replica respects it. On shutdown the worker stops, waits up to 2 seconds for
  running work, and then releases any lease it still holds, so another replica takes over at once.

### Who owns an agent

The engine must never trust what an agent says about itself, so `agents` lists only agents whose owner Control
itself attests. Every source is a row Control wrote after it did one of three things for that person: registered the
agent, launched it, or had Relaycast confirm that the person's own signed-in device holds the agent's token. The
sources (`attestedAgentOwners`) are each read for the workspace and its current Relaycast workspace:

| Source | Table | Why it is Control's own fact |
|---|---|---|
| The person's human agent | `person_identities` | Control registered it for the person and holds its token |
| Hosted participants of a person | `hosted_relay_participants` with `user_id` | Control registered or recovered the agent for that person and holds its token: hosted MCP sessions, connector chats (ChatGPT, Grok, Muse, Cursor cloud runs), Amp and Replicas bindings. On gate-only installs the stored id stays the upstream Relaycast id |
| Desktop identities | `desktop_relay_identities` | The person's signed-in Desktop presented the token, and Relaycast confirmed it controls exactly that agent id. A spawned chat also had to match the person's node claim and launch receipt. Not on gate-only installs (below) |
| Launches | `relay_spawns` in state `ready` | Control launched the agent for the person, and Relaycast attributed the invocation to the person's actor and node |
| Capy and Factory bindings | `capy_bindings`, `factory_bindings` in state `bound` | Control registered the agent for the person |
| Assistant inbox | `assistant_inboxes` | Control registered the person's assistant-application inbox agent |

`factory_bindings` has no Relaycast workspace column, so its rows are read for the workspace only. After a rebind,
a bound Factory row may still name an agent on the former Relaycast workspace. Relaycast agent ids are snowflakes,
unique across workspaces, so that id names no agent on the new one and listing it has no effect.

Left out, so the agent stays unowned:

- anything an agent writes itself: its metadata (`owner_hash`, `owner_user_id`, `chat_grant_id`, relaygate's
  `metadata.relaygate.agent_id`), its name or address, and its card. `src/mcp/relay-agent-owners.ts` stays display only
  and is not used. On gate-only installs it falls back to the relaygate id an agent card carries;
- events-inbox senders (`events_shim_agent_links`). They relay untrusted webhook content, so they must not carry
  the standing of the person who linked the inbox;
- workspace agent identities (`hosted_relay_participants` with `agent_identity_id`) and Relaychief agents. They belong
  to the workspace, not to a person;
- Desktop identities on gate-only installs (`SELFHOST_RELAYGATE_PUBLIC_URL` set). The stored id is relaygate's agent
  id. Only the agent's card, which the agent can write, links it to the upstream Relaycast agent the engine sees;
- launches that are not `ready`, and bindings that are not `bound`;
- rows of another Control workspace or another Relaycast workspace, and owners who are no longer members of the
  organization. The engine refuses an owner who is not in `people`;
- an agent id that two sources give to different people: it is ambiguous. The count is logged and shown as
  `ambiguousAgents`;
- an agent id the engine's id rule refuses.

The engine treats an unowned agent by its documented rules. As a recipient it is always allowed, because it has
nobody to protect. As a sender it counts as a non-member with no teams, so only an `everyone` recipient admits it.

### Operator view

`GET /messaging-policy` (and the `PATCH` answer) carries `sync` for the bootstrap bearer and the workspace's owners and
admins, never for members:

```json
{ "sync": { "enabled": true, "relaycastWorkspaceId": "rw_…", "verifiedRelaycastWorkspaceId": "rw_…",
  "ackedGeneration": 12, "ackedMode": "audit", "lastPushAt": "…", "lastAttemptAt": "…", "lastError": null,
  "failures": 0, "nextAttemptAt": null, "ownedAgents": 7, "ambiguousAgents": 0, "adoptPending": false,
  "sharedBinding": false } }
```

`lastError` is a code, optionally followed by `:` and the engine's error code or the cap that was broken. The codes
are `engine_not_found`, `unauthorized`, `rejected`, `unavailable`, `timeout`, `unreachable`, `stale_generation`,
`foreign_policy`, `key_mismatch`, `key_rejected`, `shared_binding`, `over_limit` and `snapshot_failed`. `ownedAgents` and
`ambiguousAgents` describe the last push. Each push also logs them, with the count of refused ids, in
`messaging_policy.sync.pushed`.

### Rollout

> **Unowned recipients are open to anyone.** An agent Control cannot attest is unowned. The engine always admits it
> as a recipient, whatever its sender's scope. Agents of gate-only Desktop installs are all unowned (above), and so
> is any agent whose only owner link is its own metadata or card. Before `enforce`, check `ownedAgents` against the
> agents you expect people to own, and the engine's `messaging_policy.unowned_recipient` lines for the rest.
>
> **Events-inbox senders are unowned too.** They relay webhook content, so they never carry their creator's
> standing. As senders they count as non-members: under `enforce`, a person whose scope is `teams` or `only` hears
> from them only through the engine's reply exception.

1. Upgrade the engine to a version with relaycast#787 (relaycast#802 for compare-and-set; above), then set
   `SELFHOST_MESSAGING_POLICY_SYNC=true`. Each bound
   workspace is verified and its engine policy read once. Nothing is pushed while every mode is `off`, unless the
   engine already held a policy there that is not `off`.
2. Set one workspace to `audit` with the bootstrap bearer (`PATCH /messaging-policy {"mode":"audit"}`). Check `sync`
   until `ackedGeneration` equals `generation` and `lastError` is null. A `foreign_policy` error means the engine
   already held a policy this Control did not write. Adopt it only if nothing else writes that Relaycast workspace.
3. Watch the engine's `messaging_policy.would_deny` log lines (and `messaging_policy.unowned_recipient`) for that
   workspace. Each names the rule (`reason`) and the path (`surface`), never message content. A deny you did not
   expect means a setting to change or an agent that should be attested and is not.
4. When the audit log shows only intended denials, set `enforce`. Setting `off` again turns enforcement off within
   one push and the engine's 5-second cache.

## Storage

Migration 0166 is expand only. It holds no token or message content, and no existing row changes. It adds:

- `workspace_messaging_policy_sync`: one row per workspace the sync worker picked up. It holds:
  - the Relaycast workspace, generation, mode and agent-owner digest last acknowledged, and when;
  - the generation last sent and the Relaycast workspace it went to, written before each PUT (the in-memory memo
    holds timestamps only, and retries rebuild the body from the current snapshot);
  - the Relaycast workspace the stored key was verified for, and the one whose engine policy was checked while off;
  - the operator's one-time adopt flag and the last push's owned and ambiguous agent counts;
  - the last attempt, the last error code, consecutive failures and the backoff;
  - the replica lease (`lease_id`, `lease_until`).
- `messaging_policy_retirements`: engine workspaces to be told `off` after a rebind or a deletion. Its rows are
  written by two triggers: `AFTER UPDATE OF relaycast_workspace_id ON workspaces`, and `AFTER DELETE ON
  workspace_messaging_policy_sync` (which a workspace deletion cascades to).
- no index on an existing table. The migration runner applies every migration in one transaction, so it cannot
  build an index `CONCURRENTLY`. The agent-owner query is already served by each source's workspace-leading index
  (`relay_spawns_workspace` on `relay_spawns (workspace_id, created_at)`).

Migration 0165 adds three tables, the bump function and the triggers above. It is expand only, and no existing row changes:

- `workspace_messaging_policy` (`workspace_id` primary key, `mode`, `default_scope`, `generation` bigint,
  `updated_at`);
- `workspace_messaging_scopes` (`workspace_id`, `organization_id`, `user_id`, `scope`, `allow_user_ids` uuid[] of at
  most 50, which must be empty unless the scope is `only`, `updated_at`). The row is deleted with the membership,
  including a demotion to guest, and with the workspace;
- `workspace_messaging_guest_grants` (`workspace_id`, `organization_id`, `guest_user_id`, `person_user_id`,
  `granted_by_user_id`, `created_at`). The row is deleted with either membership and with the workspace.
