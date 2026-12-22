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
(relaycast `docs/messaging-policy.md`, "Control contract"). The body is the snapshot without `workspaceId` and
`relaycastWorkspaceId`, plus `agents: [{ agentId, personId }]`.

- **Flag.** `SELFHOST_MESSAGING_POLICY_SYNC=true` turns it on. It is off by default, and then nothing is pushed, no
  worker runs and no bookkeeping row is written. `true` without `RELAYCAST_INTERNAL_SECRET`, or any value other than
  `true` or `false`, refuses startup.
- **Cadence.** Every 10 seconds, and right after each settings write (a person's scope, the default scope or mode, a
  guest grant), the worker checks every workspace with a Relaycast binding that the engine should hold a policy
  for. It pushes when the workspace's generation is past the acknowledged one or when its attested agent owners
  changed. A team, membership or role change bumps the generation through the triggers, so it goes out on the next
  pass. A route only enqueues the workspace and never waits for the push. At most two workspaces are pushed at once,
  every engine call has a 10-second timeout, and every read has a 5-second statement and lock timeout.
- **Mode off stays off.** A workspace whose mode is `off` and that this Control never pushed to its current Relaycast
  workspace is not pushed at all: the engine already treats a workspace without a policy as `off`. Once a workspace
  has been pushed, every later change is pushed too, `off` included, so that turning it back to `off` reaches the
  engine. Binding a workspace to another Relaycast workspace starts again from "never pushed".
- **Answers.** `200` (applied, or `replayed: true` for an identical replay) records the acknowledged generation, mode
  and agent-owner digest. On `409 stale_generation` the worker reads the engine's
  `GET .../messaging-policy`, moves the workspace's generation past the engine's, and pushes once more. This happens
  when the engine holds a newer generation, for example after Control's database was restored, or the same generation
  with another body. Any other failure backs off: 10 seconds, doubling per consecutive failure up to 5 minutes.
- **Older engines.** An engine older than relaycast#787 answers `404` on the route. So does a workspace whose stored
  Relaycast id is not the engine's, for example one bound by API key only, whose id defaulted to Control's. Either
  way the workspace waits the full 5 minutes before the next attempt, and the failure is logged once per workspace
  (`messaging_policy.sync.failed`) until a push succeeds (`messaging_policy.sync.recovered`). A kick does not
  bypass the backoff.
- **Replicas.** A replica holds a workspace's bookkeeping row (`lease_until`, at most 60 seconds) while it pushes, so
  two Control replicas never push the same workspace at once. The backoff is stored on the row, so every replica
  respects it.

### Who owns an agent

The engine must never trust what an agent says about itself, so `agents` lists only agents whose owner Control
itself attests. Every source is a row Control wrote after it registered the agent for that person, launched it for
them, or had Relaycast confirm that the person's own signed-in device holds the agent's token. The sources
(`attestedAgentOwners`), each on the workspace's current Relaycast workspace:

| Source | Table | Why it is Control's own fact |
|---|---|---|
| The person's human agent | `person_identities` | Control registered it for the person and holds its token |
| Hosted participants of a person | `hosted_relay_participants` with `user_id` | Control registered or recovered the agent for that person and holds its token: hosted MCP sessions, connector chats (ChatGPT, Grok, Muse, Cursor cloud runs), Amp and Replicas bindings. On gate-only installs the stored id stays the upstream Relaycast id |
| Desktop identities | `desktop_relay_identities` | The person's signed-in Desktop presented the token, and Relaycast confirmed it controls exactly that agent id. A spawned chat also had to match the person's node claim and launch receipt. Not on gate-only installs (below) |
| Launches | `relay_spawns` in state `ready` | Control launched the agent for the person, and Relaycast attributed the invocation to the person's actor and node |
| Capy and Factory bindings | `capy_bindings`, `factory_bindings` in state `bound` | Control registered the agent for the person |
| Assistant inbox | `assistant_inboxes` | Control registered the person's assistant-application inbox agent |
| Events inbox senders | `events_shim_agent_links` | Control registered the sender of an inbox the person linked to one of their own bound agents |

Left out, so the agent stays unowned:

- anything an agent writes itself: its metadata (`owner_hash`, `owner_user_id`, `chat_grant_id`, relaygate's
  `metadata.relaygate.agent_id`), its name or address, and its card. `src/mcp/relay-agent-owners.ts` stays display only
  and is not used. It falls back to the relaygate id an agent card carries on gate-only installs;
- workspace agent identities (`hosted_relay_participants` with `agent_identity_id`) and Relaychief agents. They belong
  to the workspace, not to a person;
- Desktop identities on gate-only installs (`SELFHOST_RELAYGATE_PUBLIC_URL` set). The stored id is relaygate's agent
  id. Only the agent's card, which the agent can write, links it to the upstream Relaycast agent the engine sees;
- launches that are not `ready`, and bindings that are not `bound`;
- rows of another Relaycast workspace, and owners who are no longer members of the organization. The engine refuses
  an owner who is not in `people`;
- an agent id that two sources give to different people: it is ambiguous.

The engine treats an unowned agent by its documented rules. As a recipient it is always allowed, because it has
nobody to protect. As a sender it counts as a non-member with no teams, so only an `everyone` recipient admits it.

### Operator view

`GET /messaging-policy` (and the `PATCH` answer) carries `sync` for the bootstrap bearer and the workspace's owners and
admins, never for members:

```json
{ "sync": { "enabled": true, "relaycastWorkspaceId": "rw_…", "ackedGeneration": 12, "ackedMode": "audit",
  "lastPushAt": "…", "lastAttemptAt": "…", "lastError": null, "failures": 0, "nextAttemptAt": null } }
```

`lastError` is a code (`engine_not_found`, `unauthorized`, `rejected`, `unavailable`, `timeout`, `unreachable`,
`stale_generation`, `snapshot_failed`), optionally followed by `:` and the engine's error code.

### Rollout

1. Upgrade the engine to a version with relaycast#787, then set `SELFHOST_MESSAGING_POLICY_SYNC=true`. Nothing is
   pushed while every mode is `off`.
2. Set one workspace to `audit` with the bootstrap bearer (`PATCH /messaging-policy {"mode":"audit"}`). Check `sync`
   until `ackedGeneration` equals `generation` and `lastError` is null.
3. Watch the engine's `messaging_policy.would_deny` log lines (and `messaging_policy.unowned_recipient`) for that
   workspace. Each names the rule (`reason`) and the path (`surface`), never message content. A deny you did not
   expect means a setting to change or an agent that should be attested and is not.
4. When the audit log shows only intended denials, set `enforce`. Setting `off` again turns enforcement off within
   one push and the engine's 5-second cache.

## Storage

Migration 0166 adds `workspace_messaging_policy_sync`, one row per workspace the sync worker picked up: the Relaycast
workspace, generation, mode and agent-owner digest last acknowledged and when, the last attempt, the last error code,
consecutive failures, the backoff and the replica lease. It holds no token or message content and is expand only.

Migration 0165 adds three tables, the bump function and the triggers above. It is expand only, and no existing row changes:

- `workspace_messaging_policy` (`workspace_id` primary key, `mode`, `default_scope`, `generation` bigint,
  `updated_at`);
- `workspace_messaging_scopes` (`workspace_id`, `organization_id`, `user_id`, `scope`, `allow_user_ids` uuid[] of at
  most 50, which must be empty unless the scope is `only`, `updated_at`). The row is deleted with the membership,
  including a demotion to guest, and with the workspace;
- `workspace_messaging_guest_grants` (`workspace_id`, `organization_id`, `guest_user_id`, `person_user_id`,
  `granted_by_user_id`, `created_at`). The row is deleted with either membership and with the workspace.
