# Team-scoped sessions

Who may read a session, by team. Design sees Design's sessions and Finance
sees Finance's; one person can be in several teams. **Team sync** is on for
every workspace created from now on where relaygate serves per-session
access, and off for a workspace made before it until an operator, owner or
admin turns it on, or a deployment opts in to the backfill
([Team sync is on for new workspaces](#team-sync-is-on-for-new-workspaces),
[Backfilling existing workspaces](#backfilling-existing-workspaces)).

- **Roles** (owner, admin, member, guest) decide what a person may do.
  **Directory groups** and explicit grants decide what they may read.
- No blanket member read and no implicit admin or owner read. The one
  exception is relaygate's `organizationOwnerReads` policy, off by default:
  where it lists the organization, its owners (never admins) read every
  session in their workspace
  ([gated-organizations.md](gated-organizations.md#organization-owners)).
  An admin may narrow or
  revoke a session's audience, never read or widen it. That rule is
  relaygate's (`sessionAccessNarrowers`, relaygate `docs/contract.md`).
- Guests are in no team and in no synced group. They read their own
  sessions and ones explicitly shared with them.
- Relaygate is the authority for every read. Control turns teams into
  directory groups, validates audiences before anything is sent and forwards
  the person's own read token ([sessions-read-api.md](sessions-read-api.md)).

## Teams become directory groups

With team sync on, every live organization team has one directory group in
the workspace ([workspace-group-directory.md](workspace-group-directory.md)),
plus one **internal members** group of every non-guest member.

- A team's group is created once and never reused. Archiving the team
  retires (tombstones) it, so its gid stops granting. A new team with the
  same name gets a new group, and so does a live team whose group was
  retired.
- Turning sync on (`PATCH .../session-audience`) creates the directory and
  its groups at once. Turning it off retires every synced group: sessions
  shared with a team or the workspace lose that read (fail closed), the
  groups are no longer `group_managed_by_team`, and turning sync on again
  makes new groups. Reshare sessions after turning it back on.
- Members are the team's primary members (the one current team usage
  reports, [teams.md](teams.md)) and its **extra access members**. Guests
  are never enrolled, whatever their team rows say.
- The sync runs before every directory renewal (every 10 s), so a team
  change reaches relaygate within one renewal. A sync that changes nothing
  does not advance the directory version.
- A synced group changes only through its team. Renaming, deleting or
  editing members of one through the directory routes is 409
  `group_managed_by_team`, whatever the id's letter case. Groups an
  administrator made are not touched.
- Joining a team reads its sessions, so an admin cannot add themselves as
  a primary or extra member (403 `self_team_join`); another owner or admin
  does it. Owners may. Two admins adding each other is still possible and is
  audited.
- Tables (migration 0140, expand-only): `organization_team_access_members`,
  `workspace_session_audience`, `workspace_team_directory_groups`,
  `workspace_member_directory_groups`.

## Team sync is on for new workspaces

An organization listed in `SELFHOST_SESSION_GATE_ORGANIZATIONS` differs: its new
and backfilled workspaces default to `all_teams` (the uploader's groups, otherwise
private), and `single_team` gives an uploader in no team private. See [gated-organizations.md](gated-organizations.md).

Things should just work without making a team: a new workspace's sessions
are shared with its internal members, or with the uploader's one team,
without anyone turning anything on.

- It applies where relaygate serves per-session access
  (`sessionAccessConfigured`: the session read API mints reader-kind tokens
  and `SESSION_READ_API_MCP_READS` is on). There, every product path that
  creates a workspace (`insertWorkspace`, through `ControlPlaneStore` and
  `IdentityStore`) writes an explicit `workspace_session_audience` row,
  `team_sync = true` and `default_audience = 'single_team'`, in the creating
  transaction. Its history trigger records that row as of creation, so the
  as-of decision for any session accepted in the workspace reads it.
- Without per-session access nothing reads team groups, and a direct Reader
  refuses a team-scoped workspace's work groups (501
  `team_scoped_sessions`), so a new workspace there gets no row, exactly as
  before. It does not depend on the `teams` feature: with no teams, the
  internal-members group alone gives the `single_team` default somewhere to
  share (an uploader in no team gets the whole workspace).
- What a new workspace's sessions get under `single_team` (see [Defaults for new sessions](#defaults-for-new-sessions)): an uploader in exactly one team, that team; in several,
  private; in none, the whole workspace (internal members); a guest, private.
- The directory renewal visits every enabled directory and every workspace
  with team sync on, at most `DIRECTORY_RENEW_CONCURRENCY` (4) at a time
  from a first-come queue, so renewal holds at most a few of the database
  pool's connections however many workspaces there are; a workspace still
  queued or running is not queued again. A renewal transaction on a
  connection that died silently is cut off after 30 s
  (`DIRECTORY_RENEW_HUNG_MS`): the connection is destroyed and its slot
  freed. A backlog left at a tick is logged as `[directory] renewal backlog`. A new workspace has no directory
  until its first sync, which runs at its first renewal and creates the
  directory, the internal-members group and a group per live team. Until
  then `teams` is 404 `unknown_team` and `workspace` is
  `group_directory_unavailable`.
- A workspace made before this has no row. It reads as team sync off
  (`GET .../session-audience` answers `teamSync: false`), the renewal does not
  sync it, and the as-of decision gives its sessions private
  (`no_setting_history`). Nothing is inferred from a missing row and no
  history is backfilled, so no session accepted before the switch is ever
  widened. Changing only `defaultAudience` on such a workspace writes its row
  with team sync still off. A deployment with `SELFHOST_TEAM_SYNC_BACKFILL=true`
  switches such workspaces on ([Backfilling existing workspaces](#backfilling-existing-workspaces)).
- The column default stays `false` (migration 0140) and no migration changes
  it: a row written by anything other than workspace creation, such as an
  import or a hand-written insert, must say team sync on to get it.
- Turning team sync off for a new workspace works as before: its groups are
  retired, and later sessions are private (`team_sync_off`). Its earlier
  history is not rewritten.
- What team sync on means for access changes applies to new workspaces from
  creation: raw access changes by an installation access admin
  (`sessionAccessAdmins`) can only narrow, and their resets are refused.
  Owners and narrowers are unaffected. (`self_team_join` is not a team-sync
  rule: it applies to every workspace.) Relaygate with team-scoped narrowing
  (relaygate#68) must already be deployed.

### Operators: switching on an existing workspace

Switch each existing workspace on explicitly, with a user bearer token for
that workspace held by an owner or admin of its organization (a token for
another workspace answers 404 `workspace_not_found`, a member's 403):

```sh
curl -sS -X PATCH "$CONTROL_URL/api/v1/workspaces/$WORKSPACE_ID/session-audience" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"teamSync": true}'
# {"teamSync":true,"defaultAudience":"single_team"}
```

- The PATCH writes the row (and its history at that instant) and syncs the
  directory at once; the renewal publishes it to relaygate within 10 s.
  Send `"defaultAudience"` as well to choose `private` or `workspace`
  instead of `single_team`.
- It affects only sessions accepted after the PATCH, and only when
  `SESSION_CREATED_INTAKE_ENABLED` (with `SESSION_AUDIENCE_FENCES_ENABLED`) is
  on. A session accepted before it keeps its audience: private, or whatever
  its owner set. With the intake off, a new session stays private until a
  person sets its audience.
- `GET` the same path first to see the current setting. Undo with
  `{"teamSync": false}`, which retires the synced groups (fail closed).

### Backfilling existing workspaces

`SELFHOST_TEAM_SYNC_BACKFILL=true` does the PATCH above for every workspace
that never chose, so an operator need not switch them one at a time. It is
off by default, and set per deployment: staging may turn it on while
production stays off until it is approved separately. It is not a migration.

- Only a workspace with **no** `workspace_session_audience` row (one made
  before team sync was on by default, or by an import) is switched. A
  workspace with a row is never changed: explicit `teamSync: false`, a row
  written only to change `defaultAudience` (sync still off), and explicit
  `teamSync: true` all stay as they are.
- Each switch is `setWorkspaceAudienceSettings(..., { teamSync: true })`
  written only if no row is there (`onlyIfUnset`, one `ON CONFLICT DO NOTHING`
  insert), so an owner's PATCH committed or still in flight always wins. The
  row gets `team_sync = true` and `default_audience = 'single_team'`, the same
  as a new workspace. Its history trigger records the switch at that instant,
  and the directory is then synced at once, as the PATCH does (a failed sync
  is logged; the renewal syncs every team-synced workspace anyway).
- Turning it on hides nothing. A session accepted before the switch keeps its
  as-of decision (private, `no_setting_history`) and whatever audience its
  owner set. Sessions accepted afterwards get the `single_team` default
  (with `SESSION_CREATED_INTAKE_ENABLED`): a person in exactly one team, that
  team; in several, private; in none, the whole workspace; a guest, private.
  A switched workspace also gets what team sync means for access changes
  (an installation access admin may only narrow; resets are refused).
- It runs at startup and every 10 minutes on each replica, in batches of 50
  workspaces (at most 20 batches a pass; the next pass goes on). Each batch
  is one short transaction under a non-blocking advisory lock
  (`pg_try_advisory_xact_lock`): one replica writes a batch at a time, and a
  replica that finds the lock held ends its pass. It takes the workspace rows
  `FOR KEY SHARE SKIP LOCKED`, so a workspace being deleted is skipped and a
  deleted one is gone, then the settings row; it touches no membership row,
  so it keeps the [messaging scope](messaging-scope.md) lock order. Once
  every workspace has a row, a pass is a single read.
- Each pass that switched something, and the first, logs
  `[session-audience] team-sync backfill` with `actor: "system:team-sync-backfill"`,
  `switched` (the count), `syncFailed`, `busy` and `more`. The PATCH writes no
  audit row (the history row is its record), and neither does the backfill.
- It runs only where per-session access is configured
  (`sessionAccessConfigured`, as for new workspaces). Set without it, it logs
  `[session-audience] team-sync backfill not started` and writes nothing:
  there a direct Reader refuses team-scoped workspaces.
- Turning the flag off stops further switches; it does not turn anything back
  off. Undo a workspace with the PATCH `{"teamSync": false}`, which is then a
  row the backfill never touches again.

## Audiences

`PUT /api/v1/workspaces/{workspaceId}/sessions/{sessionId}/access/audience`

```json
{ "audience": "teams", "teamIds": ["<team uuid>"], "members": ["finn@example.com"] }
```

| audience | Reads it |
|---|---|
| `private` | The owner and the owner's own agents |
| `teams` | The named teams. The caller must be in every one of them (403 `not_in_team`). |
| `workspace` | Every internal member of this workspace, never guests |

- `members` adds named people (current members, by email) to any audience.
- The mode keeps its owner digit and loses the group and other digits, so
  no policy group reads the session through its mode. The audience is the
  whole read set: every other read is dropped (except an owner's, where
  `organizationOwnerReads` is on). Write grants an
  administrator set on a person or a directory group stay as write only
  (`rw` becomes `w`), and read again only if the audience names them. Grants
  on gids outside the directory are dropped.
- The write carries this workspace and the directory version just
  published, so relaygate binds the session to this workspace. Private
  creates the workspace's empty directory head if there is none.
- `teams` and `workspace` need team sync on (409 `team_sync_off`). An
  unknown or archived team is 404 `unknown_team`.

In a team-synced workspace the older routes cannot widen around this:

- `PATCH .../access` (dashboard) and MCP `set_session_access` may only
  narrow group reads: mode group/other digits may lose bits, and each group
  entry must already be there with at least that perm. Widening is 400
  `invalid_request`.
- `POST .../access/groups` refuses a team's group (409
  `group_managed_by_team`); share with a team as an audience.
- `POST .../access/reset` and MCP `reset_session_access` are refused (400):
  the installation defaults may read wider than the audience. Set the
  audience to Private instead.
- A direct Reader (`directReaderWorkGroups`) never applies per-session
  access, so work groups answer 501 with reason `team_scoped_sessions`.

## Defaults for new sessions

`GET`/`PATCH /api/v1/workspaces/{workspaceId}/session-audience`: any member
reads, an owner or admin writes.

```json
{ "teamSync": true, "defaultAudience": "single_team" }
```

`defaultAudience` applies only when a session is created, never to one that
exists:

- `single_team` (the default), by the uploader's teams at creation:
  - exactly one: that team;
  - several: private (teams are never unioned);
  - none: the whole workspace, the same as `workspace`, so sessions are
    shared without anyone making a team. The decision records reason
    `no_team`. In a gated organization: private, with the same reason.
- `private`, or `workspace` (internal members).
- A guest's sessions stay private under every setting.
- Team sync off, or no setting recorded as of the session's acceptance (a
  workspace made before team sync was on by default): private.

`defaultAudienceFor` resolves it for a person today. Applying it at creation
is designed in [proposals/session-created-v1-control.md](proposals/session-created-v1-control.md).
Control's half is built, and stays **off** unless both flags are set:

| Env | Default | What it turns on |
| --- | --- | --- |
| `SESSION_AUDIENCE_FENCES_ENABLED` | off | The ledger. Every access write a person makes through Control commits a fence first (dashboard, MCP, audience, group share). An erase commits a revoke and reports `accessRevoke`. Recovery runs every 15 seconds. Needs `RELAYGATE_SESSION_RECOVERY_SECRET` |
| `SESSION_CREATED_INTAKE_ENABLED` | off | `POST /internal/v1/events/session-created`. Needs the fences on, `SESSION_CREATED_INTAKE_SECRET` and `RELAYGATE_SESSION_DEFAULTS_SECRET` |

Each secret (or its `_FILE`) is at least 32 bytes, and it must differ from
the others and from `SESSION_READ_API_SECRET`. The two `RELAYGATE_SESSION_*`
values must equal relaygate's secrets of the same names. Control calls
relaygate's internal listener at `SESSION_READ_API_URL`. Until the pipeline
publishes `session.created.v1`, relaygate's `sessionDefaults` (600 for an
unlisted owner gid) keep new sessions private.

Wiring it needs an authoritative first-creation transaction with an
immutable creation marker, and an idempotent audience initialization. The
pipeline's upload ownership records (`ingest_session_ownership`, the S3
ledger owners) are not that: a new origin, a replay after reset or a
backfill can add one for an existing session. Never infer that a session is
new from a missing audience or a first upload claim.

## Extra access members

`PUT`/`DELETE /api/v1/organizations/{organizationId}/teams/{teamId}/access-members/{userId}`,
`GET .../teams/{teamId}/access-members`: owners and admins, behind the
`teams` feature, with the teams routes' CSRF rules.

- Adds a person to a team for session access only. Usage keeps their one
  primary team.
- Their primary team, or a repeat: `{ "added": false }`, nothing written.
- A guest or non-member: 404 `membership_not_found`. An archived team: 409
  `team_archived`.
- Audited as `team.access_member.add` and `team.access_member.remove`.

### Opt-in directory group defaults

Owners stay private under this policy if they were owners at upload acceptance,
at decision time or at the final Control write reservation. Manual sharing is
unchanged. Members and admins remain eligible. RelayGate must independently
check current eligibility at mutation time because the remote write follows
the Control transaction.

With CONTROL_ALL_TEAMS=true an owner can select all_teams. This includes active
manual directory groups even with team sync off, plus eligible synced teams
when sync is on. The automatic workspace group is excluded. Assignments must
still exist and predate upload acceptance. Missing proof, guests, zero or
more than 64 eligible groups stay private. RelayGate must support atomic
multi-group writes and recheck membership before activation.

Migration 0181 replaces the default audience CHECK and adds assigned_at to
workspace_directory_assignments. Existing rows start at migration statement
time. A BEFORE INSERT OR UPDATE trigger stamps each new assignment with the
database clock. No earlier membership is inferred.

For rollback stop new selections and writers, reset all_teams policies to
private and drain pending events under compatible readers. Verify no current
all_teams settings remain before restoring the old three-value constraint.
Keep historical readers compatible. Retain timestamps until no consumers
remain. Removing the trigger, function and column loses assignment evidence
and needs separate authorization. Review existing session grants separately.
