# Team-scoped sessions

Who may read a session, by team. Design sees Design's sessions and Finance
sees Finance's; one person can be in several teams. Off for every workspace
until an owner or admin turns on **team sync** for it.

- **Roles** (owner, admin, member, guest) decide what a person may do.
  **Directory groups** and explicit grants decide what they may read.
- No blanket member read and no implicit admin read. An admin may narrow or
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
  whole read set: every other read is dropped. Write grants an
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
    `no_team`.
- `private`, or `workspace` (internal members).
- A guest's sessions stay private under every setting.
- Team sync off: private.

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
