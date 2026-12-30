# Gated organizations

An installation can keep its direct session reader for everyone and send named
organizations through relaygate. A listed organization gets per-session access
(shared with the uploader's groups by default, otherwise private); every other organization is served
exactly as before. Off by default.

| Variable | Meaning |
|---|---|
| `SELFHOST_SESSION_GATE_ORGANIZATIONS` | Comma-separated organization UUIDs, or `*` for every organization ([below](#every-organization)). Empty: off, and the two URLs below are not read. |
| `SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS` | Only with `*`: comma-separated organization UUIDs that keep the direct reader |
| `SESSION_GATE_READ_API_URL` | relaygate's internal Sessions listener (http is allowed inside the cluster) |
| `SESSION_GATE_READ_API_PUBLIC_URL` | The gate's public History origin, a bare origin. It is also the audience of these organizations' tokens. |

The gate is called with the same `SESSION_READ_API_SECRET`. Startup refuses a
malformed id, a missing URL, a URL equal to the direct reader's, a list on an
installation whose reader is already relaygate, and a
`SELFHOST_RELAYHISTORY_AUDIENCES` that leaves out the gate's origin (it is added
when that variable is unset).

## Every organization

With `SELFHOST_SESSION_GATE_ORGANIZATIONS=*` every organization counts as listed,
including one that signs up later: its first workspace is made with team sync and
the default audience in the same transaction, its tokens are only ever minted for
the gate, and none of its sessions is readable by the whole workspace at any
point. relaygate must be ready for organizations nobody named: policy rules
without `orgIds`, `SESSIONS_CLAIM_CHECK_MINT=on`,
`RELAYGATE_SESSION_CREATED_ORGANIZATIONS=*` and, for owners,
`organizationOwnerReads.orgIds: ["*"]`.

An existing organization with sessions that relaygate has not adopted belongs in
`SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS` until they are, or they disappear for
everyone. Then take it out and restart. Compare the organizations in the database
with the exceptions right after the switch: one that signed up just before it, and
uploaded, needs adopting too.

Compare them once the last replica of the previous configuration is gone, not
before: until then someone can still sign up through it.

Control records what goes through relaygate in the installation's audit events
(`installation.session_gate`), the explicit list as well as `*` and its
exceptions. With `*` configured it refuses to start if an exception was gated
before, by `*` or by a list, and after `*` it refuses to start without it. An
organization that signed up in between is in no list, so nothing else would
notice. Taking an organization off an explicit list is still not refused, but it
stays recorded. An installation that never gated anyone records nothing.

The record is written last, just before a replica serves. A rollout whose first
replica never gets that far changes nothing: put the previous configuration back.
Once one replica has served, the previous configuration no longer starts, and its
remaining replicas run only until they restart.

**A Control image without this check does not refuse**, and leaves no record of
its list. Run one that has it, with the explicit list, before switching to `*`,
and don't go back past it. An older image given `*` doesn't start.

### Rolling back

Going back from `*` to a list sends every organization that is not on the list to
the direct reader, where every member reads all its sessions.

1. List every organization in the database except the current exceptions,
   including the ones that signed up under `*`.
2. Set `SELFHOST_SESSION_GATE_ORGANIZATIONS` to that list, clear
   `SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS`, set
   `SELFHOST_SESSION_GATE_EVERY_ENDED=true` and deploy. Leave relaygate as it is:
   its `*` settings also cover a list.
3. Wait until the last replica with `*` is gone. Then compare the organizations in
   the database with the list again: one that signed up through such a replica
   during the rollout was gated and is now on the direct reader. Add it and deploy.
   Checking earlier can miss one. If nothing had to be added, restart Control once
   anyway, with the override still set: a replica with `*` that restarted during the
   rollout recorded `*` after the list did, and only a start after it was gone makes
   the list the latest record.
4. Remove `SELFHOST_SESSION_GATE_EVERY_ENDED` and deploy again. While it is set
   nothing is checked, and every start logs a warning. Don't remove it before step
   3: if `*` is still the latest record, Control refuses to start.

After that `*` can be set again, and the list protects its organizations as before.

## What changes for a listed organization

- Dashboard, desktop and MCP reads, usage reports, read-token mints, directory
  publishes and audience writes go to the gate. Every mint carries `reader_kind`
  and the live `role`, whatever the installation's settings are.
- `GET /api/v1/capabilities` answers `session_access: true` for its people.
  `/readyz` has no organization and keeps the installation's value.
- New workspaces start with team sync on and `defaultAudience: "all_teams"`: a new
  session goes to every group its uploader is in, and stays private for owners,
  guests and anyone in no group. Without `CONTROL_ALL_TEAMS=true` it stays private.
  `SELFHOST_TEAM_SYNC_BACKFILL` considers only listed organizations and writes the
  same. An owner or admin can choose another default.
- Under `single_team`, a new session from someone in no team is private (reason
  `no_team`), not shared with the workspace. This holds for workspaces already on
  `single_team`, and for a default decided earlier but not yet sent. Someone in
  exactly one team still shares with that team, and an explicit `workspace` or
  `all_teams` works as before. It never narrows a session already shared.
- Its History origin is the gate's, even if a workspace has a stored
  `relayhistory_origin`. Introspection refuses its tokens for the direct origin.
- Direct-to-S3 uploads answer 404 `history_upload_direct_off`. An object sent
  straight to S3 never passes relaygate, so nothing would claim its session and
  nobody could read it. Desktop posts batches to the gate instead.
- There is no fallback. If the gate is unreachable, these reads fail.

`session.created` events for an organization that is not listed are accepted and
ignored: nothing there enforces an audience.

## What the deployment must provide

Control alone does not close the direct path. The gate needs its own reader and
its own ingest edge, each with the gate's origin as its audience and reachable
only from relaygate. A reader accepts any token minted for its own audience, so
one shared by both paths would serve a listed organization's token without the
gate.

The gate's public origin must also be reachable from Control itself: MCP reads use
it, not the internal URL. It must serve `/v1/delivery/batches` too, or Desktop
holds a listed organization's uploads instead of sending them.

To switch an organization on, in order:

1. Stop its direct uploads and let the upload inbox drain. Credentials already
   issued work until they expire.
2. Adopt its existing sessions in relaygate and set who may read them. An
   unadopted session is invisible, and an adopted one is private to its uploader.
3. List the organization and restart Control.
4. Revoke its remaining direct read tokens: access tokens last up to an hour,
   service tokens longer.

Removing an organization from the list sends it back to the direct reader, where
**every member of a workspace can read all its sessions again**, including ones
made private while it was gated.

Its workspaces keep team sync on, and Desktop Topics (`directReaderWorkGroups`)
answers 501 `team_scoped_sessions` for a team-synced workspace on the direct
reader. Control doesn't turn team sync off by itself, because it can't tell a
rollback from a pause. If the organization is staying on the direct reader, an
owner or admin turns it off in each workspace:

```sh
curl -sS -X PATCH "$CONTROL_URL/api/v1/workspaces/$WORKSPACE_ID/session-audience" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"teamSync": false}'
```

This retires the workspace's team groups. If the organization is listed again
later, turning team sync back on makes new ones, and sessions shared with the old
groups have to be shared again.

## Organization owners

relaygate's `organizationOwnerReads` policy (relaygate `docs/contract.md`,
"Organization owners") lets a listed organization's owners read every session in
their workspace, Private ones included. Admins and members still read only their
own and what is shared with them. It is off by default and set in relaygate, not
here. Control's part is what a mint already carries for a gated organization, the
live `role` and the `reader_kind`, and the membership route relaygate asks before
each such read.

It covers people, not agents: MCP reads (`reader_kind` `mcp`) never get it, so an
owner sees more on the dashboard than their agents do. Reads from Desktop
(`device`) get it only if the relaygate policy lists that kind.
