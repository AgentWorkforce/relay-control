# Gated organizations

An installation can keep its direct session reader for everyone and send named
organizations through relaygate. A listed organization gets per-session access
(shared with the uploader's groups by default, otherwise private); every other organization is served
exactly as before, unless `SELFHOST_SESSION_GATE_EVERY_ENDED=true` is set
([Rolling back](#rolling-back)). Off by default.

| Variable | Meaning |
|---|---|
| `SELFHOST_SESSION_GATE_ORGANIZATIONS` | Comma-separated organization UUIDs, or `*` for every organization ([below](#every-organization)). Empty: off, and the two URLs below are not read. Refused once anyone was gated ([Ending the gate](#ending-the-gate)). |
| `SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS` | Only with `*`: comma-separated organization UUIDs that keep the direct reader |
| `SELFHOST_SESSION_GATE_EVERY_ENDED` | `true` with a list: an organization that is not on it has no history. Needed after leaving `*` ([Rolling back](#rolling-back)). `true` with `*`: accepts its exceptions. `everyone-direct` ends the gate for everyone, from `*` or from a list ([Ending the gate](#ending-the-gate)). Any other value stops startup. |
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
before, by `*` or by a list, and after `*` it refuses to start without it, unless
`SELFHOST_SESSION_GATE_EVERY_ENDED` is set. An
organization that signed up in between is in no list, so nothing else would
notice. Taking an organization off an explicit list is still not refused, but it
stays recorded. An empty or missing list is refused while any organization is
recorded, because that is also what a lost variable looks like
([Ending the gate](#ending-the-gate)). An installation that never gated anyone
records nothing and starts without a list.

The record is written last, just before a replica serves. A rollout whose first
replica never gets that far changes nothing: put the previous configuration back.
Once one replica has served with `*`, or with an exception taken out, the previous
configuration no longer starts, and its remaining replicas run only until they
restart.

**A Control image without this check does not refuse**, and leaves no record of
its list. Run one that has it, with the explicit list, before switching to `*`,
and don't go back past it. An older image given `*` doesn't start.

### Rolling back

Going back from `*` to a list never sends an organization to the direct reader,
where every member reads all its sessions. An organization that is not on the
list, such as one that signed up after the list was made, has **no session
history** until it is added or `*` returns:

- Reads, read tokens, uploads and upload credentials answer 503
  `history_unavailable`. Introspection refuses its tokens for every History
  origin, so the ingest edges refuse its uploads too.
- Desktop Topics answers the same 503 `history_unavailable`, in its own error body.
- Shepherd history that is already queued, or captured meanwhile, waits in
  Control and is checked again every five minutes. It is sent once the
  organization is back, if its chat is still authorized. Its limit of 24 hours
  keeps running: after that Control deletes it. What was captured meanwhile is for
  the gate only, so it is dropped if the organization returns as an exception.
- The rest of Control works for it. Usage shows its session numbers as
  unavailable. New workspaces still get a gated organization's defaults.

1. List every organization in the database that should keep its history,
   including the ones that signed up under `*`. A current exception that is left
   out loses its history as well, though direct read tokens it already has work
   until they expire or are revoked. One that is put on the list goes through
   relaygate, so its sessions must be adopted first.
2. Set `SELFHOST_SESSION_GATE_ORGANIZATIONS` to that list, clear
   `SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS`, set
   `SELFHOST_SESSION_GATE_EVERY_ENDED=true` and deploy. Leave relaygate as it is:
   its `*` settings also cover a list.
3. Once the last replica with `*` is gone, compare the organizations in the
   database with the list again, and add the ones that signed up in between.
4. **Keep `SELFHOST_SESSION_GATE_EVERY_ENDED=true` for as long as the list is
   used.** `*` stays the recorded state, so without the setting Control refuses to
   start. In a rolling update the old replicas keep serving. A single replica with
   the `Recreate` strategy is stopped first, so there Control is **down for
   everyone** until the setting is back. Every start with it logs a warning.

To return to `*`, set `SELFHOST_SESSION_GATE_ORGANIZATIONS=*` and remove
`SELFHOST_SESSION_GATE_EVERY_ENDED` in the same deploy. An organization that was
on the list cannot be an exception to it again.

With `*`, `true` turns off the check of the exceptions and records them afresh. An
exception accepted this way goes to the direct reader, where every member reads
all its sessions. Remove the setting as in step 2 of
[Ending the gate](#ending-the-gate): only after one more start with it.

Control 0.5.108 reads the same settings differently: it sends the unlisted
organizations to the direct reader. Don't use the setting with a list on that
version, and don't go back to it while the setting is on.

### Ending the gate

This is the same from `*` and from a list, also for an installation that only
ever used a list. Without these steps, Control refuses to start with an empty or
missing `SELFHOST_SESSION_GATE_ORGANIZATIONS` once anyone was gated.

1. Empty `SELFHOST_SESSION_GATE_ORGANIZATIONS` and
   `SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS`, set
   `SELFHOST_SESSION_GATE_EVERY_ENDED=everyone-direct` and deploy. **Every
   organization goes to the direct reader, where every member reads all its
   sessions**, and the record starts afresh.
2. Once the last replica of the earlier configuration is gone, restart Control
   once more with the setting still on. An old replica that restarted during the
   rollout has recorded its organizations again, and this clears them.
3. Remove the setting. If Control then refuses to start, an old replica was still
   there: put the setting back and repeat step 2. Control refuses `everyone-direct`
   next to a list or `*`.

An installation that emptied its list on 0.5.108 still has the old list on
record, so it needs these steps when it upgrades.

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
- Direct-to-S3 upload credentials answer 404 `history_upload_direct_off`. An object sent
  straight to S3 never passes relaygate, so nothing would claim its session and
  nobody could read it. Desktop posts batches to the gate instead.
- There is no fallback. If the gate is unreachable, these reads fail.

`session.created` events for an organization on the direct reader are accepted and
ignored: nothing there enforces an audience. With
`SELFHOST_SESSION_GATE_EVERY_ENDED=true`, an organization that is not on the list
is not on the direct reader. Its events are processed like a listed one's.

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

With `SELFHOST_SESSION_GATE_EVERY_ENDED=true`, an organization that is removed from
the list has no history ([Rolling back](#rolling-back)). Without the setting,
removing it sends it back to the direct reader, where
**every member of a workspace can read all its sessions again**, including ones
made private while it was gated. To remove the last one, see
[Ending the gate](#ending-the-gate).

On the direct reader its workspaces keep team sync on, and Desktop Topics (`directReaderWorkGroups`)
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
