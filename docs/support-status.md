# Support status

`GET /api/v1/support/workspace-status` tells our support staff what one
customer workspace's Agent Relay Desktop machines last reported: version,
platform, when each was last seen and whether it is still signed in. It holds
no session content.

## Credential

A support status grant (`sh_ss_`), sent as `Authorization: Bearer`. Nothing
else is accepted: not a cookie, a person's sign-in or a staff read grant. The
grant works on this one route. It can't read sessions, reach an MCP facade,
pass introspection or mint anything.

Who may mint one, from which sign-ins, the lifetime (1 to 365 days, default
90), the once-shown token and the mint limit are those of
[staff read grants](staff-read-grants.md); the two kinds share the limit of 10
mints per person per hour. The staff rule is re-read on every use.

- `GET` and `POST /api/v1/workspaces/{workspaceId}/support-status-grants`
- `DELETE /api/v1/workspaces/{workspaceId}/support-status-grants/{grantId}`

Give each agent and customer a grant of its own. The workspace comes only from
the grant, so the route takes no parameters.

## Response

```json
{
  "as_of": "2026-12-30T20:00:00.000Z",
  "machines": [{
    "ref": "3f9c0a1b7d2e", "platform": "macos", "client_version": "2026.12.26",
    "last_seen_at": "2026-12-30T19:55:00.000Z", "sign_in": "active"
  }],
  "truncated": false
}
```

Machines come most recently seen first, at most 200, from the same sign-ins as
the [fleet view](fleet.md), but only this workspace's. Revoked and expired
ones are listed for 30 days.

- `ref` tells machines apart between reads. It isn't an id anywhere else, and
  changes when the machine signs in again.
- `last_seen_at` is when Desktop last checked in with Control (written at most
  every 10 minutes), else its last token refresh or its sign-in. **A recent time
  doesn't show that the machine's agents are running or reachable.**
- `platform` and `client_version` are null for clients that don't report them.
- `sign_in`: `active`, `expired` or `revoked`.

It leaves out names, emails, host names, and organization, workspace, user and
session ids. At most 30 reads a minute per grant.

## Audit

In the customer workspace's audit log, actor the staff person:
`support_status_grant.minted`, `support_status_grant.revoked`, and
`support_status.viewed` for every read, naming the grant.

## Storage

Table `support_status_grants` (migration 0183), shaped like
`staff_read_grants` and separate from it, so that a Control version older than
this one can't take a status grant for one that reads sessions.
