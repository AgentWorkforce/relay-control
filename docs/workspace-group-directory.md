# Workspace group-directory source (T98 / T173)

Control owns the workspace, its human member IDs, group IDs and assignments.
The offline source is `groupDirectorySource` in `src/group-directory/store.ts`.
A trusted Control caller supplies capabilities for the workspaces its policy reader
is authorized to read. The store constructor takes an internal Control workspace
UUID. Never construct capabilities from unverified request parameters. The
`/api/v1/workspaces/{workspaceId}/directory/groups` routes (also mounted under
`/cloud`) let any current workspace member list active groups; group detail,
member lists, and all writes require a workspace owner or admin. The
[OpenAPI fragment](directory-groups-openapi.yaml) defines their contract.
Session share routes publish one snapshot to
relaygate before they add or remove one group read
(docs/sessions-read-api.md, "Share a session with a workspace group").

Names are trimmed, 1–80 characters, unique among active groups in one workspace
without case distinction. Existing unnamed groups display their ID. Group IDs
never change and are the authority sent to relaygate; names stay in Control.
Creating, assigning, removing and retiring a group advance the durable
directory version. Renaming changes Control metadata only and does not advance
the Gate directory version or alter its canonical snapshot bytes. Authority
changing admin writes immediately publish a snapshot when the read API
is configured; if publication fails, the write remains saved and the API returns
503 `directory_publish_failed`, with periodic renewal as a retry. A stale
admin publish re-reads the directory and retries once, acknowledging a newer
renewal without repeating the saved write. Other failures, including a second
stale response, still return 503. Publication failures log the HTTP operation,
status, Gate outcome/error code and failure reason, without credentials or
directory contents. Retiring a group removes its assignments and publishes it
as tombstoned. Relaygate only
gives active group gids to users, so effective session reads through that group
cease when the tombstone is applied (or when the prior lease expires). An old
session ACL entry may still name the retired gid; the session share DELETE route
can remove that inert entry. New shares cannot use a retired ID.
The unpaginated group list is available to current workspace members and
includes active groups only, ordered by
case-insensitive name then ID. An owner/admin may still GET a retired group by
ID to resolve its saved name; its detail includes `state: "tombstoned"` and an
empty `members` array. Member objects use `user_id`. The members POST accepts
either one `user_id` or a batch `user_ids`; GET returns both `members` and
`user_ids` for callers using the earlier batch contract.

## Policy contract

Embed the following object as `policy.groupDirectory` inside the existing
authenticated policy pull. The outer version and ETag remain global. Sign the
raw policy response using the existing `X-Relaycontrol-Signature` scheme.
Aliases below illustrate the opaque IDs emitted by the Control database.

```json
{"schema":"v1","workspaces":[{
  "workspaceId":"ws_fixture","directoryVersion":7,
  "issuedAt":"2026-11-28T20:00:00.000Z","validUntil":"2026-11-28T20:01:00.000Z",
  "groups":[{"groupId":"grp_founders","state":"active"}],
  "members":[
    {"userId":"usr_alice","state":"active","groupRefs":["grp_founders"]},
    {"userId":"usr_bob","state":"active","groupRefs":[]}
  ]
}]}
```

- Compare directory versions only within the same workspace. Every effective edit
  advances that workspace's durable counter, including cascaded membership removal.
  The source locks the workspace head while materializing one revision. Repeated
  reads of a current version yield identical contents and timestamps. The first read at or after age 30 seconds renews the 60-second lease and
  advances the version. Control performs that read about every 10 seconds for each enabled workspace and publishes it with the issuer secret, without an access-admin call. Each workspace renews on its own time bound. A slow workspace does not hold the others, and renewal does not read the gid map. It does not start that timer when the read API URL or secret is unset. A failed publish does not extend the lease. Earlier reads of an unchanged directory are byte-stable. Versions may skip numbers. Renewal snapshots use PostgreSQL statement and lock timeouts, and retain their per-workspace in-flight slot until the transaction ends.
- IDs are opaque. Explicit workspace enrollment requires current Control organization
  membership. Group assignment requires a member and a live group in the same
  workspace. Revoking organization membership deletes enrollment and assignments.
  Rejoining requires explicit enrollment. A guest is never a directory member, so
  never reads a session through a group: a role change to or from `guest` removes
  the person from the directory of every workspace of the organization in the
  membership transaction (a guest made a member again is re-added explicitly or by
  team sync), group writes refuse guests, and a snapshot or team sync that finds a
  guest's row deletes it first. That delete advances the version, so one version
  never has two contents. Retiring a group removes its assignments
  and publishes its ID with state `tombstoned` in subsequent snapshots. Creating another group allocates a new ID. Organization
  teams, agent aliases and display names supply no authority.
- A snapshot is usable only for its workspace and for
  `issuedAt <= now < validUntil` (60 seconds). A never-enabled workspace produces
  an unavailable error. An enabled, empty directory produces a versioned empty list.
  Treat missing or disabled members as denied, including agents acting for them.
  Reject version rollback, changed content at the same version and invalid references.
  After restoring an older database, reconcile with the consumer's durable version
  floor before publishing. A stale store cannot reset a consumer's floor.
- Relaygate owns the never-reused mapping from (workspaceId, groupId) to internal
  numeric gid. For the T99 fixture it maps grp_founders to 7101 and grants group
  read on sess_sensitive. After Alice's group removal, her next directory has
  no founders reference. Both Alice and her existing agent lose that inherited
  read when the new version is enforced. Cached older authorization must expire
  by its own deadline. Restriction writes compare expectedDirectoryVersion in
  the session's workspace. Audit both global and workspace versions.
- An outer publisher must advance its global signed version when embedding a
  changed directory, including a lease renewal. The integration must authenticate
  the reader and poll frequently enough for propagation. With a poll interval of
  at most 10 seconds, a healthy publisher has at least 20 seconds of the prior
  lease left to deliver the renewal. A missed deadline still expires that workspace.
  Synthetic tests exercise the producer and a small consumer model. Hosted
  publication, real Relaygate enforcement and the Pipeline surfaces need their
  respective integration tests.
