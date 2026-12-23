# Flows repository and Slack provider broker

Canonical membership, connections and repository approval policy live in
relay-control. Runs, human waits and verified provider ingress live in
relayfile-control. Workers execute the published SDK journal protocol; neither
service imports the other's source or reads its database.

Deploy this producer before the relayfile-control consumer and updated Relay
worker. Apply the additive migration through the normal deployment process.
The existing `RELAYFILE_CONTROL_BROKER_SECRET` protects these HTTP seams. An
unset broker secret leaves them unavailable; it is never a worker credential.

## Repository policy

An owner or admin approves a repository with
`POST /api/v1/workspaces/{id}/integrations/{github|gitlab}/flow-repositories`
and JSON `{ "owner": "example", "repo": "project" }`. `DELETE` with the same
body removes approval. Optional `workflows: true` requires a current owner,
is GitHub-only, and is rechecked for the run actor at admission, launch and
refresh. Ordinary active workspace members may run approved repositories.

Approval pins the numeric repository ID, connection ID and authorization
revision. Reauthorization invalidates old grants even if the row ID is reused;
background token refresh does not. The installation must remain in the same
organization. Admission also verifies the requested base branch/SHA and proves
GitHub can issue the limited token, revoking that temporary preflight token.

The service-authenticated prefix `/internal/v1/flows/credentials/` adds:

| POST action | Contract |
|---|---|
| `membership` | Canonical workspace/organization/user/run identity; verifies current active membership. |
| `repository/admit` | Identity plus `repository` with host, owner, repo, baseBranch, baseSha, relayflow/ branch and optional workflows. Returns a pinned grant. |
| `repository/credential` | `{ grant, phase: "launch" \| "refresh" }`; repeats live membership, connection and provider checks. Launch verifies the base pin. |
| `repository/gitlab` | `{ grant, method, path, body?, contentType? }`; request/response bytes are base64. Project-scoped smart Git and explicitly supported same-project MR API operations only. |
| `slack` | Canonical identity plus resolve/post/lookup/human action; resolves recipients, posts/reconciles questions, and verifies a replying account is a live human against the pinned Slack team/revision. |
| `slack/workspace` | Resolves a verified ingress workspace binding and team to its canonical workspace/connection/revision. |

GitHub credentials contain only contents and pull_requests write plus implicit
metadata read, for exactly one verified numeric repository ID. Workflow writes
require the additional explicit permission. GitLab's OAuth token stays here;
workers receive only a per-run proxy capability from relayfile-control. The
GitLab.com OAuth app needs `api` scope. Its token is broker-only: generic runtime
token export and integration environment injection never return it. Smart Git
uses OAuth HTTP Basic while project REST operations use Bearer. Self-managed GitLab hosts are not yet
supported by this broker. No arbitrary URL, redirect or cross-project body
selector is forwarded.

Existing `POST .../revoke` now revokes every recorded unrevoked GitHub run
token and records a run tombstone before enumerating tokens. A mint finishing
after that tombstone is revoked and refused. Revocation records survive workspace
deletion so cleanup can retry. Retain tombstones for the lifetime of any run IDs
the installation can retry; do not remove them as ordinary expired-token cleanup.

## Slack delivery

Slack's app needs `im:write` to open approval DMs and `im:history` for DM replies
and uncertain-post reconciliation, in addition to the existing channel, user,
chat and reaction scopes. Existing installations must reauthorize added scopes
and subscribe their Events API to `message.im`, channel messages and
`reaction_added`. OAuth readiness alone does not establish event delivery.

The canonical `userId` in broker requests is the run actor's UUID. A resolved
Slack recipient's `userId` is response/delivery metadata only; callers must not
spread it over the actor identity. Posts use a durable `client_msg_id`; lookup
checks up to ten pages of 100 conversation messages, or the supplied thread's replies.
Read methods use query arguments; Slack transient codes and GitHub throttle
headers remain retryable service failures. An older, unconfirmed post remains
ambiguous for operator investigation, never automatically reposted.

Failures return fixed codes, never raw provider bodies or credentials. Provider
outages are retryable service failures; permission, tenant and binding refusals
remain distinct. `integration_bindings.active` is ingress routing state, not
credential authority.

The broker's dedicated service credential authenticates relayfile-control. Returned grants are snapshots for that trusted consumer's immutable run record, not bearer capabilities: each exchange independently checks current canonical policy and provider access. Public workers cannot submit or replace a grant, select an actor or bypass the consumer's first-launch verification.

Token cleanup records remain encrypted until GitHub accepts revocation (or reports already invalid). The periodic sweep retries terminal revocations; only confirmed-revoked ciphertext older than seven days is purged. Run revocation tombstones remain to fence delayed issuance. Slack lookup is bounded to ten pages; an unresolved question remains ambiguous and is never automatically reposted.

Cleanup storage retries transient database failures and returns a fixed retryable 503 if persistence is still unavailable. No credential is published without its tracking commit. If the database fails after a private preflight mint while GitHub revocation is also unavailable, there is no atomic transaction across those two systems: the unused credential remains private and bounded by GitHub's expiry. This implementation does not claim crash-durable cleanup across simultaneous loss of both systems.

Before reauthorizing an existing Slack installation, add `im:write` and `im:history` to any configured operator or workspace scope override. Overrides replace defaults; installations without an override can continue using the defaults.

Private rejected/preflight-token cleanup is marked independently of terminal run revocation, so a transient cleanup outage does not permanently fence an admission retry. Admission refuses a terminally revoked run ID. Sweep SQL uses a 500 ms statement timeout and 250 ms lock timeout; abort prevents new sweep queries while leaving unfinished rows for retry.
