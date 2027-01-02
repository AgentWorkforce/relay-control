# iOS Owner Inbox device authorization

Control and Cloud use the same device grant. Send the routes below relative to
the backend's API mount. Keep the verifier and returned credentials private.

## Start and approve

Generate a random RFC 7636 verifier of 43–128 unreserved ASCII characters.
Base64url-encode the SHA-256 of the verifier without padding.

```http
POST /api/v1/auth/device/start
Content-Type: application/json

{
  "client_kind": "ios_native",
  "code_challenge": "<base64url SHA-256>",
  "code_challenge_method": "S256"
}
```

An optional UUID `workspace_id` restricts which workspace the person may
approve. The start response is HTTP 201 with `device_code`, `user_code`,
`verification_uri`, `verification_uri_complete`, `expires_in` and `interval`.
Open the server's verification URL for the person to sign in and approve the
code in the browser. **Approve workspace and Owner Inbox access** discloses
that the app signs in to that workspace with ordinary device access (workspace
resolve, messaging, sessions, work groups, tasks and push registration) and may
answer questions and approve or deny Owner Inbox requests there. It discloses
the app's ability to change workspace settings when the person is a workspace
owner or admin, within the permissions of that role. It also discloses the
limits on organization-wide routes, other devices' enrollment and approval,
and access to other workspaces. The page posts `consent: "workspace_and_owner_inbox"`; only
a submission carrying it records that consent, by renaming the grant's
server-written client from `Agent Relay for iOS (Owner Inbox)` to
`Agent Relay for iOS`. A form loaded from the earlier Inbox-only page posts no
`consent` and stays Inbox-only, whichever server receives it. The page sends
`action: "approve_ios_native"` with the user code and selected workspace to the
existing device-approval endpoint. It binds the grant to that person and
workspace. This action requires a signed-in account browser. A client name
alone carries no authority.

## Exchange

```http
POST /api/v1/auth/device/token
Content-Type: application/json

{
  "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
  "device_code": "<device_code>",
  "code_verifier": "<original verifier>"
}
```

Poll at the server interval. HTTP 400 `authorization_pending` means the person
has not approved yet. `slow_down` sets a longer interval. A denied, expired or
already consumed grant cannot issue a session. A missing or incorrect verifier
returns `invalid_grant`.

Supplying `code_verifier` for an ordinary, unbound device grant also returns
`invalid_grant`, before polling state changes or token issuance. The ordinary
grant remains available for collection without an iOS verifier. A native
exchange must not silently downgrade a binding ignored by an older start writer.

A successful HTTP 200 returns `access_token`, `refresh_token`, `token_type`,
`access_token_expires_at`, `refresh_token_expires_at`, and `scope` in the
normal token shape, plus `client_kind: "ios_native"` and the approved
`workspace_id`. Use `api_url` when returned for the configured backend.
Refresh through the backend's existing token refresh route. An iOS session
keeps its proof when that same session row rotates. Moving to another
workspace requires its own authorization.

## Owner Inbox verification

Send the access token as a bearer on the v1 list, detail, prepare and confirm
routes. The server checks live membership and matches the token to the exact
session, consumed iOS grant, approving user, workspace and organization.
Prepare and confirm recheck that proof under transaction locks. A rotated or
revoked access token loses its authority and a confirmation remains bound to
the token that prepared it. Use a fresh card after refresh. The grant does not
confer Desktop-specific authority or prove an Apple-signed binary.

## Staging rollout with Desktop proof

The current branch preserves the Desktop device proof from migration `0118`.
Device starts cannot combine Desktop and iOS bindings. Token exchanges use
`desktop_code_verifier` for Desktop and `code_verifier` for iOS; supplying both
is refused without consuming the grant.

Before applying `0117`, capture a staging database backup and reconcile the
actual migration ledger with the deployed image. Do not replay or edit an
already applied migration. `0117` adds only iOS device proof and has no SQL
dependency on the separate `0116` choice-answer migration. If `0118` was
already applied, adding `0117` afterwards gives the same column definitions
with different physical column positions from a fresh, filename-ordered
database. The import verifier's catalog manifest includes those positions;
do not rebuild that reference from the live staging database to hide drift.

Migration `0121_ios_native_session_retirement.sql` repairs the persistent session
requirement from `0117` without changing that migration or its ledger checksum.
Consent and verifier completion remain persistent checks. A transition trigger
also requires a linked session with the same approving user, organization and
workspace when a row is first inserted as, or enters, native `consumed` state.
The session is locked while that binding commits. Consumed native receipts
cannot be reopened, reclassified or rebound. Clearing a link while its session
exists is refused; later session deletion may null it through the existing
foreign key while preserving the proof receipt. A retired receipt cannot be
bound to another session. The retired bearer cannot authenticate and the
consumed device code cannot mint another session.
Complete this forward migration before serving the candidate. Reconcile the
entire pending migration set, backup and approved staging scope with the operator;
authorization for one filename is not authority to apply an unknown pending batch.

Existing generic device sessions gain no Owner Inbox authority from this
deployment. The person must complete a fresh native browser consent and
PKCE exchange, then verify the workspace-scoped Inbox list/detail and
prepare/confirm routes with the new bearer.

Native exchanges issue the ordinary device scopes (`cli:auth`, `rth:read`,
`rth:sync`, `rth:acquire`) plus `owner-inbox:access`, including after refresh,
so a native session reaches the same workspace, messaging, session, work-group,
task and push routes as any device sign-in. They carry no `account` or
`desktop:workspaces` scope. A native session (any session carrying
`owner-inbox:access`) is still refused on organization-wide routes
(the organization list, memberships and other administration, fleet),
enrollment keys, device approval, and staff read grants, whatever the
person's organization role. Native credentials are bearer-only: sent as the
`agent_relay_session` cookie they are not a session, so they cannot mint a
Desktop handoff, consent to MCP OAuth, or create desktop-feed install tokens.

Only a grant approved on the current consent page (client `Agent Relay for
iOS`) is issued the device scopes. A grant approved under the earlier
Inbox-only page (which left `Agent Relay for iOS (Owner Inbox)`), and every session issued or
refreshed from one, stays `owner-inbox:access` only: generic person
authentication refuses it, and HTTP routes other than the identity endpoint
answer `403 insufficient_scope`. The person regains device access by
completing a fresh native consent.
Consent links use the configured dashboard origin; legacy routed consent links
redirect there before checking the account cookie. Collection takes the same
identity and user locks as password reset before locking the grant. Inbox
authorization locks membership before the exact live session and receipt.

`owner-inbox:access` alone grants nothing. The versioned Owner Inbox routes
admit a native bearer only through the native Inbox adapter, which rechecks the
exact live proof: the consented, S256-verified, consumed `ios_native` receipt
bound to this live session, its person, organization and approved workspace,
and the person's current membership. Ordinary device and Desktop routes that
require a Desktop-verified sign-in continue to refuse native bearers.
