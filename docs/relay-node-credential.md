# Relay node credential

A relay node host (an `agent-relay-node` machine that runs agents for a
workspace) needs a few Relaycast workspace-level calls: read the workspace,
list and read nodes and agents, and enroll itself as a node. Handing the host
the workspace's Relaycast key (`rk_`) for that is too much: every agent the
node spawns runs under the same user and can read the key, and the key can do
anything in the workspace.

Instead the node holds a **relay-node workspace API token**: an `sh_wk_` token
of purpose `relay-node`, bound to one node name, accepted only by a small
broker in relay-control. The broker calls Relaycast with the stored workspace
key, which never leaves relay-control.

## Token

- Purpose `relay-node`. Scopes are fixed: `relay:workspace:read`,
  `relay:nodes:read`, `relay:nodes:enroll`, `relay:agents:read`.
- `nodeName` is required and follows the node id pattern
  (`[A-Za-z0-9._:-]`, 1-200). The broker only enrolls that name.
- Expires after `expiryDays` (1-365, default 90). It can never be
  non-expiring: `neverExpires`, `aud`, `agent_name`, `scope` and `scopes` are
  a 400.
- Several non-revoked tokens may share one `nodeName`, so rotation does not
  need a gap.
- Accepted **only** under `/relay-node/v1`. Every other route that takes a
  workspace API token (the runtime read contract, `/resolve`, and so on)
  treats it as no credential (401), and token introspection answers
  `active: false, reason: "wrong-kind"`.

### Mint, rotate, revoke

A workspace owner or admin uses the ordinary workspace API token routes with
their own user token (also served at `/cloud/api/v1`):

```
POST /api/v1/workspaces/{id}/deployment-api-tokens
{"label": "node build-01", "purpose": "relay-node", "nodeName": "build-01", "expiryDays": 90}
```

The `sh_wk_` value is in the answer once and is stored only as a SHA-256 hash.
Records in `GET .../deployment-api-tokens` carry `nodeName` (and the same value
in `agent_name`). The admin audit trail records each mint and revoke with the
target `<token id> (relay-node: <nodeName>)`.

To rotate: mint a successor for the same `nodeName`, place it on the node,
restart the node, then `DELETE .../deployment-api-tokens/{oldTokenId}`.
Revocation takes effect on the next broker request, and ends an open node
socket within about 30 seconds (close code 1008), or at the first check that
succeeds if the database is failing.

On a gate-only install a member's signed-in Agent Relay Desktop can also mint
its own relay-node token, with no admin step: see
[Member self-mint](#member-self-mint).

### Placing it on the node

Treat the token like any other secret:

- Deliver it through the host's secret store (or the operator's provisioning
  system), and have a privileged start step write the node's
  `workspaces.json` readable only by the node's service account.
- Never put it in an environment variable, a command line, or a file that
  spawned agents can read.

The node's workspace entry:

```json
{"key": "sh_wk_...", "base_url": "<relaycast origin>", "control_url": "<relay-control origin>"}
```

## Broker routes

All under `/relay-node/v1`, with `Authorization: Bearer <relay-node token>`.
Not served through the `/cloud` alias.

| Route | Relaycast call | Notes |
| --- | --- | --- |
| `GET /workspace` | `GET /v1/workspace` | Answers only `{"ok": true, "data": {"id", "name"}}` |
| `GET /nodes` | `GET /v1/nodes` | Forwards only the `status`, `limit` and `cursor` query keys |
| `GET /nodes/{name}` | `GET /v1/nodes/{name}` | |
| `POST /nodes` | `POST /v1/nodes` | Body `name` must equal the token's `nodeName`; forwards the body unchanged with `Content-Type`, `Idempotency-Key` and `X-Relaycast-Node-Token` |
| `GET /agents` | `GET /v1/agents` | Same query rule as `GET /nodes` |
| `GET /agents/{name}` | `GET /v1/agents/{name}` | |

Any other path or method is `403 scope_denied`. Request headers and answers
can carry node tokens; relay-control does not log them.

## Errors

Every answer is `Cache-Control: no-store`, and the broker's own errors use Relaycast's
envelope `{"ok": false, "error": {"code", "message"}}`:

| Status | `code` | When |
| --- | --- | --- |
| 401 | `token_invalid` | No bearer, or not a live (unrevoked, unexpired) relay-node token |
| 403 | `scope_denied` | Path or method outside the table above |
| 403 | `node_mismatch` | `POST /nodes` body names another node; nothing is sent to Relaycast |
| 400 | `invalid_request` | `POST /nodes` body is not JSON, or a malformed path segment |
| 413 | `payload_too_large` | Body over 1 MiB |
| 429 | `rate_limited` | Over 600 requests per minute for this token |
| 502 | `relaycast_unavailable` | The workspace has no Relaycast binding; Relaycast is unreachable, times out (10 s), redirects or answers something other than JSON; or Relaycast answers 401 to the stored workspace key |

A Relaycast 401 is never passed through, so a node never mistakes a stale
workspace key on the relay-control side for its own token being rejected. Any
other Relaycast status and JSON body (for example 403 for a suspended
workspace, 404, 409, 429 with `Retry-After`, 5xx) passes through unchanged.

## Gate-only installs

On a gate-only install (`SELFHOST_RELAYGATE_PUBLIC_URL` set, see
[identity.md](identity.md#gate-only-installs-relaygate)) the node host never
holds its Relaycast node token either: relay-control keeps it and bridges the
node's socket. Unset, everything above is unchanged.

### Enrolment

`POST /relay-node/v1/nodes` keeps the same `node_mismatch` rule, but:

- The host's `X-Relaycast-Node-Token` header is ignored. When the node
  enrolled through this relay-control before, relay-control sends the node
  token it holds in that header itself, so Relaycast treats the call as a
  rotation. `Idempotency-Key` is still forwarded.
- On a 2xx answer, relay-control stores the node token sealed under the active
  encryption key (table `relay_node_credentials`, migration 0059, one row per
  workspace and node name, rotated in place with the Relaycast node id and the
  enrolling relay-node token's id) and answers the host
  `{"ok": true, "data": {"id", "name"}}`: the token is never returned.
- A 2xx answer without a string token is `502 relaycast_unavailable` and
  nothing is stored. Any other status passes through as above.

### Node socket

Instead of Relaycast's `/v1/node/ws`, the node connects to:

```
GET /relay-node/v1/ws
Authorization: Bearer <relay-node token>
```

The token is read from the `Authorization` header only, never from the query
string. relay-control opens Relaycast's node socket with the stored node token
and relays frames in both directions (up to 4 MiB each; up to 100 node frames
are held while the Relaycast socket opens). When either side closes, the other
is closed with the same code; codes a peer may not send (1005, 1006, 1015)
become 1011. Node frames pass through unchanged; `node.register` and
`node.heartbeat` also update the row's `last_heartbeat_at` (at most once per
30 s per connection). Frames that are not JSON objects pass through untouched.

Two edits on frames from Relaycast to the node, and no others:

- **Launch credential.** An `action.invoke` whose `action` starts with
  `spawn:` and whose `invocation_id` is a launch journaled by
  `spawn_relay_agent` for this node gains one field,
  `input.launch_credential`: the launch's one-time `sh_lt_` credential
  ([identity.md](identity.md#relay-launch-credentials)). The node reads it
  once, exports it to the launched agent only as `RELAY_LAUNCH_CREDENTIAL`
  for its relaygate registration, and never persists or logs it. Attaching
  does not redeem it; relaygate's introspection does. An invocation that
  matches no launch, or whose credential is expired or redeemed, passes
  through unchanged, and relaygate then refuses that agent's registration.
- **No message delivery.** `deliver` frames are dropped and not acknowledged
  by relay-control: launched agents read their messages through relaygate.

Everything else, including `action.invoke` for `release`, `ping`, `reply` and
`error`, passes through unchanged.

Audit events (actor: service `relay-node:<token id>`):
`relay_node.socket.opened` (target `node=<name>`),
`relay_node.socket.closed` (target `node=<name> code=<n>`) and
`relay_node.launch_credential.attached` (target `node=<name> spawn=<spawn id>`).
Tokens and frames are never logged or audited.

Upgrade refusals are plain HTTP answers with no body:

| Status | When |
| --- | --- |
| 401 | No bearer, or not a live relay-node token |
| 403 | The node has not enrolled through this relay-control, or its stored node token cannot be read with the current encryption keyring (re-enrol) |
| 404 | Not a gate-only install, or any other upgrade path |
| 429 | Over 600 requests per minute for this token (shared with the broker routes) |
| 503 | The bridge is at its connection limit or shutting down |

### Member self-mint

On a gate-only install any workspace member (not only an owner or admin) can
have their signed-in Agent Relay Desktop mint the relay-node token for its own
node. These routes are also served at `/cloud/api/v1`, and answer
`404 not_found` when the install is not gate-only:

```
POST   /api/v1/workspaces/{id}/relay-node/self-tokens
{"nodeName": "build-01", "label": "desktop build-01", "expiryDays": 90}
GET    /api/v1/workspaces/{id}/relay-node/self-tokens
DELETE /api/v1/workspaces/{id}/relay-node/self-tokens/{tokenId}
```

- **POST** answers `201` with the same record and one-time `accessToken`
  (`sh_wk_`, purpose `relay-node`, the fixed scopes above) as the admin mint.
  `nodeName` is required (same pattern as the admin mint). `label` defaults to
  `desktop <host name>`. `expiryDays` is 1 to 90 and defaults to 90; a
  self-minted token always expires, so `neverExpires` is refused.
- **GET** answers `200 {"tokens": [...]}`: the caller's own live relay-node
  tokens (created by the caller, not revoked, not expired), never their values.
- **DELETE** answers `204` and revokes one of the caller's own live relay-node
  tokens; it takes effect on the next broker request. Any other token
  (another member's, an admin-minted one, another purpose) is
  `404 token_not_found`.

A self-minted token works only while the person who minted it is a member.
Removing them, or making them a guest, revokes it (audited `api_token.revoke`
with `reason=member_removed`), and joining again does not restore it. That
includes an owner or admin who minted from Desktop: use the admin route for a
shared node. Tokens
they minted through the admin route belong to the workspace and stay: revoke
those yourself if the person held a copy.

Who may call: only a redeemed Agent Relay Desktop session, that is a session
whose row carries the Desktop host name (a Desktop sign-in with host consent,
after its PKCE exchange, or a desktop-enrollment key exchange). Device-code
and browser sessions, the pending browser handoff and workspace API tokens may
not, whatever the caller's role.

`SELFHOST_RELAY_NODE_SELF_MINT` turns the routes off when `false`, `0` or
`off` (`403 self_mint_disabled`); it defaults to on, and any other value
refuses startup. The admin mint is unaffected either way.

Caps, checked in one transaction:

- A node name belongs to one person: while someone else (including an admin
  mint) holds a live relay-node token for that `nodeName`, the mint is
  `409 node_name_taken`. The same caller may hold several live tokens for one
  `nodeName`, to rotate.
- At most 3 live relay-node tokens per person per workspace
  (`409 too_many_tokens`); revoking one frees a slot.
- At most 10 mints per person per hour (`429 rate_limited` with
  `Retry-After`). GET and DELETE are not counted.

| Status | Code | When |
| --- | --- | --- |
| 400 | `invalid_request` | Missing or malformed `nodeName`, `label` or `expiryDays`, `expiryDays` above 90, or `neverExpires` |
| 401 | `unauthorized` | No bearer, or not a user session (for example a workspace API token) |
| 403 | `desktop_session_required` | The session is not a redeemed Agent Relay Desktop session |
| 403 | `self_mint_disabled` | `SELFHOST_RELAY_NODE_SELF_MINT` is off |
| 404 | `not_found` | Not a gate-only install |
| 404 | `token_not_found` | DELETE of a token that is not the caller's own live relay-node token |
| 403 | `forbidden` | The caller stopped being a member while the request was in flight |
| 409 | `node_name_taken` | Another person holds a live relay-node token for this `nodeName` |
| 409 | `too_many_tokens` | The caller already holds 3 live relay-node tokens |
| 429 | `rate_limited` | More than 10 mints in an hour |

Audit events (actor: the caller), besides the usual `api_token.create` and
`api_token.revoke` rows: `relay_node.token.self_minted` and
`relay_node.token.self_revoked`, both with the target
`<token id> (relay-node: <nodeName>) host=<Desktop host name>`.

The Desktop flow:

1. The member signs in to Agent Relay Desktop.
2. Desktop calls `POST .../relay-node/self-tokens` with its node name.
3. Desktop keeps the `sh_wk_` value in the OS keychain only.
4. Desktop enrols with `POST /relay-node/v1/nodes` and `Authorization: Bearer
   sh_wk_...` (see [Enrolment](#enrolment)).
5. Desktop opens `GET /relay-node/v1/ws` with the same bearer (see
   [Node socket](#node-socket)).
### Claiming the node

Agent Relay Desktop records whose computer a node is with
`POST /api/v1/fleet/nodes/claim` (user bearer, same workspace checks and rate
limit as standard installs). A standard install proves the node with its
Relaycast node token; a gate-only node never holds one, so the body is
`{"workspaceId", "nodeName"}` instead, where `nodeName` is the node's enrolled
name (the relay-node token's name rule: 1-200 letters, digits, `.`, `_`, `:`
or `-`).

The proof is the node's enrolment row: the node enrolled through this
relay-control with a relay-node token minted in this workspace (by an owner
or admin, or [self-minted](#member-self-mint) by the member) and bound to that
name, so the row means "this workspace's own node host enrolled this name". The claim answers the stored Relaycast node
id and is recorded with the same rules as standard installs (organization
members only, one owner per node, first claim wins, `409` conflicts, release
with `DELETE`). Relaycast is not asked. A row whose stored node token can no
longer be read still proves the enrolment; the socket bridge refuses that node
until it re-enrols.

| Status | When |
| --- | --- |
| 400 `invalid_request` | `nodeToken` is sent (any value), or `nodeName` is missing or malformed |
| 403 `node_claim_refused` | The node has not enrolled through this relay-control in this workspace, or the caller is not an organization member |
| 409 `node_claim_refused` | Someone else owns the node, or it is owned through another workspace or relay |

## Workload grant pilot

Gate-only installs with token introspection can configure `RELAY_WAG_CONFIG_FILE`
to enable a workload authorization server. The file contains one record per
enabled workspace.

```json
[
  {
    "workspace_id": "00000000-0000-4000-8000-000000000001",
    "kid": "local-pilot",
    "signing_key_file": "/path/to/pilot-p256-private-key.pem",
    "permission_tier": "message",
    "resources": {
      "https://relaycast.example.test/v1": ["relay:message:send"]
    }
  }
]
```

Use a different P-256 key per workspace. `previous_keys` takes prior public
ES256 JWKs during rotation. Keep private keys in the provisioned local signer
files. The production key backend is a separate integration.

The node presents its enrolled relay-node credential to
`POST /relay-node/v1/workloads/grant` with the Control spawn ID or RelayCast
invocation ID, the immutable worker ID, and the exact resource. Control requires
a ready spawn bound to this enrollment. The node exchanges the returned
assertion at `/oauth/workload/token` and keeps both values in the supervisor.
Scope and ownership come from Control. See the
[WAG proposal](https://github.com/AgentWorkforce/relay-control/pull/442).

The enrolled node supervisor can request a grant for every eligible worker
on that enrollment. It must isolate workers and keep the assertion and token
out of child environments, logs and other workers' requests. Only the
supervisor can enforce that local process boundary.

Migration 0169 records the node credential row ID, API token ID and enrollment
time at reservation, even with issuance disabled. These are identifiers, never
bearer credentials. A missing or ambiguous enrollment leaves the reservation
ineligible. Re-enrollment, token revocation or expiry invalidates the binding,
including existing workload tokens. An old spawn cannot be adopted by a new
enrollment. Relaunch with a new spawn ID after re-enrollment or a worker
replacement. A changed worker ID on the same spawn cannot inherit the original
subject or obtain a replacement subject. Pre-migration launches must also
relaunch before using the pilot.

The initial scope ceiling remains fixed on the subject. Renewal, exchange and
introspection use its intersection with the current policy for the requested
resource. Adding an unrelated scope does not change an existing subject's
ceiling. A permission tier change requires a new launch.

Keep the pilot disabled on shared installations until each resource verifier
has its own audience-bound introspection credential.

### Resource credentials for workload introspection

To scope an introspection credential to a resource, put the existing array
under `issuers` in the WAG config file and add `introspection_credentials`.
Each key is an exact URL already listed under an issuer's `resources`. Its
value is either an array of one or two lowercase SHA-256 digests for a
single verifier or an object keyed by up to eight named verifiers. In the
object form, each verifier has its own array of one or two digests. For example, a Gate,
gateway, and Engine verifying the same resource can each rotate
independently. Every digest must be unique across the configuration.
Credentials use the `relay_wic_` prefix and a 43-character base64url suffix.
Verifier names are configuration labels. Control authorizes the request by
matching the bearer digest and exact audience.

Configure the resource server with its own credential through its normal
secret store. It sends that credential as the bearer to
`POST /internal/v1/auth/introspect` with the exact resource URL as `aud`.
Control accepts it only for workload tokens at that audience. Once an
audience is configured, the shared Control introspection bearer cannot
introspect workload tokens for it. Legacy callers and workload audiences
without a scoped credential retain their existing behavior.

For rotation, add the new digest beside the current digest for that
verifier, switch it to the new credential, and remove the old digest.
Control reads this file on startup. Apply each file update to the serving
Control instances and check the startup credential count before proceeding
to the next step. Named verifiers have separate startup counts. If Control
recognizes a named credential but refuses its audience or token kind, the
refusal log includes the configured verifier label and a fixed reason.
