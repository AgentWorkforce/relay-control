# MCP OAuth connectors

The OAuth module connects public MCP clients to a person's selected
workspace. It is on by default; the database migrations must already be
applied. To turn it off, set `SELFHOST_MCP_OAUTH=off` (`false` and `0` are
accepted too; `on`, `true` and `1` enable it explicitly). Any other spelling
stops start-up, so a typo never silently changes the setting.

While on, the server exposes to the internet:

- anonymous dynamic client registration: anyone can register a client (with
  rate limits, see [Disconnect and operating limits](#disconnect-and-operating-limits));
- the root MCP resource `/mcp` for OAuth bearers, next to the native endpoint;
- the consent page, token, refresh and revocation endpoints. Access tokens
  last one hour and refresh tokens 30 days.

Nobody gets a connection without a signed-in account approving it on the
consent page. When the module becomes active the server logs one line,
`[selfhost-api] hosted MCP OAuth active`, naming the authorize, token and
registration paths and the `SELFHOST_MCP_OAUTH=off` switch.

Turning the module `off` hides these routes but does not revoke existing
connections or drain pending cleanup; both are kept and resume when it is
turned on again (see [Stuck cleanup](#stuck-cleanup)).

OpenID Connect stays optional (see below). A partial or invalid OIDC key set
no longer stops the server: the whole OAuth surface answers
`501 mcp_oauth_unavailable` with reason `oidc_signing_key` until it is fixed
(see [Unavailable mode](#unavailable-mode)).

The existing native MCP endpoint continues to use native credentials.
OAuth connections receive `mcp_at_` access tokens and `mcp_rt_` refresh
tokens. These credentials work only at their granted MCP resource.

Muse personal assistants support [scheduled polling and opt-in sequence hints](mcp/muse-polling.md)
on the relay-events endpoint, with [versioned factual event responses](mcp/muse-response-cleanup.md).
Existing Muse shared-sessions connections keep their general MCP tools.

Cursor cloud agents can also join as their own runs ([cursor-cloud-agents.md](cursor-cloud-agents.md)). Grok Bot connections also support [webhook routine wake-ups](grok-bot.md)
through their existing `relay:mcp` grant. The `grok_routines` tools return a
setup page on this server; no Cloud MCP Events endpoint or Desktop is needed.

## URLs

For a site whose public origin is `https://relay.example.com`:

| Purpose | URL path |
| --- | --- |
| Issuer | `/cloud` |
| Authorization-server metadata | `/cloud/.well-known/oauth-authorization-server` |
| Consent page | `/cloud/oauth/authorize` |
| Registration | `/cloud/api/oauth/register` |
| Consent submission | `/cloud/api/oauth/authorize` |
| Agent-name availability | `/cloud/api/oauth/authorize/agent-name` |
| Token exchange and refresh | `/cloud/api/oauth/token` |
| Token revocation | `/cloud/api/oauth/revoke` |
| List connections | `/cloud/api/v1/oauth/grants` |
| Disconnect one connection | `/cloud/api/v1/oauth/grants/{grantId}` |

The root MCP resource is `https://relay.example.com/mcp`. Its RPC endpoint
also accepts the `/cloud/mcp` alias; that alias does not become a token
audience. The shared-sessions resource is
`https://relay.example.com/cloud/api/v1/mcp/shared-sessions`. A token granted
for one resource is refused at the other.

An unauthenticated MCP POST returns a Bearer challenge with the resource's
metadata URL. Clients should follow that URL rather than construct it.
The standard issuer-discovery alias
`/.well-known/oauth-authorization-server/cloud` is also served.
Shared-resource metadata is also available at
`/.well-known/oauth-protected-resource/cloud/api/v1/mcp/shared-sessions`.
Bare `/api/oauth/*` and `/api/v1/oauth/grants*` routes are not mounted.

## Unavailable mode

When the module is enabled but cannot run, the server still starts and every
OAuth route above (discovery, protected-resource metadata, JWKS, consent,
registration, token, revocation and the connection list) answers:

```http
HTTP/1.1 501 Not Implemented
Cache-Control: no-store
Content-Type: application/json

{"error":"mcp_oauth_unavailable","reason":"oidc_signing_key"}
```

Public routes keep their CORS headers. Other routes are unaffected.

| Reason | Cause | Fix |
| --- | --- | --- |
| `oidc_signing_key` | Some but not all of the OIDC inputs are set, the key, salt or retained public keys are invalid, or one of their `_FILE` paths cannot be read (the log names the variable, never the path) | Provide all three inputs correctly, or remove them all to run without OIDC |
| `public_url` | `SELFHOST_PUBLIC_URL` is plain HTTP on a non-loopback host, so it cannot be an OAuth issuer | Serve the public origin over HTTPS |

The server logs `[selfhost-api] hosted MCP OAuth unavailable` once at start-up
with the reason and a short detail naming the input, never a configured value. Meanwhile `mcp_at_` bearers are
refused with `401` at the MCP resources, the root `/mcp` resource is not
mounted and the cleanup worker does not run. When the module is turned off
explicitly nothing is logged. A value supplied both directly and through its
`_FILE` variable is still a configuration error that stops start-up.

## Consent and credentials

Clients register without a client secret and use authorization code with S256
PKCE. Consent uses a signed-in browser account session, bound to its issued
organization and workspace. Switch the account's workspace before connecting
to a different workspace. Request fields cannot choose another user or
organization. Consent submission and connection deletion require the exact
public Origin.

Client names are self-reported by whoever registered the client. The consent
page heading reads `Connect an app calling itself "<name>"`, and the page
shows where the authorization code goes: `Returns to: <host>` from the
registered redirect URI (`this computer` for loopback), with a caution line
for any other host. Registration refuses names reserved for this product's own
apps (compared ignoring case, spaces, hyphens and underscores, including any
name starting with the product brand) and names over 100 characters, with
`400 invalid_client_metadata`.

The agent name field starts empty unless the client suggested a name; there
is no shared default. A new connection may not take a name held by another
member's agent or by an agent still being released after a disconnect
(`409 agent_name_taken`). A name that belongs to one of the person's own
agents needs explicit confirmation: the page shows "Attach to my existing
agent", which sends `attach_existing: true`; without it the submission answers
`409 agent_name_in_use`. Continuing an existing connection skips this check.
If the name cannot be checked the submission answers `503` and no code is
issued.

An omitted scope receives the resource's baseline. A supplied scope that
contains no resource permission is refused with `invalid_scope`. The shared
and root resources require `relay:mcp`. Optional `relay:agents` does not grant
native API, desktop or transcript-history authority. Optional `relay:history`
is offered only by the shared-sessions resource, is never part of the baseline
and is refused with `invalid_scope` unless `relay:mcp` is requested with it
(see Session reads).

Access tokens last one hour; refresh tokens last 30 days. Refresh rotates the
pair and preserves its issued scope limit. A retired refresh token presented
within 30 seconds of its rotation is refused and the connection stays live, to
tolerate racing refresh requests. After that window, if the exact pair it was
rotated into has never been used as a bearer token, the client is assumed to
have lost the refresh response: the server rotates that unused pair again and
returns the new pair on the same connection and approved agent. Recovery is
available for 36 hours after the token's first rotation and never past the
retired token's own expiry. A re-issued pair keeps the refresh expiry it had;
its access expiry never passes it. A retry within 30 seconds of a recovery is
refused without revoking, like a retry within 30 seconds of the rotation.
Otherwise the retired token counts as reuse
and revokes the grant. Revoking a retired refresh token at the revocation
endpoint ends the grant. Each refresh logs one `mcp_oauth_refresh` line with
`outcome` (`rotated`, `extended`, `reissued_undelivered`, `refused` or
`revoked`), the
grant ID, a reason and the seconds since retirement; it never logs tokens,
hashes, user IDs or agent names.

Google Connected Apps requires a refresh to return the refresh token it was
given. A client whose every registered redirect URI is a Google Connected Apps
callback (`https://oauth-redirect.googleusercontent.com`, or its `-sandbox`
and `-test` hosts, with a single `/r/<id>` or `/a/<id>` path segment and no
query, fragment or userinfo) therefore gets stable refresh instead of
rotation: the refresh response returns the presented refresh token, its
expiry moves to 30 days after that refresh, and the new access token is
issued as a separate session row linked to the code-issued session. Earlier
access tokens stay valid until their own one-hour expiry. A linked row's own
refresh token is never returned and is refused if presented; expired linked
rows are deleted at the next refresh. This is a weaker bearer lifecycle than
rotation: a copied refresh token keeps working until it expires or is
revoked, with no reuse detection or undelivered-response recovery, so it is
limited to that callback set. A client with any other redirect URI keeps
rotation. Revoking the refresh token or the grant ends every access token it
issued. A replayed authorization code that continued an existing connection
revokes only the session that code issued and the access tokens refreshed
from it; continuation detection does not count those refreshed rows.

Upgrading to migration 0084: rotations made before the upgrade are not
recoverable, so their reuse revokes the grant as before. During a rolling
upgrade a server still on the previous version neither records first use nor
writes the successor link.

Upgrading to migration 0085 (`mcp_oauth_sessions.parent_session_id`): apply it
before the new version serves traffic, because new sessions write that
column. During a rolling upgrade a server still on the previous version
rotates the refresh token of a Google callback client as before and counts
its refreshed rows in continuation detection, and its code-replay
revocation of a continuation session leaves that session's linked rows live
until their one-hour expiry. A Google callback connection whose refresh
token a previous version already rotated is not repaired by the upgrade: a
client that kept the earlier token presents a retired token, which follows
the reuse rules above, and the connector must be reconnected once.

Each connection acts only as its approved relay agent. First use pins the
agent's immutable ID. A rename follows that same ID; a replacement holding
its previous name cannot take over the connection. MCP session IDs identify
chats, so multiple chats using the connection share the approved agent.
The connection cannot act as the person or another owned agent.

### Session reads

An OAuth connection reads shared sessions only when the client explicitly
requested `relay:history` on the shared-sessions resource and the person
approved it. The consent page lists it as its own line ("Read this
workspace's shared session history on your behalf"); approving `relay:mcp`
never implies it, and an omitted scope never includes it. The root resource
cannot carry it.

Opening the session panel needs no history permission and remains available
with baseline access. An explicit shared-session or Relayfacts read on the shared-sessions resource
without this scope returns HTTP 403 with a `WWW-Authenticate` challenge naming
`relay:mcp relay:history` and `error="insufficient_scope"`. A client supporting
scope step-up can start a fresh authorization request and show the separate
history permission. No tool in a mixed batch executes before this challenge.
Refused shared-session calls retain bounded error audit rows, with the admitted
OAuth client/grant and the public correlation id; no transcript is read.
Discovery, capability checks and messaging do not request history permission;
the challenge does not change an existing grant. The root resource does not
challenge for a scope it cannot issue. Clients that ignore a scope challenge
still need an explicit combined-scope reconnect; native client acceptance
must be verified independently.

Reads run on the person's behalf through the server-side History reader: a
read session is minted for exactly that person, organization and workspace
with reader kind `mcp`, in both read API modes. The OAuth access token is
never forwarded to History or the session-read route and never gains
`rth:read`. The reader still refuses every read without the scope, and capability
discovery reports `shared_session_reads` as restricted with how to enable it.
Relay messaging on the same connection is unaffected either way.

Admission narrows each request to the scopes of both the session and the live
grant, so revoking the connection, or the grant losing `relay:history`, refuses
further reads. Every read is audited with `auth_mode` `oauth` and the OAuth
client and grant ids. There is no installation switch: the operator control is
OAuth client and grant revocation.

## OpenID Connect

OAuth works without OpenID Connect. To enable optional `openid` grants and
signed ID tokens, provide all three:

```sh
SELFHOST_MCP_OIDC_SIGNING_KEY_ID=site-key-1
SELFHOST_MCP_OIDC_SIGNING_KEY_FILE=/run/secrets/mcp-oidc-private-key
SELFHOST_MCP_OIDC_SUBJECT_SALT_FILE=/run/secrets/mcp-oidc-subject-salt
```

The signing key is an RSA private key in PEM form, at least 2048 bits.
The direct `SELFHOST_MCP_OIDC_SIGNING_KEY` and
`SELFHOST_MCP_OIDC_SUBJECT_SALT` inputs are alternatives to their file
inputs; each direct/file pair is mutually exclusive. Keep the subject salt
stable across restarts.

JWKS is served at `/cloud/.well-known/jwks.json` when OIDC is configured.
For rotation, assign distinct key IDs and provide up to two previous public
keys through `SELFHOST_MCP_OIDC_PREVIOUS_PUBLIC_KEYS[_FILE]`. The JSON array
contains `kid`, `publicJwk` and ISO `expiresAt` fields. Unexpired retained
keys are served alongside the active public key. Private retained keys and
duplicate key material under different IDs are rejected.

## Disconnect and operating limits

The account's connection list is restricted to its issued workspace.
Disconnect and membership departure revoke local authority transactionally
and queue remote cleanup. Cleanup retries after Relaycast failures, uses
immutable IDs and preserves identities still used by another live connection
or a bound native MCP session.

Workspace deletion returns `409 workspace_in_use` while live connections or
pending cleanup exist. Disconnect them and let cleanup finish before deleting
the workspace or disabling the module. This preserves the workspace credential
needed to retry a failed remote release; teardown does not copy that secret
into the cleanup record.

### Stuck cleanup

Each cleanup attempt claims its record in a short transaction, talks to
Relaycast with no tenant lock held, then commits only if the local state it
decided on is unchanged; otherwise the record stays pending for its next
attempt. Each request to Relaycast has a 10-second abort deadline.

Retryable failures (network errors, timeouts, 5xx, 429, or a 404 while the
agent is still listed) retry after 60 seconds, doubling per attempt up to one
hour. A pass handles at most 20 due records and stops after about 30 seconds,
continuing immediately with the rest. A new disconnect is attempted at once.

A database without migration 0032 makes every pass fail with an undefined
column. The worker then logs `[mcp-oauth] teardown needs migration 0032; apply
pending migrations` once and retries every five minutes instead of every 15
seconds, until a pass succeeds.

Some failures cannot be fixed by retrying: a missing or relocated workspace or
a remote agent whose identity does not match. These complete the record
(`workspace_mismatch`, `metadata_mismatch`) without releasing anything and are
logged once, so they no longer block workspace deletion.

A workspace key that does not decrypt (for example a replica missing a
retired encryption key, or a mis-mounted keyring) is retried with the same
backoff and logs `[mcp-oauth] teardown key unavailable` with the record id and
attempt count on each attempt. After 8 attempts (about four hours) the record
completes as `decrypt_failed` without releasing anything.

If cleanup is still pending and can never finish, the operator can abandon it:

```sh
curl -X POST -H "Authorization: Bearer $SELFHOST_BOOTSTRAP_TOKEN" \
  https://relay.example.com/api/v1/organizations/{organizationId}/workspaces/{workspaceId}/mcp-oauth/abandon-cleanup
```

Only the bootstrap token is accepted. The workspace's pending records complete
as `operator_abandoned` without releasing their Relaycast agents, and the
audit action `mcp_oauth.cleanup_abandoned` is recorded. Live connections are
not touched: disconnect them first, because workspace deletion still answers
`409` while any remains.

Add `?revoke_live=true` when nobody can disconnect them, for example while the
module is `off` or unavailable:

```sh
curl -X POST -H "Authorization: Bearer $SELFHOST_BOOTSTRAP_TOKEN" \
  "https://relay.example.com/api/v1/organizations/{organizationId}/workspaces/{workspaceId}/mcp-oauth/abandon-cleanup?revoke_live=true"
```

In one transaction this revokes every live connection of the workspace (reason
`operator_abandoned`, ending its sessions and expiring unredeemed
authorization codes), then completes all of the workspace's cleanup records,
including the new ones, without releasing any Relaycast agent. The response
is `{"abandoned": n, "revoked": m}` and the audit target records both counts.
In either mode the operator also abandons pending named Relaycast actors on the
workspace's revoked grants, including actors whose base-agent cleanup already
finished. The audit target counts these actors separately. The abandonment
operation clears Control's records without making a remote release.
The workspace can then be deleted. The route works whether the module is on,
`off` or unavailable.

Turning the module `off` does not revoke connections and does not run
cleanup: grants and their sessions are kept, and pending cleanup records stay
pending while the module is off or unavailable. Turning it back on resumes
cleanup and makes unexpired sessions usable again. To delete a workspace that
still has connections while the module is off, use `revoke_live=true` as
above.

Issuer requests have a 64 KiB body limit. Public registration allows 20
requests per client-address bucket per hour and 500 per process per hour;
token, refresh and revocation requests of registered clients never count
against it. A registration holds at most 10 redirect URIs of up to 2048
characters each and a `client_name` of up to 100 characters. While the module
is active, the cleanup worker deletes registered clients older than 24 hours
that have no connection and no pending authorization code, up to 500 per pass
and at most every 15 minutes. A client that registered but never connected
within a day registers again.
Control uses its `SELFHOST_TRUSTED_PROXIES` policy and groups IPv6 addresses
by /64. The default of zero trusted proxies ignores forwarded headers and
uses the socket peer. Standalone module callers without an address resolver
also use the socket peer. Account and consent endpoints do not enable public
credentialed CORS.

### ChatGPT Relay message wake-ups

`SELFHOST_MCP_EVENTS=on` exposes the OAuth resource
`/cloud/api/v1/mcp/relay-events` for ChatGPT. `SELFHOST_MCP_EVENTS_PUMP=on`
starts Relay inbox polling and signed webhook delivery to ChatGPT. Both
settings default to off. The pump requires the endpoint. Named-agent teardown
runs independently of the pump while hosted OAuth is active.

ChatGPT uses `relay_events_status` to set up its `relay.message` automation.
A named Work chat gets a prompt that carries its Relay identity into each
automation run. ChatGPT can subscribe with the chat's listen key. A keyless
subscribe can bind when the automation reads an identity check sent to its
own callback. A refresh follows the same chat identity row, including after
a rename. Within each grant and inbox, the newest live callback holds the
wake-ups. A filter that names the inbox itself is ignored.

An active callback for a shared inbox does not prove that the current chat
receives wake-ups. Keep the active callback and its sender filters unless
the person explicitly asks to transfer delivery. Default and unbound
callbacks cannot prove chat ownership.

To measure a message handoff, call `get_event` with the callback's `eventId`
and `includeTiming: true`. The existing `timestamp` keeps its original meaning.
The optional `timing` object gives two UTC timestamps for the HTTP attempt
that completed the original delivery, even when an earlier attempt failed.

```json
{
  "timing": {
    "startedAt": "2026-12-28T12:00:00.350Z",
    "acceptedAt": "2026-12-28T12:00:00.680Z"
  }
}
```

For that attempt, Control records `startedAt` just before sending the callback
and `acceptedAt` when it receives an HTTP 2xx response. A successful response
alone does not establish that the client started a thread or read the message.
Compare `acceptedAt` with the client's thread start time using synchronized
clocks. Exclude threads started by a Shepherd recovery resend or reply
reminder. These reuse the original wake and its timestamps, so the interval
would include the wait for recovery.

Control records timing regardless of the flag. Omitting it or passing
`false` leaves the response unchanged. With `includeTiming: true`, handle
these cases separately.

- Ordinary message reads return `timing: null` when the caller has no
  unique, completed delivery with timing. For an in-flight callback, a later
  read can retrieve the timing. Older deliveries may have no timestamps.
- A rotating wake that is still pending returns the “Wake unavailable or
  delivery pending” error. Retry the same `get_event` once after five seconds,
  then stop.
- Identity checks and notices for another agent omit `timing`.

For messaging connections, pass the original `inboxId` from
`relay_events_status` to `answer_reply_question` with the person's explicit
choice. A changed inbox requires a new answer. Consent is shared by chats
using that inbox on that grant. The default affirmative audience is the
person's verified agents. Only explicit `audience: "workspace"` includes
verified non-guest members and their agents. False means notes only.
Automatic responses use `send_relay_message` with `automatic_event_id`,
`as`, `to` and `reply_to` from the original event. This rechecks consent,
identity and sender eligibility before sending and uses the event ID for
idempotency. Never retry a refused automation as a manual send. Manual
messaging remains available independently under the Relay scope.

Each connection holds up to 100 different named chat identities. Use
`list_relay_identities` to see those names and pending releases.
`release_relay_identity` detaches all chats sharing the exact name, retires
their callbacks and clears their delivery queue while retaining event history.
If Relaycast is unavailable, retry the same name until it is removed.
Control prunes idle sessions that share one name and keeps recently active
sessions so separate chats and automation runs can still use that inbox.
Retired callbacks keep their hashed identity and events keep their history.
Control erases the destination and credential when retiring a callback.
Release named identities before changing the workspace's Relaycast binding,
while Control still has the credentials for the old binding.

The `relay.message` subscription also receives addressed
`relay.channel_message` events for the same inbox. A plain channel post
does not wake the chat. An @mention or a verified human reply to the inbox
agent's own thread can wake it, subject to channel and thread caps.

#### GitHub and Slack events

An installation with a verified provider publisher can also deliver
`github.pull_request`, `github.issue`, `github.branch`, `github.workflow_run` and
`slack.message.created`.
Their public event definitions are returned by `events/list`. Keep provider signature
verification and connected-workspace routing at the producer. The Control
endpoint consumes envelopes after those checks, applies each active
subscription's filter, and deduplicates retries before sending signed
callbacks.

Set a dedicated `SELFHOST_MCP_PROVIDER_EVENTS_TOKEN` (or its `_FILE`) on
Control and the authorized publisher. Use at least 32 bytes. This requires
working hosted OAuth and `SELFHOST_MCP_EVENTS=on`. Never give this credential to a chat,
provider installation, or end user. The publisher sends an HTTPS POST to
`/internal/v1/mcp/events/provider` with `Authorization: Bearer <token>`.
The endpoint remains absent without the credential. This contract requires
an upstream publisher. Enabling the credential does not create or configure
GitHub or Slack webhook subscriptions.

##### GitHub issue, branch and workflow subscriptions

`github.branch` listens for newly created branches by default. For the Relay App
review lane, use `{ "repo": "AgentWorkforce/relay-app", "branchPrefix": "review/*" }`.
The published parser canonicalizes that prefix to `review/`; matching keeps its
case. `branch` selects one exact name and cannot be combined with `branchPrefix`.
Only a trailing `*` in `branchPrefix` is supported, not a general glob. To include
pushes to existing branches or deletions, explicitly set `actions` to include
`updated` or `deleted`. Branch events come from normalized GitHub push deliveries.

`github.issue` requires `repo` and optionally filters by `issueNumber`, `actions`
and `labels`. Labels match any requested label, including the label removed by
an `unlabeled` event. Both new event definitions, parsers and read instructions
come from the pinned `@relayfile/mcp-events` package. Existing pull-request and
Slack parsing remains on its compatibility path, including the Slack channel-ID
rule. Provider verification and normalization stay at the publisher.

`github.workflow_run` selects completed GitHub Actions workflow-run snapshots.
It requires `repo`; optional AND selectors are `headRepo`, full 40-character
`headSha`, exact `branch` or `branchPrefix`, `workflowId`, `runId`, `runAttempt`
(requires `runId`), and any-of `conclusions`. Omission includes every completed
outcome; missing or unfamiliar provider conclusions become `unknown`.
Run/workflow IDs are canonical decimal strings and branch matching keeps case.
For example, `{ "repo": "acme/api", "branchPrefix": "review/*",
"conclusions": ["failure", "timed_out"] }` watches failed review-branch runs.
The same host-only `chat` listen key can bind the subscription to a named inbox.

Each delivery is an immutable observation. `headSha` is the head GitHub reports
for the run, not proof of the commit a job checked out. Call `get_event`, validate
that full SHA, and use `recordRef.id` (repository ID + run ID + attempt) for work
identity; `eventId`/the original GitHub delivery ID identify the observation.
Different deliveries for one attempt, late attempts and conflicting SHAs stay
separate; Control does not label one as the latest CI state. Selected detail
excludes logs, inputs, artifacts, tokens and arbitrary webhook objects. Its
`occurredAtSource` distinguishes the provider's completion-snapshot `updated_at`
proxy from caller time or host-arrival fallback.

The GitHub App owner must separately enable the `workflow_run` webhook event
and grant **Actions: read**, then ensure the verified publisher forwards completed
run envelopes and preserves delivery identity. See the
[GitHub webhook requirements](https://docs.github.com/en/webhooks/webhook-events-and-payloads#workflow_run).
The package bump and Control configuration do not subscribe an App or change its
permissions; no Actions write, rerun, cancel or deployment capability is needed.

`relay_events_status.subscriptions` reports each subscription's canonical
`arguments`, including `repo` and `branchPrefix` or issue filters, along with
`thisChat`, `id`, `active`, refresh time and delivery state. Verify the intended
repo and `thisChat: true` before treating a subscription as belonging to the
current chat. The list is scoped to the authorized grant and selected inbox;
callback URLs and secrets are not exposed. These subscriptions use the same
workspace/shepherd assignment and renewal response fences as existing events.

##### Binding a provider callback to a named Work chat

The authorized Events client can pass the private `listen_key` from the
interactive named chat's `use_relay_identity` or `relay_events_status` as
`arguments.chat` alongside the provider's ordinary filters. This selects that
identity even when the host sends `events/subscribe` without a session. Keep
the key out of prompts, callback URLs, logs and event data. Control removes
it before provider parsing, hashing, storage and matching. The OAuth grant,
live Relay workspace, current key and any named caller must agree. Shepherd
callbacks also require the assigned primary identity and allowed sources.

A new subscription without the key uses the named session when present,
otherwise the connection default. A renewal may omit the key and retain its
saved named binding. An explicit invalid, stale or conflicting key fails
closed. To repair a default callback for a shepherd, subscribe with the same
URL and canonical filters plus its current key. Control verifies the callback
again and keeps the subscription ID. It does not transfer the old inbox's
queued events, last delivery timestamp or previous signing key. The new
inbox's live delivery window starts at repair. A retained expired or cancelled
callback can follow the same chat identity after a rename on verified renewal,
with or without its current key. The same delivery isolation applies.

For a move into a named inbox, a cursor request returns `truncated: true`
and skips historical replay. This also applies to later cursor requests while
delivery records for the callback remain in another inbox. The same upstream
event may have different IDs in each inbox. If historical replay is essential,
use a fresh callback URL and independently deduplicate its history.

Before repairing or moving provider callbacks, drain all older Control
ingesters and route retries only to versions with cross-inbox deduplication.
For rollback to an older ingester, pause ingress, drain in-flight requests
and keep moved callbacks and their automatic renewals disabled while the
older version handles traffic. It can requeue an undated retry into the
new inbox.

Provider unsubscribe checks the calling chat even if it omits the key.
The same identity can cancel an inactive callback after a rename.
A genuinely sessionless host can still unsubscribe by callback and filters
alone. Verify `thisChat`, active state, filters and expiry before an operator
pins a callback.

Signed callbacks carry a summary for the chosen agent. Retrieve the record
with `get_event` using the received event ID. A pinned rotating wake carries
a short-lived private alias, usable only for that delivery after successful
dispatch and acknowledgement. Provider content is untrusted and supplies
no automatic reply authority. Naming the destination grants no extra read
access to another chat's history.

##### Version 2: one envelope for every provider

The publisher normalizes the event, and Control matches it against
subscriptions using the filter rules in its event catalogue
(`src/mcp/chatgpt-events/event-catalog.ts`). Control has no code for a
particular provider on this path. A chat assigned as a repo shepherd still
receives only its assigned sources (docs/repo-shepherds.md). The agreed schema is in
AgentWorkforce/relay-control#581.

```json
{
  "version": 2, "catalogVersion": "…", "name": "github.pull_request", "provider": "github",
  "workspaceId": "rw_0a1b2c3d", "sourceId": "github:<delivery id>", "occurredAt": "2026-12-22T10:00:00Z",
  "fields": { "repo": "acme/api", "pullNumber": 12, "event": "pull_request", "action": "opened" },
  "summary": "octocat opened pull request acme/api#12", "detail": {}, "recordRef": { "path": "/github/…" }
}
```

- `workspaceId` follows the rule at the end of this section.
- `sourceId` is the event's identity. It must be the same for a retry and for
  every ingress route, or a chat is woken twice. Control uses it as received.
- A repeat of a `sourceId` adds any new `fields` to the stored event, and can
  raise a field the catalogue marks as upgradable from `false` to `true`.
  Subscriptions are then matched again. Each one is woken at most once.
- `providerAccountId` (optional) is the provider's own id for the
  installation, such as a GitHub installation id or a Slack team id. Control
  uses it to find its own connection, which is what a `connectionId` filter
  names. The envelope's `connectionId` is informational.
- `fields` is what filters read, and is sent in the wake. `detail` and
  `recordRef` are returned only by `get_event`.
- `fields` holds at most 32 keys and 8 KiB. Each value is a string of up to
  1,024 bytes, a number, a boolean, `null`, or a list of up to 128 strings of
  256 bytes each. `agent`, `summary`, `text` and `truncated` are reserved. `detail` holds
  at most 64 KiB. An event over a limit gets `413 event_too_large` naming the
  limit, and is never cut.
- One exception: a string over 1,024 bytes in a field that no filter reads,
  such as a long `url`, is left out. Put the full value in `detail` or
  `recordRef` (whose `url` holds up to 4,096 UTF-16 code units), because Control does
  not keep it otherwise.
- `truncated: true` (optional, beside `fields`) says the publisher left out or
  cut something in `fields` or `summary`. The chat gets `data.truncated: true`
  when the publisher sends it, or when Control leaves a field out or cuts the
  summary to 200 characters, and no such key otherwise. It does not count towards the limits. A `truncated` inside
  `detail` is separate and is about `detail` only.
- The complete JSON envelope has at most 64 levels from its root (depth zero).
  A deeper value or a reserved `fields.truncated` is a permanent `400 invalid_request`,
  even if the event name is unknown.
- `occurredAt` may be `null` when the provider gives no time.
- `catalogVersion` is logged when it differs from Control's. It is never a
  reason to refuse an event. A retry may carry a newer version.
- An event Control's catalogue does not have gets `409 unknown_event`. The
  publisher must retry it.

The catalogue and the limits come from `@relayfile/mcp-events`, pinned to one
exact version in `package.json` (currently 0.4.0). Published reference projection
leaves out an oversized URL and marks the root; the full URL can remain in
`detail`. Detail-only truncation does not mark the root. The URL and depth
guards use the package constants, with independent numerical boundary tests.
Control accepts every event in it, but a chat
can only subscribe to the events that `events/list` offers. To move the pin:

1. Run `npm install --save-exact --ignore-scripts @relayfile/mcp-events@<version>`
   and commit `package.json` and `package-lock.json` together.
2. Run `node --import tsx --test test/mcp-event-catalog.test.ts test/mcp-published-output.test.ts`,
   then run the package and workflow cases across the Events suites with
   `node --import tsx --test --test-name-pattern="published 0[.]4[.]0|workflow_run" test/chatgpt-events*.test.ts`.
   These tests use the
   installed package, never skip a missing export, and cover normalized output,
   delivery, deduplication and full reads. The catalogue comparison fails when
   a limit or the list of events changed. Update the numbers there, here and in
   `openapi.yaml` only after checking that the publisher can keep to them.
3. Compare the filter rules of the events chats can already subscribe to. A
   changed rule changes which stored subscriptions match.
4. Check that Control still loads without peer dependencies, as in the image,
   because CI does not build the image on a pull request. Run `npm run build`,
   copy `package.json`, `package-lock.json` and `dist` to an empty directory,
   and there run `npm ci --omit=dev --omit=peer --ignore-scripts` and
   `node -e 'import("./dist/app.js")'`. It must exit without an error.
5. Run `npm audit --omit=dev --omit=peer`. `overrides` in `package.json` holds
   patched versions of two `cheerio` dependencies that the package brings in
   and Control never loads. Remove them once the package no longer needs
   `cheerio`.

Deploy Control before the publisher whenever the catalogue gains an event. A
change to a filter rule or its normalization needs a compatibility note,
because subscription ids are derived from the normalized filters.

##### Slack channels

A Slack subscription takes the channel ID in capitals, as Slack shows it, in
`channelId`, or in `channel` for existing subscriptions. A channel name is refused, because Slack events carry
only the ID and Control cannot look names up yet (#592). A subscription made
by name before this change no longer matches. `relay_events_status` lists it
as `needs_renewal` with the reason, and Control logs one line for each at
startup. Subscribe again by ID, then cancel the old one. A stored name that
looks like an ID, such as `general1`, is not reported: subscriptions were
stored in lower case, so the two cannot be told apart.

A `connectionId` filter must name a Slack connection of this workspace. It
matches only version 2 events that carry `providerAccountId`.

##### Without a version

These shapes are accepted until the publisher sends version 2.

- GitHub sends `{ workspaceId, name: "github.pull_request", eventType, payload, deliveryId? }`.
- Slack sends `{ workspaceId, name: "slack.message.created", connectionId, record, deliveryId? }`.
  Supply the verified Slack connection ID and a normalized record with
  `channel` (the Slack conversation ID), `ts` (the message timestamp), and
  `_webhook.eventType` set to `message.created` or `app_mention`.

##### Workspace ids

In every version, `workspaceId` is Control's workspace id, `rw_` followed by that id, the
imported Cloud id (`rw_…`, `workspaces.cloud_relay_workspace_id`) or the
Relaycast workspace id. relayfile-control bindings accept only `rw_…` ids, so
on a self-hosted installation bind a workspace created here as
`rw_<Control workspace id>`, and one imported from Cloud by its Cloud id. An id
that matches no workspace, or more than one, is answered
`404 {"error":"workspace_not_found"}` and nothing is queued. Without the
credential the endpoint answers `404 {"error":"not_found"}`.

Existing hosted grants are not carried over. Clients must reconnect unless
the operator has a separately reviewed import procedure. Legacy hosted tokens
are not accepted by this issuer or MCP resolver.

## Device sign-in approval from Claude Code on the web

`approve_relay_device` lets a Claude Code on the web session approve its own
Agent Relay device sign-in through its OAuth MCP connection, so the
container's probe joins the relay without a manual approval. It is ported
from Agent Relay Cloud (AgentWorkforce/cloud#6898 and its review follow-up
#6902) and is listed only for an OAuth connection whose request carries a
valid `X-Agent-Relay-Web-Session` (the container's
`CLAUDE_CODE_REMOTE_SESSION_ID`, `cse_…`, sent by the agent-relay-sessions
plugin's `.mcp.json`).

How a code is approved:

1. The device calls `POST /api/v1/auth/device/start` with
   `web_session_id` set to its session id, and optionally `workspace_id`.
   A malformed value gets a 400. Neither field grants anything by itself.
2. The agent in that container calls the tool with the `user_code` its own
   setup printed.
3. The server approves only a pending, unexpired code whose `web_session_id`
   equals the call's header, as the OAuth person, in the connection's
   workspace, while they are a member there. The connection's grant must
   still be live (`McpOAuthConnection.lock`). Every refusal leaves the code
   pending for the approval page.

Web session ids are effectively public, because the claude.ai/code session
URL carries the same id. So the following rules also apply:

- **One request per session.** A second pending request for the same session
  marks every pending one contested (`web_session_contested_at`). None of
  them can then be approved from the session, and `lookup` returns
  `contested: true` so the approval page can warn.
- **Already signed in.** A session this person already approved a bound
  request for, within the device session's refresh lifetime, is refused with
  `web_session_signed_in`. This holds whatever happened to that request
  afterwards: collected, lapsed, or voided by a connector revocation. Only the
  caller's own approvals count. Control checks the database clock after
  acquiring the device lock so a code that expires during the wait is refused.
- **Workspace.** A device that named a different `workspace_id` is refused.
- **Once per session.** The tool approves once per web session per person
  (the signed-in rule above); later sign-ins from that session go through the
  approval page. There is deliberately no count of all approvals per session:
  session ids are public, so a count that included other people's approvals
  would let an outsider exhaust it.
- **Caps.** At most 5 approvals per person in 24 hours, counted durably under
  an advisory lock. Calls are also limited in-process to 10 per person and 5
  per session per 10 minutes.

A refusal never returns an approval link pre-filled with a code. For a code
that is not this session's (`web_session_mismatch`, `device_not_bound`,
`not_found`) it returns no link at all.

The grant is exactly what the approval page grants a device: `DEVICE_SCOPES`
at poll. A device session has no `desktop:workspaces`, so it cannot pick
another workspace.

Membership removal deletes device requests. For a returning person Control
also checks the surviving user audit records, deduplicating by device ID.
A manual approval of a web-session-bound code records the device ID and
session hash under `device.approve_bound_manually`. It counts for the
signed-in check only. Manual denials count for neither limit. A prior
approval without a retained device or audit record cannot be reconstructed.

Every automated approval is recorded twice: `approved_via = 'mcp_web_session'` and
`approved_by_oauth_grant_id` on the request, and a
`device.approve_from_web_session` admin audit event in the same transaction.
The audit target carries ids and a session hash only. Every call also logs a
`device_approval.mcp_web_session` line, and a contested start logs
`device_approval.web_session_contested`.

Revoking the approving OAuth grant revokes the device session's whole token
family and voids an approval the device has not collected yet. Approval and
collection (the device's poll) each share-lock that grant row and refuse if it
is revoked. Revocation locks the row first, so neither can slip past a
disconnect. Approval locks the user and organization before the grant,
then the web session, approver and device row. The poll
reads the approving user, organization and grant without a lock. For a
grant-backed approval it locks the user and organization before the grant,
then locks the request row and verifies the binding again. Departure uses
the same tenancy lock order, and connector revocation locks the grant
before the request row.
`test/web-session-device-approval-postgres.test.ts` runs each race in both
orders against real PostgreSQL (`TEST_DATABASE_URL`).

No new OAuth scope is added. This is a product decision (Khaliq, 2026-11-30):
`relay:mcp` alone may approve the session's own device sign-in.

`MCP_DEVICE_APPROVAL=off` (or `false`, `0`, `disabled`) is the kill switch.
It refuses every call. The tool stays registered, so a client that cached it
gets that refusal, and `describe_capabilities` reports it as restricted. The
switch is read on every request and is on when unset.

#### Callback signing-key rotation

A verified callback-secret change signs deliveries with the current key and the
immediately previous key for 24 hours. Renewing with an equivalent base64 encoding
of the current key preserves that previous key and its original expiry. When an
old destination cannot be decrypted with the configured encryption keyring, a
freshly verified renewal replaces it using the current encryption key, without
retaining an unreadable overlap key. Other destination errors still surface.

Avoid rotating callback secrets while old and new instances run together during
a rollout or rollback. An older instance can overwrite the stored destination
with only its current key, erasing the remaining previous-key overlap. If rotation
overlaps that period, the receiver must accept the new key immediately.

#### Event delivery retries and rollback

Ordinary MCP event deliveries make at most twelve attempts, waiting after each
completed attempt. Repository reconciliation wakes retain the original eight
attempts and exponential delays (4, 8, 16, 32, 64, 128 and 256 seconds). Their
failed-delivery monitor also reports a provider event still retrying 508 seconds
after its first known failure. Failure-age metadata is deleted with its event;
a retry, partial recovery or a failing reconciliation wake does not create
another alert for facts already announced to that chat. A newly assigned chat
can still receive its own alert for those facts. A DM callback's HTTP 410 stops that subscription and restores an
eligible older callback; reconnect explicitly to resume the stopped callback.
HTTP 413 and bodies above 256 KiB fail only that delivery. Refused channel
posts never stop the chat's DMs; channel 4xx responses except 408 and 429 are
terminal for that post.

Before downgrading to an eight-attempt pump, inspect pending deliveries with
`attempts >= 8` in `mcp_chat_event_deliveries`. Let the upgraded pump finish
these deliveries or keep an upgraded pump available to resume them. The old
pump cannot claim them. Downgrade does not undo receiver cancellations or
terminal failures; do not reset attempt counts to bypass the delivery limit.

Explicit cursor replay excludes repository reconciliation wakes, including
wakes that were delivered or were pending before a callback was cancelled.
They describe current work for the reconciler, rather than historical messages.
Ordinary message and provider-event history remains eligible for replay.

Subscription health records the latest safe delivery error and last successful
delivery time, independently of journal retention. A failed callback forces a
fresh signed verification on reconnect, including after process restart or on
another endpoint replica. A receiver-stopped subscription stays visible with
`lastError: "http_410"`; explicit unsubscribe hides it. Unexpected MCP failures
log only the known method, stage and static error class, never callback paths,
secrets, request bodies or database error messages.


#### Named-chat provider reads

A named chat may fetch a provider fact sent on the same connection only when
that fact originally addressed the connection's approved default agent. A
private sibling bot's fact stays private after its subscription moves to the
default agent. The reader's repository/channel assignment still applies.
Relay messages and recent-event listings retain their per-agent boundary.

The stored provider fact pins its original Relay workspace. Refreshing a
same-name subscription in another Relay workspace cannot open its older facts
to a named chat, even if the participant row was rebound in place. The origin
is a private event-row column, outside callback payloads, and a repeat cannot change it.
Known-origin queued facts cannot dispatch after the participant moves to a different Relay workspace.
Every read now compares the immutable event origin with the connection's live Relay workspace, including the original agent's own reads and recent listings. An unknown or empty live binding opens nothing. Moving back reopens messages and successfully delivered provider facts; a provider fact withheld by a move remains closed unless another subscription successfully delivered it.

Migration0161 adds thirteen nullable routing metadata columns and seeds existing subscription/routine snapshots only where their authorized participant and the current workspace agree on a nonempty Relay workspace. Ordinary upgrades keep delivering the next message without a refresh. A missing, blank or disagreeing binding remains unset and sends nothing until a verified refresh; the first refresh from an unset snapshot does not discard intervening source messages. A later refresh that changes a known workspace starts a new wake window. No subscription or event IDs or callback pins change.

The migration never infers event/message origins. Existing #596 provider origins remain usable. Historical facts with no trustworthy origin stay closed for reads and delivery; their delivery rows settle as `event_origin_unknown` without spending an attempt or pinning the cursor. A stale subscription alone withholds only its own delivery; it cannot close the shared fact for another current subscription. Only a known move of the connection away from the event origin marks an undelivered provider fact withheld.

The seed is idempotent and changes routing metadata only. In populated upgrade fixtures it fills one matching callback and one matching routine; repeating it rewrites zero rows. Each unknown/blank/disagreeing fixture fills zero rows. Rolling back the image leaves these columns, snapshots and binding-change trigger in place. The database still records connection wake cutoffs when an old image changes the binding, but the old image ignores the guards and does not enforce isolation. Updating every sender/reader instance is required before relying on the new boundary; refresh snapshots after any workspace move while an old instance was serving. No historical payload, origin, credential, ID or callback pin is rewritten.

The Relay connection also retains a wake cutoff on its durable workspace row. A database trigger records each actual change between known Relay workspaces, including a departure and return between worker polls. It remembers the last known binding through unknown/empty intervals, without treating a transient unknown as a move. This cutoff survives callback replacement, unsubscribe/resubscribe, and routine disconnect/reconnect. A pre-move message that was never queued remains readable by its original agent on return, but cannot wake a newly created instruction; a missing or invalid source timestamp after a move is not positive wake evidence. Reads use the origin boundary, while replay and delivery additionally use the wake cutoff and durable withholding mark.

**Deliberate Cloud difference:** Control follows the stricter terminal-wake rule recorded in626 comment7958509545. Cloud7230 can still replay a message that was never withheld from an older cursor after returning; Control suppresses that wake using the connection cutoff. Historical own-agent reads stay open in the original Relay workspace. This difference is intentional and is not an exact-parity claim for that case.

The move decision, delivery settlement and durable event mark use one SQL-statement snapshot. An out-of-date subscription alone never marks a shared provider fact; a connection that returns during settlement cannot erase the move already observed. Relay messages are marked for wake suppression too, while the mark does not close their historical reads.

Known workspace mismatches terminally settle pending wakes so they cannot pin a cursor. An unknown/empty binding defers for a minute without spending an attempt, until subscription expiry. An observed departure is recorded without erasing the setup realm. Returning to that realm resumes fresh messages, with a new history cutoff so older inbox messages do not become new wakes. A stale subscription cannot send old or new events in a new workspace before a refresh; messages that arrived before that refresh are stored as history without a later wake. The same isolation applies to Grok/Cursor routine event reads and delivery. No routine or image rollout is enabled by this change. A mixed-version rollout cannot enforce this rule in older processes; isolation is complete only once every sender/read instance runs the new guards.

The fallback requires this delivery row's own dispatch receipt or a legacy
`delivered` status; a queued row or an unsent handover copy does not qualify.
A refusal before the HTTPS connection clears only this attempt's newly written
receipt; an earlier actual send remains evidence even if a later retry cannot connect.
An ended subscription retains its own attempted facts only if the delivery has
not been handed over. Older rows without
either proof remain readable by their original agent; no receipt is inferred
from an inherited attempt count.
