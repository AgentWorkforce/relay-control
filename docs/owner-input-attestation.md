# Native owner-input provenance

Control serves `POST /api/v1/workspaces/:workspaceId/messaging/owner-input/attest`
and its `/cloud` alias with the same wire contract as Cloud #6965. The verified
Desktop bearer must belong to the owner and workspace in the request. Browser
cookies, unverified device sessions, provisioned machine credentials and MCP
tokens cannot call it. Delegation signing does not need to be enabled.

The body names `owner_user_id`, `sender_agent_id`, `recipient_agent_id`,
`recipient_session_id` and `message_id`. Control reads the recipient's encrypted
token itself, verifies its live Desktop identity and exact native session, and
fetches that recipient's stored pending delivery. It never accepts a recipient
token or a caller's description of the sender as proof.

`owner_bot` binds the workspace, owner, sender, recipient, native session and
message and expires in 30 seconds. It requires a direct completed claim or a
live OAuth connector pinned to the sender's immutable id. Workers reached by a
launch chain do not qualify. Existing sender names only find the current agent;
the live immutable id and registered identity status must still match. Active,
idle, waiting, blocked and offline, plus legacy online and away, are registered work states; released and
unknown states refuse. The request rechecks
membership, bearer, relay binding, recipient and sender proof after network IO.
This is provenance only, never an action approval, publication go or permission
answer. It sends and acknowledges no message.

An ordinary sender returns `not_owner_bot`. Historical or revoked owner bindings
return `refused`, including after a grant is deleted. Unknown dependencies and
gate-only installs return retryable HTTP 503. Desktop must keep input waiting on
an outage; it must not downgrade it to peer input. All replies are uncached and
include `X-Request-ID`; stage/reason counters contain no message or identity data.
Admission allows 120 requests per minute per verified owner across workspace
paths, before membership or Relaycast lookups. A dependency's 401, 403 or 429
is an opaque retryable 503 here; it is not a refusal of the Desktop caller.

## Binding time and migration

Migration `0111_owner_input_pin_time.sql` adds nullable grant pin evidence and a
sender-history table owned by Control. It does not infer historical pin dates.
The database sets a pin time when an immutable id changes, or when the currently
authenticated grant writer explicitly renews a legacy NULL pin. Repeating an id
or synchronizing a sibling name does not renew that evidence. Dated eligible
grants are selected before the bounded reader limit, so legacy sibling grants
cannot hide a valid dated grant. An old queued message predating renewed proof
remains refused; a later message can qualify.

Sender history can only refuse an input, never authorize one. It is purged by
user/workspace cascades, and late grant cleanup cannot recreate it after purge.
The backfill writes only this new table. Production deployment must account for
the grant count and migration execution time through the normal deploy pipeline;
this source change performs no live migration. Trigger replacement requires
PostgreSQL 14 or newer.

The migration CLI commits schema changes and restricted-runtime grants in the
same advisory-locked transaction. Old runtime writers cannot see the new
sender-history trigger before the role can use its table. A grants failure
rolls back the schema and migration ledger too; it cannot leave the previous
runtime permanently unable to write OAuth grants during a rolling upgrade.

The message timestamp must be at least one second after the latest creation/pin time in its proof
and no more than one second ahead of the API clock. Database, Relaycast and API
clocks must be synchronized. There is no lower-bound skew grace: a message just
before authority was established must not be accepted. Monitor `message_time`
refusals during rollout; an outage or clock issue is not a reason to weaken
sender verification.

## Delivery prerequisites

The endpoint alone does not enable native delivery. Desktop needs an installed
`CloudAccess::attest_owner_input` adapter, and managed native receivers also need
the transport from Relay #2366 and layered-agents #108. Installation and live
human/owned-bot/forged-sender verification remain separate rollout steps.
