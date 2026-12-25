# Claude Chat delivery receipts

This API provides person-selected delivery associations and durable dispatch
receipts for the Desktop consumer. The paired macOS/GTK destination picker
and push consumer are developed in relay-app; Cloud parity is tracked in cloud#7343.
This server change alone does not provide installed end-to-end delivery.

Each receipt binds one message to the exact user, workspace, OAuth grant,
grant-owned participant, Relay realm and immutable agent ID, native Claude
organization and CSE. It contains no message body or provider credential.
The personal caller and the current delivery association must be authorized
inside every transaction. The store also locks and checks the live grant,
Relay scope, owned named participant and current workspace realm.

Two Desktop installations compete for one 30-second claim. Only the current
claimant can begin dispatch. An expired claim can move to another installation
only while no dispatch has begun. Beginning dispatch durably records that a
send might reach Claude; repeating begin never authorizes another injection.

```mermaid
stateDiagram-v2
    [*] --> claimed
    claimed --> claimed: expired, new claimant
    claimed --> dispatching: current claim begins once
    dispatching --> delivered: confirmed success
    dispatching --> refused: confirmed refusal
    dispatching --> uncertain: timeout or unknown result
    uncertain --> delivered: late confirmation for same attempt
    uncertain --> refused: late refusal for same attempt
```

An uncertain attempt is never automatically retried. This prevents duplicate
injection after a process restart or lost acknowledgement; it does not promise
that every uncertain attempt actually reached Claude. Successful acknowledgements
are idempotent and cannot be downgraded to uncertain. Stale attempts, other
installations and changed native destinations cannot settle the receipt.

An association must come from an explicit action by the person in Desktop,
with fresh personal authentication and current local consent. Storage enforces
one hosted participant to one native CSE within the person’s workspace. The
generation changes after unlink/relink. Grant revocation, participant changes,
identity reset, membership changes and realm changes permanently invalidate
the association, even if a former value is later restored. Local opt-out must
call unlink, and the consumer must check local consent before every injection. Unavailable or conflicting destinations keep messages in the hosted
inbox. A bounded scan of provider history cannot establish global uniqueness
of inherited tool IDs and must not create an automatic association.

The API accepts an exchanged personal cli:auth bearer only. Cookie requests,
OAuth MCP credentials, delegated/provisioned sessions and original handoff
tokens cannot manage routes or dispatch receipts. Every transaction rechecks
the live personal token through its own SQL executor and validates current
membership, grant, immutable actor, realm and routing generation. Association, message
reads and acknowledgements are delivery-only. They must not alter native
attestation, `linkedDesktop`, `assertActor`, delegation or owner approval.
Desktop must check consent again immediately before native injection and use
the receipt fence across all installations. Shipping Cloud parity and the
paired macOS/GTK consumer, followed by installed end-to-end verification, is
still required before delivery is complete.


The API lives under `/api/v1/workspaces/:workspace/messaging/claude-chat-routes`:

| Method and suffix | Result |
| --- | --- |
| GET collection | Eligible owned Claude identities and active routes; no credentials |
| PUT collection | Explicit `confirmed: true`, identity ID, native organization ID and CSE create a route; conflicts refuse |
| DELETE `/:route` | Idempotent unlink; durable dispatch receipts survive |
| GET `/:route/events` | Recipient-bound SSE notifications; subscribe before a finite inbox catch-up |
| GET `/:route/deliveries?after_seq=N` | Up to 100 pending deliveries for that exact hosted participant; returns `next_after_seq` |
| POST `/:route/deliveries/:message/claim` | One source holds an undispatched lease; an earlier durable success can recover acknowledgement |
| POST `/:route/deliveries/:message/begin` | Current durable claim and opaque attempt begin dispatch once; no upstream inbox read |
| POST `/:route/deliveries/:message/settle` | Record delivered/uncertain/refused; acknowledge delivered or refused only after that durable terminal state |

Inbox paging starts at `after_seq=0` (the default). The server skips its durable
contiguous terminal prefix and filters terminal receipts from each raw page.
`next_after_seq` is the last raw sequence, including when all items were filtered
and `deliveries` is empty. Continue while this cursor is non-null. Only an empty
upstream page returns null. A later page cannot advance the saved prefix over
an unscanned gap or an undispatched claim. The prefix survives reconnects for
the exact owned participant, grant, realm and immutable actor. Paging never
acknowledges uncertain messages, which remain retained upstream.

Include the page's `after_seq` in claim bodies alongside `source_id`. Claim
verifies upstream membership once and saves its observed delivery ID. Begin
uses the durable receipt and does not read an inbox. Settlement acknowledges
the saved ID directly, even if its optional page cursor is missing. The old
cursor lookup remains only for a legacy receipt without a saved delivery ID.
Delivered/refused acknowledgement failures are observable and recoverable by
a later terminal claim without another injection.
Invalid, negative, unsafe or duplicate GET cursors are refused.

A new association cannot reuse an old claim, including when relinked to the same
CSE. An old possibly-dispatched receipt blocks another automatic injection.
Uncertain messages remain in the hosted inbox for explicit recovery. Refused
messages can be acknowledged after the terminal receipt commits. Receipts do
not expire automatically: they protect against replay after unlink/relink.
No receipt promises that Claude accepted a send whose result is unknown.

HTTP tests use real personal and OAuth tokens against the local application and
a synthetic Relaycast boundary. They prove authorization, competing-source
fences, retry-safe success acknowledgement, unlink and revocation. PostgreSQL
checks use only disposable QA databases on the existing local server. These
checks do not prove installed Desktop injection or live Cloud delivery.


## Push delivery without inbox polling

Desktop subscribes to `/:route/events` before its first catch-up. The server
registers the exact hosted recipient through `/v1/node/ws`, waits for a successful
registration reply, then emits `ready`. A recipient delivery emits `inbox_changed`.
Both SSE events contain only the selected route ID. No message body, agent
credential or node credential reaches this stream. Neither socket frames nor
SSE events acknowledge messages or authorize native injection.

While idle, socket heartbeats maintain transport presence and SSE comments
renew the authorized stream lease. They do not read an inbox. Only `ready` or
`inbox_changed` starts a finite, paginated inbox drain. Reconnecting subscribes
first and catches up from zero, so messages arriving during a disconnect are
covered by durable receipts. A known undispatched claim may return `retry_at`;
the consumer can schedule one retry at that lease deadline. Dispatching,
uncertain and refused receipts never schedule automatic reinjection.

Minting a direct node credential rotates it upstream. The server therefore
stores one encrypted credential per owned participant and serializes renewal;
it does not mint on each connection. A single 60-second opaque stream lease
prevents two servers from competing for the same node connection. Authorization
is rechecked at acquisition and every renewal. An explicit upstream 401/403 or a correlated `node_token_invalid`
registration refusal can renew a refused token once. Redirects, timeouts and malformed upgrades cannot.
Node credentials remain server-only. A closed stream releases only its own
lease; a crashed server's lease expires. Cloud uses its Worker upgrade API;
self-hosted Control uses a server-side WebSocket connection.

Both transports use Authorization headers, with no token in the URL. Minting
and encryption happen outside authorization transactions. An independent
35-second stalled-reader deadline and ten-minute stream lifetime close the
upstream node. Unlink/invalidation clears the cached ciphertext while preserving
the old stream's opaque lease until cleanup. Fixed aggregate reason counters
cover minting, refusal, contention, timeout, closure, uncertainty and ACK failure;
they contain no identities, URLs, tokens or message bodies.

Before activation, the owning Relaycast service must confirm strict
`GET /v1/deliveries?after_seq=N` pagination and that an attached node which sends
no `delivery.ack` leaves messages readable through the hosted HTTP inbox until
explicit acknowledgement. This is a required contract, not a claim about the
currently deployed service. The paired branches remain held until confirmed.

A bounded Hellerud Windows QA check at 2026-12-24T23:29:35Z opened a
header-authenticated direct socket for its own isolated native actor, received
registration acknowledgement and a matching `deliver`, sent no delivery ACK,
and read the same message from HTTP while the socket remained attached.
`after_seq` equal to that message's sequence returned an empty page. This is
one live native-actor retention/cursor observation; hosted admission, long-lived
redelivery/backoff and the deployed service revision still require the owning
service's confirmation. It does not prove native Chat injection or history sync.

## Recovery and known contract limits

Setup renews and reauthorizes the same opaque lease immediately before each
mint and each socket open, including the single explicit-refusal retry. A lease
lost during setup prevents further mint/open work; publication still checks
that exact unexpired lease. Tests force database-clock expiry between mint and
publication and refuse the stale result without replacing a later holder.

A terminal delivery's upstream identifier and successful ACK time are durable.
Each finite, push-triggered catch-up repairs at most four pending delivered/refused
ACKs after reading the page, independently of the saved terminal prefix. Each ACK
has a 150ms deadline and the entire repair has a 600ms budget, including a sender
that ignores cancellation. A reserved row increments ack_attempts and receives
a database-clock next_ack_at 30s later. Ordering by that deadline gives later
rows a turn instead of repeating the oldest failures. Confirmed absence (404/410)
finishes ACK repair; transient errors stay queued;
they cannot authorize another injection and never acknowledge uncertain work.
A partial index bounds this recovery lookup. Idle streams do no ACK repair or
inbox reads. Lifecycle observations emit immediately so short-lived Worker
isolates do not lose their counts.

Refused means a definitive terminal refusal, not a transient wait for native
input authority. A refusal commits its receipt before ACK deliberately removes
that pending delivery. It is not automatically retried. Begin honors an owned,
unexpired claim for at most 30 seconds even if another reader acknowledges the
upstream delivery in that interval; it does not perform another page read.

There is currently no supported person/operator resolution surface for an
uncertain native outcome. It remains fenced and unacknowledged; upstream
retention/size limits still apply and are not yet confirmed. Do not infer
indefinite retention or bypass the fence with direct database changes. Clearing
cached ciphertext on unlink leaves only lease/actor metadata until participant
cascade removes the cache row.

The current service contract remains UNCONFIRMED in paired
[Control #716](https://github.com/AgentWorkforce/relay-control/pull/716): no-node-ACK
redelivery/backoff, node health/eviction, inbox retention bounds, and monotonic
sequence visibility. Once sequence N is visible, a previously invisible lower
sequence must not appear later behind the saved prefix. The bounded Hellerud
observation does not establish those long-lived or hosted-policy properties.

Grant authorization and receipt identity are separate: each operation validates
the current grant, while receipts and offsets match the same owned immutable
actor (person, workspace, participant, realm and agent). Reauthorization does
not create a new dedupe domain. The optional stored grant is provenance; deleting
an old grant sets it null rather than deleting a fence. An uncertain/terminal
receipt remains actionable and filtered after rotation. Actor cursor continuity
is preserved under the same owner, subject to the unconfirmed monotonic
visibility contract.

Settlement returns durable settled separately from acknowledged. A successful
settle with an unavailable ACK is HTTP 200 with settled=true, acknowledged=false;
this means ACK confirmation is pending, not that native dispatch should repeat.
Claim without after_seq checks only the first page after the saved actor cursor;
callers claiming later-page messages must carry that page's cursor. A missing
cursor can return 409 even if the message exists on a later page.

Unlink/revocation closes a live stream on its next authorization heartbeat,
within 20 seconds; it does not confer permission during that interval. Current
uncertain outcomes still lack a person-facing resolution UI, an explicit known
limitation. This implementation does not claim full installed acceptance.
