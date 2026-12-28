# Claude Chat delivery receipts

This API provides person-selected delivery associations and durable dispatch
receipts for the Desktop consumer. The paired macOS/GTK destination picker
and push consumer are developed in relay-app; Cloud parity is tracked in cloud#7343.
This server change alone does not provide installed end-to-end delivery.

Idle identity cleanup preserves rows with a selected Claude delivery route.
Admission classifies at most 32 distinct consumed callback URIs per grant; it
reads one overflow sentinel and refuses a larger set rather than admitting a
truncated set. Repeated uses of one callback consume one entry. Control's
existing launch reservation calls the OAuth grant lock before committing its
intent, and each direct-token mint gets a fresh ten-second abort timeout.
Reservation commit authorizes one dispatch; a later revocation does not cancel
that committed intent or terminate the worker. No database lock spans dispatch.

Enable this path only with both `CLAUDE_CHAT_IDENTITIES_ENABLED=true` and
`CLAUDE_CHAT_DELIVERY_ENABLED=true`. See the
[rollout notes](../claude-chat-delivery-rollout.md) for defaults and limits.

Each receipt identifies a message by user, workspace, Relay realm, immutable
agent ID and message ID. It records the native Claude organization, CSE and
association. The grant and participant references can become null on deletion.
The receipt contains no message body or provider credential.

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
    dispatching --> claimed: certainly not sent or queued, rotate attempt, 30s backoff
    uncertain --> delivered: late confirmation for same attempt
```

An uncertain attempt is never automatically retried. This prevents duplicate
injection after a process restart or lost acknowledgement; it does not promise
that every uncertain attempt actually reached Claude. Successful acknowledgements
are idempotent and cannot be downgraded to uncertain. Stale attempts, other
installations and changed native destinations cannot settle the receipt.

`settle` also accepts `outcome: "deferred"` only from a current, unexpired
dispatch, for the same source and attempt. It asserts that nothing arrived or
entered a provider queue. It never ACKs. The server rotates the attempt ID,
returns `retry_at` after a 30-second backoff and exposes no replacement ID.
Old begin/settle calls fail, including after a lost settlement response. A new
claim after the deadline mints a fresh attempt. Expired or uncertain dispatches
cannot be deferred or settled as refused; only a late delivered confirmation
can resolve uncertainty. Generic native refusal and possibly queued sends must
not be represented as deferred. Account-generation changes still block using
an old account to settle; retaining its fence is preferable to crossing identity.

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
| POST `/:route/deliveries/:message/settle` | Record delivered/uncertain/permanent refused, or defer certain non-delivery with a fresh-attempt backoff; ACK only durable delivered/permanent refused |

Start every push or reconnect at `after_seq=0` (the default). Each request
reads up to 100 pending messages. The server filters delivered, refused and
uncertain receipts. An expired dispatch becomes uncertain before filtering.
The response's `next_after_seq` is the last raw sequence, even if all messages
were filtered and `deliveries` is empty. Use it to fetch the next page.
Stop only when an empty upstream page returns null.

Keep the **start** cursor of each page for claim, begin and settle. For
example, if the request used `after_seq=120` and the response returns
`next_after_seq=220`, use 120 for messages in that response and 220 for
the next GET. Claim verifies upstream membership and saves the delivery ID.
Begin uses the durable claim without an inbox read. Settlement acknowledges
the saved ID directly. Only a legacy receipt without a saved ID needs an
inbox lookup for acknowledgement. A later terminal claim can recover a
failed acknowledgement without repeating native dispatch.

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

A bounded isolated Windows QA check at 2026-12-24T23:29:35Z opened a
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
Inline ACKs allow two seconds of network time after credential setup,
route validation and any legacy delivery lookup. Only the first page
(`after_seq=0`) attempts ACK repair. After reading that page the server
reserves up to four pending delivered or refused ACKs. Each repair has a
500 ms network limit within a 600 ms total budget. The server rechecks
access before returning the page.

Each reservation increments `ack_attempts` and sets `next_ack_at` to
30 seconds after the database time initially, doubling to a one-hour cap. After twelve automatic reservations, repair stops with next_ack_at=infinity; the pending ACK and dispatch fence remain visible through the authorized backlog snapshot. Ordering by that deadline gives later
rows a turn. Only the typed ACK operation's structured HTTP404
`delivery_not_found`, without an unknown outcome, records unavailable to the
bound caller. It sets `ack_unavailable_at`, leaves `acknowledged_at` NULL,
excludes future repair and emits `ack_unavailable`, never `ack_repaired`.
It proves neither prior ownership, successful ACK nor expiry. A generic
404 or410 leaves the ACK pending.
Transient failures stay queued. Repair never acknowledges uncertain work
or authorizes another injection.

A partial index bounds this recovery lookup. Idle streams do no ACK repair or
inbox reads. Lifecycle observations emit immediately so short-lived Worker
isolates do not lose their counts.

The generic native Refused outcome can be temporary and must be settled uncertain. API refused means a definitive terminal refusal, not a transient wait for native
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

The bounded Hellerud observation did not establish long-lived redelivery
and backoff without a node ACK, node eviction behavior or inbox retention
limits. A lower sequence can become visible after a scan passes it.
Starting each new scan at zero lets the client discover it on a later
push or reconnect while it remains pending.

Every operation validates the current grant. Rotating the grant or recreating
a participant for the same owned Relay agent preserves the receipt key.
Previously delivered, refused or uncertain messages remain filtered.

Settlement reports the durable outcome separately from the upstream ACK.
HTTP 200 with `settled=true` and `acknowledged=false` means confirmation
has no successful ACK (pending or definitively unavailable). Do not repeat
native dispatch. Without `after_seq`, a fresh
claim searches only the first 100 pending messages. A missing or incorrect
page-start cursor can return 409. Rescan from zero to recover the cursor.
The response's explicit `acknowledgement` is `acknowledged`, `unavailable`,
`pending` or `not_attempted` (uncertain/unsuccessful settlement). Duplicate
settle and terminal claims return the stored outcome without another upstream
ACK. Opposite concurrent outcomes have one durable winner; losing writers
reread it, cannot overwrite it and cannot count a successful repair.

Unlink/revocation closes a live stream on its next authorization heartbeat,
within 20 seconds; it does not confer permission during that interval. Current
uncertain outcomes still lack a person-facing resolution UI, an explicit known
limitation. This implementation does not claim full installed acceptance.


Idle identity cleanup locks candidate identities with `FOR UPDATE SKIP LOCKED`
before checking selected destinations in a fresh statement snapshot. An
uncommitted bind is skipped rather than waited on; a committed route survives
subsequent cleanup. The creator identity and existing wake/subscription holds
retain their existing protection.
