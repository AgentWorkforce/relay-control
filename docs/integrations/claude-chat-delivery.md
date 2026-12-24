# Claude Chat delivery receipts

This API provides person-selected delivery associations and durable dispatch
receipts for the Desktop consumer. The paired macOS/GTK destination picker
and poller are developed in relay-app; Cloud parity is tracked in cloud#7343.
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
| GET `/:route/deliveries?after_seq=N` | Up to 100 pending deliveries for that exact hosted participant; returns `next_after_seq` |
| POST `/:route/deliveries/:message/claim` | One source holds an undispatched lease; an earlier durable success can recover acknowledgement |
| POST `/:route/deliveries/:message/begin` | Current source and attempt begin dispatch once, after checking the message is still pending |
| POST `/:route/deliveries/:message/settle` | Record delivered/uncertain/refused; acknowledge upstream only after durable delivered state |

Inbox paging starts at `after_seq=0` (the default). A nonempty response returns
`next_after_seq`, the last delivery sequence in that page; use it for the next
read. An empty page returns null, after which the consumer rotates back to zero.
Paging never acknowledges messages. This lets a consumer reach newer messages
while older uncertain or refused messages remain pending. Cursors are bound
locally to the signed-in account generation and route, and reset on changes.

Include the page's `after_seq` in claim, begin and settle bodies, alongside
`source_id` and the applicable `attempt_id`/`outcome`. This lets the server
verify or acknowledge the same pending delivery on pages after the first 100.
The field remains optional for older clients. If a successful settle omits or
loses its page cursor, the delivered receipt is still durable; a later claim
on the correct page recovers the acknowledgement without another injection.
Invalid, negative, unsafe or duplicate GET cursors are refused.

A new association cannot reuse an old claim, including when relinked to the same
CSE. An old possibly-dispatched receipt blocks another automatic injection.
Uncertain or refused messages remain in the hosted inbox for explicit recovery.
No receipt promises that Claude accepted a send whose result is unknown.

HTTP tests use real personal and OAuth tokens against the local application and
a synthetic Relaycast boundary. They prove authorization, competing-source
fences, retry-safe success acknowledgement, unlink and revocation. PostgreSQL
checks use only disposable QA databases on the existing local server. These
checks do not prove installed Desktop polling or live Cloud delivery.
