# Claude Chat delivery rollout notes

## Upstream liveness hold

Canonical Relaycast node heartbeats do not currently return a positive reply.
SSE keepalives prove downstream reader progress, not upstream liveness. A
half-open upstream can remain dark until the ten-minute stream lifetime;
the sixty-second lease-expiry bound applies only after a detected disconnect.
Positive node-level ping/pong or an equivalent confirmed contract, with a
silent-socket regression, remains a pre-enablement gate. Closing every quiet
socket would reconnect healthy idle streams and trigger periodic catch-up
reads, so it is not a polling-free fix.

## Dormant identity switch

`CLAUDE_CHAT_IDENTITIES_ENABLED` enables the identity and delivery paths only
when its value is exactly `true`. It is non-secret configuration read on every
request. Unset or `false` preserves the original connector actor and shared
inbox. Delivery endpoints refuse authenticated requests with 503 while disabled.
Disabling the switch does not delete chat identities or dispatch fences;
re-enabling it resolves the same grant/session identity again. Other connector
types retain their existing behavior.

Automatic `claude-chat-<16 hex digits>` names have a separate limit of 1,000 per
grant. Person-chosen names retain their 100-name budget. At either limit, reuse
or explicitly release a name; automatic selection fails closed rather than
silently moving a conversation into the shared inbox. The exact original
connector name can be selected explicitly without consuming another slot.
Identity creation accepts new names of at most 64 characters, including an
exception for that exact original name; existing longer names remain releasable.

The automatic name pattern is reserved. Explicit selection permits only this
chat's derived automatic name or the exact original connector name; other
matching names refuse before allocation, preserving the person-chosen quota.

Shipping these defaults does not enable production traffic. A production flip
requires its own authorized rollout, current validation and rollback contract.

## Latency, paging and rollout limits

Inline acknowledgement resolves the credential, revalidates the route and, for
legacy receipts, finds the delivery ID before starting its network deadline.
The durable receipt write follows that deadline. `ack_inline_failed`,
`ack_repair_failed` and `ack_repaired` distinguish those paths using fixed
aggregate counters. No message or identity labels are logged.

Inline transition ACKs allow 2s of network time. Repair allows 500ms per ACK
inside an unchanged 600ms total scan budget. These bounded defaults accommodate
the review's 200ms regression case without claiming production latency figures.

A transition's `after_seq` is the exact page-start cursor used to read the page
containing that message. It is not that response's `next_after_seq`. The first
page starts at zero. A missing or wrong page-start cursor can return 409; rescan
from zero to recover it. The consumer carries each page-start cursor through
claim/begin/settle. Later pages do no ACK repair.

Migration 0176 sets a transaction-local one-second metadata lock timeout. A
contended lock fails the migration, rolls back its transaction and must not promote a
new service revision; retry through the approved migration path after the
contention is resolved. Do not loop an unattended retry against live writers.
Invalidation UPDATE triggers name only authority columns, avoiding calls on
unrelated timestamp/settings updates. The canonical schema manifest tracks these SQL-only functions/triggers;
actual PostgreSQL tests also assert all six
triggers and their UPDATE column restrictions after applying the migration.

Short FOR SHARE authorization transactions prevent a binding from committing
across an authority change that otherwise invalidates only already-visible
routes. Network mint, inbox and ACK calls run outside these locks. Initial live
QA is one selected actor/workspace with one leased stream. A broader rollout
still requires an authorized concurrent-stream/load budget and monitoring of
lock waits, pg_multixact SLRU activity and oldest multixact age. Coalesced wakes
and first-page-only repair reduce scan cost; no new distributed per-route REST
rate limiter or measured production capacity is claimed.

Dispatch fences currently persist for the owner/workspace lifetime. Removing
participant or grant provenance does not prune them. Any future archival must
retain the owned actor/message key and terminal/uncertain state as a durable
tombstone. No automatic TTL is safe until deployed upstream retention and replay
bounds are certified; an upstream default TTL alone is not that certificate.
