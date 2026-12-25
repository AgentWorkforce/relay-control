# Claude Chat delivery rollout notes

## Latency, paging and rollout limits

Inline acknowledgement resolves the credential, revalidates the route and, for
legacy receipts, finds the delivery ID before starting its network deadline.
The durable receipt write follows that deadline. `ack_inline_failed`,
`ack_repair_failed` and `ack_repaired` distinguish those paths using fixed
aggregate counters. No message or identity labels are logged.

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
