# Claude Chat delivery rollout notes

## Upstream liveness contract

Each node heartbeat carries a fresh ID. At most one is outstanding and must
receive a matching `v:1,type:reply,ok:true` with
`data:{agent_presence:true,agent_id:<bound recipient>}` within thirty seconds.
Stale/unrelated frames and SSE keepalives cannot extend that deadline. Silence
closes the source and SSE stream, releases the lease and allows reconnection;
no idle heartbeat reads an inbox. The first beat is sent at fifteen seconds,
so initial silence is detected within forty-five seconds, subject to runtime
scheduling.

The positive bound-agent reply exists in Relaycast engine v15.0.0 at
`a70d4d68014ba4d37d21d370ee5ebc67b96a49d7`, `engine/node.ts` and
`conformance/nodePresence.test.ts`; the owning lane also identifies gateway
`57b17b18` coalesced replies. Verify the actual target's support before enabling
the feature. An older/no-reply target times out; source evidence is not proof
of a deployed revision. This is socket round-trip evidence, not database
authorization or a delivery ACK. Existing authorization and receipt checks stay
in force; there is no generic ping or polling fallback.

## Dormant identity switch

Delivery additionally requires `CLAUDE_CHAT_DELIVERY_ENABLED=true`, independently
default-off. Disabling delivery preserves identities, destination rows and
dispatch fences, refuses new delivery calls and closes existing streams at
their next authorization check (at most twenty seconds). It neither revokes
the selected Relay identity nor enables another sender. Enable/rollback of
this switch remains a separately authorized operation.

`CLAUDE_CHAT_IDENTITIES_ENABLED` enables the identity and delivery paths only
when its value is exactly `true`. It is non-secret configuration read on every
request. Unset or `false` preserves the original connector actor and shared
inbox. Delivery content and mutation endpoints refuse authenticated requests with 503 while disabled; personal delete-only unlink remains available.
Disabling the switch does not delete chat identities or dispatch fences;
re-enabling it resolves the same grant/session identity again. Other connector
types retain their existing behavior.

Automatic `claude-chat-<16 hex digits>` names have a separate limit of 1,000 per
grant. Person-chosen names retain their 100-name budget. At the automatic
limit, a new chat cannot take another chat's automatic name. The failed
request leaves the shared inbox untouched. Use `list_relay_identities` to
review names. Only at the person's explicit request, release an unused
automatic identity with `release_relay_identity` and retry. Releasing a
person-chosen name frees only a person-chosen slot.

With `use_relay_identity`, the person can choose a name within the separate
budget, reuse a person-chosen name, or select the exact original connector
name to use the shared inbox without consuming a slot.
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

Migration 0176 caps metadata lock waits at one second, preserves a stricter
existing timeout and restores the prior setting before later migrations
and runtime grants. A
contended lock fails the migration, rolls back its transaction and must not promote a
new service revision; retry through the approved migration path after the
contention is resolved. Do not loop an unattended retry against live writers.
Invalidation UPDATE triggers name only authority columns, avoiding calls on
unrelated timestamp/settings updates. The canonical schema manifest tracks these SQL-only functions/triggers;
actual PostgreSQL tests also assert all six
triggers and their UPDATE column restrictions after applying the migration.

Bind retains short FOR SHARE locks on authority rows until association insertion,
so a concurrent authority change cannot miss a newly committed association.
Existing-route reads and transitions instead lock only the exact association,
then its personal token session. Invalidation triggers serialize authority changes
by deleting that association; shared workspace/membership/grant rows are read
without row locks on the hot path. Real PostgreSQL tests prove the shared rows
can be locked independently and that grant/membership invalidation racing a
transition blocks and then refuses it. Network mint, inbox and ACK calls run
outside these locks. Initial live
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

### ACK backlog and rollback follow-up

Automatic ACK repair reserves at most four rows per push-triggered first page.
Failed reservations back off from 30s exponentially to a 1h cap. After twelve
automatic reservations, `next_ack_at` becomes infinity and the row is excluded
from further automatic repair. This is a suspended ACK, never successful delivery
acknowledgement or permission to reinject. Its terminal dispatch fence survives.
A valid authenticated repeat settlement can still confirm the saved upstream ACK;
no direct database edit, automatic discard or fence deletion is permitted.

Delivery pages expose `acknowledgements` with pending count, retry-exhausted count
and oldest pending age in seconds. First-page scans emit the same payload-free
`claude_chat_ack_backlog` snapshot (not an additive counter). This query is scoped
to the authorized immutable actor; representative database latency and retained
fence growth remain rollout capacity gates, not measured production claims.

The 600ms total repair budget deliberately includes reservation work. Moving it
after a potentially slow reservation would weaken the fresh-page latency bound.
A slow reservation can postpone at most four automatic attempts; exponential
backoff and exhaustion remain observable and do not consume a message. This is
an explicit tradeoff for review, not a claim that every reserved row was sent.

Personal DELETE-only unlink remains allowed when the delivery or identity switch
is off. It removes the association/cached ciphertext, retaining identity and
receipt fences. All content, bind, transition and stream operations still refuse.
Credential/inbox setup is reused only within a finite HTTP request, with fresh
route authorization; long-lived stream retries still refresh credentials.

Known native preflight non-delivery and Core Retry/Waiting may settle deferred:
nothing arrived or entered a provider queue. The server accepts this only from a
live dispatch with the same source/attempt, rotates the attempt ID and returns a
30-second retry deadline without ACK or replacement ID. A fresh claim after the
deadline mints another ID; stale begin/settle calls cannot send again. The
Desktop resumes this pushed catch-up at its deadline. Local unavailability
retains the pending catch-up, reading routing metadata only until readiness
returns; a completed/empty pass ends retry. There is no idle inbox polling.
Generic refusal, accepted/queued and possibly sent outcomes stay
uncertain. Expired/uncertain dispatches cannot defer/refuse; only late delivered
confirmation resolves uncertainty. Account-generation changes still prevent
using another sign-in to settle the old receipt. Installed behavior/live quiet
retry remain separate acceptance gates.

The actor ACK summary is now computed/returned only on first pages. page()
already reauthorizes after the upstream read; first-page summary reauthorizes
after repair, reducing redundant route/token transactions. Representative
personal-token lock/MultiXact/backlog capacity and safe fence compaction remain
real-target holds, with no automatic receipt TTL.

A mark already in flight may outlive the600ms hard budget and be lost at process
termination. A later exact scoped miss can therefore mean a successful ACK lost
its local mark. Unavailable is not proof of non-ACK, ACK success or permission
to retry dispatch; it is not counted as repaired. Preserving the request bound
instead of waiting indefinitely for that mark is an explicit review tradeoff.
Trigger caller privileges remain a BEFORE-real-migration gate, regardless of
flag state. Route unlink clears ciphertext; its metadata stream lease may last
until the next fresh authorization check. No operation authority is inferred.
