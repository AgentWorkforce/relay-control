# Rehearsing a repository writer transfer

Migration 0167 creates two empty owner-only tables. This change adds no
runtime grants, operator interface or automatic writer installation. **Keep
live bindings disabled.** The runtime role cannot touch these tables. Local
tests exercise the integration against disposable databases and simulated DMs.

## Opt-in enforcement

Omit `writerEpoch` from each `SELFHOST_REPO_SHEPHERDS` entry for the existing
behavior. A positive decimal string pins a server-configured lead to one
writer epoch. It requires a pinned wake subscription, one primary identity,
no alternate identity, no pilot and no launch targets. The API never accepts
an epoch from a tool or message. Missing grants, absent or frozen rows and
mismatched writer pins reject new mutations. Ledger reads remain available.
This flag is configuration, not persistent protection against older binaries
or removal of the flag. Drain every previous writer before changing it.

- Ledger edits and worker reports require the active writer under lock.
  An unresolved effect blocks changes to that task, including reassignment
  and reports that would clear its pending reminder. The original report
  remains in the event journal for later reconciliation.
- Only automated reminders on an already verified assignment thread can
  send. The grant, subscription, membership, target, exact task revision
  and writer are checked in the ledger reservation transaction.
  `admitFollowUp` inserts the effect directly as `sending` in that transaction.
  Only confirmed commit allows a single reply. A separate Relay lookup must
  match the message ID, sender, parent, conversation and exact text. Ledger
  and effect settlement then commit together, even during a freeze.
- A timeout, unconfirmed commit, receipt mismatch or failed settlement
  leaves any committed `sending` row unresolved. No automatic retry or
  caller-supplied receipt may clear this. Preserve the operation ID and
  reconcile manually with independently verified evidence before transfer.
- The opt-in path refuses client-side manual dispatch, manual settlement
  and native spawn, status and release. A client could send a DM after the
  precheck, and the native spawn journal can outlive a request. Both need
  independent transport integration. Generic messaging and ordinary launch
  tools are outside this fence. Do not rely on it for a live cutover.

## Transfer protocol

1. Complete the independent [handoff checks](shepherd-handoff.md). Freeze
   incoming work at a durable cursor, drain the pinned incumbent, reconcile
   receipts and prove every previous writer is stopped or fenced. Get explicit
   cutover approval. Never bootstrap on a missing row during normal dispatch.
2. A trusted operator can install the first writer once per workspace and
   repository. The server must provide a validated lead binding, verify the
   current grant, membership and exact primary chat, and compare a pinned epoch
   on every call. Never take a writer, authorization result or epoch from a
   model, message or tool argument. Epochs are decimal strings. A worker
   assignment generation is separate from the repository epoch.
3. Reserve the effect in the same transaction as a validated ledger operation.
   Use the durable dispatch or follow-up UUID, the task ID and generation, the
   exact transport target and a digest of the canonical request. A retry must
   reuse these identifiers. Hold grant, ledger and task locks in the existing
   order before touching the writer row. Let all errors abort the transaction.
4. For a deferred reservation, call beginEffect immediately before transport. Its authorization callback
   must lock and recheck live authorization, current task revision, assignment,
   operation and target, and return true only for the exact prepared intent.
   Use an immutable request snapshot. Only a successful commit permits one
   network call, with the same operation ID as the transport idempotency key.
   Never perform network writes in the authorization callback.
5. Settle the effect and ledger receipt together using independently verified,
   namespaced evidence. Reserve not_sent for a definitive refusal with no
   possible delayed send. Missing or ambiguous responses leave sending in place
   indefinitely, including after process death. Reconcile the original operation.
   Never allocate a new ID to bypass this hold.
6. Freeze closes admission and cancels unstarted reservations. A send admitted
   before freeze may still reach the transport. Reconcile every sending row
   before advancing. Only the original epoch can settle during freeze. Advance
   only on a verified drain, including other delivery channels. Rollback also
   requires a new epoch and explicit authorization. Preserve the writer row and
   operation history through recovery. A database restore requires an external
   write freeze and reconciliation before reactivation.

## Remaining integration work

Design least-privilege runtime access separately. Keep installation, freeze
and activation operator-only. Implement native launches, server-owned
assignment DMs and verified recovery before enabling any lead. Prevent ordinary message
routes or launch tools from issuing assignments outside that path. A marker
checked after a DM has been sent cannot prevent a duplicate send. Enforce the
same boundary on incumbent Relay and local worker paths. Review observer-only
App wake enrollment and CI intake separately. This integration does not
coordinate EC2 or grant authority to launch a worker.

The focused suite exercises the migration in PGlite. With TEST_DATABASE_URL
set to a new disposable PostgreSQL database, it additionally tests concurrent
writers, an in-flight freeze, process restart and conflicting evidence. The
existing PostgreSQL suite runner includes the test automatically.
