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

- Ledger edits, memory changes and worker reports require the active writer
  under lock. Memory reads remain available.
  An unresolved effect blocks changes to that task, including reassignment
  and reports that would clear its pending reminder. The original report
  remains in the event journal for later reconciliation. Interactive
  report retries must pass the same assignment checks as automatic intake.
- GitHub watch checkpoints and observations require the live writer. A
  blocked task invalidation rolls back the entire batch so the next scan
  can retry it. Sweep scheduling and audit writes also require a live writer
  and a task with no unresolved effect. A denied writer queues no new wakes
  and leaves due timers unchanged. A separate bounded read of due pending
  reminders can still recover verified receipts during a freeze.
- Only automated reminders on an already verified assignment thread can
  send. The grant, subscription, membership, target, exact task revision
  and writer are checked in the ledger reservation transaction.
  `admitFollowUp` inserts the effect directly as `sending` in that transaction.
  Only confirmed commit allows a single reply. A separate Relay lookup must
  match the message ID, sender, parent, conversation and exact text. Ledger
  and effect settlement then commit together, even during a freeze.
- A timeout, unconfirmed commit, receipt mismatch or failed settlement
  leaves any committed `sending` row unresolved. No automatic resend or
  caller-supplied receipt may clear it. Fenced reminders include a 128-bit
  reference derived from the operation UUID. The reference grants no rights.
  A due sweep can search the latest 50 messages of the same verified DM for
  one matching sender and exact request including the reference. It checks
  the immutable sender ID, parent, text and conversation independently,
  rechecks authorization and pending task revision, then settles only the
  original matching intent and epoch. This works during freeze. Missing,
  ambiguous, older or conflicting evidence stays on hold. Reconcile manually
  with independent evidence before transfer. Never create a replacement ID.
- The opt-in path refuses client-side manual dispatch, manual settlement
  and native spawn, status and release. The Events endpoint does not install
  the generic worker launch or task tools. Fenced primary chats have an
  explicit tool allowlist at call time. Generic sends, channel posts, identity
  changes, owner actions and automatic wake replies are disabled. Pooled
  wakes retain event reads only. The epoch changes the wake audience. Drain
  prior claims before activation, rotation or rollback.
- Enroll named peers before opting in. A missing or unknown session on the
  same grant cannot use generic writes or create a new identity. Existing
  named siblings retain their own rights. Prefer an isolated grant if this
  restriction would disrupt other chats. The shared tool catalog alone
  does not indicate call permission.

## Restricted client contract

Configured leads use only these functions in the existing grant and ledger
transactions. All arguments have explicit PostgreSQL types. Each call
requires exactly one row containing boolean true. Refusal, malformed
responses, missing functions and permission errors abort the operation.
There is no direct-table fallback.

| Function in `shepherd_dispatch` | Arguments after workspace UUID, repo text, epoch bigint and writer hash text |
| --- | --- |
| `check_writer` | Task UUID, null for lane checks before creation, memory changes, watch batches and sweeps |
| `reserve_reminder` | Task UUID, effect UUID, generation integer and intent hash text |
| `record_verified` | The reservation arguments and a verified `relay-reply:<decimal message ID>` text receipt |

The test-only implementation in `test/support/shepherd-writer-functions.ts`
models an owner-managed lane and trusts the synthetic Relay verifier for
receipt content. It is **not** a deployment script or independent proof
of live Relay delivery. The PostgreSQL suite uses a fresh disposable
database, exercises two non-login roles inside a rollback-only transaction
and verifies direct table access and operator actions are denied. The
production schema and grants for these functions remain absent.

## Public staging runtime permission plan

1. Keep both tables in `OWNER_ONLY_TABLES`. Never add them to the ordinary
   runtime CRUD list. Do not start a service with migration-owner credentials.
   Verify the actual runtime role and role inheritance in a disposable clone.
2. In a separate reviewed migration, expose only three fixed functions for
   checking the current writer and unresolved task, admitting a follow-up
   and settling a verified sent follow-up. Match the client contract above.
   Use a dedicated non-login function owner with the minimum column
   privileges, schema-qualified objects and a fixed trusted search path. Revoke default PUBLIC execution
   before commit. Grant only these function signatures to the staging runtime
   after explicit authorization. Restrict admitted lanes to the two approved
   workspace and repository pairs in owner-managed state.
3. The functions must enforce the exact lane, actor hash, epoch, task,
   generation, effect ID and intent. Lock the writer row before checking
   unresolved operations. Reject admission during freeze. Settlement can only
   move a matching sending row to sent with unique namespaced evidence.
   Keep installation, epoch updates, freeze, cancellation, `not_sent`,
   unresolved recovery overrides and all deletion outside runtime authority.
4. Prove with the actual restricted role that direct table reads and writes,
   operator operations, other lanes, stale identities, wrong generations,
   duplicate effects and mismatched receipts fail. Verify concurrent admission
   and freeze in disposable PostgreSQL. Review and authorize runtime privileges
   separately before any staging rollout. No grants are applied here.
5. Drain all old replicas and callbacks. Verify zero pending sends and stop
   incumbent paths before explicit activation. Rehearse only synthetic
   reminders first. On failure freeze admission, reconcile pending sends,
   advance the epoch under operator control and verify the old writer is
   fenced. Removing the configuration alone is unsafe.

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

Implement the permission plan, native launches and server-owned assignment
DMs before cutover. Independently fence non-Events credentials and clients. A marker
checked after a DM has been sent cannot prevent a duplicate send. Enforce the
same boundary on incumbent Relay and local worker paths. Review observer-only
App wake enrollment and CI intake separately. This integration does not
coordinate EC2 or grant authority to launch a worker.

The focused suite exercises the migration in PGlite. With TEST_DATABASE_URL
set to a new disposable PostgreSQL database, it additionally tests concurrent
writers, an in-flight freeze, process restart and conflicting evidence. The
existing PostgreSQL suite runner includes the test automatically.
