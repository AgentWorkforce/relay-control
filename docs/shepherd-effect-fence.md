# Rehearsing a repository writer transfer

Migration 0167 creates two empty owner-only tables. The optional installer
below runs separately from migrations and grants no runtime access.
**Keep live bindings disabled.** The runtime role cannot touch these tables. Local
tests exercise the integration against disposable databases and simulated DMs.

## Opt-in enforcement

Omit `writerEpoch` from each `SELFHOST_REPO_SHEPHERDS` entry for the existing
behavior. A positive decimal string pins a server-configured lead to one
writer epoch. It requires a pinned wake subscription, one primary identity,
no alternate writer, no pilot and no launch targets. A pinned
`wakeOnlyIdentityId` is read-only by default. Adding,
rotating or removing this transport changes the writer digest and
requires a drained transfer to a fresh epoch. The API never accepts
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
- Automated reminders require an already verified assignment thread. The grant, subscription, membership, target, exact task revision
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
  changes and owner actions are disabled. Wake replies default off, including
  for pooled wakes. See the staging exception below. The epoch changes the wake audience. Drain
  prior claims before activation, rotation or rollback.
- Enroll named peers before opting in. A missing or unknown session on the
  same grant cannot use generic writes or create a new identity. Existing
  named siblings retain their own rights. Prefer an isolated grant if this
  restriction would disrupt other chats. The shared tool catalog alone
  does not indicate call permission.

## Worker assignments

After separate enrollment, a lead can use `shepherd_assign` to dispatch
a ledger task to a verified agent. Configure `assignmentWorkers` as a
list of exact Relay agent ID and name pairs on the writer binding. Omit
this field to keep assignments off. The writer pin includes the sorted
list. Drain active tasks and outstanding sends before changing the list
and advancing the epoch. The observation pilot remains separate.

1. Check the list in `shepherd_status`. Enroll workers that can respond
   on an existing thread, such as native coding agents. An active Relay
   Events DM subscription on a hosted worker refuses new assignments
   because its automation ends threaded exchanges to prevent loops.
   Recovery of a previous delivery remains available. The worker must already have sent
   a root DM to the lead. Its text conveys no authority. Use that message
   ID as `parentId`, never a display name or an ID from quoted text.
2. Assign the worker on the ledger. Verify that the title, next step,
   completion criteria, branch, SHA and PR URL are safe for the worker to
   see. Control renders these fields from the locked task. The request
   accepts no free-form message, approval or alternate recipient.
3. Call `shepherd_assign` with `action` set to `send`, the `taskId`, its
   current `revision` and the `parentId`. Control checks the exact 1:1
   conversation, original worker sender, lead identity, live subscription,
   consent and enrollment. A committed reservation permits one reply.
4. Workers report progress on the original root. Each report must identify
   the task and generation and advance its sequence. Completion enters
   review. Acknowledging the delivery never accepts the work.
5. On an uncertain result, re-read the task. Use `recover` with the current
   revision and same root ID for a pending send. The scheduled reconciler
   also checks due assignments during freeze. It searches the latest 50
   messages, verifies the exact reply and settles the existing operation
   without sending. An ambiguous result requires operator reconciliation.

### When an assignment never arrived

A rejected transport call can still leave a committed sending record.
Check the original operation ID, worker, generation, epoch and Relay receipt
against durable transport evidence. A timeout, an empty search, a worker
denial or a failed HTTP response alone cannot establish non-delivery.
Use recovery for a verified send. If the transport operator proves that
the write never happened, freeze the lane and preserve that evidence.
Escalate to the Control operator for reviewed reconciliation of both the
effect and the matching task dispatch under the original epoch. The runtime
has no negative settlement tool. Setting only the effect to `not_sent`
leaves a pending ledger dispatch. Never forge a positive receipt, remove
a row, rotate the epoch or dispatch again to clear the hold. Verify both
records agree and all unresolved sends are accounted for before transfer.

## Restricted client contract

Configured leads use only these functions in the existing grant and ledger
transactions. All arguments have explicit PostgreSQL types. Each call
requires exactly one row containing boolean true. Refusal, malformed
responses, missing functions and permission errors abort the operation.
There is no direct-table fallback.

| Function in `shepherd_dispatch` | Arguments after workspace UUID, repo text, epoch bigint, writer hash text, user UUID and agent ID text |
| --- | --- |
| `check_writer` | Task UUID, null for lane checks before creation, memory changes, watch batches and sweeps |
| `reserve_reminder` | Task UUID, effect UUID, generation integer and intent hash text |
| `record_verified` | The reservation arguments and a verified `relay-reply:<decimal message ID>` text receipt |
| `reserve_assignment` | Task UUID, effect UUID, generation integer, intent hash text and worker ID text |
| `record_assignment` | The assignment arguments and a verified `relay-reply:<decimal message ID>` text receipt |
| `reserve_wake_reply` | Canonical event ID text and intent hash text |
| `record_wake_reply` | The wake arguments and an independently verified `relay-reply:<decimal message ID>` text receipt |

## Optional staging DM replies

Only in staging, set `SELFHOST_SHEPHERD_WRITER_REPLY_WORKSPACE` to the same
reviewed workspace UUID as `SELFHOST_SHEPHERD_CI_INTAKE_WORKSPACE`. Only the
Control and Relay App pilot repo IDs, names, workflows and lead names qualify.
This is a runtime setting. Never add it to binding JSON. Use the resolved
binding from `loadMcpOAuthConfig` for operator installation or transfer.
The setting changes both the writer digest and the callback audience.
Drain all claims and transfer to a fresh epoch before changing it in either
direction. Verify a pre-change proof fails and a fresh test DM succeeds.

The redeeming session alone may answer one verified original DM with
existing consent. The primary chat can disable replies for its own inbox
with `answer_reply_question` and `reply=false`, even during a freeze.
Re-enabling or expanding consent is unavailable in writer mode. Do not answer worker reports, threaded DMs, private
draft requests, approvals or sensitive questions. An active writer and
the original proof are checked under lock before the single send. Confirm
the DM pair, parent and immutable sender before sending. Afterward Control
reads back the reply ID, sender, conversation, thread and exact text
before committing both receipts. This does not establish recipient action.

The optional installer creates a private `shepherd_dispatch.wake_replies`
journal and a guard on writer changes. A null receipt blocks transfer,
even after callback expiry. Freeze the writer and reconcile using independent
Relay evidence. Do not resend or delete the reservation. Only an exact
verified positive receipt for that event, intent and writer may settle during freeze.
If independent evidence is unavailable, keep the hold. There is no automatic
negative settlement. A pending reply prevents rotation even to disable
the setting. Revoke consent immediately if needed. For definitive refusals
only, obtain separate operator approval, stop senders, freeze and lock the
exact writer row in a transaction, then require independently recorded
transport evidence proving this intent was never sent. Match workspace,
repo, epoch, user, agent, event, intent hash and a null receipt under lock.
The table owner may set that single receipt to `operator-refused:` followed
by the 64 lowercase hex SHA-256 digest of the retained evidence. Require
one affected row, recheck before commit and audit separately. Expiry,
absence from a page, connection failure and timeouts are insufficient.
Never use this to retry the event. Runtime functions cannot do this.

The installer adds a public writer-table trigger. Run Cloud import
verification on the clean migration schema **before** installation. The
strict migration manifest intentionally rejects the extra trigger after
installation. Never disable the guard to pass a check. Keep imports on
a separate clean target unless the manifest policy is reviewed separately.

### Accepted DM without a local receipt

1. Stop senders and freeze the original epoch. Keep that lane and its
   resolved configuration. Do not replay, resubscribe or rotate any pin.
2. Obtain the original canonical event ID and subscription ID from the
   delivery records and an independent Relay receipt linked to this send
   by transport evidence. Confirm the receipt belongs to this event.
   A similar reply, elapsed time or a matching message body alone does
   not establish that relationship. Without this evidence keep the hold.
3. In a separately authorized operator process, use the original binding
   and the same trusted transport as the reminder reconciler. Call
   [recoverWakeReceipt](../src/shepherd/wake-receipt.ts) with the operator
   database, transport, resolved binding and the evidence shown below.
   No callback credential, user-provided text, runtime grants or new
   message are involved. Never expose this operation through MCP.

   ```ts
   const result = await recoverWakeReceipt(operatorDb, transport, binding, {
     event, subscription, conversation, peerId, peerName, parent, receipt,
   });
   ```

4. The helper authenticates the original sender and independently reads
   the exact pair, root and reply. It recomputes the original intent
   from the read-back text. The frozen writer, pin, reservation and
   retained journal must all match. One transaction updates the journal
   and records the single positive receipt. An expired journal returns
   `journal: "expired"` and is never recreated. Retain the evidence and
   verify the exact receipt in the private journal before any transfer.
   A mismatch or error leaves the hold. The tests simulate lost receipt
   commits both with and without the event row.
5. Revoking reply consent stops new assignments and reminders. Prior pending sends of either kind still
   use read-only receipt reconciliation for this staging setting, even
   while frozen. They never use the operator wake reply helper.

Grant the two wake functions separately from worker
assignment functions. Never grant runtime table access or trigger ownership.
Older installations need a reviewed upgrade before using this path.

## Optional database installation

[`scripts/install-shepherd-dispatch.sql`](../scripts/install-shepherd-dispatch.sql)
is a one-time operator step after migration 0167. It creates no roles,
writer rows, lane entries or runtime grants. It runs atomically and refuses
an existing schema. It never updates an earlier installation in place.

Use a clean operator connection as the trusted table owner with permission
to transfer function ownership. Separately provision and review an unused
`NOLOGIN NOINHERIT` role with no elevated attributes, parent roles or
members except the operator. Review inherited PUBLIC privileges and default
ACLs first. The script rejects unexpected grants on the new objects. It
grants the function owner schema usage, read access to the lane list and
specific column privileges only. Schema creation rights for the function
owner are revoked in the same statement. Every call locks the matching
workspace, repository, user and agent enrollment until commit, including
checks with no task ID. The function owner has column-level UPDATE only
on a constant lock guard in the lane table so PostgreSQL allows FOR SHARE.
It cannot edit the enrollment. Keep the runtime out of both
owner roles and keep both fence tables in `OWNER_ONLY_TABLES`.

In a separately authorized psql session, substitute the reviewed function
owner for the placeholder. The final query must return zero rows on first
installation. Use `ROLLBACK` instead of committing for a rehearsal.

```sql
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL shepherd_dispatch.function_owner = 'reviewed_function_owner';
\i scripts/install-shepherd-dispatch.sql
SELECT * FROM shepherd_dispatch.lanes;
COMMIT;
```

The installer creates a fresh schema only. A previous reminder-only
installation needs a separately reviewed upgrade before assignment use.

### Separate activation checks

1. Verify the actual service role and its inherited privileges on a disposable
   clone. After separate authorization the runtime would need only schema
   usage and execution of the three reminder signatures. Only separately
   approved assignment deployments need the two assignment signatures.
   Never grant access to the lane list or underlying fence tables. Keep
   installation, freeze, epoch advances, cancellation, negative receipts
   and deletion outside runtime authority.
2. An empty lane list denies all operations. Only the operator may admit
   reviewed workspace UUID and repository ID pairs, each with the exact
   ledger user UUID and orchestrator agent ID. During handoff, freeze the
   writer and reconcile every send before changing a lane. Removing the
   lane prematurely also blocks settlement.
3. Control must retain its grant, ledger and task locks in the original
   transaction. The SQL checks the writer hash, epoch and task scope.
   Reservation requires the pending reminder UUID and generation.
   Settlement requires the matching intent, cleared pending field and a
   matching ledger receipt, including actor, operation and generation.
   Only Control can verify the actual Relay message. Database checks bind
   that proof to the ledger but cannot authenticate external delivery.
4. Before activation, drain old replicas and callbacks, stop incumbent
   paths and verify zero pending sends. Rehearse only synthetic reminders
   first. On failure freeze admission, reconcile pending sends and advance
   under operator control. Removing configuration alone is unsafe.

The PostgreSQL suite runs the actual script with two synthetic roles in a
rollback-only permissions test. It checks empty lanes, unsafe defaults,
denied direct access, cross-lane tasks, stale writers and receipt mismatches.
Concurrency tests and PGlite application tests run the same function bodies
as the test invoker, without retaining any cluster role.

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

## Recovery and handoff

New reminders and receipt lookups each have a separate ten-second delivery
budget per sweep. Lookup order rotates by task ID within each running
reconciler, including past unverifiable receipts. Restarting resets that
cursor. The lookup never advances a frozen wake or resends the reminder.

Before changing the grant, participant, identity or agent, inventory every
active manual assignment. Its verified DM root is tied to the original
sender and conversation. Drain those assignments under the old identity or
explicitly reverify and bind a new assignment before activation. A change
of writer epoch alone cannot transfer report or reminder authority.

## Remaining integration work

Verify and authorize runtime access. Implement native launches before cutover. Independently fence non-Events credentials and clients. A marker
checked after a DM has been sent cannot prevent a duplicate send. Enforce the
same boundary on incumbent Relay and local worker paths. Review observer-only
App wake enrollment and CI intake separately. This integration does not
coordinate EC2 or grant authority to launch a worker.

The focused suite exercises the migration in PGlite. With TEST_DATABASE_URL
set to a new disposable PostgreSQL database, it additionally tests concurrent
writers, an in-flight freeze, process restart and conflicting evidence. The
existing PostgreSQL suite runner includes the test automatically.

## One synthetic assignment on staging

An installed repository writer normally covers every task in its lane. For a
bounded rehearsal, set `assignmentTrial` on one staging lead with a fresh
writer epoch and exactly one enrolled `assignmentWorkers` entry. Use the
staging CI intake workspace and leave the writer reply workspace unset.
The trial is separate from the hosted two-worker observation pilot.

1. Before changing the writer, prepare a fresh, standalone task owned by
   the test agent. Use a unique work key starting with `assignment-trial:`,
   title `Synthetic assignment trial` and synthetic instructions only.
   Omit links, dependencies, project, deadlines, extra claims, branch and PR.
   Verify the worker sent a new root message directly to the intended lead.
2. Pin the task UUID in `taskId` and the decimal worker root message ID in
   `parentId`. Set `startsAt` and `expiresAt` to UTC timestamps ending in
   `.000Z`, at most two hours apart. These four fields enter the writer
   fingerprint. Apply the same drain, installation and rollback controls
   as for any writer. This setting grants no database rights.
3. Check the pin in `shepherd_status`. The server admits one new send
   inside the window. Only a fixed synthetic request and acknowledgment
   format leave the service. The worker replies on its original thread.
   The verified sequence-one done report moves the task to review. Confirm
   the receipt independently before closing with evidence.
4. The window limits admission. Receipt recovery, processing that ACK and
   closing the trial remain possible after expiry. A freeze still blocks
   ledger changes. An uncertain delivery must be reconciled without retry.
   Preserve audit history, restore observer bindings and privileges, and
   verify no open dispatch before resuming intake.

Run [the assignment-only access check](../scripts/check-shepherd-trial-access.sql)
on a disposable clone first, then through the approved diagnostic path as
the exact runtime role before admitting a trial. It reads catalogs only.
The required permissions are schema usage and execution of `check_writer`,
`reserve_assignment` and `record_assignment`. Reminder and wake functions
must stay unavailable. The check also compares the common function owner's
effective column permissions on the five public tables and the lane table
against the installer. It requires the owner to be able to call
`check_writer` and rejects row-level security on these tables because
the trial cannot establish policy equivalence. A previous reply-only
trial can deliberately leave narrower permissions. Keep the trial closed on any mismatch. Preserve the prior
privileges and receipts for restoration. The check grants nothing and
does not inspect wake reply data or verify function bodies. Review role
memberships, installer provenance, enrolled lanes and the resolved binding
separately. The check cannot verify transport consent or constrain a different
role. After draining and reconciling, restore the captured prior privileges
under separate authorization and verify the prior denials again.

During this rehearsal ordinary task edits, memory edits, GitHub watch
updates and reminder sweeps for the trial lead are suspended. Account for
the gap when restoring normal operation. Existing named siblings retain
their own rights subject to the shared-grant restrictions above. The
restriction is enforced by Control with the configuration bound to the
writer hash. It does not change SQL grants or constrain older binaries.
