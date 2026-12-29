# Repo shepherd staging pilot

Use one private ChatGPT Work thread per repository with the Events connector.
The connector needs both relay:events and relay:mcp. Leave existing leads in
charge. Keep SELFHOST_REPO_SHEPHERDS unset until each interactive chat and
automation has been verified independently.

1. Name the chat with use_relay_identity and check relay_events_status.
   For gpt-repo-* names the enrollment object contains non-secret references.
   Verify the owner and workspace against the live roster. Check thisChat
   on the active relay.message subscription. Do not copy listen keys,
   session headers, tokens, or callback destinations into configuration.
2. Use a unique test DM and verify a threaded reply in the original
   conversation. Compare the identityId seen by the interactive chat with
   the one returned from relay_events_status during two real wakes. If
   the latter is distinct and stable, use automationIdentityIds only when
   explicitly granting full interactive access. For callback-only access
   use the secondary option below. For rotating wake sessions, verify
   the interactive enrollment twice
   and pin only the exact active thisChat subscription IDs in wakeSubscriptionIds.
   Never approve a name alone. Treat evt_w callback values as credentials.
   In each wake, call get_event first with that value. Never log,
   quote or save it. The first session to redeem it can read that single
   delivered event for ten minutes from dispatch. The session can be unbound
   or the exact primary chat pinned to that subscription. An observer or a fenced
   lead can also use one explicitly pinned secondary. Other named chats cannot
   redeem it. Only unbound sessions become permanently wake-only.
   Fenced leads have no generic messaging. Wakes default to read-only
   except for [scoped staging replies](shepherd-effect-fence.md#optional-staging-dm-replies).
   In observe mode the primary retains manual messaging. Its automatic
   replies always require a redeemed wake. Only a verified DM with
   replyMode answer allows one threaded send_relay_message attempt. Use
   the returned eventId for automatic_event_id and keep both values private.
   Include only automatic_event_id, as, to, reply_to and text in the call.
   On eligible DM wakes, wakeReply.hasPriorAutomaticAttempt=false means
   no retained wake claim for this event has reserved a send. Control
   checks again under the grant lock and records the reservation before
   the external write. This is single-use even if the send outcome is
   uncertain. Manual replies and attempts outside retention are unknown.
   The wake eventId is specific to this delivery. It differs from the journal
   ID in the interactive chat, which remains the deduplication key. A reused
   host session still needs a fresh callback proof for each new event.
   During upgrade, drain outstanding wakes before changing versions since
   the previous reply identifier will be rejected. Never fall back
   to a manual send. A failed send may already have reached the recipient.
   Reconcile delivery in the interactive chat. Recheck pins after renewal.
   For migration 0162, drain old Events pumps and in-flight callbacks before
   any new writer renews a pinned callback. Older workers cannot distinguish
   a delayed response from a response to the renewed subscription. Apply the
   additive migration before starting new writers. On rollback, drain new
   writers and outstanding requests before starting old pumps. Leave the
   nullable column in place. Identical healthy renewals preserve existing
   proofs until their original deadline. They cannot restore discarded proofs.
3. Set SELFHOST_REPO_SHEPHERDS through the operator deployment configuration
   to a JSON array. Each entry combines the seven enrollment fields with
   repo (owner/name), repoId (numeric GitHub ID as a string), and mode
   (observe by default). The server rejects overlapping assignments.
   slackChannelIds defaults to empty. Use approved public channel IDs only.
   Audit existing subscriptions for scope before enabling a pilot.
4. Verify shepherd_status from each interactive chat. Verify unbound wake sessions deny it. Test the
   other chat, a renamed chat and a session without the binding for denial.
   Use shepherd_github for cited, bounded reads. Check pagination and
   freshness. Treat failed reads as unknown. Use shepherd_memory for
   repo-local recall, briefings and cited records. Use [the ledger](../src/shepherd/ledger.md)
   to track tasks and shepherd_report for verified progress. Holds, approval
   gates and independent review still apply. Verification evidence is
   recorded by the shepherd and requires a separate check against source.
5. With the Events pump enabled the backend checks due ledgers every ten
   minutes. Watch reconciliation degraded logs by binding index. Check
   active subscriptions and investigate failed deliveries before replay.
   A shepherdWake is never a message to answer. Missed provider IDs in
   alert details can be investigated with get_event.
6. Follow the [handoff checks](shepherd-handoff.md) before changing writers.
   Only after separate authorization can lead mode enable real dispatch.
   The [synthetic worker exercise](shepherd-worker-pilot.md) is an optional,
   time-limited test for the two staging observers. It grants no native launch.
   Lead also enables [bounded follow-ups](../src/shepherd/ledger.md)
   for confirmed manual assignments with a pinned wake subscription and
   workspace reply consent. Review uncertain receipts before handoff.
   Native launches additionally require launch support, an allowed role,
   a non-gate-only installation and exact targets (node, cwd, harness).
   Return to observe and reconcile outstanding reservations before restoring
   the old writer. Retain the additive tables and identity protections.
   Disable automations before removing pins. Rotate the chat pin only after
   verifying the replacement against the same participant. Changing remote
   agent ID requires a separate ledger ownership migration.

The relay-control worker does not ingest provider webhooks. Provision
the authenticated publisher in relayfile-control separately. No staging
provider credential is included. Never infer full coverage from a working DM.

## Optional named secondary for callbacks

Leave `wakeOnlyIdentityId` absent unless the host runs callbacks as a
second existing named chat. Confirm its UUID independently against the
same grant, participant and workspace as the primary. A matching name
or a `read_named_session` diagnostic alone is insufficient. With `wakeSubscriptionIds`, set this single UUID only for an observer
or a lead with an explicit `writerEpoch`. A lead's secondary can read
its own callback. Only the optional staging reply path permits one verified
response. It cannot triage or act as a writer.
It must be distinct from every primary, automation, participant and
other secondary ID. Keep subscriptions pinned to the primary. Do not
rename, remove or create identities to make a callback work.

In observe mode, the secondary can redeem a fresh private callback
and attempt its permitted reply once. Each claim lasts at most ten
minutes from dispatch and stays with the redeeming session. The pin
grants no journal, history, ledger, manual messaging or subscription
access. Moving the identity or losing consent prevents a pending send.
Verify a fresh probe and the primary's progress counters. The static
`read_secondary_session` and `reply_secondary_session` diagnostics indicate
routing only. Recheck the enrollment after identity changes or pruning.

Upgrade every API and worker with the field absent first. Older configuration
parsers reject this field. Remove it before rolling back binaries.
Drain in-flight requests and allow outstanding proofs to expire before
adding, changing or removing this pin on all workers and API replicas.
Changing the pin invalidates the previous proof audience. For a writer, follow the
[writer transfer](shepherd-effect-fence.md) procedure for every pin
change including rollback. For an observer rollback, remove the pin
and verify a fresh primary wake. A secondary claim cannot be used without its pin or transferred to the primary.
While pinned, the secondary is excluded from idle and count pruning.
A successful secondary read refreshes ordinary last-seen time. It never
renames the chat or writes a permanent session restriction. Removing
the pin restores only its prior standing.

## Reading the compact status

Call `shepherd_status` once for the bound chat. Its existing mode and target
fields are unchanged. The read-only summary uses stored evidence and does
not poll GitHub, contact agents or update tasks.

- `ledger.open` counts tasks with a checkpoint in this workspace, user,
  repository and orchestrator's ledger. The subsets overlap. `blocked`
  counts explicit blocked states and `checkpointsDue` includes checkpoints
  due now. `sending` and `uncertain` count open tasks by current dispatch
  state. Neither proves delivery or permits retry. `withoutVisibleAssignee` includes hidden assignments, so verify
  ownership before assigning work. A due checkpoint says nothing about
  whether a worker has replied.
- `wakeHealth.subscriptions` follows the configured pin order, starting at 1.
  No pins returns `wakeHealth: null`. A missing pin is absent or outside
  this chat's current scope. An inactive pin is visible but ineligible.
  Active pins show callbacks whose first send started in the last hour
  (exclusive `from`, inclusive `through`, UTC). `accepted` counts delivered
  callbacks once across retries. `firstReads` counts callbacks claimed via
  the wake proof. `stalledUnread` counts accepted callbacks still unread
  at proof expiry. `lastStartedAt` and `lastReadAt` cover that cohort only.
  When several subscriptions read one event, its single read timestamp
  cannot be attributed to one subscription. Each gets a read count and
  a `sharedReadTimes` count, and that timestamp is excluded from `lastReadAt`.
  Each active group reports `timingMs` for accepted first attempts without
  recovery before the measured stage ends. A reminder after a read preserves
  the dispatch and read measurements but excludes the subsequent reply.
  Each stage has its own sample count and discrete p50 and p95
  in milliseconds. Null percentiles mean no eligible observations.
  `journalToSend` measures journal creation to callback send start.
  After a subscription handoff, a queued message retains its original
  creation time. This interval includes time waiting under the earlier pin.
  `sendToRead` measures send start to the first recorded proof read.
  `readToReservation` measures that read to the claim's reply reservation,
  including reservations with an uncertain transport outcome. This ends
  before transport and does not establish delivery. The last two stages
  exclude shared read timestamps. Each stage excludes reversed timestamps.
  These are Control clock intervals. They cannot distinguish model time
  from network or host scheduling. Never add percentiles across stages.
  Relay message totals cover DMs. A sender-filtered pin remains active
  for matching DMs. General reconciliation requires an unfiltered pin.
  Channel messages and reconciliation reminders appear separately under
  `channel` and `reconciliation` when present.
  If a PR pin has stalled callbacks while workflow reads continue, check
  the PR automation and reconcile open PRs against GitHub. An accepted
  callback alone gives no evidence of triage or a reply.
- `github.lastAttempt` and `lastComplete` distinguish a recent attempt
  from a completed rotation. `ageSeconds` measures time since completion.
  Only `coverage=complete` supplies `verified` counts. Disabled, denied,
  partial and unknown coverage return null counts. After an upgrade,
  checkpoints without a trustworthy rotation boundary need a fresh pass.
- `verified.refs` covers distinct refs seen during that complete rotation,
  including unchanged refs. `historicalRefs` counts retained observations
  from earlier rotations. Absence cannot establish closure. CI buckets
  include unknowns. `unresolvedPRs` counts PRs with unresolved threads.
  Stale and landed branch counts can overlap. Missing comparison and
  resolution evidence has separate unknown counts. `readyCandidates`
  reflects the watcher's recorded signal only. Check live heads, CI,
  reviews and authorization independently before acting.

## Recovering missed GitHub changes

Enable repository discovery on a binding by setting workflow to pulls for a
PR-based repository or branches for the Relay App review branch workflow.
Omitting workflow keeps GitHub polling disabled. Before enabling it, provide
access with the dedicated read-only App below or the workspace GitHub connection.
A public REST response alone cannot supply authenticated GraphQL results.

The worker checks authorization and the primary subscription, releases its
transaction, then reads at most 48 pages of 25 entries per cycle with a
90-second scheduling budget per repository. An unfinished scan resumes at
the saved cursor. It rechecks the grant and subscription before committing
a page batch and its alert together. A version check rejects stale results.
For open wake-triage and failed-CI tasks, `shepherd_ledger` list and get
include `lastGitHubObservation` when the current repository watch has
matching stored evidence. Compare its observation time and SHA with the
latest work. A PR merge, PR closure or landed branch is a prompt to verify
the outcome, including remaining checks and obligations. The lookup leaves
the task open and never grants dispatch, acceptance or approval. An absent
observation supplies no evidence of closure.

One watch alert lists up to 20 changed keys. Use shepherd_changes with
since and offset to inspect the rest. A changed base alone does not wake
the model through the discovery alert if head and review signals stayed
unchanged. A linked branch task still requires a new check when main moves.

The ten-minute interval is measured from a shared cycle start. Each committed
checkpoint stores it in cursor metadata, separate from the GitHub page token.
Earlier checkpoints use their last attempt time until the next scan commits.
Each repository still checks authorization at read and commit time.

lastAttempt tracks read attempts. lastComplete records the last finished
rotation with no coverage errors. Check both before answering. Partial
results leave earlier verified facts intact for affected entries. Incomplete
reads and recoveries produce a single notification per transition. Inspect
the exact ref, current head, checks, unresolved threads and independent
review evidence before declaring work ready. Pagination across moving
refs is not an atomic snapshot. Entries missing from later pages might
have closed, moved, been deleted or changed visibility. Recheck the source
directly. The watcher can invalidate readiness on linked open tasks and
schedule a new check. It cannot accept work or authorize a landing.

## Moving the Control observer to review branches

Keep Control on `workflow: "pulls"` until its PR queue is drained. Omitting
the workflow disables discovery. Only the existing staging intake scope for
`AgentWorkforce/relay-control` (repository ID `1450141592`, agent
`gpt-repo-relay-control-shepherd`) also accepts `workflow: "branches"`.
Relay App keeps its own branch binding. This switch does not transfer
ownership or change GitHub protections, approvals, worker grants or releases.

1. Reconcile the final PRs, closure watermark, pending CI investigations,
   callbacks, task owners, holds and timers. Resolve outstanding refreshes
   under the old workflow. End the synthetic worker exercise and remove
   `workerPilot` before changing Control's workflow. Its Control binding
   requires pulls even after expiry.
2. Verify the publisher sends branch events. In the existing Control chat
   subscribe to `github.branch` with these arguments. Omitting actions
   subscribes only to branch creation.

   ```json
   {"repo":"AgentWorkforce/relay-control","branchPrefix":"review/","actions":["created","updated","deleted"]}
   ```

   Verify the exact active thisChat subscription and pin its ID alongside
   the existing Relay DM and other approved subscriptions. Changing the
   workflow neither installs nor removes subscriptions. Reconcile the old
   PR subscription through its final cursor before retiring it. Keep the
   existing chat, grant, participant, repo ID, History settings and DM pins.
3. Follow the [ledger drain and rollback procedure](../src/shepherd/ledger.md#upgrade-and-rollback)
   across replicas. Review [the read-only preflight](../scripts/preflight-shepherd-ledger.sql)
   for this scope. Require zero open combined branch and PR claims and zero
   outstanding refreshes. Preserve all holds. Change only the intended
   observer's workflow and approved pins. Keep separate tasks for each ref.
4. Verify the first complete branch rotation in `shepherd_status` and
   `shepherd_changes`. PR observations and closure checkpoints remain
   separate. Check the initial inventory manually for existing failures.
   Subsequent verified failures on unlanded review branches can use the
   existing staging CI intake when enabled. A missing hosted CI rollup
   remains unknown. Independent review and local checks must cover the
   exact candidate and current main before an authorized worker can land.
   Branch deletion alone never proves a merge. Verify a DM reply, History
   receipt and create, update and delete notifications on a test ref.
5. To revert, drain again and repeat the preflight. Restore the prior
   workflow and verified subscriptions, reconcile any intervening PRs and
   confirm fresh coverage before relying on the old watch. Keep both
   sets of observations and the shared ledger.

## Dedicated GitHub App for shepherd reads

An operator can configure a separate installation for `shepherd_github`
and the reconciliation worker. It does not change Relay Tasks, launch,
the workspace GitHub connection or the credential broker. Leave all five
settings absent to retain the existing workspace reader.

| Operator setting | Value |
| --- | --- |
| `SELFHOST_SHEPHERD_GITHUB_APP_ID` | Numeric App ID |
| `SELFHOST_SHEPHERD_GITHUB_APP_INSTALLATION_ID` | Numeric ID of the installation covering the selected repositories |
| `SELFHOST_SHEPHERD_GITHUB_APP_PRIVATE_KEY_FILE` | Path to the mounted RSA private key, at least 2048 bits |
| `SELFHOST_SHEPHERD_GITHUB_APP_ALLOWLIST` | JSON array of exact workspace ID, repository ID and slug triples |
| `SELFHOST_SHEPHERD_GITHUB_APP_OPTIONAL_READS` | Optional comma-separated subset of `actions,deployments`. Both default off. |

Example allowlist with synthetic identifiers

```json
[{"workspaceId":"12345678-1234-4234-8234-123456789abc","repoId":"12","repo":"example/repo"}]
```

Disabling OAuth or Events leaves these settings dormant, including the
signing key file. With both enabled, each entry must match a configured
`SELFHOST_REPO_SHEPHERDS` binding.
Missing inputs, malformed keys, duplicate rows and unmatched allowlist
entries stop startup. In App mode a binding omitted from the allowlist
cannot read GitHub. A denied or failed mint never retries with the
workspace credential or public API. An excluded repository returns
`shepherd_repo_denied` in the tool and the watch checkpoint. Check the
allowlist and pinned identity. After access is restored, a complete
successful sweep clears the fault. Historical observations remain visible.

Install the App with read access to contents, issues, pull requests,
checks and commit statuses. Metadata read is implicit. Enable optional
reads only where the installation grants them. With Actions disabled,
`runs`, `run` and `jobs` return `github_actions_unavailable`. With deployments
disabled, `deployments` and `deployment_statuses` return
`github_deployments_unavailable`.

For a branch workflow, use `shepherd_github` with
`{"action":"review_snapshot","branch":"review/example","baseBranch":"alpha","sha":"<full review head>","number":123}`.
Use the Actions run ID as the number. Confirm the intended target from
the round before choosing main or alpha. The automatic branch watch
compares against main only. Its comparison cannot establish alpha freshness.

The response verifies one dispatched Desktop, Agent or Mobile CI run
against the current review ref, snapshot branch naming convention, sole
parent and identical source tree. The snapshot branch may already be
deleted. The run status and attempt are a point-in-time observation.
`commitsBehind` counts commits unique to the selected base. A positive
count means the review ref lacks changes on that base. A clean tree
merge can still encounter a conflict when replaying individual commits.

Check the current workflow ID and definition, latest applicable dispatch,
selected lanes, job pages for the reported attempt and any deferred lanes.
Repeat after checking jobs to catch a changed base, head or rerun.
Do not accept a queued or missing run, or substitute one snapshot for
another. This read gives no review approval or authority to land.

For a short interactive review, use `shepherd_github` with
`{"action":"pull_evidence","numbers":[681,682]}`. Request one to four
distinct PR numbers from this repository. One pinned GraphQL request
returns final heads, merge commits for merged PRs, labels, review decisions,
unresolved thread counts and check results. A mismatched head or missing
PR invalidates the whole batch. Split the request to isolate a missing PR.

For a merged PR, compare `mergeRollup` on `mergeCommit` with `rollup` and
`checks` on the PR head. A successful head can land and fail on main.
A missing rollup on an actual merge adds `merge_checks` to the gaps.
Open and unmerged closed PRs return null for both merge fields. Recheck
pending results after the build finishes. This lookup leaves the original
closure observation unchanged.

Check each row's `gaps` and the top-level `truncated` flag. The lookup
covers up to 20 labels, 100 review threads and 40 check contexts per PR.
Missing checks are unknown. Use the individual reads for further pages.
A clean rollup does not establish that all required jobs ran. Inspect review
comments, holds, original failures and post-merge runs separately. Before
editing a ledger row, re-read its revision and verify the exact head.
If another event interrupts the turn, resume from durable evidence only
in a newly verified interactive context. No batch grants approval.

To compare a failed workflow with a rerun, call `shepherd_github` with
`{"action":"jobs","number":123,"attempt":1}`, then repeat with the same
workflow run ID and `"attempt":2`. Keep the attempt fixed while paging
through each result. Only `jobs` accepts `attempt`, a positive safe integer.
Omit it for the latest jobs. A requested attempt returns `github_unavailable`
if any job lacks a matching run ID or attempt. There is no fallback to
a different attempt. The log link points to the requested attempt and
still requires GitHub access.

Each token requests one numeric repository ID and the selected read
permissions. The server checks the returned permissions, independently
lists accessible repositories, and rejects unexpected access. It attempts
to revoke any token that fails scope validation. Tokens are never written
to the ledger. After rollout, verify `shepherd_github` with action `repo`
from each pinned chat and verify the watch checkpoint after one sweep.
An incomplete read cannot establish readiness.

## Optional private client authentication

Set RELAYCONTROL_INTROSPECTION_CLIENT_CA_FILE on the Control API alongside
the server certificate and key to require mutual TLS on port 8443. Use a
dedicated, short-lived client issuer with exactly two clientAuth leaves.
The subjects must be CN=relaygate and CN=ingest-edge. Install only the
matching certificate and key in each workload. Never put the issuer key
on a workload. Control keeps existing service authorization, and additionally
requires the matching client on the History verifier, even when the caller
knows a valid service secret. The public HTTP listener cannot verify these
uploads in this mode. Rotate the issuer and both clients before expiry.

## Rotating wake diagnostics

Filter Control logs for `[shepherd-wake]`. Each line contains a fixed reason
code only. Use a quiet test window across all serving replicas. Concurrent
callbacks and requests cannot be correlated from these logs.

- `callback_attempt` followed by `callback_accepted` means the remote HTTP
  endpoint accepted the request. A refusal or network error produces
  `callback_refused` or `callback_error`. Acceptance alone cannot establish
  that a chat ran or the delivery transaction committed.
- `read_request` means an alias read reached the enrolled grant's Events RPC.
  If absent, check callback handling, tool choice and upstream authentication.
  Invalid envelopes and requests rejected before RPC routing are invisible.
  `read_no_session` and `read_named_session` cannot claim the callback.
  `read_primary_session` and `reply_primary_session` indicate routing via
  the pinned primary. The claim and delivery checks still have to succeed.
  `read_fresh_session` and `read_claimed_session` distinguish initial routing
  from a session already restricted to a wake. A repeat read of the same
  alias can succeed. Each additional alias needs its own valid delivery proof.
- `read_unavailable` covers pending delivery, expired or mismatched claims
  and other lookup denials. `read_invalid` indicates invalid arguments.
  `read_error` records an exception. `read_success` means the event was
  retrieved. Protocol and RPC routing failures use `route_protocol_error`
  and `route_error`.
- Pilot automatic sends with no matching claim can produce
  `reply_no_session` or `reply_unclaimed_session`. A claimed session emits
  `reply_claimed_session` followed by `reply_invalid`, `reply_unavailable`,
  `reply_refused`, `reply_error` or `reply_success`. A successful send
  confirms a Relay receipt only. An error may follow an accepted write.
  Reconcile the original message before taking any further action.

### Missed PR closures

For pull-based repositories the worker independently reads closed and merged
PRs before open discovery. A new checkpoint starts ten minutes before the last
attempt or initial cycle. The upper boundary trails the cycle by a minute to
allow for indexing. Each cycle starts up to four additional pages of 20 within
a 30-second scheduling budget. A continuation compares the first 20 PR numbers
and update times. On drift it reads through the remaining pages before
replaying the time window. A failed page restarts the window.
The closure checkpoint lives on a separate `closures` workflow row under
the same grant and open-scan transaction. Legacy writers cannot discard the
time boundary. A generation mismatch signals an old writer. Older readers
return unknown coverage on a new checkpoint. Drain legacy writers before
rollout and rollback. Verify both workflows advance after a version change.
A busy repository may remain partial. GitHub pagination is not a snapshot.
A PR closed and reopened between reads can disappear from the closed feed.

Use `shepherd_changes` and follow `nextOffset` to read persisted observations.
Start with `shepherd_status.github.generation` and pass that decimal string as
`expectedGeneration` on every page. Keep the same account, workspace, repo,
workflow and `since` filter. Discard all pages and restart from status on
`watch_generation_changed`, a missing generation or a different returned value.
Each committed batch advances the generation, including partial or failed scans.
It identifies a revision within this scope and says nothing about completeness,
freshness or authority. Check coverage separately. For complete PR scans,
`verified.stalePRs` counts dirty or behind PRs and `unknownStaleness` counts
those whose staleness could not be determined.

The closures section reports the time window and partial coverage.
An observation with `evidence.terminal` includes the state, close time and
merge commit (null for an unmerged close). Check the current PR independently.
A reopen replaces the terminal observation. Terminal records count as historical
and cannot be readiness candidates. An alert includes at most 20 closure
receipts. No closure grants approval, completes a task or changes its assignee.
Recheck the final head and post-merge checks before marking work done.

## Optional duplicate PR edit filtering

For a pinned observer using the pulls watch, an operator may set
`coalescePrEdits` to `true` on that binding. Omit the field to disable it.
Upgrade all API and reconciliation replicas before enabling this field.
To roll back, remove it from every replica first. Earlier reconcilers treat
retained markers as delivery failures and can issue false missed-event
alerts. Keep the marker-aware reconciler running until this count reaches
zero through normal retention, or backport its exclusion before downgrade.
Never purge the rows to expedite rollback. They prevent retry redirection.

```sql
SELECT count(*) FROM mcp_chat_event_deliveries
WHERE disposition = 'coalesced_pr_edit';
```

Only the broad repository subscription is eligible. Control still records
each distinct provider fact for the interactive inbox and explicit replay.
It skips a new callback only when a complete healthy watch verified the
open PR in the last 12 minutes and the same subscription already has an
active or delivered callback for the same normalized edit within two
minutes. A PR on an earlier page counts only if its own verification falls
inside both the latest completed rotation and that 12-minute window.
Delivery IDs and update timestamps may differ. For the V2 fallback reference
at `/github/record`, only an ID equal to `github:<deliveryId>` is ignored.
Other IDs, paths and URLs remain significant. Comment edits
require an identified issue comment and its text. PR edits require the
watched head and PR body. Missing or truncated evidence keeps delivery on.

New comments, changed content, review activity, pushes, closure, merge,
focused subscriptions and Relay messages keep their normal callbacks.
A suppressed edit retains a terminal delivery row with status `failed`,
disposition `coalesced_pr_edit` and zero attempts. Reconciliation excludes
these markers from delivery health and missed-event alerts before applying
its 50-row limit. Use `status = 'failed' AND disposition IS DISTINCT FROM
'coalesced_pr_edit'` for transport failure counts so failures with a null
disposition remain visible. These markers keep retries tied to the original
inbox and issue no wake proof or triage access. An authorized cursor replay
can still queue the event in that same inbox. For all PR subscriptions,
including those moved back to the default inbox, a retained delivery row
prevents a retry from addressing the old event to a new participant.

A previous delivery alone does not prove a model read.
Check read progress separately and compare callback counts with retained
journal entries before attributing any reduction to the filter.

## Diagnosing slow or missing observer answers

For an eligible trusted root DM, authenticated `get_event` returns `replyRoute`. Copy those four fields into `send_relay_message` and add only `text` when a reply is appropriate. The callback token and journal ID are invalid for this send. Never retry a refused or uncertain send manually. See [wake recovery](work-wake-recovery.md) for the optional staging reminder and its session restrictions.

A delivery ACK confirms inbox consumption. Use the one-hour `shepherd_status`
wake health for the active pin to separate dispatch, authenticated read and
automatic reply reservation. Verify the actual reply by message ID. A reservation
can have an unknown outcome. Never retry one as a manual send.

After migration 0175, the first eligible read of a trusted root DM in answer
mode starts a 90-second timer. A nonzero `readWithoutReply` counts such reads
with neither a reservation nor a recorded automatic reply. It disappears on
reservation or receipt and ages out with the one-hour window from dispatch.
The worker can emit a count-only `[shepherd-wake] read_without_reply` warning at most once
per overdue read under the active route if scanned within one hour of the
deadline. Older warnings expire silently after a long outage or backlog.
Check for intentional silence and
manual replies. No message is automatically resent. Thread replies, private
drafts, channel posts, synthetic reconciliation, checks, untrusted senders
and notes-only reads do not start timers. The existing unread recovery and
uncertain-send paths remain separate. Older queued jobs age past the bounded
15-second scheduling preference for new pinned DMs.

### Optional observer setting

Apply the additive migration and upgrade all replicas first. This setting is
off when absent. It changes wake permissions and invalidates outstanding
proofs, so drain before enabling or removing it. Keep the operator's verified
pins, destinations, scope and observer roles. No role transfer is required.

- `wakeLedgerCounts: true` on a pinned observer supplies `ledgerSummary`
  on first eligible DM read only. The observation contains open, blocked
  and due checkpoint counts and an observation time for that observer.
  No titles, messages, worker identities or authority are included. Keep it
  private unless disclosure is independently authorized.

- `wakeStatusBrief: true` additionally requires `wakeLedgerCounts`, a workflow
  and no worker pilot. Only the staging pilots with event triage and wake
  evidence enabled can receive this brief. After upgrading all replicas,
  drain outstanding proofs before changing the pin or its workflow. Remove
  this key before rolling back to a version whose binding parser predates it.
  On the first eligible read of the exact verified root DM `shepherd status`,
  `get_event` adds a private `statusBrief` with observer mode, sending and
  uncertain dispatch counts and stored GitHub scan coverage. Its `github.refs`
  counts verified refs only for a complete scan. Null means unknown. Check
  `lastComplete` before relying on the observation. No live GitHub read,
  worker, grant or reply is triggered by the summary. The brief covers the
  bound shepherd ledger only. Reconcile incumbent records independently.

Verify that direct messages are dispatched under PR load and that each PR
keeps its own delivery. On rollback keep the additive table and queued rows.

### Request a private handoff review

For the two staging observers with event triage enabled, send the exact root
DM `shepherd handoff` from a verified sender with reply consent. Do not append
instructions or private evidence. In the original wake session, call
`triage_shepherd_event` with the returned event ID before acknowledging
receipt. Use the same event ID on a reminder. If appropriate, acknowledge
receipt only through the returned reply route. A manual reply, an uncertain
outcome or a refused send must never trigger a second send.

The read alone creates no task. Successful triage records one unassigned
review with a fixed checklist. A repeat triage of the same event preserves
the original receipt. Neither triage nor acknowledgment completes the
assessment. A pooled wake session lacks the assigned chat's ledger access.

In the assigned chat, locate the review in `shepherd_ledger`. Compare live
assignments and delivery receipts against `shepherd_evidence`, check the
current refs and inspect callback gaps. Verify timers, subscriptions, holds,
approvals and outstanding work independently. Record the observation time,
evidence, unknowns and next checkpoint privately. Do not include private
details in a DM. Keep the transfer on hold until both assessments agree at
the same watermark and the independent writer and approval gates pass.

### Review missed callbacks

In the assigned chat, call `shepherd_status` with `{"includeWakeGaps":true}`.
When active wake sources exist, `wakeHealth.gaps` summarizes the last four
days of retained accepted callbacks on current pins. The normal timing
window remains one hour. Each group gives an event, kind, PR number when
available, callback count and oldest initial send. Uncertain reservations
come first, followed by Relay messages. Each page contains up to 50 groups.
While `truncated` is true, keep `includeWakeGaps` enabled and pass the
returned `gaps.nextPage` object as `wakeGapPage` until the next page is null.
On `wake_gaps_changed`, discard earlier pages and restart. Each page
rechecks authorization and the ordered group summary. The summary cannot
detect individual callback changes that leave all groups identical.
A missing or empty report cannot certify coverage.

- `expired_unread` means the claim expired without a recorded read.
- `read_without_receipt` means a watched reply is overdue without a reservation or recorded message.
- `uncertain` means a reservation is at least 90 seconds old without a recorded message.
- `handoff_without_triage` means an eligible observer read the exact handoff
  command and its claim expired without a matching private triage receipt.
  Review the checklist above in the assigned chat even if someone acknowledged
  the message. Check the ledger first to avoid duplicating manual work.
  The count requires current sender consent and the current audience. It can
  overlap a reply gap, so do not add the counts. It cannot establish whether
  a person completed an assessment elsewhere.

Check the current PR head, discussion, task ownership and any manual replies.
Never resend on this evidence. A later receipt can remove a group. Rotation,
expiry or a permission change can hide older records. Keep an independent
handoff record for unresolved work.
