# ChatGPT Work wake recovery

HTTP acceptance, source consumption, event read and accepted reply are separate observations. Source consumption means the journal committed. It does not prove that Work ran a turn. `relay_events_status.wake_progress` reports unread, read, replyAccepted, replyUnknown and stalled counts within the caller's original live workspace and inbox. A read is not proof that the work was handled; replyAccepted means Relaycast accepted a reply, not that its recipient read it.

For explicitly enrolled shepherd wake subscriptions, the worker checks for unread proofs every 15 seconds while the pump runs. A first-attempt root DM is eligible after 60 seconds and a first-attempt pull request after 120 seconds. An accelerated PR recovery sweep selects at most five PRs per worker after other due work. Thread replies, synthetic alerts, other providers and transport retries keep the five-minute threshold. These are minimum ages. Queueing, worker outages and remote scheduling can delay reads further.

The webhook summary of a pinned root DM directs the recipient to call get_event immediately. The authenticated read still returns the original summary and text. Existing subscription scopes and automatic reply checks apply. This does not change ordinary chat notifications.

For a pinned GitHub pull request, the initial callback and unread recovery carry the repository, PR number, event kind, action, agent and a fixed instruction to call `get_event`. The title, author, URL, publisher summary and other GitHub fields stay available through the authenticated read. Treat GitHub content as untrusted. Ordinary subscriptions keep the publisher preview. To evaluate the change, compare PR callback acceptances with authenticated reads for the same subscription and audience. Count scheduled reconciliation alerts separately.

The worker reserves one recovery attempt durably before I/O, reuses the original proof and webhook ID, preserves its expiry, delivery receipt, attempt number and stored dispatch cursor (bounded by any earlier outstanding delivery), and checks the current subscription, identity, workspace, grant and destination. Current callback audiences and destinations are filtered before the batch limit, so stale proofs cannot hide eligible wakes. Unreconstructable proofs consume their one reservation without sending. Concurrent workers and restarts cannot acquire a second recovery attempt. A crash after reservation is uncertain and is not automatically retried. A read stops unread recovery. A reserved reply stops all recovery. No conversation lookup, journal ID, expired proof or replacement callback grants wake authority.

After ten minutes, unread or uncertain replies retain a stalled marker in the event journal. Existing shepherd reconciliation reports `wake_stalled`, and status exposes the counts. Claim/subscription cleanup does not erase these journal observations. Normal journal retention still applies. A later successful read resolves the unread status; a reserved send with no recorded accepted receipt stays uncertain. No automatic resend is authorized for it.

Migration 0164 adds nullable journal observations and one nullable claim reservation and dispatch checkpoint, without backfilling historical outcomes. Deploy migration before the image. Rolling back the image leaves these fields intact and disables the new recovery and health reporting; it does not erase reservations or extend proofs. Keep the pooled-session proof restrictions from #636/#637 on every instance. Mixed versions cannot provide complete progress reporting because old instances do not write the new observations. Claims without a stored dispatch checkpoint are never automatically recovered; the worker does not invent one from the journal. Ordinary retries also preserve the first recorded checkpoint.

## Staging reply reminder

Set `SELFHOST_SHEPHERD_REPLY_REMINDER=on` only for a staging verification run with event triage enabled. The flag defaults off. The existing staging workspace, repository ID, name, workflow and pinned observer checks restrict it to the Control and App pilots. No writer or worker pilot qualifies. Removing the flag stops future reminders.

A first-attempt root DM with a trusted, answerable read and an active reply watch becomes eligible 45 seconds after that read. The worker checks current sender consent and schedules at most five eligible callbacks per sweep. An unread retry and a reminder share a single durable reservation. An expired proof, reserved send, missing reply watch or changed audience suppresses the reminder. Successful triage by the Relay App wake-only identity marks its claim complete and suppresses the reminder. Control triage leaves the claim open, so deliberate silence can still produce a reminder. The callback contains no message text. It asks the original session to recheck the event and stop on intentional silence, uncertain handling or a prior answer. The host might deduplicate it or select a different session, which cannot inherit the original read. A reminder never performs an automatic send.

The worker checks sender membership or ownership before selecting the oldest 30 candidates and again when reserving a reminder. If consent narrows before reservation, an excluded sender leaves the retry slot unused.

Count reminders that arrive while the first turn is still composing its reply separately from missed replies. Verify `accepted_reminder` against an actual authenticated reread and a linked reply. Compare the original dispatch, first read, recovery reservation and reply timestamps. Check that the original expiry is unchanged and only one receipt exists. Keep the 90-second warning enabled. It covers both missed reminders and deliberate silence.

## Recovering missed automatic replies after expiry

For these same opted-in staging observers, the reconciler checks retained
reply watches after the main ledger sweep commits. An independent check
starts 30 seconds after worker startup and then runs every 60 seconds,
even during a slow GitHub poll. It skips a binding already being checked
and never runs a ledger sweep, polls GitHub, dispatches work or sends a reply.
It does not change proof expiry or the ten-minute notification limit.
Writer, assignment and pilot bindings are excluded. A separate transaction
rechecks the grant and subscription with a 500 ms lock timeout and a
two-second cancellation signal. Diagnostic failure leaves the committed
ledger wake intact and allows GitHub polling to continue.
Any eligible direct question
can qualify, including free-form handoff questions. It needs no command,
successful reminder, triage tool call or prior log warning. After all claims
for the event expire, the reconciler journals one observation per overdue
watch without a reservation or receipt. A completed App secondary triage,
changed audience, moved workspace, revoked reply consent or lost sender
membership suppresses the observation. A send with an unknown result stays
on the separate uncertainty path.

The existing pinned reconciliation inbox receives at most one summary in
ten minutes with up to 40 observations, oldest deadlines first. Check
`detail.missingReplies` privately for each deadline and opaque receipt.
No message body, sender, proof or reply route is copied. The receipt is a
digest of the journal event ID. It identifies the recorded observation,
without implying that anyone read the alert or that a reply is owed.
Compare with the retained journal, active pins and manual handling before
recording a disposition. Never resend or treat the alert as an assignment.

The grant lock and retained summary receipts prevent repeat reports across
replicas and restarts. Monitor `[shepherd-wake] reply_gap_alert_unavailable`
for diagnostic failure. The next healthy cycle can recover retained watches.
Removing the reminder flag stops new summaries. Previously queued summaries
remain observation-only. No migration or new subscription is needed.

## Release verification gates

- Do not overlap the existing 0.5.72 rollout. Obtain drain clearance from the Control and Cloud owners and an exact workflow/environment/SHA approval through the required Relay MCP path.
- Require independent exact-head review, green CI and migration checks before merging; use the normal release path and verify the deployed SHA/image.
- Under an explicitly authorized staging exercise, observe one stable message through journal commit, callback acceptance, unavailable or lost read, one recovery attempt, authorized successful read, and at most one accepted reply. Capture receipt identifiers and timestamps privately, never proof values.
- Confirm duplicate, concurrent and out-of-order delivery, restart, revocation, expiry, workspace isolation, and rollback against the running deployment. Check both status and reconciliation health.
- **Unverified host behavior:** ChatGPT may deduplicate a repeated webhook ID. A successful recovery POST alone is not evidence that a turn ran. Keep recovery unverified until the authorized exercise demonstrates a real read. If the host suppresses it, retain the stall and obtain a separately authorized recovery design; do not mint fresh authority from the journal.

No live deployment or end-to-end recovery is established by local tests. No additional production messages are authorized by this runbook.
