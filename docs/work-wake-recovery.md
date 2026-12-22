# ChatGPT Work wake recovery

HTTP acceptance, source consumption, event read and accepted reply are separate observations. Source consumption means the journal committed. It does not prove that Work ran a turn. `relay_events_status.wake_progress` reports unread, read, replyAccepted, replyUnknown and stalled counts within the caller's original live workspace and inbox. A read is not proof that the work was handled; replyAccepted means Relaycast accepted a reply, not that its recipient read it.

For explicitly enrolled shepherd wake subscriptions, the existing worker checks once a minute for unread proofs at least five minutes old. It reserves one recovery attempt durably before I/O, reuses the original proof and webhook ID, preserves its expiry, delivery receipt, attempt number and settled cursor, and checks the current subscription, identity, workspace, grant and destination. Concurrent workers and restarts cannot acquire a second recovery attempt. A crash after reservation is uncertain and is not automatically retried. A read or reserved reply stops recovery. No conversation lookup, journal ID, expired proof or replacement callback grants wake authority.

After ten minutes, unread or uncertain replies retain a stalled marker in the event journal. Existing shepherd reconciliation reports `wake_stalled`, and status exposes the counts. Claim/subscription cleanup does not erase these journal observations. Normal journal retention still applies. A later successful read resolves the unread status; a reserved send with no recorded accepted receipt stays uncertain. No automatic resend is authorized for it.

Migration 0164 adds nullable journal observations and one nullable claim reservation, without backfilling historical outcomes. Deploy migration before the image. Rolling back the image leaves these fields intact and disables the new recovery and health reporting; it does not erase reservations or extend proofs. Keep the pooled-session proof restrictions from #636/#637 on every instance. Mixed versions cannot provide complete progress reporting because old instances do not write the new observations.

## Release verification gates

- Do not overlap the existing 0.5.72 rollout. Obtain drain clearance from the Control and Cloud owners and an exact workflow/environment/SHA approval through the required Relay MCP path.
- Require independent exact-head review, green CI and migration checks before merging; use the normal release path and verify the deployed SHA/image.
- Under an explicitly authorized staging exercise, observe one stable message through journal commit, callback acceptance, unavailable or lost read, one recovery attempt, authorized successful read, and at most one accepted reply. Capture receipt identifiers and timestamps privately, never proof values.
- Confirm duplicate, concurrent and out-of-order delivery, restart, revocation, expiry, workspace isolation, and rollback against the running deployment. Check both status and reconciliation health.
- **Unverified host behavior:** ChatGPT may deduplicate a repeated webhook ID. A successful recovery POST alone is not evidence that a turn ran. Keep recovery unverified until the authorized exercise demonstrates a real read. If the host suppresses it, retain the stall and obtain a separately authorized recovery design; do not mint fresh authority from the journal.

No live deployment or end-to-end recovery is established by local tests. No additional production messages are authorized by this runbook.
