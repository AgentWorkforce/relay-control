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
   the latter is distinct and stable, explicitly pin it in automationIdentityIds.
   Changing session IDs require a different binding mechanism. Leave the
   pilot off in that case. Never approve a name alone.
3. Set SELFHOST_REPO_SHEPHERDS through the operator deployment configuration
   to a JSON array. Each entry combines the seven enrollment fields with
   repo (owner/name), repoId (numeric GitHub ID as a string), and mode
   (observe by default). The server rejects overlapping assignments.
   slackChannelIds defaults to empty. Use approved public channel IDs only.
   Audit existing subscriptions for scope before enabling a pilot.
4. Verify shepherd_status from each chat and from actual wakes. Test the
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
   Only after separate authorization can lead mode enable dispatch.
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
