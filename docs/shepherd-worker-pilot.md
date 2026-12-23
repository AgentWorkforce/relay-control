# Synthetic worker exercise for staging observers

This feature defaults off. It gives an assigned interactive observer two
synthetic ledger tasks to exercise manual dispatch and follow-up. It neither
launches agents nor changes the existing permissions of Relay messaging,
GitHub, History or memory. Incumbent leads retain all real work.

## Operator checks

Obtain approval for the specific test agents, window and staging rollout.
Verify the two named hosted agents independently in the staging Relay
workspace. Each must have a live named ChatGPT identity belonging to the
same non-guest user and workspace, with both Relay scopes. Use their exact
remote IDs. Exclude people, native workers and ordinary inboxes. Verify the
primary shepherd's healthy pinned DM subscription and workspace reply
consent. Never enable automatic replies from test agents.

Only the Control pulls or Relay App branches observer binding can carry
the optional `workerPilot` field. Keep `targets`, `automationIdentityIds`
and `slackChannelIds` empty. Use private operator configuration only.
The field accepts these three properties.

| Property | Requirement |
| --- | --- |
| `startsAt` | Inclusive UTC instant ending in `.000Z` |
| `expiresAt` | Exclusive UTC instant within two hours of the start |
| `workers` | Two objects with `id` and `name`, in order `gpt-shepherd-test-a`, `gpt-shepherd-test-b`, with distinct verified IDs |

Use a fresh future window. Check for collisions with both reserved work keys
before activation. New keys starting with `shepherd-test:` are reserved even
without an active pilot. Pre-existing ordinary records cannot be adopted.
The two valid keys are `shepherd-test:<repoId>:<start Unix seconds>:a` and
the same prefix ending in `:b`. The assigned chat can read these and the
window using `shepherd_status`. During the window, interactive ledger edits
and worker reports are restricted to these synthetic tasks. Normal
background reconciliation continues. Never attach real work, branches,
pull requests, claims, deadlines, parents or dependencies.

## Exercise

1. In the interactive chat use `shepherd_ledger` to create a task using
   one exact work key, synthetic title, source, done condition, next step
   and a pinned worker as owner. Keep the default 15-minute cadence.
2. Reserve with `reserve_dispatch` and the current revision. Send the
   returned `pilotRoot` text unchanged, once, as a new direct message
   from this shepherd to the assigned test worker. Do not issue the send
   from an automated wake. Record a sent `receipt` with the dispatch ID,
   revision, note and root message ID. Control checks the sender, recipient,
   direct conversation and exact text against Relay before settlement.
   For uncertainty use `delivery: uncertain` without a message ID. Recover
   the original verified receipt. Never resend or reassign an uncertain task.
3. Have the worker reply in the same thread with the [worker report
   format](../src/shepherd/ledger.md), exact task ID, generation, increasing
   sequence, status and a non-sensitive note. Check that a duplicate does
   not advance the task. For silence, wait for the next ten-minute scan
   after the contact interval. Reminders use the original verified thread.
   Check the receipt before any manual action on a stalled reminder.
4. After a confirmed send, exercise one reassignment to the other pinned
   worker. Use a new reservation and root for generation two. Verify rejection
   of stale reports. A done report must enter review. Record independent
   evidence before closing. Do not request approvals, modify code or make
   external commitments.
5. Settle every assignment before expiry. Remove the pilot by restoring
   the reviewed observer binding. Expired, removed or changed pilot records
   remain available for inspection and cannot dispatch, accept reports,
   attach children or generate recurring wakes. Resolve outstanding evidence
   separately with the operator. Never extend a deadline to reuse a task.
