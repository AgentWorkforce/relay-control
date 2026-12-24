# ChatGPT Relay session sync pilot

Status: implementation for review; **not ready for activation**. No deployment,
credential, IAM, migration or retention changes are included.

The pilot captures Relay direct messages and an allowlist of Relay tool activity
on the authenticated ChatGPT Events endpoint. Incoming messages are recorded
before webhook delivery, without requiring ChatGPT to read or save the event.
Successful `get_event` and `get_recent_events` reads use the same native message
identity. Sends use the Relay receipt's message id. Daily `chatgpt` sessions use
native message time; an untimestamped send uses a source-keyed session. This
preserves retention boundaries without duplicating a message across midnight.

Tool records contain name, status and duration, without arbitrary arguments or
results. Message text passes the existing Technical Foul scrubber, loses URLs
(which can carry capabilities), and is capped at 16 KiB UTF-8. Support, owner
approval/question tools, provider events, identity checks, channel messages and
general ChatGPT text are excluded. Channel capture needs a reviewed mapping of
channel ACLs into Sessions access before it can join this pilot. There is no
Save action, transcript scraping or export backfill.

Shepherd chats are excluded: they record only through their own `historySync`
setting ([shepherd-history.md](shepherd-history.md)), whose status is the separate
`relay_events_status.session_history`. Approval-bearing and person sends are not
captured, and a private draft keeps only tool metadata, never its text.

`SELFHOST_CHATGPT_SESSION_SYNC_WORKSPACES` is an exact comma-separated workspace
allowlist, empty by default. Request arguments never select the tenant. Upload
authorization re-reads the grant's user, organization, workspace, scopes,
membership, revocation and live token family before each write and retry.
Records go through the existing `relayhistory-delivery-v1` protocol at
`POST /v1/delivery/batches`; the pipeline owns S3 admission, scrubbing, privacy
fences, session access, retention, search and summaries. This code does not write
S3 or search directly and does not override session sharing or retention.

The injected `PushSessionFactory` is the same internal seam used by Amp history.
There is currently **no production background push-session factory in Control**.
The server deliberately leaves it absent. `relay_events_status.relay_session_history`
therefore reports `disabled`, or `push_session_unavailable` if the workspace was
allowlisted. It must not report the pilot ready merely because Events works.
No caller, bootstrap token, workspace key or new credential mint substitutes for
the missing authority. A supported factory must bind the same user/org/workspace,
honor capture policy and the workspace's current History origin, and issue only
push authority. Supplying that factory and activating it need separate review.

Each upload retries one transient failure with identical bytes and batch/revision
ids. Receipts must acknowledge the exact revision ids. Large reads split below
the edge's 2 MiB limit, within a shared 20-second network budget. A failed
incoming-message upload leaves the existing durable webhook delivery pending;
the normal Events retry/retention limits still apply. Tool capture applies
bounded backpressure before returning the completed tool response. It has no
durable crash/outage outbox.
That limitation remains a readiness dependency if lossless capture is required.

## Verification and remaining gates

Local environment: Finn Mac Mini, synthetic PGlite OAuth connection, simulated
Relaycast and a delivery-contract receiver. Tests exercise the real HTTP MCP
handler and Events worker: an incoming direct message is captured before any
read, the later tool read has the same record id, revocation stops capture,
cross-workspace identities do not share records, retries keep identical bytes,
incorrect receipts fail closed, and credentials/provider/private payloads are
excluded. Unit tests also cover UTF-8 bounds and request chunking.

These are local contract results, **not S3/search/summary latency evidence**.
The wire was also parsed offline by the current Sessions Pipeline validator
at `b55656d16d06c3954015af6770aefb3232f249b9`.

Activation remains blocked on a supported producer factory, an approved staging
thread/workspace with its own pipeline, applicable capture/ACL policy, and
independent review plus green required CI on the final PR head. No staging
pipeline endpoint or credential is configured in this session. Search <=30 s
and summary <=60 s are unmeasured.

For the live proof, record a synthetic marker's Relay receipt time, replay the
same native message and a lost upload receipt, then query search and the saved
summary with the authorized workspace reader. Record the first matching search
and summary timestamps from the same clock and the exact candidate heads. A
second workspace's reader must neither find nor fetch that session. Preserve
only identifiers, timestamps and pass/fail evidence, never credentials or full
tool payloads. Notify the assigning lead when proof is ready. Do not merge,
deploy, activate the flag or bypass a hold as part of this PR.
