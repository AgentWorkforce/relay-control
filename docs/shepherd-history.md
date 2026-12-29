# Relay History for pinned Work chats

This optional producer replaces the dormant proof in Control #446 for assigned
repository shepherds. It uses the native self-hosted History origin only.
Ordinary ChatGPT turns are invisible to the connector. A model can save a
short decision or handoff explicitly. It cannot fetch a full thread through
this feature. The task ledger and memory remain authoritative.

## Deployment order

1. Obtain approval for the exact audience, content and sharing policy. Check
   workspace membership, existing session sharing and retention first. A
   History record may be visible to other permitted workspace readers.
2. Deploy the compatible Sessions Pipeline and Relaygate builds with
   RELAYHISTORY_SELFHOST_SHEPHERD_BATCH=true and RELAYGATE_SHEPHERD_HISTORY=1
   on their respective services. Require normal claim checking, capture policy
   and session ownership. Verify the configured HTTPS History host and audience
   exactly match Control. Do not enable this for a hosted or foreign origin.
3. Apply additive migration 0158 with Control's normal release and check that
   Events and its pump are active. Keep general introspection configured
   on Control. The History endpoint rejects that credential. Each service
   must use its dedicated secret as described below. Never provision a Desktop
   credential or a general History bearer for this flow.
4. Add historySync to only the independently verified Control binding in
   SELFHOST_REPO_SHEPHERDS. Omit the field to keep capture off. The value
   "activity" records allowlisted tool name, status and duration plus explicit
   save_shepherd_history notes. The value "messages" also permits scrubbed
   top-level Relay DMs with verified sender and reply consent and matching
   verified automatic replies. Ordinary outbound message text, provider
   payloads, raw tool arguments and results, and owner-approval tools are
   excluded. Scrubbing is defense in depth. Never put secrets in a note.
   The first successful callback read queues one get_event activity record
   under the primary identity, including reads by a pinned secondary or a
   rotating session. The record excludes the callback proof and event data.
   This is best effort after the read commits. A History outage does not
   prevent a read, and a repeated read does not retry capture.
5. Refresh the connector catalog after enabling History. ChatGPT may request
   tools/list before selecting a chat. The static save_shepherd_history schema
   appears only with relay:mcp and a History-enabled binding matching the
   workspace, user and OAuth grant. Other chats on that grant can see the same
   schema. It contains no repository, session or identity data. Sessionless,
   unassigned, wake-only and pooled sessions cannot save notes.
   Confirm relay_events_status.session_history in the assigned interactive chat.
   Verify unattended reads separately through History and wake progress.
   Check mode, session_id, delivery.pending, delivery.failed
   and delivery.last_admitted_at. A configured mode only confirms capture.
   Record a unique synthetic note twice with the same key, kind, source and
   summary. Reuse a key only for the same logical note. Check the native
   session and search for one record, then verify summary visibility, denied
   foreign access, and stable identity across an automation wake. Verify
   receipt time, session ID and summary time separately. Enable the second
   pilot only after the first has passed. Never copy private notes between
   pilots for testing.

## Delivery contract

A session ID is derived from the organization, workspace, user, grant,
participant, pinned primary chat identity and repository ID, plus the UTC date of the record. Sessions rotate daily to limit manifest growth. Idempotency keys span days. Verified
automation aliases use that primary identity. Each event stores one encrypted
outbox record. A duplicate native message or explicit key retains the first
capture. Only the live configured identity can authorize an attempt. Grant
revocation, loss of membership, a different assigned repository, changed
mode or History origin stops that delivery. Incoming capture is transactional.

The encrypted outbox envelope also pins the original Relaycast workspace ID.
Control checks the producer's observed ID against both the workspace and the
named participant at capture. It repeats that comparison at lease issuance,
Gate authorization and ingest redemption. Rebinding both rows to another
Relaycast workspace cannot transfer pending records even when the Control
workspace, grant, participant and chat are unchanged. The envelope stays
inside Control. Batch bytes and session IDs are unchanged.

Before moving a workspace, finish upgrading all Control pumps and
introspection replicas and let existing in-flight leases drain. The new
pump refuses pending records without the original binding, including older
bare payloads, and clears their encrypted text. Never infer a missing
binding from the current workspace or replay refused messages. Review
failed counts before and after the change. Already admitted History remains
subject to the normal retention and sharing policy.

Delivery checks the current caller’s effective capture policy. Only organization
owners and admins whose roles appear in `SELFHOST_SHARING_MODE_OVERRIDE_ROLES`
omit `sharing_mode` and `sharing_mode_since`, including deployment defaults.
An unset override exempts nobody. For everyone else, selected-only blocks
delivery and new-only requires a known policy start with the primary identity
created at or after that cutoff. A positive `oops_window_seconds` blocks
every role, including those in `SELFHOST_UPLOAD_CONTROL_OVERRIDE_ROLES`, which covers only a person's own Desktop. The override does not grant consent to capture additional content.

Tool metadata capture failure after a completed call is logged without
changing its result. A failure at that point can lose that activity record.

Each POST to /v1/delivery/batches has a separate 30-second opaque sh_hb_
credential bound to one body digest and length. Only a hash is stored.
Authenticated services use POST /internal/v1/auth/shepherd-history-introspect
with token, aud and stage "gate" for the gateway, then token and aud for
single consumption by ingest. Both check live authority and policy. A gate
check may happen once. No read, general sync, CLI, deployment or device
session is issued. Never send the credential through a chat or a log.

A 202 response means queued. Only HTTP 200 with an admitted version-1
x-relay-admission header, exact durable batch and revision receipt, and
consumed credential counts as delivered. No positive response substitutes
for proving search visibility. Timeouts and queued results retry the same
body with fresh authority and exponential backoff. Ordinary failures stop
at attempt twelve. Only a 202 with the version-1 queued header, queued state,
the exact tenant and batch receipt ID, and both Gate and ingest checks can
continue past that attempt. Queued retries wait at most 15 minutes between
scheduled checks. A later ordinary failure at or beyond attempt twelve is
terminal. Control stops issuing credentials 24 hours after capture and clears
expired pending payloads on its hourly sweep. Both verifier stages also
reject a lease past the capture deadline. Without both credential checks a
matching queued response uses ordinary backoff, capped at one hour. Terminal settlement clears
the encrypted text and leaves identifiers for deduplication. Removing all
bindings stops the pump, including cleanup. Drain before planned disablement.
For an emergency, stop capture immediately, block the gateway path and
review outstanding encrypted records with an authorized operator. Never
resend messages to recover a failed History upload.

## Upgrading the retry policy

Use a non-overlapping rollout for all Control processes sharing this outbox.
The staging pilot uses one writer and the Recreate strategy. Confirm the
old pump and its in-flight requests have stopped before starting the new one.
An older pump can claim the same pending row, erase it after twelve attempts
or issue a lease past the capture deadline between cleanup sweeps.

Before rollback, pause new capture while keeping the upgraded pump running.
Verify that the pending count across all affected bindings is zero, including
leased rows. Then stop upgraded processes before starting older ones.
If draining is impossible, keep the older History pump disabled and restore a
compatible version to finish pending work and cleanup. Do not reset attempts
or replay messages. A terminal row cannot be restored by re-enabling the pump.

## Service isolation and rollout

Control requires both RELAYGATE_SHEPHERD_HISTORY_SECRET and
RELAYHISTORY_SELFHOST_SHEPHERD_SECRET for active capture. Supply independent
random secrets (at least 32 visible ASCII bytes) through secret references.
Mount the former only on Control and Relaygate and the latter only on Control
and ingest. Neither can be the general introspection credential. The endpoint
rejects a service attempting the other transition.

A binding edit rolls out gradually. Treat activation as effective only after
all Events workers and Control replicas have converged. An old worker may
still journal a DM without capture before that point. Record a fresh test
message after convergence. A History write failure deliberately rolls back
the journal and wake scheduling for the poll batch so source acknowledgment
cannot discard the record. Monitor poll failures and restore storage before
retrying. Do not replay messages manually.

For withdrawal, block new batches at the gateway first, verify the block on
all replicas and wait for inflight admission to settle before removing the
binding. Revoke the live grant for emergency withdrawal if authorized.
Editing a ConfigMap alone cannot revoke access on an old replica. Verify
the old pods have exited before restoring gateway intake for remaining
pilots. Never reassign a primary identity to a different repository.

## Private Control HTTPS listener

Control opens no additional port by default. To enable TLS 1.2 or later on
port 8443, mount an approved certificate chain and matching unencrypted
private key as read-only PEM files on the API container. Set
`RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE` to the chain path (leaf first)
and `RELAYCONTROL_INTROSPECTION_TLS_KEY_FILE` to the key path. Both paths
are required. Invalid files or a port conflict prevent startup. Roll the
pods after rotation. The listener binds the existing Control host.

Allow only authorized internal callers through network policy. Keep 8443
off public ingress and load balancers. Use the internal DNS name covered
by the certificate and verify the issuing CA in each client. Point the
gateway at the HTTPS introspection URL and ingest at the HTTPS origin.
Verify the clients use the new transport before activating capture.
The original HTTP listener is unchanged, so restrict its network access
separately and never fall back to it for sensitive requests.

During shutdown both listeners stop accepting new connections. The HTTPS
listener closes stalled handshakes and incomplete requests after two seconds.
An admitted request with a complete body can finish returning its verdict
within the existing ten-second process shutdown window. A timeout after
redemption does not make a spent enrollment credential valid again.

Only exact POSTs to these paths reach the existing authenticated handlers.

- `/internal/v1/auth/introspect`
- `/internal/v1/auth/shepherd-history-introspect`
- `/internal/v1/auth/membership`
- `/internal/v1/events/session-created` (still needs its own intake secret)

Aliases, queries, trailing slashes, readiness checks and other API routes
are unavailable on 8443. Continue using existing readiness probes. For
rollback, stop capture and redirect dependent clients to an approved
protected endpoint before removing both file settings and rolling Control.
