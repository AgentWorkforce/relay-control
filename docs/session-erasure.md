# Session hard delete

An organization owner/admin can permanently erase any session, and a member can erase a session they own (see "Delete your own session"). Erase removes one session and its derived server-side artifacts (transcript
objects, buffered batches, ledger rows, search indexes, summaries and briefs) without using the end-user UI. Erasing a
session does not offboard its user: organization membership is never touched.

## Enable it

Set both on relay-control:

| Setting | Meaning |
| --- | --- |
| `SESSION_ERASE_API_URL` | Internal origin of the session pipeline's erase endpoint |
| `SESSION_ERASE_API_SECRET` (or `_FILE`) | Dedicated Control-to-pipeline secret, at least 32 bytes. Do not reuse `SESSION_READ_API_SECRET` |

While unset, both routes answer 501 `not_implemented`. `SELFHOST_OPERATOR_CONTROLS` (`always`, `off`) gates
`DELETE` exactly as it gates capture-policy writes (403 `operator_controls_not_entitled`); the read is never gated.

`GET /api/v1/capabilities` (including the `/cloud` alias) and `/readyz` report
`capabilities.session_delete`: true only when the erase URL/secret pair is
configured, the operator-controls gate permits writes, **and** the pipeline's
erase route is live for Control's secret. A half-configured install (Control has
the URL/secret but the pipeline's `SESSION_ERASE_API_ENABLED` is off, its secret
differs, or it is unreachable) reports false, so the dashboard does not offer a
delete that would fail with 501.

Liveness is a side-effect-free probe: a `GET` of the pipeline's erase route for a
fixed sentinel key no real session can have (`relay-control:capability-probe` in
every segment), with the real bearer. Under the pipeline contract
(relayhistory-pipeline `docs/operator-session-erase-contract.md`, sections 2, 3 and
5) a GET only reads a receipt, and:

| Pipeline answer | Meaning | `session_delete` |
| --- | --- | --- |
| 404 `erasure_not_found` | Flag on, bearer accepted, path valid, erase service bound | true |
| 200 with a valid receipt for the sentinel key | Same, and a receipt exists for the key (any other 200 body is false) | true |
| 501 `not_implemented` | Flag off, pipeline secret unset, or hosted/unbound runtime | false |
| 401 `invalid_token` | Flag on but Control's secret is wrong: every DELETE would fail | false |
| 400, 404 `not_found` or a generic 404, 405 | Not the erase route as Control calls it | false |
| 5xx, timeout, network error | Pipeline unavailable | false |

The verdict is cached per Control process: 60 seconds when live, 10 seconds when
not. Concurrent reads share one probe, bounded at 2 seconds. After the first
verdict an expired one is served while a refresh runs in the background, so only
capabilities reads made before the first verdict wait, at most 2 seconds. `/readyz` never waits: before the
first probe completes it reports false. The probe runs only while erase is
configured and the operator gate permits writes, logs only the verdict and status
code when the verdict changes (never the URL or secret), and creates no erase
request or audit. It is not a per-user grant or a per-session storage verdict.
The dashboard hides the delete control while this capability is false or absent;
the DELETE route retains all authorization and pipeline checks and its own error
handling (a pipeline that is switched off after a live verdict still answers 501).

## Delete a session

`DELETE /api/v1/organizations/{org}/sessions/{sessionId}` (also under `/cloud/api/v1/...` with the session cookie;
cookie callers need an allowed Origin or `Sec-Fetch-Site: same-origin`). Owner/admin or bootstrap bearer for any session; members for their own sessions only (below),
other organizations 404. A session id is only unique within its workspace and source, so `workspaceId` and `source`
are required query parameters on both routes (400 `invalid_session_target` without them, 404 `workspace_not_found` if
the workspace is not in the organization).

```sh
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  "$CONTROL_URL/api/v1/organizations/$ORG/sessions/$SESSION?workspaceId=$WORKSPACE&source=$SOURCE"
```

| Status | Meaning |
| --- | --- |
| 200 | Terminal receipt: verified completion or historical residual unverified |
| 202 | Erase in progress; poll the verification read. Object-store and analytics deletes are asynchronous and can take up to about 48 hours |
| 501 `not_implemented` | The pipeline erase is not configured or not yet available |
| 502 `session_erasure_failed` | Erase failed; the receipt is in `erasure`. Repeat the `DELETE` to retry |
| 502 `invalid_session_erasure_response` | The pipeline's reply could not be trusted; treat the erase as not done |
| 503 `session_erasure_unavailable` | The pipeline could not be reached; repeat the `DELETE` |
| 503 `session_erasure_unsupported_storage` | The pipeline cannot erase this session with its current storage or ingest configuration; do not repeat the request, an operator change or supported cutover is required |

The route is idempotent: repeating a completed delete returns the same receipt. Read the receipt status to distinguish the two terminal outcomes. For `erased_unverified`, discoverable data is erased and late uploads are fenced. Historical residuals remain unverified. Stop polling and retrying. The receipt retains its request ID, reports `legacyResidual: "unverified"`, `bytesErased: false` and null completion time and audit. Later sweep counts can change without promoting this receipt to verified completion. Zero-worker receipts omit all five classification fields. Classified receipts include verificationClass, legacyResidual, sweepEndsAt, sweepExpired and failedPasses (0–9). Active and failed transition receipts carry a null residual.

An unknown session is not an error: the pipeline fences that id against a late first upload and reports zero counts.
All-zero counts therefore mean nothing was found, so check the id, workspace and source if you expected data.

## Verify a delete

`GET /api/v1/organizations/{org}/sessions/{sessionId}/erasure?workspaceId=&source=` (owner/admin or bootstrap bearer for
any session; a member for a session they own, through the owner route, see "Delete your own session")
returns the pipeline's receipt, with ids and counts only and never content. 404 `erasure_not_found` means no erase
exists for that session.

Under per-session access (see [sessions-read-api.md](sessions-read-api.md#session-access)) an operator's request does
not check whether the caller may read the session, and does not need to. A member's request is different: it goes through
the pipeline's owner route, which proves the member owns the session. For operators the target is only the ids the caller supplied
(organization, workspace, source, session), and the receipt carries those ids, the request id, status, timestamps,
artifact counts and states, flags and the acting user id, never the session's owner, title or content.

```json
{
  "orgId": "…", "workspaceId": "…", "source": "…", "sessionId": "…", "requestId": "…",
  "status": "completed",
  "requestedAt": "2026-01-01T00:00:00.000Z", "completedAt": "2026-01-01T00:00:03.000Z",
  "artifacts": {
    "transcriptObjects": { "count": 12, "state": "done" },
    "ledgerRows": { "count": 40, "state": "done" },
    "briefs": { "count": 0, "state": "not_applicable" }
  },
  "uploadsFenced": true,
  "unreadable": true, "unreadableAt": "2026-01-01T00:00:01.000Z",
  "bytesErased": true, "bytesErasedAt": "2026-01-01T00:00:03.000Z",
  "legacyScope": "excluded",
  "failure": null,
  "audit": { "action": "session.hard_deleted", "actorKind": "user", "actorId": "…", "recordedAt": "2026-01-01T00:00:03.100Z" }
}
```

`artifacts` lists each store with its count and a state of `done`, `pending` or `not_applicable`. `uploadsFenced` turns
true once the fence commits. `unreadable` means the session is hidden in every store, which happens immediately;
`bytesErased` means every store's delete is verified. `status` is `completed` only when both are true. An erase that is
`unreadable` but still `in_progress` is hidden from everyone but not yet fully deleted. When a step fails, `failure` names
the `step`, a `code`, and whether it is `retryable`.

`legacyScope: "excluded"` means data held in older storage generations is **not** covered by this erase. Handle that
data separately if your retention obligations include it.

For verified erasures, check for `completed` and a completion audit. For historical residuals, check for
`erased_unverified` and a null audit. In either case, normal session reads should no longer return the session.

## Audit

Both events are written to `admin_audit_events` with the organization and workspace ids and target
`session:<id> source=<source> request=<request id>`. They contain ids only.

- `session.hard_delete.requested`: one per `DELETE` that passes authorization, committed before the pipeline is called.
- `session.hard_deleted`: exactly once per session and source, when Control first observes completion on a `DELETE` or
  the verification read, attributed to the confirmed requester: an operator, or a member whose request the pipeline
  accepted (a provisional member attribution is never credited; see "Delete your own session"). A long-running erase is audited when it is
  next polled, so poll until it completes.

## Internal pipeline contract

Control calls the pipeline with `Authorization: Bearer <SESSION_ERASE_API_SECRET>`.

- `POST /internal/v1/session-erase/organizations/{org}/workspaces/{workspace}/sources/{source}/sessions/{id}` with
  `{"requestId":"<uuid>","actor":{"kind":"user|bootstrap","id":"<user id, or bootstrap>"}}`. 200 completed, erased_unverified or failed,
  202 in progress.
  Idempotent per target: a repeat returns the existing receipt and never erases twice.
- `GET` on the same path returns the receipt, or 404 `{"error":"erasure_not_found"}`.
- 501 means the erase is not available yet, and other 5xx are retryable.

A completed status means every artifact is `done` or `not_applicable`, each store is verified erased, and a late
in-flight upload can no longer restore the session. The receipt outlives the erase, and a failed erase can be retried
with another `POST`.

## Delete your own session

A member (any role other than owner or admin) may delete a session they own with the same `DELETE`, and read its
receipt with the same `GET .../erasure`. Control never decides ownership itself: it calls the pipeline's owner-only
route, `<erase path>/owners/{callerUserId}`, always with the caller's own user id, and never falls back to the operator
route. The pipeline erases only when it can prove, atomically, that every stored copy of the session (every alias and
pending writer) belongs to that user; absent, foreign, mixed or unknown ownership is refused before anything changes.

A member's request is also bound to their credential's workspace, exactly like member session reads: `workspaceId` must
be the workspace the token or cookie was issued for, and one the member still belongs to.

| Status (member requests) | Meaning |
| --- | --- |
| 403 `not_session_owner` | Not the caller's session, or ownership cannot be proven. It never says whether the session exists |
| 403 `handoff_not_exchanged` | The credential is an unexchanged Desktop sign-in handoff (refused for every caller, DELETE and GET) |
| 403 `operator_controls_not_entitled` | `SELFHOST_OPERATOR_CONTROLS` forbids writes (DELETE only; the read is never gated) |
| 404 `organization_not_found` | The caller is no longer a member of the organization (every caller, DELETE and GET) |
| 404 `workspace_not_found` | `workspaceId` is not the credential's workspace, or the member no longer belongs to it |
| 501 `not_implemented` | The pipeline does not offer the owner route: its capabilities read does not report `session_delete_own` (DELETE and GET) |

`capabilities.session_delete_own` (below) also folds in the operator-controls gate, so it is false while that gate
forbids writes even though a member's receipt read still works; the route answers above are authoritative.

Everything else (receipts, idempotency, the operator status codes) is the same as an operator delete.

Audit: every member `DELETE` that passes authorization writes its own `session.hard_delete.requested` event naming the
member. The `session.hard_deleted` completion event names the confirmed requester, which is not necessarily the member.
Every request for one session, member or operator, claims the session's single ledger row and its stable request id
before calling the pipeline, so concurrent, retried and crash-recovered requests always share one id. A member's
attribution is provisional (`actor_pending`) until the pipeline accepts that member's request or answers that member's
owner-route receipt read. An operator request takes a provisional attribution over; a confirmed one (for example an
operator who asked first) never changes, so a later member request or read leaves the operator as the completion actor.
A refused member is never credited. The completion audit is never written while attribution is provisional, and the
database enforces it (`CHECK (NOT (actor_pending AND completed_at IS NOT NULL))`): an older Control replica during a
mixed rollout or rollback fails its completion update instead of crediting a provisional actor.

`capabilities.session_delete_own` is true only when erase is configured, the operator-controls gate permits writes, and
the pipeline's non-mutating `GET /internal/v1/session-erase/capabilities` answers 200 with
`features.session_delete_own: true` (the pipeline reports that only when the owner routes and its database safeguards
are ready). Any other status, a timeout or an unreachable pipeline is false. A 403 from the owner route is never read as
readiness. The verdict is cached and refreshed like `session_delete`. The dashboard shows members the Delete session
control only while it is true, and only on sessions they own.
