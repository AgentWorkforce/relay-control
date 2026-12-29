# Approval preferences: shadow phase

This is the relay-control port of the reviewed cloud#7407 logic at
`46e1a4fcbb5a1e977cb567e3bbc4e204c6a5559e`. The Cloud PR is a reference only.
The `approval-preferences` managed adapter in relayhistory-pipeline invokes
Control after completed session analysis. It sends tenant IDs and a bounded
batch limit. No session text, analysis conclusions or requester notes become
approval labels. Control owns every SQL read and write; the pipeline never
connects to Control's database.

All controls default off. This phase grants nothing, mints nothing and changes
no owner decision. Recommendations in the report are hypothetical (`active:
false`), including candidates with unresolved Phase 2 caveats. No approval or
redemption path reads the derived tables.

The internal seam is `POST /internal/v1/delegation/approval-preferences/sweep`:

```json
{"org_id":"<uuid>","workspace_id":"<uuid>","limit":200}
```

It requires the dedicated `APPROVAL_PREFERENCES_SERVICE_TOKEN` bearer,
`APPROVAL_PREFERENCES_SHADOW_ENABLED=true`, and an allowed workspace under
`APPROVAL_PREFERENCES_WORKSPACES` (comma-separated UUIDs). It verifies the
workspace belongs to the supplied organization, rejects unknown body fields,
limits batches to 250 and requests to 12 per workspace per minute. Disabled or
unconfigured is 404, unauthenticated is 401, invalid input is 400, tenant or
allowlist mismatch is 404, throttled is 429, unavailable is 503. Success reports
`active`, `config_hash`, `ingested`, `skipped`, `malformed`, `caught_up`.

`GET /api/v1/workspaces/:id/delegates/approval-preferences` (also `/cloud/api`)
requires `APPROVAL_PREFERENCES_REPORT_ENABLED=true`, the workspace allowlist and
a live human browser, verified Desktop or verified iOS session with membership.
It always selects the authenticated human's own data, never a caller-supplied
owner ID. Agents, ordinary CLI and service credentials cannot read reports.

The pipeline additionally requires its exact-true
`PIPELINE_PLUGIN_APPROVAL_PREFERENCES_ENABLED`, an explicit
`PIPELINE_PLUGIN_APPROVAL_PREFERENCES_SCOPES` list of `orgUUID:workspaceUUID`
pairs, an HTTPS origin in `APPROVAL_PREFERENCES_CONTROL_URL` and the same
service credential. One tick sweeps each tenant at most once and at most four
tenants, 200 source rows per call. HTTP is bounded to five seconds, refuses
redirects and never logs remote response bodies. Failure does not undo analysis
or prevent subsequent completion hooks. A quiet workspace receives no automatic
sweep until another session completes; the authenticated seam also supports
operator-driven backfill. There is no new scheduler or deployment configuration.

Migration 0179 adds three derived tables, all with source/workspace/user cascade
as applicable. Cursor rows also cascade when their workspace is removed.
Restricted runtime grants name the new tables explicitly. No migration was
applied to a real service as part of this build. Deployment, migration application
and flag changes remain separate approved operations.

The model preserves the vetted floors, decay/Wilson threshold, denial veto,
distinct-request support, creation-time history cutoff, threshold generations
and uncapped lifetime false-approval SQL gate. Version 3 replays history with
native-timestamp ordering across DST and resolves legacy null environments to
the issuing Control plane, matching approval authority. Control's human-label
allowlist also accepts its verified `ios_native_bearer`.
Unknown, automated, connector and reviewer decision methods cannot train or
serve as ground truth. Expiry is `ignored`; cancelled requests are excluded.
Unsupported Control action classes are skipped. The port uses Control's own
validated PR and push target parsers.

A workspace cursor lock serializes batches. A four-second transaction abort signal
and local one-second lock / 3.5-second statement limits bound database work even
when the HTTP caller disconnects. Timeout rolls back the batch for retry.
Derived writes and cursor advancement
commit together; retries repair a failed batch without double counting. Exact
source timestamps travel as PostgreSQL text. Settling uses the database clock
and assumes decision transactions commit within two minutes of their recorded
decision time. A longer late commit behind the cursor requires reconciliation
and replay; do not enable a canary without monitoring source/derived counts.
Reports read at most 20,000 recent rows, and per-request history at most 5,000
action rows. The lifetime false-approval gate has no cap. Larger backfills need
a reviewed source index before broad rollout. All existing Phase 2 gates in
`preferences/floors.ts` remain open; this build contains no auto-approval path.
